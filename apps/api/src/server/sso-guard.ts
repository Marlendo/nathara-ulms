/**
 * SSO (B-1) — guard kanonis untuk `/v1/*` + `/api/auth/sso/me`.
 *
 * Kredensial: `Authorization: Bearer <access_token>` (API) ATAU cookie
 * `ulms-sso` (browser, HMAC). Keduanya menjalani verifikasi JWT per-request,
 * guard klaim (`admin` + `ULMS`) dan binding `client_id` — TANPA cache decision.
 *
 * 401 = token hilang/expired/malformed → `sso-failed`
 * 403 = klaim/mapping tak cocok → `forbidden` + audit `sso.login.denied`.
 * Label log `sso-auth-reject` HANYA reason (TANPA sub/email/token/query/body).
 */
import { createHash } from "node:crypto";
import type { Context, Hono, MiddlewareHandler } from "hono";
import { log } from "../lib/logger";
import { authorizeLabClaims } from "./sso-claims";
import {
  ssoFailedBody,
  ssoForbiddenBody,
  jwtContractFromEnv,
  sessionContractFromEnv,
} from "./sso-contract";
import { recheckBinding } from "./sso-provision";
import {
  readSessionCookie,
  recheckSession,
  setSessionCookie,
} from "./sso-session";
import { verifySsoAccessToken } from "./sso-jwt";
import type { Env } from "./env";

type Ctx = Context<{ Bindings: Env }>;

function hashSub(sub: string): string {
  return createHash("sha256").update(sub).digest("hex");
}

function reject(c: Ctx, http: 401 | 403 | 503, reason: string, denied: boolean) {
  log("warn", "sso-auth-reject", { reason, phase: "guard" });
  if (denied) log("warn", "sso.login.denied", { reason, phase: "guard" });
  if (http === 401) return c.json(ssoFailedBody(), 401);
  if (http === 403) return c.json(ssoForbiddenBody(), 403);
  return c.json(
    {
      error: {
        code: "SSO_UNAVAILABLE",
        message: "Layanan autentikasi SSO sementara tidak tersedia.",
      },
    },
    503,
  );
}

async function guardBearer(c: Ctx, token: string) {
  const env = c.env;
  const jwt = await verifySsoAccessToken(jwtContractFromEnv(env), token);
  if (!jwt.ok) return reject(c, jwt.http, jwt.reason, false);

  const contract = sessionContractFromEnv(env);
  if (!contract) return reject(c, 503, "contract-pending", false);
  const decision = authorizeLabClaims(jwt.claims, contract.clientId);
  if (!decision.ok) return reject(c, 403, decision.reason, true);

  const binding = await recheckBinding(
    env,
    hashSub(jwt.claims.sub),
    contract.clientId,
  );
  if (binding === "conflict") {
    return reject(c, 403, "client-binding-conflict", true);
  }
  if (binding === "unavailable") {
    return reject(c, 503, "binding-unavailable", false);
  }
  return null;
}

async function guardCookie(c: Ctx) {
  const contract = sessionContractFromEnv(c.env);
  if (!contract) return reject(c, 503, "contract-pending", false);
  const session = readSessionCookie(c, contract.secret);
  if (!session) return reject(c, 401, "session-missing", false);

  const check = await recheckSession(c.env, session);
  if (!check.ok) {
    return reject(
      c,
      check.http,
      check.reason,
      check.http === 403,
    );
  }

  // Sliding HANYA setelah re-check sukses (refresh IdP TIDAK disentuh).
  const now = Math.floor(Date.now() / 1000);
  setSessionCookie(
    c,
    {
      ...check.payload,
      iat: now,
      exp: now + contract.accessTtlS,
    },
    contract.secret,
    contract.accessTtlS,
  );
  return null;
}

/** Pasang guard pada rute backend yang memang butuh identitas ULMS. */
export function mountSsoGuard(app: Hono<{ Bindings: Env }>) {
  const middleware: MiddlewareHandler<{ Bindings: Env }> = async (c, next) => {
    const authorization = c.req.header("authorization");
    const bearer =
      authorization && /^Bearer\s+\S+$/i.test(authorization)
        ? authorization.replace(/^Bearer\s+/i, "").trim()
        : "";
    if (bearer) {
      const denied = await guardBearer(c, bearer);
      if (denied) return denied;
      return next();
    }
    const denied = await guardCookie(c);
    if (denied) return denied;
    return next();
  };

  app.use("/v1/*", middleware);
  app.use("/v1", middleware);
  app.use("/api/auth/sso/me", middleware);
}
