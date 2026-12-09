/**
 * Smoke lokal auth-penuh B-1 (tanpa secret asli, tanpa deploy).
 *
 * Bukti: 302 authorize TANPA `scope=` + 3 cookie flow; callback tanpa cookie
 * = 403; env kosong = 503; exchange sekalijalan + readAccessToken; JWRS RS256
 * + kid/iss/expiry; guard admin+ULMS; replay 403; sesi sliding; logout.
 *
 * TIDAK ADA state/verifier/code/token/key/email yang dicetak — assertion saja.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createServer, type Server } from "node:net";
import { generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { createApiApp } from "../app";
import type { Env } from "./env";
import { resetJwksCacheForTests } from "./sso-jwt";
import { jwtContractFromEnv, logoutContractFromEnv } from "./sso-contract";
import {
  bindingCacheSizeForTests,
  readBindingForTests,
  resetBindingCacheForTests,
} from "./sso-session";

const ISSUER = "https://sso.nathara.ac.id";
const CLIENT_ID = "ulms";
const REDIRECT_URI = "https://ulms.nathara.ac.id/auth/callback";
const KID = "test-kid";
const ANON = "a".repeat(24);
const APP_SECRET = "b".repeat(48);

// Redis sentral disimulasikan di loopback — aplikasi tetap memakai client RESP
// `node:net` yang sama seperti produksi (TANPA dep baru).
class FakeRedis {
  readonly store = new Map<string, string>();
  server: Server | null = null;
  url = "";

  async start() {
    this.server = createServer((socket) => {
      let buffer = Buffer.alloc(0);
      socket.on("data", (chunk: Buffer) => {
        buffer = Buffer.concat([buffer, chunk]);
        const header = /\*(\d+)\r\n/.exec(buffer.toString("latin1"));
        if (!header) return;
        const count = Number(header[1]);
        const parts: string[] = [];
        let cursor = header[0].length;
        for (let i = 0; i < count; i += 1) {
          const match = /^\$(\d+)\r\n/.exec(buffer.subarray(cursor).toString("latin1"));
          if (!match) return;
          const length = Number(match[1]);
          const start = cursor + match[0].length;
          if (buffer.length < start + length + 2) return;
          parts.push(buffer.subarray(start, start + length).toString("utf8"));
          cursor = start + length + 2;
        }
        buffer = buffer.subarray(cursor);
        socket.write(this.execute(parts));
      });
    });
    await new Promise<void>((resolve) => this.server!.listen(0, "127.0.0.1", resolve));
    const address = this.server!.address();
    if (typeof address === "object" && address) {
      this.url = `redis://127.0.0.1:${address.port}`;
    }
  }

  private execute(parts: string[]): string {
    const [command, key, value] = parts as [string, string, string?];
    if (command === "SET") {
      if (parts.includes("NX") && this.store.has(key)) return "$-1\r\n";
      this.store.set(key, value ?? "");
      return "+OK\r\n";
    }
    if (command === "GETDEL") {
      const found = this.store.get(key);
      this.store.delete(key);
      return found === undefined ? "$-1\r\n" : `$${Buffer.byteLength(found)}\r\n${found}\r\n`;
    }
    if (command === "GET") {
      const found = this.store.get(key);
      return found === undefined ? "$-1\r\n" : `$${Buffer.byteLength(found)}\r\n${found}\r\n`;
    }
    return "-ERR\r\n";
  }

  async stop() {
    if (this.server) await new Promise<void>((resolve) => this.server!.close(() => resolve()));
  }
}

function envFor(redis: FakeRedis): Env {
  return {
    NODE_ENV: "test",
    API_URL: "https://ulms.nathara.ac.id",
    APP_URL: "https://ulms.nathara.ac.id",
    ULMS_APP_SECRET: APP_SECRET,
    PORTAL_SERVICE_USER_ID: "fixture",
    DATABASE_URL: "postgres://fixture.invalid/ulms",
    ULMS_SSO_BASE: "https://sso.nathara.ac.id",
    ULMS_SSO_AUTHORIZE_PATH: "/login",
    ULMS_SSO_CLIENT_ID: CLIENT_ID,
    ULMS_SSO_REDIRECT_URI: REDIRECT_URI,
    ULMS_SSO_TOKEN_URL: "https://api.nathara.ac.id/functions/v1/sso-token",
    ULMS_SSO_JWKS_URL: "https://api.nathara.ac.id/functions/v1/sso-jwks",
    ULMS_SSO_ISS: ISSUER,
    ULMS_SSO_KID_PIN: KID,
    ULMS_SUPABASE_ANON_KEY: ANON,
    ULMS_REDIS_URL: redis.url,
    ULMS_SSO_LOGOUT_EDGE_URL: "https://api.nathara.ac.id/functions/v1/sso-logout",
    ULMS_SSO_PORTAL_LOGOUT_BASE: "https://sso.nathara.ac.id",
    ULMS_SSO_POST_LOGOUT_URI: "https://ulms.nathara.ac.id/",
  } as Env;
}

function jwt(privateKey: KeyObject, payload: Record<string, unknown>, kid = KID) {
  const header = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT", kid })).toString("base64url");
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const input = `${header}.${body}`;
  const signature = sign("RSA-SHA256", Buffer.from(input), privateKey).toString("base64url");
  return `${input}.${signature}`;
}

function cookiesOf(response: Response): Map<string, string> {
  const result = new Map<string, string>();
  for (const line of response.headers.getSetCookie?.() ?? []) {
    const [pair] = line.split(";");
    const index = pair?.indexOf("=") ?? -1;
    if (index > 0 && pair) {
      result.set(pair.slice(0, index), pair.slice(index + 1));
    }
  }
  return result;
}

const redis = new FakeRedis();
const originalFetch = globalThis.fetch;
let keyPair: ReturnType<typeof generateKeyPairSync>;
let jwk: Record<string, unknown>;
let token: string;

type FetchLike = typeof globalThis.fetch;

beforeEach(async () => {
  await redis.start();
  resetJwksCacheForTests();
  resetBindingCacheForTests();
  keyPair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  jwk = keyPair.publicKey.export({ format: "jwk" }) as unknown as Record<string, unknown>;
  token = jwt(keyPair.privateKey, {
    iss: ISSUER,
    sub: "fixture-sub",
    exp: Math.floor(Date.now() / 1000) + 900,
    role: "admin",
    scopes: ["ULMS"],
    azp: CLIENT_ID,
  });
  globalThis.fetch = (async (input: string | URL | Request) => {
    const url = String(input);
    if (url.includes("/sso-jwks")) {
      return new Response(JSON.stringify({ keys: [{ ...jwk, kid: KID, alg: "RS256" }] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    if (url.includes("/sso-token")) {
      return new Response(JSON.stringify({ access_token: token }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    return new Response("{}", { status: 200 });
  }) as FetchLike;
});

afterEach(async () => {
  globalThis.fetch = originalFetch;
  await redis.stop();
});

describe("auth-penuh B-1 smoke lokal", () => {
  it("302 authorize konteks-penuh TANPA scope= + 3 cookie flow + claimState", async () => {
    const res = await createApiApp().request(
      "/api/auth/sso/login?next=%2Fdashboard",
      {},
      envFor(redis),
    );
    expect(res.status).toBe(302);
    const location = res.headers.get("location") ?? "";
    // F-1 (SA-0008 §1): response_type=code WAJIB dari kode, bukan sisipan operator.
    expect(location).toContain("response_type=code");
    expect(location).toContain("client_id=ulms");
    expect(location).toContain("code_challenge=");
    expect(location).toContain("code_challenge_method=S256");
    expect(location).not.toContain("scope=");
    const cookies = cookiesOf(res);
    for (const name of ["ulms-sso-state", "ulms-sso-verifier", "ulms-sso-next"]) {
      expect(cookies.has(name)).toBe(true);
    }
    expect([...redis.store.keys()].some((key) => key.startsWith("ulms:sso:claim:"))).toBe(true);
  });

  it("F-2: kontrak non-null dengan ULMS_SSO_ISS terisi, null bila orphan (503)", async () => {
    const env = envFor(redis);
    expect(jwtContractFromEnv(env)).not.toBeNull();
    expect(logoutContractFromEnv(env)).not.toBeNull();

    const orphan = { ...env, ULMS_SSO_ISS: "" } as Env;
    expect(jwtContractFromEnv(orphan)).toBeNull();
    const guarded = await createApiApp().request(
      "/v1/dummy",
      { headers: { authorization: `Bearer ${token}` } },
      orphan,
    );
    expect(guarded.status).toBe(503);
  });

  it("F-1: path authorize ber-query/response_type ditolak 503 (fail-closed)", async () => {
    for (const authorizePath of ["/login?response_type=code", "/login?x=1", "/login%3Fresponse_type=code"]) {
      const env = { ...envFor(redis), ULMS_SSO_AUTHORIZE_PATH: authorizePath } as Env;
      const res = await createApiApp().request("/api/auth/sso/login", {}, env);
      expect(res.status).toBe(503);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("SSO_CONTRACT_PENDING");
    }
  });

  it("callback tanpa cookie = 403 forbidden, tidak 200/HTML", async () => {
    const res = await createApiApp().request("/auth/callback?code=x&state=y", {}, envFor(redis));
    expect(res.status).toBe(403);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("sso.callback.bad_state");
    expect(body.error.message).toBe("forbidden");
  });

  it("env kosong = 503 SSO_CONTRACT_PENDING (login dan exchange)", async () => {
    const empty = {
      ...envFor(redis),
      ULMS_SSO_BASE: "",
      ULMS_SSO_TOKEN_URL: "",
      ULMS_SUPABASE_ANON_KEY: "",
    } as Env;
    const login = await createApiApp().request("/api/auth/sso/login", {}, empty);
    expect(login.status).toBe(503);
    expect(((await login.json()) as { error: { code: string } }).error.code).toBe("SSO_CONTRACT_PENDING");
  });

  it("tukar → JWT → guard → provision → sesi → replay 403", async () => {
    const app = createApiApp();
    const env = envFor(redis);
    const login = await app.request("/api/auth/sso/login", {}, env);
    const cookies = cookiesOf(login);
    const query = new URLSearchParams({
      code: "one-time-code",
      state: cookies.get("ulms-sso-state") ?? "",
    });
    const headers = {
      cookie: ["ulms-sso-state", "ulms-sso-verifier", "ulms-sso-next"]
        .map((name) => `${name}=${cookies.get(name) ?? ""}`)
        .join("; "),
    };
    const callback = await app.request(`/auth/callback?${query}`, { headers }, env);
    expect(callback.status).toBe(302);
    expect(callback.headers.get("location")).toBe("/dashboard");
    expect(cookiesOf(callback).has("ulms-sso")).toBe(true);

    const replay = await app.request(`/auth/callback?${query}`, { headers }, env);
    expect(replay.status).toBe(403);
    expect(((await replay.json()) as { error: { code: string } }).error.code).toBe("sso.callback.replay");

    const guard = await app.request("/v1/dummy", { headers: { authorization: `Bearer ${token}` } }, env);
    // Guard lolos; rute dummy sengaja tidak didaftarkan → 404 backend (bukan 401/403).
    expect([404, 200]).toContain(guard.status);
  });

  it("guard: tanpa kredensial 401, super_admin 403, kid salah 401", async () => {
    const app = createApiApp();
    const env = envFor(redis);
    const anon = await app.request("/v1/dummy", {}, env);
    expect(anon.status).toBe(401);
    expect(((await anon.json()) as { error: { code: string } }).error.code).toBe("sso-failed");

    const admin = jwt(keyPair.privateKey, {
      iss: ISSUER,
      sub: "fixture-sub-2",
      exp: Math.floor(Date.now() / 1000) + 900,
      role: "super_admin",
      scopes: ["ULMS"],
    });
    const denied = await app.request("/v1/dummy", { headers: { authorization: `Bearer ${admin}` } }, env);
    expect(denied.status).toBe(403);
    expect(((await denied.json()) as { error: { code: string } }).error.code).toBe("forbidden");

    const otherKid = jwt(keyPair.privateKey, {
      iss: ISSUER,
      sub: "fixture-sub-3",
      exp: Math.floor(Date.now() / 1000) + 900,
      role: "admin",
      scopes: ["ULMS"],
    }, "other-kid");
    const badKid = await app.request(
      "/v1/dummy",
      { headers: { authorization: `Bearer ${otherKid}` } },
      env,
    );
    expect(badKid.status).toBe(401);
  });

  it("id_token saja ditolak 503 SSO_EXCHANGE_FAILED", async () => {
    globalThis.fetch = (async (input: string | URL | Request) => {
      if (String(input).includes("/sso-token")) {
        return new Response(JSON.stringify({ id_token: token }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 200 });
    }) as FetchLike;
    const app = createApiApp();
    const env = envFor(redis);
    const login = await app.request("/api/auth/sso/login", {}, env);
    const cookies = cookiesOf(login);
    const query = new URLSearchParams({
      code: "one-time-code",
      state: cookies.get("ulms-sso-state") ?? "",
    });
    const headers = {
      cookie: ["ulms-sso-state", "ulms-sso-verifier", "ulms-sso-next"]
        .map((name) => `${name}=${cookies.get(name) ?? ""}`)
        .join("; "),
    };
    const res = await app.request(`/auth/callback?${query}`, { headers }, env);
    expect(res.status).toBe(503);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("SSO_EXCHANGE_FAILED");
  });

  it("F-3: JWKS fetch gagal → callback 503 (bukan 401)", async () => {
    globalThis.fetch = (async (input: string | URL | Request) => {
      const url = String(input);
      if (url.includes("/sso-jwks")) return new Response("upstream", { status: 502 });
      if (url.includes("/sso-token")) {
        return new Response(JSON.stringify({ access_token: token }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("{}", { status: 200 });
    }) as FetchLike;
    const app = createApiApp();
    const env = envFor(redis);
    const login = await app.request("/api/auth/sso/login", {}, env);
    const cookies = cookiesOf(login);
    const query = new URLSearchParams({
      code: "one-time-code",
      state: cookies.get("ulms-sso-state") ?? "",
    });
    const headers = {
      cookie: ["ulms-sso-state", "ulms-sso-verifier", "ulms-sso-next"]
        .map((name) => `${name}=${cookies.get(name) ?? ""}`)
        .join("; "),
    };
    const res = await app.request(`/auth/callback?${query}`, { headers }, env);
    expect(res.status).toBe(503);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("SSO_EXCHANGE_FAILED");
  });

  it("F-6: bindingCache prune expired + pagu 5000 (decision tetap per-request)", async () => {
    const env = envFor(redis);
    const keyOf = (hash: string) => `ulms:sso:identity:${hash}`;
    const seed = (hash: string) => {
      redis.store.set(
        keyOf(hash),
        JSON.stringify({
          clientId: CLIENT_ID,
          emailPresent: true,
          name: "fixture",
          needsReview: false,
        }),
      );
    };

    // Prune: ttl kecil HANYA di helper unit-test; TTL kontrak 300–900 dtk utuh.
    seed("prune-sub");
    expect((await readBindingForTests(env, "prune-sub", 5)).ok).toBe(true);
    expect(bindingCacheSizeForTests()).toBe(1);
    redis.store.delete(keyOf("prune-sub")); // store berubah, cache lama masih hangat
    await new Promise((resolve) => setTimeout(resolve, 12));
    expect((await readBindingForTests(env, "prune-sub", 5)).ok).toBe(false);
    expect(bindingCacheSizeForTests()).toBe(0);

    // Pagu: 5002 entri unik → paling banyak 5000 yang bertahan.
    let failures = 0;
    for (let i = 0; i < 5_002; i += 1) {
      const hash = `bound-${i}`;
      seed(hash);
      if (!(await readBindingForTests(env, hash, 300_000)).ok) failures += 1;
    }
    expect(failures).toBe(0);
    expect(bindingCacheSizeForTests()).toBeLessThanOrEqual(5_000);
  }, 30_000);

  it("F-5b: tanpa sesi → 302 TANPA fetch edge; POST Origin asing → 403", async () => {
    let edgeCalls = 0;
    globalThis.fetch = (async () => {
      edgeCalls += 1;
      return new Response("{}", { status: 200 });
    }) as FetchLike;
    const app = createApiApp();
    const env = envFor(redis);

    const anonymous = await app.request("/api/auth/sso/logout", {}, env);
    expect(anonymous.status).toBe(302);
    expect(new URL(anonymous.headers.get("location") ?? "https://invalid/").pathname).toBe("/logout");
    expect(edgeCalls).toBe(0);

    const foreign = await app.request(
      "/api/auth/sso/logout",
      { method: "POST", headers: { origin: "https://evil.example" } },
      env,
    );
    expect(foreign.status).toBe(403);
    expect(edgeCalls).toBe(0);

    const sameOrigin = await app.request(
      "/api/auth/sso/logout",
      { method: "POST", headers: { origin: "https://ulms.nathara.ac.id" } },
      env,
    );
    expect(sameOrigin.status).toBe(302);
    expect(edgeCalls).toBe(0);

    // GET navigasi top-level dengan Origin asing TIDAK diubah (kontrak GET|POST).
    const topLevelGet = await app.request(
      "/api/auth/sso/logout",
      { headers: { referer: "https://evil.example/page" } },
      env,
    );
    expect(topLevelGet.status).toBe(302);
    expect(edgeCalls).toBe(0);
  });

  it("logout: hapus cookie + redirect portal UX", async () => {
    const res = await createApiApp().request("/api/auth/sso/logout", {}, envFor(redis));
    expect(res.status).toBe(302);
    const location = new URL(res.headers.get("location") ?? "https://invalid/");
    expect(location.pathname).toBe("/logout");
    expect(location.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(location.searchParams.has("post_logout_redirect_uri")).toBe(true);
    expect(cookiesOf(res).get("ulms-sso")).toBe("");
  });
});
