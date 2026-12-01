import { describe, expect, it } from "vitest";

import {
  SAFE_NEXT_RE,
  SSO_CONTRACT_PENDING,
  safeNextPath,
  ssoLoginUrl,
  ssoRefuseBody,
} from "./sso";

// S-06 adendum 0001: unit-test AC untuk safeNext exact.
describe("safeNextPath (S-06)", () => {
  it("menerima path internal relatif yang valid", () => {
    expect(safeNextPath("/dashboard", "/dashboard")).toBe("/dashboard");
    expect(safeNextPath("/portal/requests/12", "/portal")).toBe(
      "/portal/requests/12",
    );
    expect(safeNextPath("/dashboard/assets?q=tag", "/dashboard")).toBe(
      "/dashboard",
    );
  });

  it("menolak protocol-relative, backslash, dan scheme", () => {
    expect(safeNextPath("//evil", "/dashboard")).toBe("/dashboard");
    expect(safeNextPath("/\\evil", "/dashboard")).toBe("/dashboard");
    expect(safeNextPath("javascript:alert(1)", "/dashboard")).toBe(
      "/dashboard",
    );
    expect(safeNextPath("https://evil.test/x", "/dashboard")).toBe(
      "/dashboard",
    );
  });

  it("menolak encoded traversal yang lolos decode", () => {
    expect(safeNextPath("/%2f%2f", "/dashboard")).toBe("/dashboard");
    expect(safeNextPath("/%5cevil", "/dashboard")).toBe("/dashboard");
  });

  it("fallback untuk input kosong/aneh/terlalu panjang", () => {
    expect(safeNextPath(undefined, "/dashboard")).toBe("/dashboard");
    expect(safeNextPath("", "/dashboard")).toBe("/dashboard");
    expect(safeNextPath("/", "/dashboard")).toBe("/dashboard");
    expect(safeNextPath(42, "/portal")).toBe("/portal");
    expect(safeNextPath(`/${"a".repeat(3000)}`, "/dashboard")).toBe(
      "/dashboard",
    );
  });

  it("regex menolak karakter di luar allowlist", () => {
    expect(SAFE_NEXT_RE.test("/dashboard ok")).toBe(false);
    expect(SAFE_NEXT_RE.test("/dashboard?x=1&y=2")).toBe(false);
    expect(SAFE_NEXT_RE.test("/dashboard#frag")).toBe(false);
  });
});

describe("stub refuse SSO_CONTRACT_PENDING", () => {
  it("body 503 berbentuk error envelope tanpa detail sensitif", () => {
    const body = ssoRefuseBody();
    expect(body).toEqual({
      error: { code: SSO_CONTRACT_PENDING, message: expect.any(String) },
    });
    expect(JSON.stringify(body)).not.toMatch(/token|secret|jwt|sub/i);
  });

  it("login URL menempelkan next yang sudah divalidasi", () => {
    const url = ssoLoginUrl("/dashboard/assets", "/dashboard");
    expect(url.startsWith("https://sso.nathara.ac.id/")).toBe(true);
    expect(url).toContain(encodeURIComponent("/dashboard/assets"));
    expect(ssoLoginUrl("//evil", "/dashboard")).toContain(
      encodeURIComponent("/dashboard"),
    );
  });
});
