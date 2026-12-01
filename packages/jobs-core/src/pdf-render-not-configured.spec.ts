import { describe, it, expect } from "vitest";

import {
  GotenbergNotConfiguredError,
  gotenbergHtmlToPdf,
} from "./pdf-render";
import type { Env } from "./runtime-types";

const stubBucket = {
  get: async () => null,
  put: async () => {},
};

const envWithoutRenderer: Env = {
  CERTIFICATES_BUCKET: stubBucket,
  MEDIA_BUCKET: stubBucket,
  DATABASE_URL: "postgres://localhost/ulms",
  GOTENBERG_URL: undefined,
};

// M-6/B-7: tanpa gotenberg sentral, render PDF = FAIL eksplisit (S-10 copy),
// permanent (retry tidak membantu) — bukan blokir deploy.
describe("GotenbergNotConfiguredError (M-6 fail eksplisit)", () => {
  it("gotenbergHtmlToPdf tanpa GOTENBERG_URL melempar error bertipe + copy S-10", async () => {
    const promise = gotenbergHtmlToPdf(envWithoutRenderer, "<h1>x</h1>", {});
    await expect(promise).rejects.toBeInstanceOf(GotenbergNotConfiguredError);
    await expect(promise).rejects.toThrow(
      "PDF belum tersedia (menunggu layanan pusat)",
    );
  });

  it("permanent + code GOTENBERG_NOT_CONFIGURED (job REJECTED, bukan retry)", () => {
    const error = new GotenbergNotConfiguredError();
    expect(error.permanent).toBe(true);
    expect(error.code).toBe("GOTENBERG_NOT_CONFIGURED");
  });
});
