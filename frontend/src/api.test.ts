import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "./api";

afterEach(() => vi.unstubAllGlobals());

describe("API error handling", () => {
  it("preserves a plain-text error without reading the response twice", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("Invalid TOTP code", {
      status: 401,
      statusText: "Unauthorized",
    })));

    const request = api("/api/auth/example/verify");

    await expect(request).rejects.toMatchObject({
      status: 401,
      message: "Invalid TOTP code",
    });
  });
});
