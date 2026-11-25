import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../lib/supabase", () => ({
  supabase: { auth: { getSession: async () => ({ data: { session: null } }) } },
}));

import { scanCode, scanRepo } from "../lib/api";

const respond = (status: number, body: unknown) =>
  vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify(body), { status })));

// A failed scan must surface as an error, never as a made-up report
describe("scan API errors", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("rejects when the code scan fails", async () => {
    respond(500, {});
    await expect(scanCode({ api_route_code: "x" })).rejects.toThrow("Code scan failed (500)");
  });

  it("passes on the server's reason for a repository scan", async () => {
    respond(404, { detail: "Repository not found, empty or private" });
    await expect(scanRepo("o/r")).rejects.toThrow("Repository not found");
  });

  it("reports rate limiting", async () => {
    respond(429, {});
    await expect(scanRepo("o/r")).rejects.toThrow("RATE_LIMIT_EXCEEDED");
  });
});
