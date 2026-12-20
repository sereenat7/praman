import { describe, expect, it, vi } from "vitest";

vi.mock("next/headers", () => ({ cookies: async () => ({ get: () => undefined }) }));

import { readClaims, sessionCookie } from "@/lib/session";

function token(claims: Record<string, unknown>): string {
  const part = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
  return `${part({ alg: "none" })}.${part(claims)}.sig`;
}
const future = Math.floor(Date.now() / 1000) + 3600;

describe("session claims", () => {
  it("reads the name and the platform roles", () => {
    const me = readClaims(token({ sub: "a@x", name: "Analyst", roles: ["analyst", "ignored"], exp: future }));
    expect(me).toMatchObject({ name: "Analyst", roles: ["analyst"] });
  });

  it("reads roles from groups too", () => {
    expect(readClaims(token({ sub: "a", groups: ["auditor"], exp: future }))?.roles).toEqual(["auditor"]);
  });

  it("rejects expired and malformed tokens", () => {
    expect(readClaims(token({ sub: "a", roles: ["admin"], exp: 1 }))).toBeNull();
    expect(readClaims("not-a-token")).toBeNull();
    expect(readClaims("a.b.c")).toBeNull();
  });

  it("issues an httpOnly, lax cookie that outlives nothing it should not", () => {
    const cookie = sessionCookie("t", future);
    expect(cookie.httpOnly).toBe(true);
    expect(cookie.sameSite).toBe("lax");
    expect(cookie.maxAge).toBeGreaterThan(3000);
  });
});
