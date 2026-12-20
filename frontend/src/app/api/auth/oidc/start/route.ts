import { randomBytes, createHash } from "node:crypto";
import { NextResponse } from "next/server";
import { oidcConfig } from "@/lib/session";

/** Mode B: standards OIDC authorization-code flow with PKCE against the bank's identity provider. */
export async function GET() {
  const config = oidcConfig();
  if (config.mode !== "oidc" || !config.authorizeUrl) {
    return NextResponse.json({ detail: "enterprise single sign-on is not configured" }, { status: 400 });
  }
  const state = randomBytes(16).toString("base64url");
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const url = new URL(config.authorizeUrl);
  url.search = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    scope: "openid profile",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
  }).toString();
  const result = NextResponse.redirect(url);
  const cookie = { httpOnly: true, sameSite: "lax" as const, path: "/api/auth/oidc", maxAge: 600 };
  result.cookies.set({ name: "praman_oidc_state", value: state, ...cookie });
  result.cookies.set({ name: "praman_oidc_verifier", value: verifier, ...cookie });
  return result;
}
