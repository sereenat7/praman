import { NextResponse } from "next/server";
import { oidcConfig, readClaims, sessionCookie } from "@/lib/session";

export async function GET(request: Request) {
  const config = oidcConfig();
  const url = new URL(request.url);
  const cookieHeader = request.headers.get("cookie") ?? "";
  const read = (name: string) =>
    cookieHeader
      .split(";")
      .map((c) => c.trim().split("="))
      .find(([k]) => k === name)?.[1];
  const state = read("praman_oidc_state");
  const verifier = read("praman_oidc_verifier");
  const code = url.searchParams.get("code");
  if (!state || !verifier || !code || url.searchParams.get("state") !== state) {
    return NextResponse.redirect(new URL("/login?error=state", request.url));
  }
  const response = await fetch(config.tokenUrl, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: config.redirectUri,
      client_id: config.clientId,
      client_secret: config.clientSecret,
      code_verifier: verifier,
    }),
    cache: "no-store",
  });
  if (!response.ok) return NextResponse.redirect(new URL("/login?error=token", request.url));
  const { access_token: token } = (await response.json()) as { access_token: string };
  const claims = readClaims(token);
  if (!claims) return NextResponse.redirect(new URL("/login?error=token", request.url));
  const result = NextResponse.redirect(new URL("/", request.url));
  result.cookies.set(sessionCookie(token, claims.expires_at));
  result.cookies.delete("praman_oidc_state");
  result.cookies.delete("praman_oidc_verifier");
  return result;
}
