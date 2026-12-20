import { NextResponse } from "next/server";
import { oidcConfig, readClaims, sessionCookie } from "@/lib/session";

const ROLES = new Set(["admin", "analyst", "auditor"]);

/** Mode A: the mock OIDC server issues a token for the chosen role (no interactive login). */
export async function POST(request: Request) {
  const config = oidcConfig();
  if (config.mode !== "mock") {
    return NextResponse.json({ detail: "use enterprise single sign-on" }, { status: 400 });
  }
  const body = (await request.json().catch(() => ({}))) as { role?: string };
  if (!body.role || !ROLES.has(body.role)) {
    return NextResponse.json({ detail: "choose admin, analyst or auditor" }, { status: 422 });
  }
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: config.clientId,
    client_secret: config.clientSecret,
    scope: `praman:${body.role}`,
  });
  let response: Response;
  try {
    response = await fetch(config.tokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: form,
      cache: "no-store",
    });
  } catch {
    return NextResponse.json({ detail: "the sign-in service is unreachable" }, { status: 502 });
  }
  if (!response.ok) {
    return NextResponse.json({ detail: "sign-in was refused" }, { status: 401 });
  }
  const { access_token: token } = (await response.json()) as { access_token: string };
  const claims = readClaims(token);
  if (!claims) return NextResponse.json({ detail: "received an unusable token" }, { status: 502 });
  const result = NextResponse.json({ name: claims.name, roles: claims.roles });
  result.cookies.set(sessionCookie(token, claims.expires_at));
  return result;
}
