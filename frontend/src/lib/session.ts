import { cookies } from "next/headers";
import type { Role, Whoami } from "./types";

export const SESSION_COOKIE = "praman_session";
const ROLES: readonly Role[] = ["admin", "analyst", "auditor"];

export function apiBase(): string {
  return (process.env.API_BASE_URL ?? "http://127.0.0.1:8000").replace(/\/$/, "");
}

export function oidcConfig() {
  return {
    mode: process.env.AUTH_MODE === "oidc" ? ("oidc" as const) : ("mock" as const),
    tokenUrl: process.env.OIDC_TOKEN_URL ?? "http://127.0.0.1:8090/labbank/token",
    authorizeUrl: process.env.OIDC_AUTHORIZE_URL ?? "",
    clientId: process.env.OIDC_CLIENT_ID ?? "praman-ui",
    clientSecret: process.env.OIDC_CLIENT_SECRET ?? "praman-ui-secret",
    redirectUri: process.env.OIDC_REDIRECT_URI ?? "http://127.0.0.1:3000/api/auth/oidc/callback",
  };
}

/** Read the claims for display only. The API verifies the signature on every request. */
export function readClaims(token: string): Whoami | null {
  const part = token.split(".")[1];
  if (!part) return null;
  try {
    const json = JSON.parse(Buffer.from(part, "base64url").toString("utf-8")) as Record<string, unknown>;
    const raw = [json.roles, json.groups].flat().filter((r): r is string => typeof r === "string");
    const roles = raw.filter((r): r is Role => (ROLES as readonly string[]).includes(r));
    const exp = typeof json.exp === "number" ? json.exp : 0;
    if (exp * 1000 < Date.now()) return null;
    return {
      name: String(json.name ?? json.sub ?? "unknown"),
      subject: String(json.sub ?? ""),
      roles,
      expires_at: exp,
    };
  } catch {
    return null;
  }
}

export async function currentToken(): Promise<string | null> {
  const store = await cookies();
  return store.get(SESSION_COOKIE)?.value ?? null;
}

export async function currentUser(): Promise<Whoami | null> {
  const token = await currentToken();
  return token ? readClaims(token) : null;
}

export function sessionCookie(token: string, expiresAt: number) {
  return {
    name: SESSION_COOKIE,
    value: token,
    httpOnly: true,
    sameSite: "lax" as const,
    secure: process.env.NODE_ENV === "production" && process.env.COOKIE_SECURE !== "false",
    path: "/",
    maxAge: Math.max(60, expiresAt - Math.floor(Date.now() / 1000)),
  };
}
