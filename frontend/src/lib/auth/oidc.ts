import { UserManager, WebStorageStateStore } from "oidc-client-ts";
import type { RbacRole } from "@/lib/types";

const AUTHORITY = process.env.NEXT_PUBLIC_OIDC_AUTHORITY ?? "http://127.0.0.1:8090/labbank";

/**
 * One client id for every role keeps the stored session findable after the redirect. The role
 * the person chose travels as a token-request parameter: the Mode A identity provider maps it
 * to that role's claims, and the bank's own identity provider ignores a parameter it does not
 * know and decides the role from the user's directory groups.
 */
export function getOidcUserManager() {
  if (typeof window === "undefined") {
    throw new Error("OIDC authentication is only available in the browser.");
  }

  return new UserManager({
    authority: AUTHORITY,
    client_id: "praman-frontend",
    redirect_uri: `${window.location.origin}/auth/callback`,
    post_logout_redirect_uri: window.location.origin,
    response_type: "code",
    scope: "openid profile",
    automaticSilentRenew: false,
    userStore: new WebStorageStateStore({
      store: window.sessionStorage,
    }),
  });
}

export async function signIn(role: RbacRole): Promise<void> {
  await getOidcUserManager().signinRedirect({ extraTokenParams: { role } });
}

export async function signOut(): Promise<void> {
  const manager = getOidcUserManager();
  await manager.removeUser();
  window.dispatchEvent(new Event("praman-auth-changed"));
}
