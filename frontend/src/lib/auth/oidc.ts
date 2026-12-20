import { UserManager, WebStorageStateStore } from "oidc-client-ts";
import type { RbacRole } from "@/lib/types";

export function getOidcUserManager(role: RbacRole = "analyst") {
  if (typeof window === "undefined") {
    throw new Error("OIDC authentication is only available in the browser.");
  }

  return new UserManager({
    authority: "http://localhost:8090/labbank",
    client_id: "praman-frontend",
    redirect_uri: `${window.location.origin}/auth/callback`,
    post_logout_redirect_uri: window.location.origin,
    response_type: "code",
    scope: `openid profile praman:${role}`,
    automaticSilentRenew: false,
    userStore: new WebStorageStateStore({
      store: window.sessionStorage,
    }),
  });
}
