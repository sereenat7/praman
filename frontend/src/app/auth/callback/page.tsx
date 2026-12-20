"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { getOidcUserManager } from "@/lib/auth/oidc";

export default function AuthCallbackPage() {
  const router = useRouter();
  const [error, setError] = useState("");

  useEffect(() => {
    let active = true;

    async function completeLogin() {
      try {
        const manager = getOidcUserManager();
        await manager.signinRedirectCallback();

        if (active) {
          window.dispatchEvent(new Event("praman-auth-changed"));
          router.replace("/");
        }
      } catch (err) {
        console.error("OIDC callback failed:", err);
        if (active) {
          setError("Authentication failed. Please try signing in again.");
        }
      }
    }

    void completeLogin();

    return () => {
      active = false;
    };
  }, [router]);

  return (
    <main className="flex min-h-screen items-center justify-center bg-[#080810] text-[#F8F7FF]">
      <div className="text-center">
        <h1 className="text-xl font-semibold">PRAMAN Authentication</h1>
        <p className="mt-3 text-sm text-[#A9A3BD]">
          {error || "Verifying your identity..."}
        </p>
      </div>
    </main>
  );
}
