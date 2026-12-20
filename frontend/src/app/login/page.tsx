"use client";

import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";

const ROLES = [
  { role: "admin", label: "Platform admin", hint: "All actions, including scans" },
  { role: "analyst", label: "AppSec analyst", hint: "Triage leads, accept VEX, set status" },
  { role: "auditor", label: "RBI auditor", hint: "Read-only, plus the audit ledger" },
] as const;

export default function LoginPage() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [mode, setMode] = useState<"mock" | "oidc" | null>(null);

  useEffect(() => {
    fetch("/api/auth/me", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((me: { auth_mode?: "mock" | "oidc" } | null) => {
        if (me) router.replace("/");
      })
      .catch(() => undefined);
    fetch("/api/auth/mode", { cache: "no-store" })
      .then((r) => r.json() as Promise<{ mode: "mock" | "oidc" }>)
      .then((v) => setMode(v.mode))
      .catch(() => setMode("mock"));
  }, [router]);

  const signIn = async (role: string) => {
    setBusy(true);
    setError(null);
    const response = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ role }),
    });
    if (response.ok) {
      router.replace("/");
      return;
    }
    const body = (await response.json().catch(() => null)) as { detail?: string } | null;
    setError(body?.detail ?? "Sign-in failed");
    setBusy(false);
  };

  return (
    <main className="mx-auto flex min-h-screen max-w-md flex-col justify-center gap-4 p-6">
      <h1 className="text-2xl font-semibold">Praman</h1>
      <p className="text-ink-2">
        External attack surface, vulnerability and supply chain intelligence.
      </p>
      {mode === "oidc" ? (
        <a
          href="/api/auth/oidc/start"
          className="rounded bg-primary px-4 py-3 text-center font-medium text-canvas"
        >
          Sign in with enterprise single sign-on
        </a>
      ) : (
        <div className="flex flex-col gap-2">
          <p className="text-xs text-ink-3">
            Mode A uses the simulated identity provider (labbank). Choose a role:
          </p>
          {ROLES.map((r) => (
            <button
              key={r.role}
              type="button"
              disabled={busy}
              onClick={() => signIn(r.role)}
              className="rounded border border-line bg-surface p-3 text-left hover:bg-elevated disabled:opacity-50"
            >
              <span className="block font-medium">{r.label}</span>
              <span className="text-xs text-ink-2">{r.hint}</span>
            </button>
          ))}
        </div>
      )}
      {error && (
        <p role="alert" className="text-critical">
          {error}
        </p>
      )}
    </main>
  );
}
