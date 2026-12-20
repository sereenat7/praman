"use client";

import React from "react";
import { usePraman } from "@/components/providers/PramanProvider";
import type { ApiState } from "@/lib/useApi";

/** Loading, error and sign-in states shared by every page. Renders ``children`` once data exists. */
export function DataState<T>({ state, children }: { state: ApiState<T>; children: (data: T) => React.ReactNode }) {
  const { login, role, isAuthenticated, authLoading } = usePraman();
  if (state.data !== null) return <>{children(state.data)}</>;
  if (state.loading || authLoading) {
    return <p className="cyber-card rounded-2xl p-6 text-sm text-[#A9A3BD]">Loading live data…</p>;
  }
  const needsSignIn = !isAuthenticated || (state.error ?? "").startsWith("Sign in");
  return (
    <div role="alert" className="cyber-card rounded-2xl border-[#F43F5E]/40 p-6">
      <p className="text-sm text-[#FDA4AF]">{state.error ?? "No data"}</p>
      {needsSignIn && (
        <button type="button" onClick={() => void login(role)} className="btn-cyber-primary mt-4 rounded-xl px-4 py-2 text-xs font-semibold">
          Sign in as {role}
        </button>
      )}
    </div>
  );
}
