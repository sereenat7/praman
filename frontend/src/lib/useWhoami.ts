"use client";

import { useEffect, useState } from "react";
import type { Role } from "./types";

export interface Me {
  name: string;
  subject: string;
  roles: Role[];
  auth_mode: "mock" | "oidc";
}

export function useWhoami(): Me | null {
  const [me, setMe] = useState<Me | null>(null);
  useEffect(() => {
    let alive = true;
    fetch("/api/auth/me", { cache: "no-store" })
      .then((r) => (r.ok ? (r.json() as Promise<Me>) : null))
      .then((value) => {
        if (alive) setMe(value);
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);
  return me;
}

export function canWrite(me: Me | null): boolean {
  return !!me && (me.roles.includes("admin") || me.roles.includes("analyst"));
}
