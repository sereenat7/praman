"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { OFFLINE_HEALTH, UNAUTHORIZED_EVENT, getPlatformHealth } from "@/lib/api";
import { getOidcUserManager, signIn, signOut } from "@/lib/auth/oidc";
import type { EnvironmentClass, EvidenceItem, PlatformHealth, RbacRole } from "@/lib/types";

const ROLES: readonly RbacRole[] = ["admin", "analyst", "auditor"];

/** What the evidence drawer shows: either a scored finding (loaded by reference) or inventory evidence. */
export interface EvidenceSelection {
  title: string;
  subtitle: string;
  categoryLabel?: string;
  confidence?: string | null;
  evidence?: EvidenceItem[];
  facts?: [string, string][];
  findingRef?: string;
  fqdnForEnvFeedback?: string;
  currentEnv?: EnvironmentClass | string;
}

interface PramanContextValue {
  role: RbacRole;
  setRole: (role: RbacRole) => void;
  userName: string | null;
  isAuthenticated: boolean;
  authLoading: boolean;
  login: (role?: RbacRole) => Promise<void>;
  logout: () => Promise<void>;
  health: PlatformHealth;
  apiSource: "live" | "offline";
  selectedEvidence: EvidenceSelection | null;
  openEvidence: (selection: EvidenceSelection) => void;
  closeEvidence: () => void;
  scanModalOpen: boolean;
  setScanModalOpen: (open: boolean) => void;
  searchModalOpen: boolean;
  setSearchModalOpen: (open: boolean) => void;
  refreshHealth: () => Promise<void>;
}

const PramanContext = createContext<PramanContextValue | null>(null);

export function PramanProvider({ children }: { children: React.ReactNode }) {
  const [role, setRole] = useState<RbacRole>("analyst");
  const [userName, setUserName] = useState<string | null>(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [authLoading, setAuthLoading] = useState(true);
  const [health, setHealth] = useState<PlatformHealth>(OFFLINE_HEALTH);
  const [apiSource, setApiSource] = useState<"live" | "offline">("offline");
  const [selectedEvidence, setSelectedEvidence] = useState<EvidenceSelection | null>(null);
  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [searchModalOpen, setSearchModalOpen] = useState(false);

  const readSession = useCallback(async () => {
    try {
      const user = await getOidcUserManager().getUser();
      if (user && !user.expired) {
        const claimed = [user.profile.roles, user.profile.groups].flat();
        const granted = ROLES.find((r) => claimed.includes(r));
        if (granted) {
          setRole(granted);
          setUserName(String(user.profile.name ?? user.profile.sub));
          setIsAuthenticated(true);
          return;
        }
      }
    } catch (error) {
      console.error("Could not read the OIDC session:", error);
    }
    setUserName(null);
    setIsAuthenticated(false);
  }, []);

  useEffect(() => {
    void readSession().finally(() => setAuthLoading(false));
    const onChanged = () => void readSession();
    window.addEventListener("praman-auth-changed", onChanged);
    window.addEventListener(UNAUTHORIZED_EVENT, onChanged);
    return () => {
      window.removeEventListener("praman-auth-changed", onChanged);
      window.removeEventListener(UNAUTHORIZED_EVENT, onChanged);
    };
  }, [readSession]);

  const login = useCallback(async (chosen?: RbacRole) => signIn(chosen ?? role), [role]);
  const logout = useCallback(async () => {
    await signOut();
    setIsAuthenticated(false);
    setUserName(null);
  }, []);

  const refreshHealth = useCallback(async () => {
    const res = await getPlatformHealth();
    setHealth(res.data);
    setApiSource(res.source);
  }, []);

  useEffect(() => {
    if (!isAuthenticated) return;
    // Refresh the platform health once the person is signed in.
    void refreshHealth();
  }, [isAuthenticated, refreshHealth]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchModalOpen((prev) => !prev);
      } else if (e.key === "Escape") {
        setSearchModalOpen(false);
        setScanModalOpen(false);
        setSelectedEvidence(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const openEvidence = useCallback((selection: EvidenceSelection) => setSelectedEvidence(selection), []);
  const closeEvidence = useCallback(() => setSelectedEvidence(null), []);

  return (
    <PramanContext.Provider
      value={{
        role,
        setRole,
        userName,
        isAuthenticated,
        authLoading,
        login,
        logout,
        health,
        apiSource,
        selectedEvidence,
        openEvidence,
        closeEvidence,
        scanModalOpen,
        setScanModalOpen,
        searchModalOpen,
        setSearchModalOpen,
        refreshHealth,
      }}
    >
      {children}
    </PramanContext.Provider>
  );
}

export function usePraman(): PramanContextValue {
  const ctx = useContext(PramanContext);
  if (!ctx) {
    throw new Error("usePraman must be used inside PramanProvider");
  }
  return ctx;
}
