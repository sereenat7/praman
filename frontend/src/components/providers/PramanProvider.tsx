"use client";

import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { getPlatformHealth, resetGatewayProbe } from "@/lib/api";
import { getOidcUserManager } from "@/lib/auth/oidc";
import { PREVIEW_HEALTH } from "@/lib/previewData";
import type {
  EnvironmentClass,
  EvidencePayload,
  PlatformHealth,
  RbacRole,
} from "@/lib/types";

export interface EvidenceSelection {
  title: string;
  subtitle: string;
  categoryLabel?: string;
  evidence: EvidencePayload;
  fqdnForEnvFeedback?: string;
  currentEnv?: EnvironmentClass;
}

interface PramanContextValue {
  role: RbacRole;
  setRole: (role: RbacRole) => void;
  isAuthenticated: boolean;
  authLoading: boolean;
  login: () => Promise<void>;
  health: PlatformHealth;
  apiSource: "live" | "preview";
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
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [authLoading, setAuthLoading] = useState(true);
  const [health, setHealth] = useState<PlatformHealth>(PREVIEW_HEALTH);
  const [apiSource, setApiSource] = useState<"live" | "preview">("preview");
  const [selectedEvidence, setSelectedEvidence] =
    useState<EvidenceSelection | null>(null);
  const [scanModalOpen, setScanModalOpen] = useState(false);
  const [searchModalOpen, setSearchModalOpen] = useState(false);

  useEffect(() => {
    let active = true;

    async function loadUser() {
      try {
        const user = await getOidcUserManager().getUser();

        if (!active) return;

        if (user && !user.expired) {
          const roles = user.profile.roles;
          const authenticatedRole = Array.isArray(roles)
            ? roles.find((item) =>
                ["admin", "analyst", "auditor"].includes(String(item)),
              )
            : undefined;

          if (authenticatedRole) {
            setRole(authenticatedRole as RbacRole);
          }

          setIsAuthenticated(true);
        } else {
          setIsAuthenticated(false);
        }
      } catch (error) {
        console.error("Could not load OIDC session:", error);
        if (active) setIsAuthenticated(false);
      } finally {
        if (active) setAuthLoading(false);
      }
    }

    void loadUser();

    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async () => {
    await getOidcUserManager(role).signinRedirect();
  }, [role]);

  useEffect(() => {
    let active = true;

    const handleAuthChanged = async () => {
      try {
        const user = await getOidcUserManager().getUser();
        if (!active) return;

        if (user && !user.expired) {
          const roles = user.profile.roles;
          const authenticatedRole = Array.isArray(roles)
            ? roles.find((item) =>
                ["admin", "analyst", "auditor"].includes(String(item)),
              )
            : undefined;

          if (authenticatedRole) {
            setRole(authenticatedRole as RbacRole);
          }

          setIsAuthenticated(Boolean(authenticatedRole));
        } else {
          setIsAuthenticated(false);
        }
      } catch (error) {
        console.error("Could not refresh OIDC session:", error);
        if (active) setIsAuthenticated(false);
      }
    };

    window.addEventListener("praman-auth-changed", handleAuthChanged);

    return () => {
      active = false;
      window.removeEventListener("praman-auth-changed", handleAuthChanged);
    };
  }, []);

  const refreshHealth = useCallback(async () => {
    resetGatewayProbe();
    const res = await getPlatformHealth(role);
    setHealth(res.data);
    setApiSource(res.source);
  }, [role]);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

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

  const openEvidence = useCallback((selection: EvidenceSelection) => {
    setSelectedEvidence(selection);
  }, []);

  const closeEvidence = useCallback(() => {
    setSelectedEvidence(null);
  }, []);

  return (
    <PramanContext.Provider
      value={{
        role,
        setRole,
        isAuthenticated,
        authLoading,
        login,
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
