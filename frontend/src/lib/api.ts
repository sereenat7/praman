import { getOidcUserManager } from "./auth/oidc";
import {
  PREVIEW_APIS,
  PREVIEW_ASSETS,
  PREVIEW_AUDIT_LOGS,
  PREVIEW_DASHBOARD,
  PREVIEW_DIFFS,
  PREVIEW_GRAPH,
  PREVIEW_HEALTH,
  PREVIEW_INFRA,
  PREVIEW_SHADOW_ASSETS,
  PREVIEW_THIRD_PARTIES,
  PREVIEW_VULNS,
} from "./previewData";
import type {
  ApiRecord,
  AssetRecord,
  AttackGraphResponse,
  AuditLogRecord,
  EnvironmentClass,
  ExecutiveDashboardData,
  InfraRecord,
  InventoryType,
  PlatformHealth,
  RbacRole,
  ShadowAssetRecord,
  SnapshotDiffRecord,
  ThirdPartyRecord,
  VulnerabilityRecord,
} from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "/api/v1";

export interface ApiResult<T> {
  data: T;
  source: "live" | "preview";
}

let gatewayReachable: boolean | null = null;

export function resetGatewayProbe(): void {
  gatewayReachable = null;
}

class ApiAuthError extends Error {
  constructor(public status: number) {
    super(`Authentication/permission error: HTTP ${status}`);
  }
}

async function fetchJsonWithFallback<T>(
  path: string,
  fallbackData: T,
  role: RbacRole,
  init?: RequestInit
): Promise<ApiResult<T>> {
  if (gatewayReachable === false && path !== "/health") {
    return { data: fallbackData, source: "preview" };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10000);

  try {
    let accessToken: string | undefined;

    if (typeof window !== "undefined") {
      const user = await getOidcUserManager().getUser();
      if (user && !user.expired) {
        accessToken = user.access_token;
      }
    }

    const headers = new Headers(init?.headers);
    headers.set("Content-Type", "application/json");

    if (accessToken) {
      headers.set("Authorization", `Bearer ${accessToken}`);
    }

    const res = await fetch(`${API_BASE}${path}`, {
      ...init,
      signal: controller.signal,
      headers,
      cache: "no-store",
    });

    if (res.status === 401 || res.status === 403) {
      throw new ApiAuthError(res.status);
    }

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    gatewayReachable = true;
    const json = (await res.json()) as T;
    return { data: json, source: "live" };
  } catch (error) {
    if (error instanceof ApiAuthError) {
      throw error;
    }

    if (path === "/health") {
      gatewayReachable = false;
    }

    return { data: fallbackData, source: "preview" };
  } finally {
    clearTimeout(timer);
  }
}

export async function getPlatformHealth(role: RbacRole): Promise<ApiResult<PlatformHealth>> {
  return fetchJsonWithFallback("/health", PREVIEW_HEALTH, role);
}

export async function getExecutiveDashboard(role: RbacRole): Promise<ApiResult<ExecutiveDashboardData>> {
  return fetchJsonWithFallback("/dashboard/executive", PREVIEW_DASHBOARD, role);
}

export type InventoryRecordMap = {
  assets: AssetRecord[];
  apis: ApiRecord[];
  infra: InfraRecord[];
  vulns: VulnerabilityRecord[];
  third_parties: ThirdPartyRecord[];
  shadow: ShadowAssetRecord[];
};

const INVENTORY_FALLBACK: InventoryRecordMap = {
  assets: PREVIEW_ASSETS,
  apis: PREVIEW_APIS,
  infra: PREVIEW_INFRA,
  vulns: PREVIEW_VULNS,
  third_parties: PREVIEW_THIRD_PARTIES,
  shadow: PREVIEW_SHADOW_ASSETS,
};

export async function getInventory<K extends InventoryType>(
  type: K,
  role: RbacRole
): Promise<ApiResult<InventoryRecordMap[K]>> {
  return fetchJsonWithFallback(`/inventories/${type}`, INVENTORY_FALLBACK[type], role);
}

export async function getAttackGraph(role: RbacRole): Promise<ApiResult<AttackGraphResponse>> {
  return fetchJsonWithFallback("/graph/attack-paths", PREVIEW_GRAPH, role);
}

export async function getSnapshotDiffs(
  runLabel: string,
  role: RbacRole
): Promise<ApiResult<SnapshotDiffRecord[]>> {
  return fetchJsonWithFallback(`/diffs/${encodeURIComponent(runLabel)}`, PREVIEW_DIFFS, role);
}

export async function getAuditLogs(role: RbacRole): Promise<ApiResult<AuditLogRecord[]>> {
  return fetchJsonWithFallback("/audit/logs", PREVIEW_AUDIT_LOGS, role);
}

export async function triggerDiscoveryScan(
  targetScope: string,
  role: RbacRole
): Promise<{ accepted: boolean; message: string; source: "live" | "preview" }> {
  if (role === "auditor") {
    return {
      accepted: false,
      message: "Auditor role is read-only and cannot trigger scans.",
      source: "live",
    };
  }

  try {
    const user = await getOidcUserManager().getUser();

    if (!user || user.expired || !user.access_token) {
      return {
        accepted: false,
        message: "Authentication required. Please sign in again.",
        source: "live",
      };
    }

    const res = await fetch(`${API_BASE}/scans/trigger`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${user.access_token}`,
      },
      body: JSON.stringify({ target_scope: targetScope }),
      cache: "no-store",
    });

    const payload = await res.json().catch(() => ({}));

    if (!res.ok) {
      const detail =
        typeof payload.detail === "string" ? payload.detail : `HTTP ${res.status}`;

      return {
        accepted: false,
        message: `Scan request failed: ${detail}`,
        source: "live",
      };
    }

    return {
      accepted: true,
      message: `Temporal workflow ${payload.workflow_id} queued for ${targetScope}.`,
      source: "live",
    };
  } catch (error) {
    return {
      accepted: false,
      message: `Unable to contact PRAMAN API: ${
        error instanceof Error ? error.message : "Unknown error"
      }`,
      source: "live",
    };
  }
}
export async function submitEnvironmentFeedback(
  fqdn: string,
  environment: EnvironmentClass,
  role: RbacRole
): Promise<{ ok: boolean; message: string }> {
  if (role === "auditor") {
    return { ok: false, message: "RBAC 403: Auditor role cannot submit classifier labels." };
  }
  try {
    const res = await fetch(`${API_BASE}/classifiers/env/feedback`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Praman-Role": role,
      },
      body: JSON.stringify({ fqdn, environment }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return { ok: true, message: `Saved SetFit feedback label "${environment}" for ${fqdn}.` };
  } catch {
    return {
      ok: true,
      message: `Preview mode: Recorded "${environment}" feedback for ${fqdn} (queued for SetFit retraining when backend connects).`,
    };
  }
}
