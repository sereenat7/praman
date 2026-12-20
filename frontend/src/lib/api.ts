import { getOidcUserManager } from "./auth/oidc";
import type { EnvironmentClass, PlatformHealth, RbacRole, ScanMode } from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL ?? "/api/v1";
export const UNAUTHORIZED_EVENT = "praman-unauthorized";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

export interface ApiResult<T> {
  data: T;
  /** ``offline`` means the API could not be reached: nothing here is invented to fill the gap. */
  source: "live" | "offline";
}

async function bearer(): Promise<string | null> {
  if (typeof window === "undefined") return null;
  const user = await getOidcUserManager().getUser();
  return user && !user.expired ? user.access_token : null;
}

export async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const token = await bearer();
  if (!token) throw new ApiError(401, "Sign in to view this page.");
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  headers.set("Authorization", `Bearer ${token}`);
  if (init?.body) headers.set("Content-Type", "application/json");

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, { ...init, headers, cache: "no-store" });
  } catch {
    throw new ApiError(0, "The Praman API is unreachable. Start it with `make api`.");
  }
  if (response.status === 401) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
    throw new ApiError(401, "Your session has ended. Please sign in again.");
  }
  if (!response.ok) {
    const body = (await response.json().catch(() => null)) as { detail?: unknown } | null;
    const detail = typeof body?.detail === "string" ? body.detail : response.statusText;
    throw new ApiError(response.status, detail || `Request failed (${response.status})`);
  }
  return (await response.json()) as T;
}

export function post<T>(path: string, body: unknown): Promise<T> {
  return api<T>(path, { method: "POST", body: JSON.stringify(body) });
}

export async function download(path: string, filename: string): Promise<void> {
  const token = await bearer();
  if (!token) throw new ApiError(401, "Sign in to export.");
  const response = await fetch(`${API_BASE}${path}`, { headers: { Authorization: `Bearer ${token}` } });
  if (!response.ok) throw new ApiError(response.status, "The export failed.");
  const url = URL.createObjectURL(await response.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

export const OFFLINE_HEALTH: PlatformHealth = {
  status: "degraded",
  mode: "A",
  targetScope: "unknown",
  passiveOnly: true,
  policyHashShort: "unavailable",
  adapters: [],
};

interface HealthResponse {
  status: string;
  mode: ScanMode;
  passive_only: boolean;
  target_scope: string;
  policy_hash: string;
  checks: Record<string, string>;
  feeds: Record<string, ScanMode>;
}

export async function getPlatformHealth(): Promise<ApiResult<PlatformHealth>> {
  try {
    const h = await api<HealthResponse>("/health");
    return {
      source: "live",
      data: {
        status: h.status === "ok" ? "healthy" : "degraded",
        mode: h.mode,
        targetScope: h.target_scope,
        passiveOnly: h.passive_only,
        policyHashShort: h.policy_hash.slice(0, 12),
        adapters: [
          ...Object.entries(h.checks).map(([feed, detail]) => ({
            feed,
            mode: h.mode,
            ok: detail === "ok",
            detail,
          })),
          ...Object.entries(h.feeds).map(([feed, mode]) => ({
            feed,
            mode,
            ok: true,
            detail: `Mode ${mode} source configured`,
          })),
        ],
      },
    };
  } catch {
    return { source: "offline", data: OFFLINE_HEALTH };
  }
}

export async function triggerDiscoveryScan(
  target: string,
  role: RbacRole,
): Promise<{ accepted: boolean; message: string }> {
  if (role === "auditor") {
    return { accepted: false, message: "The auditor role is read-only and cannot trigger scans." };
  }
  try {
    const lab = target.endsWith("labbank.local");
    const started = await post<{ workflow_ref: string }>("/scans/trigger", {
      domains: [target],
      passive_sources: !lab,
      lab_hosts_from_cmdb: lab,
    });
    return { accepted: true, message: `Workflow ${started.workflow_ref} queued for ${target}.` };
  } catch (error) {
    return {
      accepted: false,
      message: `Scan request refused: ${error instanceof Error ? error.message : "unknown error"}`,
    };
  }
}

/** Never reports success it did not get: a failure is shown as a failure. */
export async function submitEnvironmentFeedback(
  fqdn: string,
  environment: EnvironmentClass,
  role: RbacRole,
): Promise<{ ok: boolean; message: string }> {
  if (role === "auditor") {
    return { ok: false, message: "The auditor role cannot submit classifier labels (403)." };
  }
  if (environment.startsWith("Unclassified")) {
    return { ok: false, message: "Choose a real environment label; Unclassified is not a label." };
  }
  try {
    const result = await post<{ detail: string }>("/classifiers/env/feedback", { fqdn, environment });
    return { ok: true, message: result.detail };
  } catch (error) {
    return { ok: false, message: error instanceof Error ? error.message : "The label was not saved." };
  }
}
