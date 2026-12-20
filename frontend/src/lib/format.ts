import type { Status, Tier } from "./types";

/** Severity colour follows the SSVC tier, never the Expected Risk number (Design.md section 2). */
export const TIER_META: Record<Tier, { color: string; icon: string; meaning: string }> = {
  Act: { color: "#F43F5E", icon: "▲", meaning: "Act as soon as possible; leadership informed" },
  Attend: { color: "#FB923C", icon: "◆", meaning: "Attend sooner than standard update cycles" },
  "Track*": { color: "#FACC15", icon: "◇", meaning: "Track, with closer monitoring for changes" },
  Track: { color: "#38BDF8", icon: "○", meaning: "Remediate within standard update cycles" },
};
export const SAFE_COLOR = "#10B981";

export function tierOrStatus(tier: Tier | null, status: Status): string {
  if (status === "Suppressed" || status === "Resolved") return status;
  return tier ?? "Unscored";
}

export interface RiskDisplay {
  primary: string;
  raw: string | null;
  reason: string | null;
}

/** Expected Risk shows the rounded integer plus the raw value; a zero always carries its reason. */
export function riskDisplay(
  shown: number | null | undefined,
  raw: string | null | undefined,
  zeroReason?: string | null,
): RiskDisplay {
  if (shown === null || shown === undefined || raw === null || raw === undefined) {
    return { primary: "—", raw: null, reason: "not scored" };
  }
  return { primary: String(shown), raw, reason: shown === 0 ? (zeroReason ?? "no exposure") : null };
}

/** Confidence is always two decimals, 0.00 to 1.00. */
export function confidenceText(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") return "—";
  const n = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(n)) return "—";
  return Math.min(1, Math.max(0, n)).toFixed(2);
}

export function percent(value: string | null | undefined): string {
  if (value === null || value === undefined || value === "n/a") return "n/a";
  return `${Number(value).toFixed(1)}%`;
}

export function metricText(value: string | null | undefined): string {
  if (value === null || value === undefined || value === "n/a") return "n/a";
  return Number(value).toFixed(4);
}

/** Factors keep exact precision in the API; on screen they show at most six decimals. */
export function factorText(value: string | null | undefined): string {
  if (value === null || value === undefined || value === "") return "—";
  const n = Number(value);
  if (!Number.isFinite(n)) return value;
  return n.toFixed(6).replace(/(\.\d*?)0+$/, "$1").replace(/\.$/, "");
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

export const FLAG_LABELS: Record<string, string> = {
  ai_discounted: "AI discounted",
  no_prod_reach: "No Prod reach",
  bia_missing: "BIA missing (worst case)",
  exposure_unknown: "Exposure unknown (assumed open)",
  epss_missing: "EPSS missing",
  cvss_v3_fallback: "CVSS v3 fallback",
  cvss_env_missing: "CVSS environment missing",
  cvss_missing: "CVSS missing",
  prod_inventory_empty: "No Prod assets classified",
  backport_suspected: "Backport suspected",
  not_scored: "Not scored (policy finding)",
};

export function flagLabel(flag: string): string {
  return FLAG_LABELS[flag] ?? flag.replaceAll("_", " ");
}
