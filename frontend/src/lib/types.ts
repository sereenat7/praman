/** Shapes returned by the Praman API (`/api/v1`). Names only: no database ids. */

export type RbacRole = "admin" | "analyst" | "auditor";
export type ScanMode = "A" | "B";
export type Tier = "Act" | "Attend" | "Track*" | "Track";
export type Status = "Open" | "Suppressed" | "Resolved" | "Unscored";

export type EnvironmentClass =
  | "Prod"
  | "UAT"
  | "QA"
  | "Dev"
  | "Test"
  | "Sandbox"
  | "Unclassified (Low Confidence)";

export type InventoryType = "assets" | "apis" | "infra" | "vulns" | "third_parties" | "shadow";

export interface Page<Row = Record<string, unknown>> {
  type: string;
  total: number;
  limit: number;
  offset: number;
  columns: string[];
  rows: Row[];
}

export interface EvidenceItem {
  source: string;
  kind: string;
  value: string;
  reference: string | null;
  observed_at: string | null;
}

export interface PathStep {
  src: string;
  dst: string;
  kind: string;
  confidence: string;
  evidence: string;
}

export interface ScoreView {
  status: Status;
  tier: Tier | null;
  shown_risk: number;
  raw_risk: string;
  risk_without_ai: string;
  ai_discounted: boolean;
  zero_reason: string | null;
  flags: string[];
  factors: Record<"p_threat" | "exposure" | "ai_applicability" | "p_reach" | "cvss_be" | "b_blast", string>;
  decision: {
    exploitation: string | null;
    automatable: string | null;
    technical_impact: string | null;
    mission_well_being: string | null;
    sources: Record<string, string>;
  };
  targets: string[];
  attack_path: PathStep[];
  rules_version: string;
  rules_sha256: string;
  bia_version: string;
  scored_at: string;
}

export interface Badges {
  malicious: { label: string; source: string; id: string } | null;
  license: { spdx: string; policy: string } | null;
  backport_suspected: boolean;
  vex_draft: boolean;
}

export interface HistoryEvent {
  state: string;
  actor: string;
  note: string | null;
  at: string;
}

export interface FindingDetail {
  finding_ref: string;
  kind: string;
  identifier: string;
  title: string;
  asset: string;
  component: string | null;
  confidence: string;
  primary_source: string;
  duplicate_count: number;
  sources: string[];
  primary_evidence: EvidenceItem[];
  duplicate_evidence: EvidenceItem[];
  cvss_vector: string | null;
  epss: string | null;
  in_kev: boolean;
  ai_applicability: string | null;
  ai_justification: string | null;
  vex_draft: Record<string, unknown> | null;
  vex_history: HistoryEvent[];
  status_history: HistoryEvent[];
  score: ScoreView | null;
  remediation: {
    recommended_version: string | null;
    controls: string[];
    generated_by: "llm" | "rule" | null;
    model: string | null;
  } | null;
  badges: Badges;
}

/** One row of an inventory. The columns differ per inventory; ``evidence`` and ``confidence`` are common. */
export interface InventoryRow {
  name?: string;
  confidence: string | null;
  evidence: EvidenceItem[];
  [key: string]: unknown;
}

export interface VulnRow {
  finding_ref: string;
  kind: string;
  identifier: string;
  asset: string;
  component: string | null;
  confidence: string | null;
  primary_source: string;
  duplicates: number;
  in_kev: boolean;
  epss: string | null;
  tier: Tier | null;
  status: Status;
  shown_risk: number | null;
  raw_risk: string | null;
  ai_discounted: boolean;
  badges: Badges;
  evidence: EvidenceItem[];
}

export interface Lead {
  lead_ref: string;
  lead_type: string;
  source: string;
  matched_term: string;
  observed_at: string;
  collected_at: string;
  confidence: string;
  status: "LEAD_UNCORROBORATED" | "CORROBORATED" | "DISMISSED";
  excerpt: string;
  duplicates: number;
}

export interface Advisory {
  advisory_ref: string;
  vendor: string;
  vendor_criticality: "critical" | "high" | "medium" | "low";
  advisory_id: string;
  title: string;
  summary: string;
  source: string;
  published_at: string | null;
  cves: string[];
  affected_technologies: string[];
  signature_valid: boolean;
  status: string;
  history: HistoryEvent[];
  confidence: string;
}

export interface Executive {
  run: string;
  run_status: string;
  tier_distribution: Record<string, number>;
  risk_trend: { run: string; scored: number; total_risk: string; max_risk: string }[];
  kev_findings: number;
  high_epss_findings: number;
  environments: Record<string, number>;
  open_leads: number;
  vendor_advisories_by_criticality: Record<string, number>;
  recent_diffs: { entity_type: string; change: string; entity: string }[];
}

export interface GraphNode {
  id: string;
  label: string;
  type: string;
  color_role: string;
  size: number;
  environment: string | null;
  is_shadow: boolean;
  in_kev: boolean;
  internet_facing: boolean;
  confidence: number | null;
}

export interface GraphEdge {
  source: string;
  target: string;
  kind: string;
  confidence: number | null;
  evidence: string | null;
}

export interface GraphResponse {
  nodes: GraphNode[];
  edges: GraphEdge[];
  path: {
    node_ids: string[];
    steps: (PathStep & { src_id: string; dst_id: string })[];
    narrative: { summary: string; steps: string[]; generated_by: "llm" | "rule"; model: string | null };
  } | null;
}

export interface DiffChange {
  entity_type: string;
  change: "ADDED" | "REMOVED" | "MODIFIED";
  entity: string;
  changed_fields?: string[];
  before?: Record<string, unknown>;
  after?: Record<string, unknown>;
}

export interface AuditRow {
  at: string;
  actor: string;
  role: string;
  action: string;
  resource: string;
  policy_enforced: boolean;
  details: Record<string, unknown>;
}

export interface HealthAdapterStatus {
  feed: string;
  mode: ScanMode;
  ok: boolean;
  detail: string;
}

export interface PlatformHealth {
  status: "healthy" | "degraded";
  mode: ScanMode;
  targetScope: string;
  passiveOnly: boolean;
  policyHashShort: string;
  adapters: HealthAdapterStatus[];
}
