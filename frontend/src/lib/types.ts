export type RbacRole = "admin" | "analyst" | "auditor";

export type ScanMode = "A" | "B";

export type EnvironmentClass =
  | "Prod"
  | "UAT"
  | "QA"
  | "Dev"
  | "Test"
  | "Sandbox"
  | "Unclassified (Low Confidence)";

export type SeverityBand = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";

export type InventoryType =
  | "assets"
  | "apis"
  | "infra"
  | "vulns"
  | "third_parties"
  | "shadow";

export interface EvidencePayload {
  summary: string;
  sourceLayer: string;
  confidence: number; // 0.00 - 1.00
  artifactType: "HTTP Header" | "DNS / TLS" | "SBOM CycloneDX" | "WAF / eBPF Trace" | "AI Inference" | "Spec Diff" | "Archive Snapshot";
  rawArtifact: Record<string, unknown>;
  aiJustification?: string;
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

export interface TrendPoint {
  runLabel: string;
  timestamp: string;
  compositeRisk: number;
  kevCount: number;
  shadowCount: number;
}

export interface EnvBreakdownItem {
  environment: EnvironmentClass;
  count: number;
}

export interface RiskBandItem {
  band: SeverityBand;
  label: string;
  count: number;
}

export interface ExecutiveDashboardData {
  runLabel: string;
  completedAt: string;
  targetScope: string;
  mode: ScanMode;
  compositeRiskScore: number;
  riskDelta: number;
  kpis: {
    totalAssets: number;
    shadowAssets: number;
    totalApis: number;
    shadowApis: number;
    kevFindings: number;
    highEpssFindings: number;
    thirdParties: number;
    suppressedFalsePositives: number;
  };
  riskTrend: TrendPoint[];
  envBreakdown: EnvBreakdownItem[];
  riskBands: RiskBandItem[];
  topAttackPaths: AttackPathSummary[];
  recentDiffs: SnapshotDiffRecord[];
}

export interface AssetRecord {
  fqdn: string;
  ip: string | null;
  asn: string | null;
  environment: EnvironmentClass;
  envConfidence: number;
  envTier: "Snorkel LFs" | "GLiClass" | "SetFit" | "Private-VPC LLM" | "Fallback";
  isShadow: boolean;
  internetFacing: boolean;
  attributionSource: string | null;
  riskScore: number;
  businessUnit: string;
  evidence: EvidencePayload;
}

export interface ApiRecord {
  name: string;
  assetFqdn: string;
  protocol: "REST" | "SOAP" | "GraphQL";
  basePath: string;
  version: string | null;
  authType: string;
  exposure: "Internet-Facing" | "Partner / VPN" | "Internal";
  isDocumented: boolean;
  isShadow: boolean;
  specDiffSummary: string | null;
  evidence: EvidencePayload;
}

export interface InfraRecord {
  assetFqdn: string;
  ip: string;
  asn: string;
  cloudProvider: string;
  cdnProvider: string | null;
  wafProvider: string | null;
  tlsSummary: string;
  dnsSecurity: {
    spf: boolean;
    dmarc: boolean;
    bimi: boolean;
    tlsRpt: boolean;
  };
  techStack: string[];
  evidence: EvidencePayload;
}

export interface VulnerabilityRecord {
  cveId: string;
  product: string;
  version: string;
  assetFqdn: string;
  cvss: number;
  epss: number;
  inKev: boolean;
  applicable: boolean | null;
  aiVerdict: "Applicable" | "Mitigated by WAF/Gate" | "Needs Human Review" | "Not Affected";
  vexStatus: "affected" | "under_investigation" | "not_affected" | "fixed";
  ssvcCategory: "Immediate" | "Out-of-Cycle" | "Scheduled" | "Defer";
  riskScore: number;
  evidence: EvidencePayload;
}

export interface ThirdPartyRecord {
  vendorName: string;
  category: "CDN / Edge" | "Payment Gateway" | "Analytics" | "SSO / Identity" | "OSS Library" | "Cloud Hosting";
  dependentAssets: string[];
  blastRadiusAssets: number;
  linkedCves: number;
  concentrationRisk: SeverityBand;
  evidence: EvidencePayload;
}

export interface ShadowAssetRecord {
  fqdn: string;
  discoveredVia: string;
  attributionScore: number;
  attributionSignals: string[];
  environment: EnvironmentClass;
  riskScore: number;
  status: "Unattributed" | "Needs CMDB Onboarding" | "Confirmed Shadow";
  evidence: EvidencePayload;
}

export type GraphNodeKind = "Asset" | "API" | "Technology" | "ThirdParty" | "CVE" | "BusinessUnit";

export interface GraphNodeItem {
  key: string;
  label: string;
  kind: GraphNodeKind;
  environment?: EnvironmentClass;
  isShadow?: boolean;
  inKev?: boolean;
  riskScore: number;
  x: number;
  y: number;
  evidence: EvidencePayload;
}

export interface GraphEdgeItem {
  key: string;
  source: string;
  target: string;
  relation: string;
  confidence: number;
}

export interface AttackPathSummary {
  pathKey: string;
  title: string;
  entryAsset: string;
  targetAsset: string;
  hops: number;
  pathProbability: number;
  maxRiskScore: number;
  narrative: string;
  nodeKeys: string[];
  edgeKeys: string[];
}

export interface AttackGraphResponse {
  nodes: GraphNodeItem[];
  edges: GraphEdgeItem[];
  paths: AttackPathSummary[];
}

export interface SnapshotDiffRecord {
  runLabel: string;
  prevRunLabel: string;
  entityType: "Asset" | "API" | "Vulnerability" | "ThirdParty" | "Infrastructure";
  changeType: "ADDED" | "REMOVED" | "MODIFIED";
  entityName: string;
  detail: string;
  webhookStatus: "Delivered (SIEM)" | "Queued (Jira)" | "Pending";
  createdAt: string;
}

export interface AuditLogRecord {
  timestamp: string;
  actor: string;
  role: RbacRole;
  action: string;
  resource: string;
  policyEnforced: boolean;
  violationCode?: string;
  tool?: string;
  policyHashShort: string;
}
