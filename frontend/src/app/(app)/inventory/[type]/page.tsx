"use client";

import { useParams, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import {
  AiDiscountChip,
  BackportBadge,
  KevBadge,
  LicenseBadge,
  MaliciousBadge,
  RiskBadge,
  SsvcBadge,
} from "@/components/Badges";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import { DataTable, type Column } from "@/components/DataTable";
import { EvidenceDrawer } from "@/components/EvidenceDrawer";
import { FindingDrawer } from "@/components/FindingDrawer";
import { ErrorNote, PageTitle } from "@/components/StatCard";
import type { EvidenceItem, Page, VulnRow } from "@/lib/types";
import { useApi } from "@/lib/useApi";

type Row = Record<string, unknown>;

const SLUGS: Record<string, { api: string; title: string; sub: string }> = {
  assets: { api: "assets", title: "Assets", sub: "Every host with its environment, exposure and worst open tier" },
  apis: { api: "apis", title: "APIs", sub: "Documented and shadow APIs with authentication and exposure" },
  infrastructure: { api: "infra", title: "Infrastructure", sub: "IP addresses, ASNs, certificates and detected technologies" },
  vulnerabilities: { api: "vulns", title: "Vulnerabilities", sub: "Deduplicated findings ordered by SSVC tier, then Expected Risk" },
  "third-parties": { api: "third_parties", title: "Third Parties", sub: "Vendors, their business criticality and advisories" },
  shadow: { api: "shadow", title: "Shadow Assets", sub: "Assets and APIs seen in traffic but missing from the register" },
};

const text = (v: unknown) => (v === null || v === undefined || v === "" ? "—" : String(v));
const name = (v: unknown) => <span className="mono text-xs">{text(v)}</span>;
const yesNo = (v: unknown) => (v ? "Yes" : "No");

function columnsFor(type: string): Column<Row>[] {
  const conf: Column<Row> = { key: "confidence", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence as string} /> };
  switch (type) {
    case "assets":
      return [
        { key: "name", header: "Asset", render: (r) => name(r.name) },
        { key: "environment", header: "Environment", render: (r) => text(r.environment) },
        { key: "facing", header: "Internet-facing", render: (r) => yesNo(r.internet_facing) },
        conf,
        { key: "tier", header: "Worst tier", render: (r) => (r.top_tier ? <SsvcBadge tier={r.top_tier as never} status="Open" /> : "—") },
        { key: "risk", header: "Top risk", numeric: true, render: (r) => text(r.top_risk) },
      ];
    case "apis":
      return [
        { key: "name", header: "API", render: (r) => text(r.name) },
        { key: "asset", header: "Asset", render: (r) => name(r.asset) },
        { key: "protocol", header: "Protocol", render: (r) => text(r.protocol) },
        { key: "path", header: "Path", render: (r) => name(r.base_path) },
        { key: "auth", header: "Auth", render: (r) => text(r.auth_type) },
        { key: "doc", header: "Documented", render: (r) => yesNo(r.is_documented) },
        conf,
      ];
    case "infra":
      return [
        { key: "name", header: "Host", render: (r) => name(r.name) },
        { key: "ips", header: "IP addresses", render: (r) => name((r.ips as string[]).join(", ")) },
        { key: "asn", header: "ASN", render: (r) => text(r.asn) },
        { key: "certs", header: "Certificates", numeric: true, render: (r) => text(r.certificates) },
        { key: "tech", header: "Technologies", numeric: true, render: (r) => text(r.technologies) },
        conf,
      ];
    case "third_parties":
      return [
        { key: "name", header: "Vendor", render: (r) => text(r.name) },
        { key: "crit", header: "Criticality", render: (r) => <span className="capitalize">{text(r.criticality)}</span> },
        { key: "adv", header: "Advisories", numeric: true, render: (r) => text(r.advisories) },
        { key: "alias", header: "Also known as", render: (r) => text((r.aliases as string[]).join(", ")) },
      ];
    case "shadow":
      return [
        { key: "name", header: "Name", render: (r) => name(r.name) },
        { key: "type", header: "Type", render: (r) => text(r.type) },
        { key: "asset", header: "Asset", render: (r) => name(r.asset ?? r.name) },
        { key: "exposure", header: "Exposure / auth", render: (r) => text(r.exposure ?? r.auth_type) },
        conf,
      ];
    default:
      return [];
  }
}

function vulnColumns(): Column<VulnRow>[] {
  return [
    { key: "id", header: "Finding", render: (r) => <span><span className="font-medium">{r.identifier}</span><br /><span className="mono text-xs text-ink-3">{r.asset}</span></span> },
    { key: "kind", header: "Kind", render: (r) => r.kind },
    { key: "tier", header: "SSVC tier", render: (r) => <SsvcBadge tier={r.tier} status={r.status} /> },
    {
      key: "risk",
      header: "Expected Risk",
      render: (r) => (
        <span className="flex flex-wrap items-center gap-1.5">
          <RiskBadge shown={r.shown_risk} raw={r.raw_risk} zeroReason={r.shown_risk === 0 ? (r.status === "Open" ? "no Prod reach" : r.status) : null} />
          {r.ai_discounted && <AiDiscountChip withoutAi="see detail" />}
        </span>
      ),
    },
    {
      key: "badges",
      header: "Badges",
      render: (r) => (
        <span className="flex flex-wrap gap-1">
          {r.in_kev && <KevBadge />}
          {r.badges.malicious && <MaliciousBadge {...r.badges.malicious} />}
          {r.badges.license && <LicenseBadge {...r.badges.license} />}
          {r.badges.backport_suspected && <BackportBadge />}
        </span>
      ),
    },
    { key: "conf", header: "Confidence", render: (r) => <ConfidenceMeter value={r.confidence} /> },
  ];
}

function InventoryInner() {
  const { type: slug } = useParams<{ type: string }>();
  const params = useSearchParams();
  const meta = SLUGS[slug ?? ""];
  const [q, setQ] = useState(params.get("q") ?? "");
  const [environment, setEnvironment] = useState("");
  const [tier, setTier] = useState("");
  const [kevOnly, setKevOnly] = useState(false);
  const [offset, setOffset] = useState(0);
  const [finding, setFinding] = useState<string | null>(null);
  const [selected, setSelected] = useState<Row | null>(null);
  const limit = 25;

  const query = new URLSearchParams({ limit: String(limit), offset: String(offset) });
  if (q) query.set("q", q);
  if (environment && slug === "assets") query.set("environment", environment);
  if (tier && slug === "vulnerabilities") query.set("tier", tier);
  if (kevOnly) query.set("kev_only", "true");
  const path = meta ? `inventories/${meta.api}?${query.toString()}` : null;
  const state = useApi<Page>(path);

  if (!meta) return <ErrorNote message={`Unknown inventory "${slug}".`} />;
  const page = state.data;
  const csv = `/api/v1/inventories/${meta.api}?${new URLSearchParams({ ...(q ? { q } : {}), format: "csv" }).toString()}`;

  return (
    <>
      <PageTitle title={meta.title} sub={meta.sub} />
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label className="text-xs text-ink-2">
          Search
          <input value={q} onChange={(e) => { setQ(e.target.value); setOffset(0); }} className="mt-1 block rounded border border-line bg-surface px-2 py-1 text-[13px]" aria-label="Search this inventory" />
        </label>
        {slug === "assets" && (
          <label className="text-xs text-ink-2">
            Environment
            <select value={environment} onChange={(e) => { setEnvironment(e.target.value); setOffset(0); }} className="mt-1 block rounded border border-line bg-surface px-2 py-1 text-[13px]">
              <option value="">All</option>
              {["Prod", "UAT", "QA", "Dev", "Test", "Sandbox"].map((x) => <option key={x}>{x}</option>)}
            </select>
          </label>
        )}
        {slug === "vulnerabilities" && (
          <>
            <label className="text-xs text-ink-2">
              Tier
              <select value={tier} onChange={(e) => { setTier(e.target.value); setOffset(0); }} className="mt-1 block rounded border border-line bg-surface px-2 py-1 text-[13px]">
                <option value="">All</option>
                {["Act", "Attend", "Track*", "Track", "Suppressed", "Resolved"].map((x) => <option key={x}>{x}</option>)}
              </select>
            </label>
            <label className="flex items-center gap-1 text-xs text-ink-2">
              <input type="checkbox" checked={kevOnly} onChange={(e) => { setKevOnly(e.target.checked); setOffset(0); }} /> KEV only
            </label>
          </>
        )}
        <a href={csv} className="ml-auto rounded border border-line px-3 py-1 text-[13px] hover:bg-elevated" download>
          Export CSV
        </a>
      </div>
      {state.loading && <p className="text-ink-2">Loading…</p>}
      {state.error && <ErrorNote message={state.error} />}
      {page && slug === "vulnerabilities" && (
        <DataTable columns={vulnColumns()} rows={page.rows as unknown as VulnRow[]} rowKey={(r) => r.finding_ref} onRowClick={(r) => setFinding(r.finding_ref)} />
      )}
      {page && slug !== "vulnerabilities" && (
        <DataTable columns={columnsFor(meta.api)} rows={page.rows} rowKey={(r) => `${text(r.name)}|${text(r.asset)}|${text(r.base_path)}`} onRowClick={slug === "third-parties" ? undefined : setSelected} />
      )}
      {page && (
        <div className="mt-3 flex items-center gap-3 text-[13px] text-ink-2">
          <span className="num">{page.total} rows</span>
          <button type="button" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))} className="rounded border border-line px-2 py-1 disabled:opacity-40">Previous</button>
          <button type="button" disabled={offset + limit >= page.total} onClick={() => setOffset(offset + limit)} className="rounded border border-line px-2 py-1 disabled:opacity-40">Next</button>
        </div>
      )}
      <FindingDrawer findingRef={finding} onClose={() => setFinding(null)} />
      <EvidenceDrawer
        open={selected !== null}
        onClose={() => setSelected(null)}
        title={text(selected?.name)}
        confidence={(selected?.confidence as string | null) ?? null}
        evidence={(selected?.evidence as EvidenceItem[] | undefined) ?? []}
        facts={Object.entries(selected ?? {}).filter(([k]) => !["evidence", "confidence"].includes(k)).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : text(v)] as [string, string])}
      />
    </>
  );
}

export default function InventoryPage() {
  return (
    <Suspense fallback={<p className="text-ink-2">Loading…</p>}>
      <InventoryInner />
    </Suspense>
  );
}
