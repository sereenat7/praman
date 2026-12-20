"use client";

import { useState } from "react";
import { LeadBadge } from "@/components/Badges";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import { DataTable, type Column } from "@/components/DataTable";
import { ErrorNote, PageTitle } from "@/components/StatCard";
import { formatTime } from "@/lib/format";
import type { Lead } from "@/lib/types";
import { post, useApi } from "@/lib/useApi";
import { canWrite, useWhoami } from "@/lib/useWhoami";

export default function LeadsPage() {
  const state = useApi<{ leads: Lead[]; count: number }>("leads");
  const me = useWhoami();
  const [message, setMessage] = useState<string | null>(null);

  const decide = async (lead: Lead, status: "CORROBORATED" | "DISMISSED") => {
    try {
      const result = await post<{ detail: string }>(`leads/${encodeURIComponent(lead.lead_ref)}/status`, { status });
      setMessage(result.detail);
      state.reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "The action failed");
    }
  };

  const columns: Column<Lead>[] = [
    { key: "badge", header: "Status", render: (l) => <LeadBadge status={l.status} /> },
    { key: "source", header: "Source", render: (l) => <span className="mono text-xs">{l.source}</span> },
    { key: "type", header: "Type", render: (l) => l.lead_type.replaceAll("_", " ") },
    { key: "term", header: "Matched term", render: (l) => <span className="mono text-xs">{l.matched_term}</span> },
    { key: "observed", header: "Observed", render: (l) => formatTime(l.observed_at) },
    { key: "collected", header: "Collected", render: (l) => formatTime(l.collected_at) },
    { key: "conf", header: "Confidence", render: (l) => <ConfidenceMeter value={l.confidence} /> },
    { key: "excerpt", header: "Redacted excerpt", render: (l) => <span className="text-xs text-ink-2">{l.excerpt}</span> },
    {
      key: "actions",
      header: "Analyst",
      render: (l) =>
        canWrite(me) && l.status === "LEAD_UNCORROBORATED" ? (
          <span className="flex gap-1">
            <button type="button" onClick={() => decide(l, "CORROBORATED")} className="rounded border border-line px-2 py-0.5 text-xs hover:bg-elevated">Corroborate</button>
            <button type="button" onClick={() => decide(l, "DISMISSED")} className="rounded border border-line px-2 py-0.5 text-xs hover:bg-elevated">Dismiss</button>
          </span>
        ) : (
          <span className="text-xs text-ink-3">—</span>
        ),
    },
  ];

  return (
    <>
      <PageTitle
        title="Threat & Leak Leads"
        sub="Every match is an uncorroborated lead. It never affects a score until an analyst corroborates it. Secrets appear only as redacted previews."
      />
      {state.loading && <p className="text-ink-2">Loading…</p>}
      {state.error && <ErrorNote message={state.error} />}
      {message && <p role="status" className="mb-2 text-xs text-ink-2">{message}</p>}
      {state.data && <DataTable columns={columns} rows={state.data.leads} rowKey={(l) => l.lead_ref} empty="No leads matched the monitored terms." />}
    </>
  );
}
