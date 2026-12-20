"use client";

import { useState } from "react";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import { ErrorNote, PageTitle } from "@/components/StatCard";
import { formatTime } from "@/lib/format";
import type { Advisory } from "@/lib/types";
import { post, useApi } from "@/lib/useApi";
import { canWrite, useWhoami } from "@/lib/useWhoami";

const STATUSES = ["OPEN", "IN_PROGRESS", "VENDOR_FIXED", "MITIGATED", "RISK_ACCEPTED", "CLOSED"] as const;
const CRIT_COLOR: Record<string, string> = {
  critical: "var(--sev-critical)",
  high: "var(--sev-high)",
  medium: "var(--sev-medium)",
  low: "var(--sev-low)",
};

export default function VendorsPage() {
  const state = useApi<{ advisories: Advisory[]; count: number }>("vendors/advisories");
  const me = useWhoami();
  const [message, setMessage] = useState<string | null>(null);

  const move = async (adv: Advisory, status: string) => {
    try {
      const result = await post<{ detail: string }>(`vendors/advisories/${encodeURIComponent(adv.advisory_ref)}/status`, { status });
      setMessage(result.detail);
      state.reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "The action failed");
    }
  };

  const byVendor = new Map<string, Advisory[]>();
  for (const a of state.data?.advisories ?? []) byVendor.set(a.vendor, [...(byVendor.get(a.vendor) ?? []), a]);

  return (
    <>
      <PageTitle title="Vendor Advisories" sub="Grouped by vendor, ordered by the bank's vendor criticality tier" />
      {state.loading && <p className="text-ink-2">Loading…</p>}
      {state.error && <ErrorNote message={state.error} />}
      {message && <p role="status" className="mb-2 text-xs text-ink-2">{message}</p>}
      {state.data && state.data.advisories.length === 0 && <p className="text-ink-2">No vendor advisories were collected.</p>}
      {[...byVendor.entries()].map(([vendor, items]) => (
        <section key={vendor} className="mb-6">
          <h2 className="mb-2 flex items-center gap-2 text-base font-semibold">
            {vendor}
            <span className="rounded px-1.5 py-0.5 text-xs capitalize" style={{ color: CRIT_COLOR[items[0]?.vendor_criticality ?? "low"], border: "1px solid currentColor" }}>
              {items[0]?.vendor_criticality} criticality
            </span>
          </h2>
          <div className="flex flex-col gap-3">
            {items.map((a) => (
              <article key={a.advisory_ref} className="rounded border border-line bg-surface p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h3 className="font-medium">
                    <span className="mono mr-2 text-xs text-ink-2">{a.advisory_id}</span>
                    {a.title}
                  </h3>
                  <span className="rounded bg-elevated px-2 py-0.5 text-xs">{a.status.replaceAll("_", " ")}</span>
                </div>
                <p className="mt-1 text-[13px] text-ink-2">{a.summary}</p>
                <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[13px]">
                  <dt className="text-ink-2">Linked CVEs</dt>
                  <dd className="mono text-xs">{a.cves.join(", ") || "none"}</dd>
                  <dt className="text-ink-2">Affected technologies</dt>
                  <dd className="mono text-xs">{a.affected_technologies.join(", ") || "none identified"}</dd>
                  <dt className="text-ink-2">Source · published</dt>
                  <dd className="text-xs">{a.source} · {formatTime(a.published_at)} · signature {a.signature_valid ? "verified" : "not verified"}</dd>
                  <dt className="text-ink-2">Confidence</dt>
                  <dd><ConfidenceMeter value={a.confidence} /></dd>
                </dl>
                {a.history.length > 0 && (
                  <ul className="mt-2 border-t border-line pt-2 text-xs text-ink-2">
                    {a.history.map((h) => (
                      <li key={h.at}>{formatTime(h.at)} · {h.state.replaceAll("_", " ")} by {h.actor}{h.note ? ` — ${h.note}` : ""}</li>
                    ))}
                  </ul>
                )}
                {canWrite(me) && (
                  <label className="mt-2 block text-xs text-ink-2">
                    Move to
                    <select
                      value=""
                      onChange={(e) => e.target.value && move(a, e.target.value)}
                      className="ml-2 rounded border border-line bg-surface px-2 py-1 text-[13px]"
                      aria-label={`Change status of ${a.advisory_id}`}
                    >
                      <option value="">Choose status…</option>
                      {STATUSES.filter((s) => s !== a.status).map((s) => <option key={s} value={s}>{s.replaceAll("_", " ")}</option>)}
                    </select>
                  </label>
                )}
              </article>
            ))}
          </div>
        </section>
      ))}
    </>
  );
}
