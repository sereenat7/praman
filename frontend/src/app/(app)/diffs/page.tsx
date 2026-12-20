"use client";

import { DataTable, type Column } from "@/components/DataTable";
import { ErrorNote, PageTitle } from "@/components/StatCard";
import { useApi } from "@/lib/useApi";

interface Change {
  entity_type: string;
  change: "ADDED" | "REMOVED" | "MODIFIED";
  entity: string;
  changed_fields?: string[];
  before?: Record<string, unknown>;
  after?: Record<string, unknown>;
}

const ICON = { ADDED: "＋", REMOVED: "－", MODIFIED: "≠" } as const;
const COLOR = { ADDED: "var(--status-safe)", REMOVED: "var(--sev-high)", MODIFIED: "var(--accent-telemetry)" } as const;

export default function DiffsPage() {
  const state = useApi<{ run: string; changes: Change[]; count: number }>("diffs/latest");
  const columns: Column<Change>[] = [
    {
      key: "change",
      header: "Change",
      render: (c) => (
        <span className="rounded px-1.5 py-0.5 text-xs" style={{ color: COLOR[c.change], border: "1px solid currentColor" }}>
          <span aria-hidden="true">{ICON[c.change]}</span> {c.change}
        </span>
      ),
    },
    { key: "type", header: "Entity type", render: (c) => c.entity_type.replaceAll("_", " ") },
    { key: "entity", header: "Entity", render: (c) => <span className="mono text-xs">{c.entity}</span> },
    {
      key: "detail",
      header: "What changed",
      render: (c) =>
        c.changed_fields ? (
          <ul className="text-xs">
            {c.changed_fields.map((f) => (
              <li key={f}>
                <span className="text-ink-2">{f}:</span> <span className="mono">{JSON.stringify(c.before?.[f])}</span> →{" "}
                <span className="mono">{JSON.stringify(c.after?.[f])}</span>
              </li>
            ))}
          </ul>
        ) : (
          <span className="text-xs text-ink-3">—</span>
        ),
    },
  ];
  return (
    <>
      <PageTitle title="Snapshot Diffs" sub={state.data ? `Changes in the run of ${state.data.run} against the previous run` : "Structural changes between consecutive snapshots"} />
      {state.loading && <p className="text-ink-2">Loading…</p>}
      {state.error && <ErrorNote message={state.error} />}
      {state.data && <DataTable columns={columns} rows={state.data.changes} rowKey={(c) => `${c.entity_type}|${c.change}|${c.entity}`} empty="No structural changes against the previous run." />}
    </>
  );
}
