"use client";

import { DataTable, type Column } from "@/components/DataTable";
import { ErrorNote, PageTitle } from "@/components/StatCard";
import { formatTime } from "@/lib/format";
import { useApi } from "@/lib/useApi";

interface AuditRow {
  at: string;
  actor: string;
  role: string;
  action: string;
  resource: string;
  policy_enforced: boolean;
}

export default function AuditPage() {
  const state = useApi<{ total: number; logs: AuditRow[] }>("audit/logs?limit=200");
  const columns: Column<AuditRow>[] = [
    { key: "at", header: "Time", render: (r) => formatTime(r.at) },
    { key: "actor", header: "Actor", render: (r) => r.actor },
    { key: "role", header: "Role", render: (r) => r.role },
    { key: "action", header: "Action", mono: true, render: (r) => r.action },
    { key: "resource", header: "Resource", mono: true, render: (r) => r.resource },
    { key: "policy", header: "Policy enforced", render: (r) => (r.policy_enforced ? "Yes" : "No") },
  ];
  return (
    <>
      <PageTitle title="Audit & Policy Logs" sub="The immutable ledger of policy decisions and analyst actions (RBI compliance)" />
      <div className="mb-3">
        <a href="/api/v1/audit/logs?limit=1000&format=csv" download className="rounded border border-line px-3 py-1 text-[13px] hover:bg-elevated">
          Export CSV
        </a>
      </div>
      {state.loading && <p className="text-ink-2">Loading…</p>}
      {state.error && <ErrorNote message={state.error.includes("not permitted") ? "Your role cannot read the audit ledger. It is available to admins and auditors." : state.error} />}
      {state.data && <DataTable columns={columns} rows={state.data.logs} rowKey={(r) => `${r.at}|${r.action}|${r.resource}`} />}
    </>
  );
}
