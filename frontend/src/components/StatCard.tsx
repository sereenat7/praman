import type { ReactNode } from "react";

export function StatCard({ label, value, hint }: { label: string; value: ReactNode; hint?: string }) {
  return (
    <div className="rounded border border-line bg-surface p-4" data-testid="stat-card">
      <div className="text-xs uppercase tracking-wide text-ink-2">{label}</div>
      <div className="num mt-1 text-2xl font-semibold">{value}</div>
      {hint && <div className="mt-1 text-xs text-ink-3">{hint}</div>}
    </div>
  );
}

export function PageTitle({ title, sub }: { title: string; sub?: string }) {
  return (
    <header className="mb-4">
      <h1 className="text-[22px] font-semibold">{title}</h1>
      {sub && <p className="mt-1 text-ink-2">{sub}</p>}
    </header>
  );
}

export function ErrorNote({ message }: { message: string }) {
  return (
    <p role="alert" className="rounded border border-critical bg-surface p-3 text-critical">
      {message}
    </p>
  );
}
