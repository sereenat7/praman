"use client";

import { useEffect, type ReactNode } from "react";

/** The 440px slide-over evidence panel: opens over the page without losing context. */
export function Drawer({
  open,
  title,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <aside
      role="dialog"
      aria-label={title}
      data-testid="drawer"
      className="fixed right-0 top-12 bottom-0 z-30 w-[440px] max-w-full overflow-y-auto border-l border-line bg-elevated p-4"
    >
      <div className="mb-3 flex items-start justify-between gap-3">
        <h2 className="mono break-all text-sm font-semibold">{title}</h2>
        <button
          type="button"
          onClick={onClose}
          className="rounded px-2 py-1 text-ink-2 hover:bg-surface"
          aria-label="Close panel"
        >
          ✕
        </button>
      </div>
      {children}
    </aside>
  );
}

export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mb-4">
      <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-ink-2">{title}</h3>
      {children}
    </section>
  );
}
