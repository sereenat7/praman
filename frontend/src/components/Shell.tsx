"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { UNAUTHORIZED_EVENT } from "@/lib/useApi";
import type { Me } from "@/lib/useWhoami";

const NAV: { href: string; label: string; group?: string }[] = [
  { href: "/", label: "Executive Overview" },
  { href: "/graph", label: "Attack Surface Graph" },
  { href: "/inventory/assets", label: "Assets", group: "Inventories" },
  { href: "/inventory/apis", label: "APIs", group: "Inventories" },
  { href: "/inventory/infrastructure", label: "Infrastructure", group: "Inventories" },
  { href: "/inventory/vulnerabilities", label: "Vulnerabilities", group: "Inventories" },
  { href: "/inventory/third-parties", label: "Third Parties", group: "Inventories" },
  { href: "/inventory/shadow", label: "Shadow Assets", group: "Inventories" },
  { href: "/leads", label: "Threat & Leak Leads" },
  { href: "/vendors", label: "Vendor Advisories" },
  { href: "/diffs", label: "Snapshot Diffs" },
  { href: "/evaluation", label: "Evaluation Benchmark" },
  { href: "/audit", label: "Audit & Policy Logs" },
];

export function Shell({ me, children }: { me: Pick<Me, "name" | "roles" | "auth_mode">; children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [query, setQuery] = useState("");
  const [collapsed, setCollapsed] = useState(false);

  useEffect(() => {
    const saved = window.localStorage.getItem("praman-theme");
    const initial = saved === "light" ? "light" : "dark";
    document.documentElement.dataset.theme = initial;
    // Reflect the saved preference once on mount.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setTheme(initial);
  }, []);

  useEffect(() => {
    const onUnauthorized = () => router.replace("/login");
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        document.getElementById("global-search")?.focus();
      }
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
      window.removeEventListener("keydown", onKey);
    };
  }, [router]);

  const toggle = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    document.documentElement.dataset.theme = next;
    window.localStorage.setItem("praman-theme", next);
  };

  const logout = async () => {
    await fetch("/api/auth/logout", { method: "POST" });
    router.replace("/login");
  };

  const isActive = (href: string) => (href === "/" ? pathname === "/" : pathname.startsWith(href));
  let lastGroup: string | undefined;

  return (
    <div className="min-h-screen bg-canvas">
      <header className="fixed inset-x-0 top-0 z-40 flex h-12 items-center gap-4 border-b border-line bg-surface px-4">
        <span className="font-semibold">Praman</span>
        <span
          data-testid="policy-lock"
          className="rounded border px-2 py-0.5 text-xs"
          style={{ color: "var(--status-safe)", borderColor: "var(--status-safe)" }}
          title="Passive-only policy lock for the bank's public domain"
        >
          🔒 au.bank.in • PASSIVE_ONLY=true
        </span>
        <span
          data-testid="mode-badge"
          className="rounded border px-2 py-0.5 text-xs"
          style={{ color: "var(--accent-telemetry)", borderColor: "var(--accent-telemetry)" }}
        >
          Mode A: Public + Sim
        </span>
        <form
          className="mx-auto w-full max-w-md"
          onSubmit={(e) => {
            e.preventDefault();
            if (query.trim()) router.push(`/inventory/vulnerabilities?q=${encodeURIComponent(query.trim())}`);
          }}
        >
          <input
            id="global-search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search findings, assets, CVEs (Ctrl/Cmd+K)"
            aria-label="Global search"
            className="w-full rounded border border-line bg-canvas px-3 py-1 text-[13px]"
          />
        </form>
        <button type="button" onClick={toggle} className="rounded border border-line px-2 py-1 text-xs hover:bg-elevated">
          {theme === "dark" ? "Light mode" : "Dark mode"}
        </button>
        <span data-testid="role-pill" className="rounded bg-elevated px-2 py-1 text-xs">
          {me.name} · {me.roles.join(", ") || "no role"}
        </span>
        <button type="button" onClick={logout} className="text-xs text-ink-2 hover:text-ink">
          Sign out
        </button>
      </header>
      <nav
        aria-label="Primary"
        className="fixed bottom-0 left-0 top-12 overflow-y-auto border-r border-line bg-surface py-2"
        style={{ width: collapsed ? 48 : 220 }}
      >
        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          className="mb-1 w-full px-3 py-1 text-left text-xs text-ink-3 hover:text-ink"
          aria-label="Collapse navigation"
        >
          {collapsed ? "»" : "« Collapse"}
        </button>
        {!collapsed &&
          NAV.map((item) => {
            const heading = item.group && item.group !== lastGroup ? item.group : null;
            lastGroup = item.group;
            return (
              <div key={item.href}>
                {heading && <div className="px-3 pb-1 pt-3 text-xs uppercase tracking-wide text-ink-3">{heading}</div>}
                <Link
                  href={item.href}
                  aria-current={isActive(item.href) ? "page" : undefined}
                  className={`block px-3 py-1.5 text-[13px] ${
                    isActive(item.href) ? "bg-elevated font-medium text-primary" : "text-ink-2 hover:bg-elevated"
                  } ${item.group ? "pl-5" : ""}`}
                >
                  {item.label}
                </Link>
              </div>
            );
          })}
      </nav>
      <main className="pt-12" style={{ marginLeft: collapsed ? 48 : 220 }}>
        <div className="p-6">{children}</div>
      </main>
    </div>
  );
}
