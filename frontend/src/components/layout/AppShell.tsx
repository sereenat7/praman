"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BarChart3,
  Building2,
  ChevronDown,
  Crosshair,
  FileDiff,
  Globe,
  HardDrive,
  Menu,
  Network,
  Package,
  Play,
  Radar,
  ScrollText,
  Search,
  Server,
  ShieldAlert,
  Waypoints,
  X,
} from "lucide-react";
import { EvidenceDrawer } from "@/components/evidence/EvidenceDrawer";
import { CyberBackdrop } from "@/components/layout/CyberBackdrop";
import { GlobalSearchModal } from "@/components/modals/GlobalSearchModal";
import { ScanTriggerModal } from "@/components/modals/ScanTriggerModal";
import { usePraman } from "@/components/providers/PramanProvider";
import { PolicyStatusPill } from "@/components/ui/Badges";
import type { RbacRole } from "@/lib/types";

interface NavItem {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  {
    title: "Intelligence",
    items: [
      { href: "/", label: "Executive Overview", icon: Activity },
      { href: "/graph", label: "Attack Surface Graph", icon: Network },
      { href: "/leads", label: "Threat & Leak Leads", icon: Crosshair },
      { href: "/vendors", label: "Vendor Advisories", icon: Building2 },
    ],
  },
  {
    title: "Inventories (6)",
    items: [
      { href: "/inventories/assets", label: "Assets", icon: Globe },
      { href: "/inventories/apis", label: "APIs & Shadow", icon: Waypoints },
      { href: "/inventories/infra", label: "Infrastructure", icon: Server },
      { href: "/inventories/vulns", label: "Vulnerabilities", icon: ShieldAlert },
      { href: "/inventories/third-parties", label: "Third Parties", icon: Package },
      { href: "/inventories/shadow", label: "Shadow Assets", icon: Radar },
    ],
  },
  {
    title: "Governance & Audit",
    items: [
      { href: "/diffs", label: "Snapshot Diffs", icon: FileDiff },
      { href: "/evaluation", label: "Evaluation Benchmark", icon: BarChart3 },
      { href: "/audit", label: "Audit & Policy Logs", icon: ScrollText },
    ],
  },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { role, setRole, userName, health, apiSource, refreshHealth, setScanModalOpen, setSearchModalOpen, isAuthenticated, authLoading, login, logout } = usePraman();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [adapterPopoverOpen, setAdapterPopoverOpen] = useState(false);
  const [pendingHref, setPendingHref] = useState<string | null>(null);

  React.useEffect(() => {
    setPendingHref(null);
  }, [pathname]);

  const healthyCount = health.adapters.filter((a) => a.ok).length;

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-[#10101D]/92 backdrop-blur-xl">
      <div>
        {/* Brand Header */}
        <div className="flex items-center justify-between border-b border-[#302344] px-5 py-4">
          <Link href="/" className="flex items-center gap-3" onClick={() => setMobileNavOpen(false)}>
            <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-[#B44CFF]/50 bg-gradient-to-br from-[#9B30FF]/35 via-[#1C1830] to-[#D946EF]/30 shadow-[0_0_20px_-4px_rgba(177,65,255,0.6)]">
              <svg viewBox="0 0 24 24" className="h-5 w-5" fill="none" stroke="currentColor" strokeWidth="1.9">
                <circle cx="12" cy="12" r="8" className="text-[#C4A5FF]" opacity="0.5" />
                <circle cx="12" cy="12" r="3" className="text-[#D946EF]" fill="#D946EF" />
                <path d="M12 2v3M12 19v3M2 12h3M19 12h3" className="text-[#B44CFF]" strokeLinecap="round" />
              </svg>
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <span className="text-base font-bold tracking-wider text-[#F8F7FF]">PRAMAN</span>
                <span className="rounded bg-[#9B30FF]/25 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#C4A5FF]">
                  UC4
                </span>
              </div>
              <p className="text-[11px] text-[#A9A3BD]">AU Bank Cyber Intel</p>
            </div>
          </Link>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            className="rounded-lg border border-[#302344] p-1 text-[#A9A3BD] lg:hidden"
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Navigation Groups */}
        <nav className="space-y-5 px-3 py-4">
          {NAV_GROUPS.map((group) => (
            <div key={group.title}>
              <p className="px-3 text-[10px] font-semibold uppercase tracking-[0.14em] text-[#7B7494]">
                {group.title}
              </p>
              <ul className="mt-2 space-y-1">
                {group.items.map((item) => {
                  const isCurrent =
                    item.href === "/" ? pathname === "/" : pathname === item.href || pathname.startsWith(`${item.href}/`);
                  const active = pendingHref ? pendingHref === item.href : isCurrent;
                  const isLoadingItem = pendingHref === item.href && !isCurrent;
                  const Icon = item.icon;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        onClick={() => {
                          setMobileNavOpen(false);
                          if (!isCurrent) setPendingHref(item.href);
                        }}
                        aria-current={isCurrent ? "page" : undefined}
                        className={`group flex items-center justify-between gap-2.5 rounded-xl px-3 py-2 text-[13px] font-medium transition-all ${
                          active
                            ? "border border-[#B44CFF]/50 bg-gradient-to-r from-[#9B30FF]/28 via-[#1C1830] to-[#D946EF]/18 text-[#F8F7FF] shadow-[0_0_20px_-6px_rgba(177,65,255,0.55)]"
                            : "border border-transparent text-[#A9A3BD] hover:border-[#302344] hover:bg-[#151323] hover:text-[#F8F7FF]"
                        }`}
                      >
                        <span className="flex min-w-0 items-center gap-2.5">
                          <Icon
                            className={`h-4 w-4 shrink-0 transition-colors ${
                              active ? "text-[#D946EF]" : "text-[#B44CFF]/80 group-hover:text-[#C4A5FF]"
                            }`}
                          />
                          <span className="truncate">{item.label}</span>
                        </span>
                        {isLoadingItem && (
                          <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-[#D946EF]" />
                        )}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </nav>
      </div>

      {/* Bottom Dual-Mode & Policy Card */}
      <div className="border-t border-[#302344] p-3.5">
        <div className="rounded-xl border border-[#302344] bg-[#151323] p-3">
          <div className="flex items-center justify-between text-xs">
            <span className="flex items-center gap-1.5 font-medium text-[#F8F7FF]">
              <HardDrive className="h-3.5 w-3.5 text-[#B44CFF]" />
              Mode {health.mode} Adapters
            </span>
            <span className="font-mono text-[11px] text-[#6EE7B7]">
              {healthyCount}/{health.adapters.length} OK
            </span>
          </div>
          <p className="mt-1.5 truncate font-mono text-[10px] text-[#A9A3BD]">
            Policy SHA: {health.policyHashShort}
          </p>
        </div>
      </div>
    </div>
  );

  return (
    <div className="relative min-h-screen text-[#F8F7FF]">
      <CyberBackdrop />

      <div className="relative z-10 flex min-h-screen">
        {/* Desktop Sidebar */}
        <aside className="hidden w-[252px] shrink-0 border-r border-[#302344] lg:sticky lg:top-0 lg:block lg:h-screen lg:overflow-y-auto">
          {sidebarContent}
        </aside>

        {/* Mobile Drawer Sidebar */}
        {mobileNavOpen && (
          <div className="fixed inset-0 z-50 flex lg:hidden">
            <div className="w-[260px] border-r border-[#302344] shadow-2xl">{sidebarContent}</div>
            <div className="flex-1 bg-black/70 backdrop-blur-xs" onClick={() => setMobileNavOpen(false)} />
          </div>
        )}

        {/* Main Column */}
        <div className="flex min-w-0 flex-1 flex-col">
          {/* Top Policy & Mode Bar */}
          <header className="sticky top-0 z-30 flex flex-wrap items-center justify-between gap-3 border-b border-[#302344] bg-[#080810]/85 px-4 py-2.5 backdrop-blur-xl sm:px-6">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={() => setMobileNavOpen(true)}
                className="rounded-lg border border-[#302344] bg-[#151323] p-2 text-[#C4A5FF] lg:hidden"
                aria-label="Open navigation"
              >
                <Menu className="h-4 w-4" />
              </button>

              <PolicyStatusPill scope={health.targetScope} passiveOnly={health.passiveOnly} />

              {/* Dual-Mode Popover Trigger */}
              <div className="relative">
                <button
                  type="button"
                  onClick={() => setAdapterPopoverOpen((prev) => !prev)}
                  className="inline-flex items-center gap-1.5 rounded-full border border-[#302344] bg-[#151323] px-3 py-1 text-xs font-medium text-[#C4A5FF] transition hover:border-[#B44CFF]"
                >
                  <span className="h-1.5 w-1.5 rounded-full bg-[#B44CFF] shadow-[0_0_8px_#B44CFF]" />
                  Mode {health.mode}: {health.mode === "A" ? "Public + Sim" : "Full Banking"}
                  <ChevronDown className="h-3.5 w-3.5 opacity-75" />
                </button>

                {adapterPopoverOpen && (
                  <div className="absolute left-0 mt-2 w-80 rounded-xl border border-[#302344] bg-[#151323] p-3 shadow-[0_12px_36px_rgba(8,8,16,0.9),0_0_24px_-6px_rgba(177,65,255,0.4)]">
                    <div className="flex items-center justify-between border-b border-[#302344] pb-2">
                      <span className="text-xs font-semibold text-[#F8F7FF]">Dual-Mode Adapter Bindings</span>
                      <span className="font-mono text-[10px] text-[#C4A5FF]">Env-Swappable</span>
                    </div>
                    <ul className="mt-2 space-y-2">
                      {health.adapters.map((a) => (
                        <li key={a.feed} className="rounded-lg border border-[#302344]/60 bg-[#10101D] p-2">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-[10px] font-semibold text-[#C4A5FF]">{a.feed}</span>
                            <span className={`text-[10px] font-medium ${a.ok ? "text-[#6EE7B7]" : "text-[#FDA4AF]"}`}>
                              {a.ok ? "CONNECTED" : "ERR"}
                            </span>
                          </div>
                          <p className="mt-0.5 truncate font-mono text-[10px] text-[#A9A3BD]">{a.detail}</p>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>

              <button
                type="button"
                onClick={() => void refreshHealth()}
                className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium transition hover:border-[#B44CFF] sm:inline-flex ${
                  apiSource === "live"
                    ? "border-[#10B981]/35 bg-[#10B981]/10 text-[#6EE7B7]"
                    : "border-[#9B30FF]/35 bg-[#151323] text-[#C4A5FF]"
                }`}
                title="Click to re-check FastAPI /api/v1/health connection"
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    apiSource === "live" ? "bg-[#10B981]" : "bg-[#D946EF]"
                  }`}
                />
                {apiSource === "live" ? "Live /api/v1" : isAuthenticated ? "API offline: no data is shown" : "Not signed in"}
              </button>
            </div>

            <div className="flex items-center gap-2.5">
              {/* Global Search */}
              <button
                type="button"
                onClick={() => setSearchModalOpen(true)}
                className="inline-flex items-center gap-2 rounded-xl border border-[#302344] bg-[#151323] px-3 py-1.5 text-xs text-[#A9A3BD] transition hover:border-[#B44CFF] hover:text-[#F8F7FF]"
              >
                <Search className="h-3.5 w-3.5 text-[#B44CFF]" />
                <span className="hidden sm:inline">Search surface...</span>
                <kbd className="hidden rounded border border-[#302344] bg-[#080810] px-1.5 py-0.5 font-mono text-[10px] text-[#C4A5FF] md:inline">
                  Ctrl K
                </kbd>
              </button>

              {/* Authenticated Role / Login */}
              <div className="flex items-center gap-2 rounded-xl border border-[#302344] bg-[#151323] px-3 py-1.5" data-testid="role-pill">
                {authLoading ? (
                  <span className="text-xs text-[#A9A3BD]">Checking session...</span>
                ) : isAuthenticated ? (
                  <>
                    <span className="h-2 w-2 rounded-full bg-emerald-400" />
                    <span className="max-w-[140px] truncate text-xs text-[#A9A3BD]">{userName}</span>
                    <span className="font-mono text-xs font-medium text-[#C4A5FF]">{role}</span>
                    <button type="button" onClick={() => void logout()} className="text-xs text-[#A9A3BD] transition hover:text-white">
                      Sign out
                    </button>
                  </>
                ) : (
                  <>
                    <select
                      aria-label="Role to sign in as"
                      value={role}
                      onChange={(e) => setRole(e.target.value as RbacRole)}
                      className="rounded-md border border-[#302344] bg-[#080810] px-1.5 py-0.5 text-xs text-[#C4A5FF]"
                    >
                      <option value="admin">admin</option>
                      <option value="analyst">analyst</option>
                      <option value="auditor">auditor</option>
                    </select>
                    <button type="button" onClick={() => void login(role)} className="text-xs font-semibold text-[#C4A5FF] transition hover:text-white">
                      Sign in
                    </button>
                  </>
                )}
              </div>

              {/* Trigger Scan CTA */}
              <button
                type="button"
                onClick={() => setScanModalOpen(true)}
                className="btn-cyber-primary inline-flex items-center gap-1.5 rounded-xl px-3.5 py-1.5 text-xs font-semibold"
              >
                <Play className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">Run Scan</span>
              </button>
            </div>
          </header>

          {/* Main Workspace Content */}
          <main className="animate-fade-up flex-1 p-4 sm:p-6 lg:p-7">{children}</main>
        </div>
      </div>

      <EvidenceDrawer />
      <ScanTriggerModal />
      <GlobalSearchModal />
    </div>
  );
}
