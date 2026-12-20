"use client";

import React, { useState } from "react";
import { Check, FileCode2, Layers, Sparkles, X } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import {
  AiDiscountChip,
  AiDraftBadge,
  BackportBadge,
  ConfidenceMeter,
  FlagChips,
  KevBadge,
  LicenseBadge,
  MaliciousBadge,
  RiskBadge,
  SsvcBadge,
} from "@/components/ui/Badges";
import { post, ApiError } from "@/lib/api";
import { submitEnvironmentFeedback } from "@/lib/api";
import { factorText, formatTime } from "@/lib/format";
import type { EnvironmentClass, EvidenceItem, FindingDetail } from "@/lib/types";
import { useApi } from "@/lib/useApi";

const ENV_OPTIONS: EnvironmentClass[] = ["Prod", "UAT", "QA", "Dev", "Test", "Sandbox"];

function Section({ title, icon, children }: { title: string; icon?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section>
      <h3 className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#C4A5FF]">
        {icon}
        {title}
      </h3>
      <div className="mt-2">{children}</div>
    </section>
  );
}

function Evidence({ items }: { items: EvidenceItem[] }) {
  if (items.length === 0) return <p className="text-xs text-[#A9A3BD]">No raw artifact was stored for this row.</p>;
  return (
    <div className="space-y-2">
      {items.map((e, i) => (
        <div key={i} className="rounded-xl border border-[#302344] bg-[#080810] p-3">
          <div className="flex items-center justify-between text-[11px] text-[#A9A3BD]">
            <span className="font-mono">{e.source}</span>
            <span>{e.kind}</span>
          </div>
          <pre className="mt-1 whitespace-pre-wrap break-words font-mono text-[11px] text-[#F8F7FF]">{e.value}</pre>
          {e.reference && <p className="mt-1 break-all font-mono text-[10px] text-[#7B7494]">{e.reference}</p>}
        </div>
      ))}
    </div>
  );
}

function Row({ k, v, note }: { k: string; v: string; note?: string }) {
  return (
    <tr className="border-b border-[#302344]/60 last:border-0">
      <td className="py-1.5 pr-3 text-[#A9A3BD]">{k}</td>
      <td className="py-1.5 text-right font-mono text-xs text-[#F8F7FF] tabular-nums">{v}</td>
      <td className="py-1.5 pl-3 text-[11px] text-[#7B7494]">{note}</td>
    </tr>
  );
}

function FindingSections({ findingRef }: { findingRef: string }) {
  const { role } = usePraman();
  const state = useApi<FindingDetail>(`/findings/${encodeURIComponent(findingRef)}`);
  const [vexState, setVexState] = useState("not_affected");
  const [justification, setJustification] = useState("");
  const [status, setStatus] = useState("IN_PROGRESS");
  const [note, setNote] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const writable = role !== "auditor";

  const act = async (action: "vex" | "status", body: unknown) => {
    setBusy(true);
    setMessage(null);
    try {
      const result = await post<{ detail: string }>(`/findings/${encodeURIComponent(findingRef)}/${action}`, body);
      setMessage(result.detail);
      state.reload();
    } catch (error) {
      setMessage(error instanceof ApiError ? error.message : "The action failed");
    } finally {
      setBusy(false);
    }
  };

  if (state.loading && !state.data) return <p className="text-xs text-[#A9A3BD]">Loading scoring detail…</p>;
  if (state.error && !state.data) return <p className="text-xs text-[#FDA4AF]">{state.error}</p>;
  const f = state.data;
  if (!f) return null;
  const s = f.score;
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        {s && <SsvcBadge tier={s.tier} status={s.status} />}
        {s && <RiskBadge shown={s.shown_risk} raw={s.raw_risk} zeroReason={s.zero_reason} />}
        {s?.ai_discounted && <AiDiscountChip withoutAi={s.risk_without_ai} />}
        {f.in_kev && <KevBadge />}
        {f.badges.malicious && <MaliciousBadge {...f.badges.malicious} />}
        {f.badges.license && <LicenseBadge {...f.badges.license} />}
        {f.badges.backport_suspected && <BackportBadge />}
      </div>
      <p className="text-xs text-[#A9A3BD]">
        {f.asset} · {f.component ?? "no component"} · {f.duplicate_count} duplicate{f.duplicate_count === 1 ? "" : "s"} merged from{" "}
        {f.sources.join(", ")}
      </p>

      {s && (
        <>
          <Section title="SSVC decision points">
            <table className="w-full text-[13px]">
              <tbody>
                <Row k="Exploitation" v={s.decision.exploitation ?? "—"} note={s.decision.sources.exploitation} />
                <Row k="Automatable" v={s.decision.automatable ?? "—"} note={s.decision.sources.automatable} />
                <Row k="Technical Impact" v={s.decision.technical_impact ?? "—"} note={s.decision.sources.technical_impact} />
                <Row k="Mission & Well-Being" v={s.decision.mission_well_being ?? "—"} note={`BIA ${s.bia_version}`} />
              </tbody>
            </table>
          </Section>
          <Section title="Expected Risk factors">
            <table className="w-full text-[13px]">
              <tbody>
                <Row k="P_threat" v={factorText(s.factors.p_threat)} note="KEV or EPSS" />
                <Row k="P_reach" v={factorText(s.factors.p_reach)} note={`E ${factorText(s.factors.exposure)} × A ${factorText(s.factors.ai_applicability)}`} />
                <Row k="CVSS-BE" v={factorText(s.factors.cvss_be)} note="Base + Environmental" />
                <Row k="B_blast" v={factorText(s.factors.b_blast)} note="share of Prod reached" />
                <Row k="Expected Risk" v={`${s.shown_risk} · raw ${s.raw_risk}`} note={s.ai_discounted ? `without AI ${s.risk_without_ai}` : undefined} />
              </tbody>
            </table>
            <div className="mt-2">
              <FlagChips flags={s.flags} />
            </div>
            <p className="mt-2 break-all font-mono text-[10px] text-[#7B7494]">
              rules {s.rules_version} · {s.rules_sha256.slice(0, 12)} · scored {formatTime(s.scored_at)}
            </p>
          </Section>
          {s.attack_path.length > 0 && (
            <Section title="Attack path (names and evidence)">
              <ol className="list-decimal space-y-1.5 pl-5 text-[13px]">
                {s.attack_path.map((p) => (
                  <li key={`${p.src}-${p.dst}`}>
                    <span className="font-mono text-xs">{p.src}</span> → <span className="font-mono text-xs">{p.dst}</span>
                    <div className="text-[11px] text-[#A9A3BD]">
                      {p.kind} · confidence {Number(p.confidence).toFixed(2)}: {p.evidence}
                    </div>
                  </li>
                ))}
              </ol>
            </Section>
          )}
        </>
      )}

      <Section title="Raw artifact evidence" icon={<FileCode2 className="h-3.5 w-3.5" />}>
        <Evidence items={f.primary_evidence} />
        {f.duplicate_evidence.length > 0 && (
          <details className="mt-2">
            <summary className="cursor-pointer text-xs text-[#A9A3BD]">{f.duplicate_evidence.length} duplicate evidence item(s)</summary>
            <div className="mt-2">
              <Evidence items={f.duplicate_evidence} />
            </div>
          </details>
        )}
      </Section>

      {f.ai_justification && (
        <Section title="AI justification" icon={<Sparkles className="h-3.5 w-3.5 text-[#B44CFF]" />}>
          <div className="rounded-xl border border-[#B44CFF]/40 bg-[#9B30FF]/10 p-3 text-[13px] text-[#F8F7FF]">
            <p className="mb-1 text-[11px] text-[#C4A5FF]">AI inference · applicability {f.ai_applicability}</p>
            {f.ai_justification}
          </div>
        </Section>
      )}

      {f.remediation && (
        <Section title="Remediation">
          <p className="text-[13px]">
            Recommended version: <span className="font-mono">{f.remediation.recommended_version ?? "none known"}</span>
          </p>
          <div className="mt-1.5 flex items-center gap-2 text-xs text-[#A9A3BD]">
            Compensating controls {f.remediation.generated_by === "llm" && <AiDraftBadge />}
          </div>
          <ul className="mt-1.5 list-disc space-y-1 pl-5 text-[13px]">
            {f.remediation.controls.map((c) => (
              <li key={c}>{c}</li>
            ))}
          </ul>
        </Section>
      )}

      {(f.vex_history.length > 0 || f.status_history.length > 0) && (
        <Section title="History">
          {[...f.vex_history.map((h) => ({ ...h, kind: "VEX" })), ...f.status_history.map((h) => ({ ...h, kind: "Status" }))]
            .sort((a, b) => b.at.localeCompare(a.at))
            .map((h) => (
              <p key={`${h.kind}${h.at}`} className="text-xs text-[#A9A3BD]">
                {formatTime(h.at)} · {h.kind} {h.state} by {h.actor}
                {h.note ? `: ${h.note}` : ""}
              </p>
            ))}
        </Section>
      )}

      {writable ? (
        <Section title="Analyst actions">
          <div className="space-y-3">
            <div className="rounded-xl border border-[#302344] p-3">
              <label htmlFor="vex-state" className="block text-[11px] text-[#A9A3BD]">
                Accept a VEX statement (only a human suppresses a finding)
              </label>
              <select id="vex-state" value={vexState} onChange={(e) => setVexState(e.target.value)} className="mt-1 w-full rounded-lg border border-[#302344] bg-[#080810] p-1.5 text-xs">
                {["not_affected", "fixed", "affected", "under_investigation"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
              <textarea
                aria-label="VEX justification"
                value={justification}
                onChange={(e) => setJustification(e.target.value)}
                placeholder="Justification (at least 5 characters)"
                className="mt-1.5 w-full rounded-lg border border-[#302344] bg-[#080810] p-1.5 text-xs placeholder-[#7B7494]"
              />
              <button
                type="button"
                disabled={busy || justification.trim().length < 5}
                onClick={() => void act("vex", { state: vexState, justification: justification.trim() })}
                className="btn-cyber-primary mt-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-40"
              >
                Accept VEX
              </button>
            </div>
            <div className="rounded-xl border border-[#302344] p-3">
              <label htmlFor="rem-status" className="block text-[11px] text-[#A9A3BD]">
                Remediation status
              </label>
              <select id="rem-status" value={status} onChange={(e) => setStatus(e.target.value)} className="mt-1 w-full rounded-lg border border-[#302344] bg-[#080810] p-1.5 text-xs">
                {["OPEN", "IN_PROGRESS", "MITIGATED", "RISK_ACCEPTED", "CLOSED"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </select>
              <input aria-label="Status note" value={note} onChange={(e) => setNote(e.target.value)} placeholder="Note (optional)" className="mt-1.5 w-full rounded-lg border border-[#302344] bg-[#080810] p-1.5 text-xs placeholder-[#7B7494]" />
              <button type="button" disabled={busy} onClick={() => void act("status", { status, note: note.trim() || null })} className="btn-cyber-secondary mt-1.5 rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-40">
                Set status
              </button>
            </div>
            {message && (
              <p role="status" className="text-xs text-[#C4A5FF]">
                {message}
              </p>
            )}
          </div>
        </Section>
      ) : (
        <p className="text-xs text-[#7B7494]">Your role is read-only; analyst actions are hidden.</p>
      )}
    </>
  );
}

export function EvidenceDrawer() {
  const { selectedEvidence, closeEvidence, role } = usePraman();
  const [feedbackEnv, setFeedbackEnv] = useState<EnvironmentClass>("Prod");
  const [feedbackStatus, setFeedbackStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!selectedEvidence) return null;
  const { title, subtitle, categoryLabel, confidence, evidence, facts, findingRef, fqdnForEnvFeedback, currentEnv } = selectedEvidence;

  const handleFeedback = async () => {
    if (!fqdnForEnvFeedback) return;
    setSubmitting(true);
    setFeedbackStatus(null);
    const res = await submitEnvironmentFeedback(fqdnForEnvFeedback, feedbackEnv, role);
    setFeedbackStatus({ ok: res.ok, text: res.message });
    setSubmitting(false);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs" data-testid="drawer">
      <div className="flex h-full w-full max-w-[480px] flex-col border-l border-[#302344] bg-[#10101D] shadow-[-12px_0_40px_rgba(177,65,255,0.22)]">
        <div className="flex items-start justify-between gap-4 border-b border-[#302344] bg-[#151323]/90 px-5 py-4">
          <div className="min-w-0">
            <span className="rounded-md border border-[#9B30FF]/45 bg-[#9B30FF]/15 px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider text-[#C4A5FF]">
              {categoryLabel ?? "Evidence & Confidence"}
            </span>
            <h2 className="mt-2 break-all font-mono text-sm font-semibold text-[#F8F7FF]">{title}</h2>
            <p className="mt-0.5 truncate text-xs text-[#A9A3BD]">{subtitle}</p>
          </div>
          <button type="button" onClick={closeEvidence} aria-label="Close evidence drawer" className="rounded-lg border border-[#302344] bg-[#1C1830] p-1.5 text-[#A9A3BD] transition hover:border-[#B44CFF] hover:text-[#F8F7FF]">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 space-y-5 overflow-y-auto px-5 py-5">
          {findingRef ? (
            <FindingSections findingRef={findingRef} />
          ) : (
            <>
              <Section title="Confidence" icon={<Layers className="h-3.5 w-3.5" />}>
                <ConfidenceMeter value={confidence} />
              </Section>
              {facts && facts.length > 0 && (
                <Section title="Facts">
                  <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[13px]">
                    {facts.map(([k, v]) => (
                      <React.Fragment key={k}>
                        <dt className="text-[#A9A3BD]">{k}</dt>
                        <dd className="break-all font-mono text-xs">{v}</dd>
                      </React.Fragment>
                    ))}
                  </dl>
                </Section>
              )}
              <Section title="Raw artifact evidence" icon={<FileCode2 className="h-3.5 w-3.5" />}>
                <Evidence items={evidence ?? []} />
              </Section>
            </>
          )}

          {fqdnForEnvFeedback && role !== "auditor" && (
            <section className="rounded-xl border border-[#302344] bg-[#151323] p-4">
              <h3 className="text-xs font-semibold text-[#F8F7FF]">Verify environment label (feeds SetFit retraining)</h3>
              <p className="mt-0.5 text-[11px] text-[#A9A3BD]">Current: {currentEnv}</p>
              <div className="mt-3 flex items-center gap-2">
                <select value={feedbackEnv} onChange={(e) => setFeedbackEnv(e.target.value as EnvironmentClass)} className="flex-1 rounded-lg border border-[#302344] bg-[#080810] px-2.5 py-1.5 text-xs">
                  {ENV_OPTIONS.map((o) => (
                    <option key={o}>{o}</option>
                  ))}
                </select>
                <button type="button" onClick={() => void handleFeedback()} disabled={submitting} className="btn-cyber-primary inline-flex items-center gap-1 rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-50">
                  <Check className="h-3.5 w-3.5" />
                  {submitting ? "Saving…" : "Submit label"}
                </button>
              </div>
              {feedbackStatus && (
                <p role="status" className={`mt-2 text-xs ${feedbackStatus.ok ? "text-[#6EE7B7]" : "text-[#FDA4AF]"}`}>
                  {feedbackStatus.text}
                </p>
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
