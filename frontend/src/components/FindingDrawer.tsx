"use client";

import { useState } from "react";
import { Drawer, Section } from "@/components/Drawer";
import {
  AiDiscountChip,
  AiDraftBadge,
  BackportBadge,
  FlagChips,
  KevBadge,
  LicenseBadge,
  MaliciousBadge,
  RiskBadge,
  SsvcBadge,
} from "@/components/Badges";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import { factorText, formatTime } from "@/lib/format";
import type { EvidenceItem, FindingDetail } from "@/lib/types";
import { post, useApi } from "@/lib/useApi";
import { canWrite, useWhoami } from "@/lib/useWhoami";

function sourceLayer(source: string): { label: string; color: string } {
  if (source.startsWith("guarddog") || source.includes("llm") || source.includes("ai"))
    return { label: "AI Inference", color: "var(--accent-ai)" };
  if (source.includes("sbom") || source === "trivy" || source === "dependency-track")
    return { label: "Syft SBOM", color: "var(--accent-primary)" };
  if (source.includes("runtime") || source.includes("ebpf"))
    return { label: "eBPF", color: "var(--accent-telemetry)" };
  return { label: "BBOT Passive", color: "var(--accent-telemetry)" };
}

export function EvidenceBlock({ item }: { item: EvidenceItem }) {
  return (
    <div className="mb-2 rounded border border-line bg-canvas p-2">
      <div className="mb-1 flex items-center justify-between text-xs text-ink-2">
        <span>{item.source}</span>
        <span>{item.kind}</span>
      </div>
      <pre className="mono whitespace-pre-wrap break-words text-xs">{item.value}</pre>
      {item.reference && <div className="mono mt-1 break-all text-xs text-ink-3">{item.reference}</div>}
    </div>
  );
}

function Factor({ name, value, note }: { name: string; value: string; note?: string }) {
  return (
    <tr className="border-b border-line last:border-0">
      <td className="py-1 pr-3 text-ink-2">{name}</td>
      <td className="num mono py-1 text-right text-xs">{value}</td>
      <td className="py-1 pl-3 text-xs text-ink-3">{note}</td>
    </tr>
  );
}

export function FindingDrawer({ findingRef, onClose }: { findingRef: string | null; onClose: () => void }) {
  const state = useApi<FindingDetail>(findingRef ? `findings/${encodeURIComponent(findingRef)}` : null);
  const me = useWhoami();
  const writable = canWrite(me);
  const [vexState, setVexState] = useState("not_affected");
  const [justification, setJustification] = useState("");
  const [status, setStatus] = useState("IN_PROGRESS");
  const [note, setNote] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const act = async (path: string, body: unknown) => {
    if (!findingRef) return;
    setBusy(true);
    setMessage(null);
    try {
      const result = await post<{ detail: string }>(`findings/${encodeURIComponent(findingRef)}/${path}`, body);
      setMessage(result.detail);
      state.reload();
    } catch (err) {
      setMessage(err instanceof Error ? err.message : "The action failed");
    } finally {
      setBusy(false);
    }
  };

  const f = state.data;
  const score = f?.score ?? null;
  return (
    <Drawer open={findingRef !== null} title={findingRef ?? ""} onClose={onClose}>
      {state.loading && <p className="text-ink-2">Loading evidence…</p>}
      {state.error && <p className="text-critical">{state.error}</p>}
      {f && (
        <>
          <div className="mb-3 flex flex-wrap items-center gap-2">
            {score && <SsvcBadge tier={score.tier} status={score.status} />}
            {score && <RiskBadge shown={score.shown_risk} raw={score.raw_risk} zeroReason={score.zero_reason} />}
            {score?.ai_discounted && <AiDiscountChip withoutAi={score.risk_without_ai} />}
            {f.in_kev && <KevBadge />}
            {f.badges.malicious && <MaliciousBadge {...f.badges.malicious} />}
            {f.badges.license && <LicenseBadge {...f.badges.license} />}
            {f.badges.backport_suspected && <BackportBadge />}
          </div>

          <Section title="Confidence and source">
            <div className="flex items-center justify-between">
              <ConfidenceMeter value={f.confidence} />
              <span
                className="rounded px-1.5 py-0.5 text-xs"
                style={{ color: sourceLayer(f.primary_source).color, border: "1px solid currentColor" }}
              >
                {sourceLayer(f.primary_source).label} · {f.primary_source}
              </span>
            </div>
            <p className="mt-1 text-xs text-ink-2">
              {f.asset} · {f.component ?? "no component"} · {f.duplicate_count} duplicate
              {f.duplicate_count === 1 ? "" : "s"} merged from {f.sources.join(", ")}
            </p>
          </Section>

          {score && (
            <>
              <Section title="SSVC decision points">
                <table className="w-full text-[13px]">
                  <tbody>
                    <Factor name="Exploitation" value={score.decision.exploitation ?? "—"} note={score.decision.sources.exploitation} />
                    <Factor name="Automatable" value={score.decision.automatable ?? "—"} note={score.decision.sources.automatable} />
                    <Factor name="Technical Impact" value={score.decision.technical_impact ?? "—"} note={score.decision.sources.technical_impact} />
                    <Factor name="Mission & Well-Being" value={score.decision.mission_well_being ?? "—"} note={`BIA ${score.bia_version}`} />
                  </tbody>
                </table>
              </Section>
              <Section title="Expected Risk factors">
                <table className="w-full text-[13px]">
                  <tbody>
                    <Factor name="P_threat" value={factorText(score.factors.p_threat)} note="KEV or EPSS" />
                    <Factor name="P_reach" value={factorText(score.factors.p_reach)} note={`E ${score.factors.exposure} × A ${score.factors.ai_applicability}`} />
                    <Factor name="CVSS-BE" value={factorText(score.factors.cvss_be)} note="Base + Environmental" />
                    <Factor name="B_blast" value={factorText(score.factors.b_blast)} note="share of Prod reached" />
                    <Factor name="Expected Risk" value={`${score.shown_risk} · raw ${score.raw_risk}`} note={score.ai_discounted ? `without AI ${score.risk_without_ai}` : undefined} />
                  </tbody>
                </table>
                <div className="mt-2">
                  <FlagChips flags={score.flags} />
                </div>
                <p className="mono mt-2 break-all text-xs text-ink-3">
                  rules {score.rules_version} · {score.rules_sha256.slice(0, 12)} · scored {formatTime(score.scored_at)}
                </p>
              </Section>
              {score.attack_path.length > 0 && (
                <Section title="Attack path (names and evidence)">
                  <ol className="list-decimal pl-5 text-[13px]">
                    {score.attack_path.map((s) => (
                      <li key={`${s.src}-${s.dst}`} className="mb-1">
                        <span className="mono text-xs">{s.src}</span> → <span className="mono text-xs">{s.dst}</span>
                        <div className="text-xs text-ink-2">
                          {s.kind} · confidence {Number(s.confidence).toFixed(2)} — {s.evidence}
                        </div>
                      </li>
                    ))}
                  </ol>
                </Section>
              )}
            </>
          )}

          <Section title="Raw evidence">
            {f.primary_evidence.map((e, i) => (
              <EvidenceBlock key={`p${i}`} item={e} />
            ))}
            {f.duplicate_evidence.length > 0 && (
              <details>
                <summary className="cursor-pointer text-xs text-ink-2">
                  {f.duplicate_evidence.length} duplicate evidence item(s)
                </summary>
                {f.duplicate_evidence.map((e, i) => (
                  <EvidenceBlock key={`d${i}`} item={e} />
                ))}
              </details>
            )}
          </Section>

          {f.ai_justification && (
            <Section title="AI justification">
              <div className="rounded border border-ai/50 bg-canvas p-2 text-[13px]">
                <span className="mb-1 inline-block text-xs text-ai">✦ AI inference · applicability {f.ai_applicability}</span>
                <p>{f.ai_justification}</p>
              </div>
            </Section>
          )}

          {f.remediation && (
            <Section title="Remediation">
              <p className="text-[13px]">
                Recommended version: <span className="mono">{f.remediation.recommended_version ?? "none known"}</span>
              </p>
              <div className="mt-1 flex items-center gap-2">
                <span className="text-xs text-ink-2">Compensating controls</span>
                {f.remediation.generated_by === "llm" && <AiDraftBadge />}
              </div>
              <ul className="mt-1 list-disc pl-5 text-[13px]">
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
                  <p key={`${h.kind}${h.at}`} className="text-xs text-ink-2">
                    {formatTime(h.at)} · {h.kind} {h.state} by {h.actor}
                    {h.note ? ` — ${h.note}` : ""}
                  </p>
                ))}
            </Section>
          )}

          {writable ? (
            <Section title="Analyst actions">
              <div className="mb-3 rounded border border-line p-2">
                <label className="mb-1 block text-xs text-ink-2" htmlFor="vex-state">
                  Accept a VEX statement (only a human suppresses a finding)
                </label>
                <select id="vex-state" value={vexState} onChange={(e) => setVexState(e.target.value)}
                  className="mb-1 w-full rounded border border-line bg-surface p-1">
                  <option value="not_affected">not_affected</option>
                  <option value="fixed">fixed</option>
                  <option value="affected">affected</option>
                  <option value="under_investigation">under_investigation</option>
                </select>
                <textarea
                  aria-label="VEX justification"
                  value={justification}
                  onChange={(e) => setJustification(e.target.value)}
                  placeholder="Justification (at least 5 characters)"
                  className="mb-1 w-full rounded border border-line bg-surface p-1"
                />
                <button
                  type="button"
                  disabled={busy || justification.trim().length < 5}
                  onClick={() => act("vex", { state: vexState, justification: justification.trim() })}
                  className="rounded bg-primary px-3 py-1 text-canvas disabled:opacity-40"
                >
                  Accept VEX
                </button>
              </div>
              <div className="rounded border border-line p-2">
                <label className="mb-1 block text-xs text-ink-2" htmlFor="rem-status">
                  Remediation status
                </label>
                <select id="rem-status" value={status} onChange={(e) => setStatus(e.target.value)}
                  className="mb-1 w-full rounded border border-line bg-surface p-1">
                  {["OPEN", "IN_PROGRESS", "MITIGATED", "RISK_ACCEPTED", "CLOSED"].map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
                <input
                  aria-label="Status note"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                  placeholder="Note (optional)"
                  className="mb-1 w-full rounded border border-line bg-surface p-1"
                />
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => act("status", { status, note: note.trim() || null })}
                  className="rounded border border-line px-3 py-1 hover:bg-surface disabled:opacity-40"
                >
                  Set status
                </button>
              </div>
              {message && (
                <p role="status" className="mt-2 text-xs text-ink-2">
                  {message}
                </p>
              )}
            </Section>
          ) : (
            me && <p className="text-xs text-ink-3">Your role is read-only; analyst actions are hidden.</p>
          )}
        </>
      )}
    </Drawer>
  );
}
