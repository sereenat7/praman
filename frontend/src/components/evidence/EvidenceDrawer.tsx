"use client";

import React, { useState } from "react";
import { Check, FileCode2, Layers, Sparkles, X } from "lucide-react";
import { usePraman } from "@/components/providers/PramanProvider";
import { ConfidenceMeter } from "@/components/ui/Badges";
import { submitEnvironmentFeedback } from "@/lib/api";
import type { EnvironmentClass } from "@/lib/types";

const ENV_OPTIONS: EnvironmentClass[] = [
  "Prod",
  "UAT",
  "QA",
  "Dev",
  "Test",
  "Sandbox",
  "Unclassified (Low Confidence)",
];

export function EvidenceDrawer() {
  const { selectedEvidence, closeEvidence, role } = usePraman();
  const [feedbackEnv, setFeedbackEnv] = useState<EnvironmentClass>("Prod");
  const [feedbackStatus, setFeedbackStatus] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (!selectedEvidence) return null;

  const { title, subtitle, categoryLabel, evidence, fqdnForEnvFeedback, currentEnv } = selectedEvidence;

  const handleFeedback = async () => {
    if (!fqdnForEnvFeedback) return;
    setSubmitting(true);
    setFeedbackStatus(null);
    const res = await submitEnvironmentFeedback(fqdnForEnvFeedback, feedbackEnv, role);
    setFeedbackStatus(res.message);
    setSubmitting(false);
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-xs">
      <div className="flex h-full w-full max-w-[460px] flex-col border-l border-[#302344] bg-[#10101D] shadow-[-12px_0_40px_rgba(177,65,255,0.22)]">
        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#302344] bg-[#151323]/90 px-5 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="rounded-md border border-[#9B30FF]/45 bg-[#9B30FF]/15 px-2 py-0.5 text-[11px] font-medium uppercase tracking-wider text-[#C4A5FF]">
                {categoryLabel ?? "Evidence & Confidence"}
              </span>
            </div>
            <h2 className="mt-2 truncate font-mono text-base font-semibold text-[#F8F7FF]">{title}</h2>
            <p className="mt-0.5 truncate text-xs text-[#A9A3BD]">{subtitle}</p>
          </div>
          <button
            type="button"
            onClick={closeEvidence}
            aria-label="Close evidence drawer"
            className="rounded-lg border border-[#302344] bg-[#1C1830] p-1.5 text-[#A9A3BD] transition hover:border-[#B44CFF] hover:text-[#F8F7FF]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="flex-1 space-y-5 overflow-y-auto p-5">
          {/* Confidence & Source Layer */}
          <div className="grid grid-cols-2 gap-3">
            <div className="rounded-xl border border-[#302344] bg-[#151323] p-3.5">
              <span className="text-[11px] font-medium uppercase tracking-wider text-[#A9A3BD]">
                Confidence Score
              </span>
              <div className="mt-2">
                <ConfidenceMeter value={evidence.confidence} />
              </div>
            </div>
            <div className="rounded-xl border border-[#302344] bg-[#151323] p-3.5">
              <span className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#A9A3BD]">
                <Layers className="h-3.5 w-3.5 text-[#B44CFF]" />
                Source Layer
              </span>
              <p className="mt-1.5 text-xs font-medium text-[#F8F7FF]">{evidence.sourceLayer}</p>
              <p className="mt-0.5 text-[11px] text-[#C4A5FF]">{evidence.artifactType}</p>
            </div>
          </div>

          {/* Summary */}
          <div className="rounded-xl border border-[#302344] bg-[#151323] p-4">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#C4A5FF]">Finding Summary</h3>
            <p className="mt-2 text-sm leading-relaxed text-[#F8F7FF]">{evidence.summary}</p>
          </div>

          {/* AI Justification */}
          {evidence.aiJustification && (
            <div className="rounded-xl border border-[#9B30FF]/40 bg-gradient-to-br from-[#1C1830] to-[#151323] p-4 shadow-[0_0_24px_-10px_rgba(177,65,255,0.45)]">
              <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#D946EF]">
                <Sparkles className="h-3.5 w-3.5" />
                Private-VPC AI Justification
              </div>
              <p className="mt-2 text-sm leading-relaxed text-[#F8F7FF]/90">{evidence.aiJustification}</p>
            </div>
          )}

          {/* Raw Artifact Evidence */}
          <div className="rounded-xl border border-[#302344] bg-[#080810] p-4">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-[#A9A3BD]">
                <FileCode2 className="h-3.5 w-3.5 text-[#B44CFF]" />
                Raw Artifact Evidence
              </span>
              <span className="font-mono text-[10px] text-[#7B7494]">Immutable Snapshot</span>
            </div>
            <pre className="mt-3 overflow-x-auto rounded-lg border border-[#302344]/80 bg-[#10101D] p-3 font-mono text-xs leading-relaxed text-[#C4A5FF]">
              {JSON.stringify(evidence.rawArtifact, null, 2)}
            </pre>
          </div>

          {/* Environment Human Feedback Override (T2.1 SetFit retraining) */}
          {fqdnForEnvFeedback && (
            <div className="rounded-xl border border-[#302344] bg-[#151323] p-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-[#C4A5FF]">
                  Classifier Label Feedback (SetFit)
                </span>
                {currentEnv && <span className="text-[11px] text-[#A9A3BD]">Current: {currentEnv}</span>}
              </div>
              <p className="mt-1 text-xs text-[#A9A3BD]">
                Verify or override the environment label to feed SetFit retraining (`POST /api/v1/classifiers/env/feedback`).
              </p>
              <div className="mt-3 flex items-center gap-2">
                <select
                  value={feedbackEnv}
                  onChange={(e) => setFeedbackEnv(e.target.value as EnvironmentClass)}
                  disabled={role === "auditor"}
                  className="flex-1 rounded-lg border border-[#302344] bg-[#080810] px-3 py-2 text-xs text-[#F8F7FF] focus:border-[#B44CFF] focus:outline-none disabled:opacity-50"
                >
                  {ENV_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>
                      {opt}
                    </option>
                  ))}
                </select>
                <button
                  type="button"
                  onClick={handleFeedback}
                  disabled={submitting || role === "auditor"}
                  className="btn-cyber-primary inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-xs font-medium"
                >
                  <Check className="h-3.5 w-3.5" />
                  {submitting ? "Saving..." : "Verify Label"}
                </button>
              </div>
              {role === "auditor" && (
                <p className="mt-2 text-[11px] text-[#FDE047]">Read-only Auditor role cannot modify labels.</p>
              )}
              {feedbackStatus && <p className="mt-2 text-xs text-[#6EE7B7]">{feedbackStatus}</p>}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
