"use client";

import { Drawer, Section } from "@/components/Drawer";
import { EvidenceBlock } from "@/components/FindingDrawer";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import type { EvidenceItem } from "@/lib/types";

/** Evidence and confidence for an inventory row that is not a scored finding. */
export function EvidenceDrawer({
  title,
  open,
  onClose,
  confidence,
  evidence,
  facts,
}: {
  title: string;
  open: boolean;
  onClose: () => void;
  confidence: string | null;
  evidence: EvidenceItem[];
  facts: [string, string][];
}) {
  return (
    <Drawer open={open} title={title} onClose={onClose}>
      <Section title="Confidence">
        <ConfidenceMeter value={confidence} />
      </Section>
      <Section title="Facts">
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[13px]">
          {facts.map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-ink-2">{k}</dt>
              <dd className="mono break-all text-xs">{v}</dd>
            </div>
          ))}
        </dl>
      </Section>
      <Section title="Raw evidence">
        {evidence.length === 0 ? (
          <p className="text-ink-2">No raw artifact was stored for this row.</p>
        ) : (
          evidence.map((e, i) => <EvidenceBlock key={i} item={e} />)
        )}
      </Section>
    </Drawer>
  );
}
