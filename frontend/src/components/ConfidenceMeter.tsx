import { confidenceText } from "@/lib/format";

/** A 0.00-1.00 confidence value with a bar and the number (never colour alone). */
export function ConfidenceMeter({ value }: { value: string | number | null | undefined }) {
  const text = confidenceText(value);
  const width = text === "—" ? 0 : Number(text) * 100;
  return (
    <span className="inline-flex items-center gap-2" data-testid="confidence-meter">
      <span className="h-1.5 w-16 overflow-hidden rounded bg-elevated" aria-hidden="true">
        <span className="block h-full bg-primary" style={{ width: `${width}%` }} />
      </span>
      <span className="num mono text-xs">{text}</span>
    </span>
  );
}
