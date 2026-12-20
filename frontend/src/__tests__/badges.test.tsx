import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import {
  AiDiscountChip,
  AiDraftBadge,
  BackportBadge,
  FlagChips,
  KevBadge,
  LeadBadge,
  LicenseBadge,
  MaliciousBadge,
  RiskBadge,
  SsvcBadge,
} from "@/components/Badges";
import { ConfidenceMeter } from "@/components/ConfidenceMeter";
import { TierBars } from "@/components/Charts";

describe("SSVC tier badge", () => {
  it.each([
    ["Act", "▲", "var(--sev-critical)"],
    ["Attend", "◆", "var(--sev-high)"],
    ["Track*", "◇", "var(--sev-medium)"],
    ["Track", "○", "var(--sev-low)"],
  ] as const)("pairs %s with an icon, a text label and its severity colour", (tier, icon, color) => {
    render(<SsvcBadge tier={tier} status="Open" />);
    const badge = screen.getByTestId("ssvc-badge");
    expect(badge).toHaveTextContent(tier);
    expect(badge).toHaveTextContent(icon);
    expect(badge.style.color).toBe(color);
  });

  it("shows Suppressed and Resolved in the safe colour, not a severity", () => {
    render(<SsvcBadge tier={null} status="Suppressed" />);
    expect(screen.getByTestId("ssvc-badge")).toHaveTextContent("Suppressed");
    expect(screen.getByTestId("ssvc-badge").style.color).toBe("var(--status-safe)");
  });

  it("labels an unscored finding explicitly", () => {
    render(<SsvcBadge tier={null} status="Open" />);
    expect(screen.getByTestId("ssvc-badge")).toHaveTextContent("Unscored");
  });
});

describe("risk and AI badges", () => {
  it("shows integer and raw value", () => {
    render(<RiskBadge shown={25} raw="25.000000" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("25");
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("raw 25.000000");
  });

  it("gives a zero its reason", () => {
    render(<RiskBadge shown={0} raw="0.000000" zeroReason="no Prod reach" />);
    expect(screen.getByTestId("risk-badge")).toHaveTextContent("(no Prod reach)");
  });

  it("flags an AI-discounted score and exposes the undiscounted value", () => {
    render(<AiDiscountChip withoutAi="25.000000" />);
    const chip = screen.getByTestId("ai-chip");
    expect(chip).toHaveTextContent("AI discounted");
    expect(chip).toHaveAttribute("title", expect.stringContaining("25.000000"));
  });

  it("marks AI-written guidance as a draft", () => {
    render(<AiDraftBadge />);
    expect(screen.getByTestId("ai-draft")).toHaveTextContent("AI draft");
  });
});

describe("component and lead badges", () => {
  it("badges an OSSF malicious package with its MAL id and a heuristic as a heuristic", () => {
    const { rerender } = render(<MaliciousBadge label="Malicious" source="OSSF" id="MAL-2026-0001" />);
    expect(screen.getByTestId("malicious-badge")).toHaveTextContent("Malicious · OSSF MAL-2026-0001");
    rerender(<MaliciousBadge label="Heuristic" source="GuardDog" id="rule" />);
    expect(screen.getByTestId("malicious-badge")).toHaveTextContent("Heuristic · GuardDog");
  });

  it("shows the SPDX id with the policy result", () => {
    render(<LicenseBadge spdx="AGPL-3.0-only" policy="Denied" />);
    expect(screen.getByTestId("license-badge")).toHaveTextContent("AGPL-3.0-only · Denied");
  });

  it("badges KEV and a suspected backport", () => {
    render(
      <>
        <KevBadge />
        <BackportBadge />
      </>,
    );
    expect(screen.getByTestId("kev-badge")).toHaveTextContent("KEV");
    expect(screen.getByTestId("backport-badge")).toHaveTextContent("Backport?");
  });

  it("never lets an uncorroborated lead look like a severity", () => {
    render(<LeadBadge status="LEAD_UNCORROBORATED" />);
    const badge = screen.getByTestId("lead-badge");
    expect(badge).toHaveTextContent("Uncorroborated lead");
    expect(badge.style.color).toBe("var(--status-lead)");
    expect(badge.style.border).toContain("dashed");
  });

  it("reflects an analyst decision", () => {
    const { rerender } = render(<LeadBadge status="CORROBORATED" />);
    expect(screen.getByTestId("lead-badge")).toHaveTextContent("Corroborated");
    rerender(<LeadBadge status="DISMISSED" />);
    expect(screen.getByTestId("lead-badge")).toHaveTextContent("Dismissed");
  });

  it("lists flags in words and hides the AI flag already shown as a chip", () => {
    render(<FlagChips flags={["no_prod_reach", "ai_discounted"]} />);
    expect(screen.getByText("No Prod reach")).toBeInTheDocument();
    expect(screen.queryByText(/AI discounted/)).not.toBeInTheDocument();
  });
});

describe("confidence meter and tier bars", () => {
  it("prints the confidence with two decimals", () => {
    render(<ConfidenceMeter value="0.8" />);
    expect(screen.getByTestId("confidence-meter")).toHaveTextContent("0.80");
  });

  it("labels every tier bar with its count", () => {
    render(<TierBars counts={{ Act: 3, Attend: 1, "Track*": 0, Track: 7, Suppressed: 2, Resolved: 0 }} />);
    const bars = screen.getByTestId("tier-bars");
    expect(bars).toHaveTextContent("Act");
    expect(bars).toHaveTextContent("3");
    expect(bars).toHaveTextContent("Suppressed");
    expect(bars).toHaveTextContent("7");
  });
});
