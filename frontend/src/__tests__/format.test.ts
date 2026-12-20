import { describe, expect, it } from "vitest";
import { confidenceText, factorText, flagLabel, formatTime, metricText, percent, riskDisplay, tierOrStatus } from "@/lib/format";

describe("Expected Risk display", () => {
  it("shows the rounded integer plus the raw value", () => {
    expect(riskDisplay(25, "25.000000")).toEqual({ primary: "25", raw: "25.000000", reason: null });
    expect(riskDisplay(1, "0.049000")).toEqual({ primary: "1", raw: "0.049000", reason: null });
  });

  it("always gives a zero its reason", () => {
    expect(riskDisplay(0, "0.000000", "Suppressed").reason).toBe("Suppressed");
    expect(riskDisplay(0, "0.000000", "no Prod reach").reason).toBe("no Prod reach");
    expect(riskDisplay(0, "0.000000").reason).toBe("no exposure");
  });

  it("marks unscored findings instead of showing zero", () => {
    expect(riskDisplay(null, null)).toEqual({ primary: "—", raw: null, reason: "not scored" });
    expect(riskDisplay(undefined, undefined).primary).toBe("—");
  });
});

describe("confidence and metrics", () => {
  it("always uses two decimals within 0.00-1.00", () => {
    expect(confidenceText("0.9")).toBe("0.90");
    expect(confidenceText(1)).toBe("1.00");
    expect(confidenceText(0.123456)).toBe("0.12");
    expect(confidenceText(7)).toBe("1.00");
    expect(confidenceText(-1)).toBe("0.00");
  });

  it("renders missing confidence as a dash, never as zero", () => {
    expect(confidenceText(null)).toBe("—");
    expect(confidenceText(undefined)).toBe("—");
    expect(confidenceText("")).toBe("—");
    expect(confidenceText("abc")).toBe("—");
  });

  it("keeps undefined benchmark metrics as n/a", () => {
    expect(metricText("n/a")).toBe("n/a");
    expect(metricText(null)).toBe("n/a");
    expect(metricText("0.45454")).toBe("0.4545");
    expect(percent("61.2903")).toBe("61.3%");
    expect(percent("n/a")).toBe("n/a");
  });
});

describe("labels", () => {
  it("shows a closed finding's status instead of a tier", () => {
    expect(tierOrStatus("Act", "Open")).toBe("Act");
    expect(tierOrStatus("Act", "Suppressed")).toBe("Suppressed");
    expect(tierOrStatus(null, "Resolved")).toBe("Resolved");
    expect(tierOrStatus(null, "Open")).toBe("Unscored");
  });

  it("explains flags in words", () => {
    expect(flagLabel("no_prod_reach")).toBe("No Prod reach");
    expect(flagLabel("some_new_flag")).toBe("some new flag");
  });

  it("formats timestamps in UTC and survives bad input", () => {
    expect(formatTime("2026-12-20T09:05:00Z")).toBe("2026-12-20 09:05 UTC");
    expect(formatTime(null)).toBe("—");
    expect(formatTime("nonsense")).toBe("—");
  });
});

describe("factor display", () => {
  it("shows at most six decimals and trims trailing zeros", () => {
    expect(factorText("0.3333333333333333333333333333")).toBe("0.333333");
    expect(factorText("1")).toBe("1");
    expect(factorText("10.0")).toBe("10");
    expect(factorText("0.25")).toBe("0.25");
    expect(factorText("0.200000")).toBe("0.2");
  });

  it("does not invent a value for a missing factor", () => {
    expect(factorText(null)).toBe("—");
    expect(factorText("")).toBe("—");
    expect(factorText("n/a")).toBe("n/a");
  });
});
