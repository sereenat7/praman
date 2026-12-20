import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { DataTable } from "@/components/DataTable";
import { FindingDrawer } from "@/components/FindingDrawer";
import type { FindingDetail } from "@/lib/types";

describe("DataTable", () => {
  const columns = [
    { key: "a", header: "Name", render: (r: { n: string }) => r.n },
    { key: "b", header: "Count", numeric: true, render: (r: { n: string }) => r.n.length },
  ];

  it("renders headers and rows and reports clicks", () => {
    const clicked: string[] = [];
    render(<DataTable columns={columns} rows={[{ n: "alpha" }, { n: "be" }]} rowKey={(r) => r.n} onRowClick={(r) => clicked.push(r.n)} />);
    expect(screen.getByRole("columnheader", { name: "Name" })).toBeInTheDocument();
    fireEvent.click(screen.getByText("alpha"));
    expect(clicked).toEqual(["alpha"]);
    expect(screen.getByText("5").className).toContain("num");
  });

  it("explains an empty table", () => {
    render(<DataTable columns={columns} rows={[]} rowKey={(r: { n: string }) => r.n} empty="No leads matched." />);
    expect(screen.getByText("No leads matched.")).toBeInTheDocument();
  });
});

const DETAIL: FindingDetail = {
  finding_ref: "CVE|payments.labbank.local|pkg:maven/log4j@2.14.1|CVE-2021-44228",
  kind: "CVE",
  identifier: "CVE-2021-44228",
  title: "Log4Shell",
  asset: "payments.labbank.local",
  component: "pkg:maven/log4j@2.14.1",
  confidence: "0.9",
  primary_source: "sbom",
  duplicate_count: 2,
  sources: ["sbom", "trivy"],
  primary_evidence: [{ source: "sbom", kind: "component", value: "log4j-core 2.14.1", reference: "sboms/payments.json", observed_at: null }],
  duplicate_evidence: [{ source: "trivy", kind: "advisory", value: "CVE-2021-44228 matched", reference: null, observed_at: null }],
  cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
  epss: "0.97",
  in_kev: true,
  ai_applicability: "0.20",
  ai_justification: "The vulnerable class is not loaded.",
  vex_draft: null,
  vex_history: [],
  status_history: [],
  score: {
    status: "Open",
    tier: "Act",
    shown_risk: 5,
    raw_risk: "5.000000",
    risk_without_ai: "25.000000",
    ai_discounted: true,
    zero_reason: null,
    flags: ["ai_discounted"],
    factors: { p_threat: "1", exposure: "1", ai_applicability: "0.20", p_reach: "0.20", cvss_be: "10.0", b_blast: "0.25" },
    decision: { exploitation: "Active", automatable: "Yes", technical_impact: "Total", mission_well_being: "High", sources: { exploitation: "kev-or-advisory" } },
    targets: ["payments.labbank.local"],
    attack_path: [],
    rules_version: "1.0.0",
    rules_sha256: "a".repeat(64),
    bia_version: "sim-bia-2026.1",
    scored_at: "2026-12-20T09:00:00Z",
  },
  remediation: { recommended_version: "2.17.1", controls: ["Restrict egress"], generated_by: "llm", model: "praman-judge" },
  badges: { malicious: null, license: null, backport_suspected: false, vex_draft: false },
};

function stubFetch(roles: string[]) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      if (url.startsWith("/api/auth/me")) {
        return new Response(JSON.stringify({ name: "Test", subject: "t", roles, auth_mode: "mock" }), { status: 200 });
      }
      return new Response(JSON.stringify(DETAIL), { status: 200 });
    }),
  );
}

afterEach(() => vi.unstubAllGlobals());

describe("FindingDrawer", () => {
  it("shows the decision points, the factors, evidence, the AI justification and an AI draft badge", async () => {
    stubFetch(["analyst"]);
    render(<FindingDrawer findingRef={DETAIL.finding_ref} onClose={() => undefined} />);
    expect(await screen.findByText("Exploitation")).toBeInTheDocument();
    expect(screen.getByText("Active")).toBeInTheDocument();
    expect(screen.getByText("P_threat")).toBeInTheDocument();
    expect(screen.getByText(/5 · raw 5.000000/)).toBeInTheDocument();
    expect(screen.getByTestId("ai-chip")).toBeInTheDocument();
    expect(screen.getByText("log4j-core 2.14.1")).toBeInTheDocument();
    expect(screen.getByText("The vulnerable class is not loaded.")).toBeInTheDocument();
    expect(screen.getByTestId("ai-draft")).toBeInTheDocument();
    expect(screen.getByText("2.17.1")).toBeInTheDocument();
  });

  it("offers analyst actions to an analyst and hides them from an auditor", async () => {
    stubFetch(["analyst"]);
    const { unmount } = render(<FindingDrawer findingRef={DETAIL.finding_ref} onClose={() => undefined} />);
    expect(await screen.findByRole("button", { name: "Accept VEX" })).toBeInTheDocument();
    unmount();
    stubFetch(["auditor"]);
    render(<FindingDrawer findingRef={DETAIL.finding_ref} onClose={() => undefined} />);
    await screen.findByText("Exploitation");
    await waitFor(() => expect(screen.getByText(/read-only/)).toBeInTheDocument());
    expect(screen.queryByRole("button", { name: "Accept VEX" })).not.toBeInTheDocument();
  });

  it("does not render anything when closed", () => {
    stubFetch(["analyst"]);
    render(<FindingDrawer findingRef={null} onClose={() => undefined} />);
    expect(screen.queryByTestId("drawer")).not.toBeInTheDocument();
  });
});
