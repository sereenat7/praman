import { expect, test } from "@playwright/test";
import { signIn } from "./helpers";

test("an unauthenticated visitor is sent to sign in, and the API refuses without a token", async ({ page, request }) => {
  await page.goto("/");
  await expect(page).toHaveURL(/\/login/);
  const response = await request.get("/api/v1/leads");
  expect(response.status()).toBe(401);
});

test("executive overview shows the policy lock, the mode and the tier distribution", async ({ page }) => {
  await signIn(page, "analyst");
  await expect(page.getByTestId("policy-lock")).toContainText("PASSIVE_ONLY=true");
  await expect(page.getByTestId("mode-badge")).toContainText("Mode A");
  await expect(page.getByTestId("tier-bars")).toContainText("Attend");
  await expect(page.getByTestId("stat-card").first()).toBeVisible();
});

test("a finding opens an evidence drawer with decision points, factors and confidence", async ({ page }) => {
  await signIn(page, "analyst");
  await page.goto("/inventory/vulnerabilities");
  const first = page.locator("tbody tr").first();
  await expect(first).toBeVisible();
  await expect(first.getByTestId("ssvc-badge")).toBeVisible();
  await first.click();
  const drawer = page.getByTestId("drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("SSVC decision points");
  await expect(drawer).toContainText("P_threat");
  await expect(drawer.getByTestId("confidence-meter")).toBeVisible();
  await expect(drawer).toContainText("Raw evidence");
  await expect(drawer.getByRole("button", { name: "Accept VEX" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
});

test("an auditor can read but sees no analyst actions", async ({ page }) => {
  await signIn(page, "auditor");
  await page.goto("/inventory/vulnerabilities");
  await page.locator("tbody tr").first().click();
  await expect(page.getByTestId("drawer")).toContainText("read-only");
  await expect(page.getByRole("button", { name: "Accept VEX" })).toHaveCount(0);
  await page.goto("/audit");
  await expect(page.locator("tbody tr").first()).toBeVisible();
});

test("an analyst cannot read the audit ledger", async ({ page }) => {
  await signIn(page, "analyst");
  await page.goto("/audit");
  await expect(page.locator("p[role=alert]")).toContainText("cannot read the audit ledger");
});

test("leads are always shown as uncorroborated until an analyst decides", async ({ page }) => {
  await signIn(page, "analyst");
  await page.goto("/leads");
  const badges = page.getByTestId("lead-badge");
  await expect(badges.first()).toBeVisible();
  await expect(badges.first()).toContainText("Uncorroborated lead");
});

test("the WebGL graph renders nodes and edges from Neo4j", async ({ page }) => {
  await signIn(page, "analyst");
  await page.goto("/graph");
  const canvas = page.getByTestId("graph-canvas");
  // The graph code loads on demand and the layout runs in the browser: allow for a loaded machine.
  const slow = { timeout: 20_000 };
  await expect(canvas).toHaveAttribute("data-nodes", /^[1-9]\d*$/, slow);
  await expect(canvas).toHaveAttribute("data-edges", /^[1-9]\d*$/, slow);
  await expect(canvas.locator("canvas").first()).toBeVisible(slow);
  const webgl = await canvas.locator("canvas").first().evaluate((el) => {
    const c = el as HTMLCanvasElement;
    return !!(c.getContext("webgl2") || c.getContext("webgl"));
  });
  expect(webgl).toBe(true);
});

test("the evaluation benchmark compares baseline and platform", async ({ page }) => {
  await signIn(page, "admin");
  await page.goto("/evaluation");
  await expect(page.getByText("Baseline vs platform")).toBeVisible();
  await expect(page.getByTestId("kev-guard")).toContainText("Platform missed 0");
});

test("snapshot diffs and vendor advisories load", async ({ page }) => {
  await signIn(page, "analyst");
  await page.goto("/diffs");
  await expect(page.getByRole("heading", { name: "Snapshot Diffs" })).toBeVisible();
  await page.goto("/vendors");
  await expect(page.getByRole("heading", { name: "Vendor Advisories" })).toBeVisible();
});
