import { expect, test } from "@playwright/test";

test("signs in with the selected OIDC role and reaches Phase 8 views", async ({ page }) => {
  const pageErrors: string[] = [];
  page.on("pageerror", (error) => pageErrors.push(error.message));

  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Executive Overview" })).toBeVisible();
  await page.getByLabel("Role to sign in as").selectOption("analyst");
  await page.getByRole("button", { name: "Sign in" }).click();

  await expect(page.getByText("analyst@labbank.local")).toBeVisible({ timeout: 30_000 });
  await expect(page.getByText("Live /api/v1")).toBeVisible({ timeout: 15_000 });

  for (const [path, heading] of [
    ["/graph", "Attack Surface Graph"],
    ["/inventories/assets", "Assets"],
    ["/inventories/apis", "APIs & Shadow"],
    ["/inventories/infra", "Infrastructure"],
    ["/inventories/vulns", "Vulnerabilities"],
    ["/inventories/third-parties", "Third Parties"],
    ["/inventories/shadow", "Shadow Assets"],
    ["/leads", "Threat & Leak Leads"],
    ["/vendors", "Vendor Advisories"],
    ["/diffs", "Snapshot Diffs"],
    ["/evaluation", "Evaluation Benchmark"],
    ["/audit", "Audit & Policy Logs"],
  ]) {
    await page.goto(path);
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
  }

  expect(pageErrors).toEqual([]);
});
