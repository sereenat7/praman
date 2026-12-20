import { expect, type Page } from "@playwright/test";

export async function signIn(page: Page, role: "admin" | "analyst" | "auditor") {
  await page.goto("/login");
  const labels = { admin: /Platform admin/, analyst: /AppSec analyst/, auditor: /RBI auditor/ };
  await page.getByRole("button", { name: labels[role] }).click();
  await expect(page.getByTestId("role-pill")).toContainText(role);
}
