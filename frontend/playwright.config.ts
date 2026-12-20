import { defineConfig, devices } from "@playwright/test";

/**
 * End-to-end tests need the full stack: `make up`, a finished `make discover-lab`, the API
 * (`make api`) and the UI. Both servers are started here unless already running.
 */
export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  // The dashboard aggregates several queries; a busy machine needs more than the 5 s default.
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [["list"]],
  use: { baseURL: "http://127.0.0.1:3000", trace: "retain-on-failure", ...devices["Desktop Chrome"] },
  webServer: [
    {
      command: "cd ../backend && uv run uvicorn app.main:app --host 127.0.0.1 --port 8000",
      url: "http://127.0.0.1:8000/healthz",
      reuseExistingServer: true,
      timeout: 120_000,
      env: {
        POSTGRES_DSN: "postgresql+asyncpg://easm:easm@127.0.0.1:5433/easm",
        NEO4J_URI: "bolt://127.0.0.1:7687",
        AUTH_SSO_INTEGRATION: "oidc_mock://http://127.0.0.1:8090/labbank",
        LLM_BASE_URL: "http://ollama:11434/v1",
      },
    },
    {
      command: "pnpm build && pnpm start",
      url: "http://127.0.0.1:3000/login",
      reuseExistingServer: true,
      timeout: 300_000,
    },
  ],
});
