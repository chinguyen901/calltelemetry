import { defineConfig, devices } from '@playwright/test'

// Smoke tests run against the real dashboard-api in -demo mode, serving the
// production build from dist/ (run `pnpm build` first; `pnpm e2e` does both).
// The "telemetry" project pairs a second dashboard-api with a real
// call-telemetry-backend, as on the Asterisk deployment.
const port = Number(process.env.E2E_PORT ?? 18090)
const telemetryPort = port + 1
const backendPort = port + 980 // 19070 by default; telemetry.spec.ts uses the same offset

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { trace: 'retain-on-failure' },
  projects: [
    {
      name: 'demo', testMatch: 'smoke.spec.ts',
      use: { ...devices['Desktop Chrome'], baseURL: `http://127.0.0.1:${port}` },
    },
    {
      name: 'telemetry', testMatch: 'telemetry.spec.ts',
      use: { ...devices['Desktop Chrome'], baseURL: `http://127.0.0.1:${telemetryPort}` },
    },
  ],
  webServer: [
    {
      command: `go run ../cmd/dashboard-api -demo -port ${port} -static dist`,
      url: `http://127.0.0.1:${port}/`,
      timeout: 180_000,
      reuseExistingServer: !process.env.CI,
    },
    {
      command: `node e2e/start-telemetry-backend.mjs ${backendPort} ${telemetryPort}`,
      url: `http://127.0.0.1:${backendPort}/healthz`,
      timeout: 180_000,
      reuseExistingServer: !process.env.CI,
    },
    {
      command: `go run ../cmd/dashboard-api -demo -port ${telemetryPort} -static dist -telemetry-backend-url http://127.0.0.1:${backendPort}`,
      url: `http://127.0.0.1:${telemetryPort}/`,
      timeout: 180_000,
      reuseExistingServer: !process.env.CI,
    },
  ],
})
