import { defineConfig, devices } from '@playwright/test'

// Smoke tests run against the real dashboard-api in -demo mode, serving the
// production build from dist/ (run `pnpm build` first; `pnpm e2e` does both).
const port = Number(process.env.E2E_PORT ?? 18090)

export default defineConfig({
  testDir: './e2e',
  timeout: 30_000,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: `http://127.0.0.1:${port}`,
    trace: 'retain-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: {
    command: `go run ../cmd/dashboard-api -demo -port ${port} -static dist`,
    url: `http://127.0.0.1:${port}/`,
    timeout: 180_000,
    reuseExistingServer: !process.env.CI,
  },
})
