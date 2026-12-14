// Starts a real call-telemetry-backend for the "telemetry" Playwright
// project: no Redis, no PostgreSQL, and its blacklist and check-mode files in
// a fresh temp directory, so every run starts from the same state and the
// repository is never written to.
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const [backendPort, dashboardPort] = process.argv.slice(2)
const dir = mkdtempSync(join(tmpdir(), 'calltelemetry-e2e-'))
const config = join(dir, 'backend.config.json')
writeFileSync(config, JSON.stringify({
  listen_address: `127.0.0.1:${backendPort}`,
  redis_address: '',
  dashboard_url: `http://127.0.0.1:${dashboardPort}/api/dashboard/telemetry`,
  blacklist: { file: 'blacklist.json' },
  checks: { modes: { attestation: 'monitor' } },
}))

const env = { ...process.env }
delete env.SCREENING_DATABASE_URL
const child = spawn('go', ['run', '../cmd/call-telemetry-backend', '-config', config], { stdio: 'inherit', env })
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => child.kill(signal))
child.on('exit', (code) => {
  rmSync(dir, { recursive: true, force: true })
  process.exit(code ?? 1)
})
