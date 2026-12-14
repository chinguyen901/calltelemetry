import { expect, test } from './fixtures'

// The dashboard paired with a real call-telemetry-backend (see
// start-telemetry-backend.mjs), as deployed next to Asterisk.
const backend = `http://127.0.0.1:${Number(process.env.E2E_PORT ?? 18090) + 980}`

async function setMode(request: import('@playwright/test').APIRequestContext, check: string, mode: string) {
  const response = await request.put(`${backend}/v1/check-modes/${check}`, { data: { mode } })
  expect(response.ok()).toBeTruthy()
}

test('check modes are listed with their defaults and shown on the check cards', async ({ page, request }) => {
  await setMode(request, 'via', 'enforce')
  await page.goto('/features')
  const panel = page.getByRole('region', { name: 'Check modes' })
  await expect(panel.locator('tbody tr')).toHaveCount(9)
  // attestation defaults to monitor in this backend's configuration.
  await expect(panel.getByRole('row', { name: /Attestation/ }).getByRole('cell').last()).toHaveText('Monitor')
  const card = (name: string) => page.locator('.feature-grid li', { hasText: name }).locator('.badge')
  await expect(card('Via headers')).toHaveText('Enforce')
  await expect(card('STIR/SHAKEN verstat & attestation')).toHaveText('Mixed')

  await panel.getByRole('combobox', { name: 'Mode of Via headers' }).selectOption('off')
  await expect(card('Via headers')).toHaveText('Off')
  const saved = await (await request.get(`${backend}/v1/check-modes`)).json()
  expect(saved.checks.find((state: { check: string }) => state.check === 'via').mode).toBe('off')
  await setMode(request, 'via', 'enforce')
})

test('a monitored check records its finding without changing the decision', async ({ page, request }) => {
  const caller = '+19995550000'
  expect((await request.post(`${backend}/v1/blacklist/numbers`, { data: { number: caller, reason: 'e2e fixture' } })).ok()).toBeTruthy()

  await page.goto('/features')
  const mode = page.getByRole('region', { name: 'Check modes' }).getByRole('combobox', { name: 'Mode of Number blacklist' })
  await mode.selectOption('monitor')
  await expect(mode).toHaveValue('monitor')

  const start = await request.post(`${backend}/v1/events/start`, {
    data: { call_id: `e2e-${Date.now()}`, trunk: 'e2e', caller, called: '100', source_ip: '192.0.2.10', verstat: 'TN-Validation-Passed' },
  })
  const verdict = await start.json()
  expect(verdict).toMatchObject({ decision: 'allow', score: 0, monitor_decision: 'warning', monitor_score: 100 })
  expect(verdict.findings).toEqual([expect.objectContaining({ code: 'NUMBER_BLACKLIST_MATCH', mode: 'monitor' })])

  await page.goto('/telemetry')
  await page.getByRole('button', { name: `View details for ${caller}` }).first().click()
  const dialog = page.getByRole('dialog', { name: 'Telemetry event' })
  await expect(dialog.locator('.monitor-result')).toContainText('With monitored checks enforced')
  await expect(dialog.locator('.monitor-result .badge')).toHaveText('warning')
  await setMode(request, 'number_blacklist', 'enforce')
})
