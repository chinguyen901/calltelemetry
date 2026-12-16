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
  await expect(panel.locator('tbody tr')).toHaveCount(8)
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

test('an operator adds a call rate rule and the next calls are counted by it', async ({ page, request }) => {
  page.on('dialog', (dialog) => void dialog.accept())
  await page.goto('/features')
  const panel = page.getByRole('region', { name: 'Call rate rules' })
  await expect(panel.locator('tbody tr')).toHaveCount(3)
  await expect(page.getByText('From the configuration file.')).toBeVisible()
  await expect(panel.getByText('INSTANCE_MULTIPLE_CALLERS')).toBeVisible()

  await page.getByRole('button', { name: 'Add rule' }).click()
  const editor = page.getByRole('dialog', { name: 'Add call rate rule' })
  await editor.getByLabel('Name').fill('Calls to one number')
  await editor.getByLabel('Finding code').fill('calls_to_one_number')
  await editor.getByLabel('Group calls by').selectOption('called')
  await editor.getByLabel('Flag above').fill('1')
  await editor.getByLabel('Points').fill('30')
  await editor.getByRole('button', { name: 'Save rule' }).click()
  await expect(editor).toBeHidden()
  await expect(panel.locator('tbody tr')).toHaveCount(4)
  await expect(panel.getByRole('row', { name: /CALLS_TO_ONE_NUMBER/ })).toContainText('Calls per called number')
  await expect(page.getByText(/Edited on the dashboard/)).toBeVisible()

  const called = `0${Date.now()}`.slice(0, 10)
  const verdicts = []
  for (const id of ['a', 'b']) {
    const start = await request.post(`${backend}/v1/events/start`, {
      data: { call_id: `rate-${id}-${Date.now()}`, trunk: 'e2e', caller: `+8490${id === 'a' ? 1 : 2}000000`, called, source_ip: '192.0.2.20', verstat: 'TN-Validation-Passed' },
    })
    verdicts.push(await start.json())
  }
  expect(verdicts[0].checks.call_rate).toBe('clear')
  expect(verdicts[1].findings).toEqual([expect.objectContaining({ code: 'CALLS_TO_ONE_NUMBER', points: 30 })])
  expect(verdicts[1].score).toBe(30)

  await panel.getByRole('combobox', { name: 'Mode of CALLS_TO_ONE_NUMBER' }).selectOption('monitor')
  await expect(panel.getByRole('combobox', { name: 'Mode of CALLS_TO_ONE_NUMBER' })).toHaveValue('monitor')
  const saved = await (await request.get(`${backend}/v1/rate-rules`)).json()
  expect(saved).toMatchObject({ saved: true, counter: 'memory' })
  expect(saved.rules.find((rule: { code: string }) => rule.code === 'CALLS_TO_ONE_NUMBER').mode).toBe('monitor')

  await page.getByRole('button', { name: 'Use the configuration’s rules' }).click()
  await expect(panel.locator('tbody tr')).toHaveCount(3)
  await expect(page.getByText('From the configuration file.')).toBeVisible()
})
