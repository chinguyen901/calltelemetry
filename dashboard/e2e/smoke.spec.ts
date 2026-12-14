import { test as base, expect } from '@playwright/test'

// The dashboard must load from the Go server, reach its API, and render the
// demo data. Every test also fails on any uncaught error in the browser.
const test = base.extend<{ pageErrors: string[] }>({
  pageErrors: [async ({ page }, use) => {
    const errors: string[] = []
    page.on('pageerror', (error) => errors.push(error.message))
    await use(errors)
    expect(errors, 'uncaught errors in the page').toEqual([])
  }, { auto: true }],
})

test('overview connects to the API and shows recent evaluations', async ({ page }) => {
  await page.goto('/')
  await expect(page.getByRole('heading', { level: 1, name: 'Call overview' })).toBeVisible()
  await expect(page.locator('.api-status')).toContainText('API connected')
  await expect(page.locator('.api-status')).toContainText('Demo')
  const recent = page.getByRole('region', { name: 'Recent evaluations' })
  await expect(recent.locator('tbody tr').first()).toBeVisible()
})

test('every workspace page opens from the sidebar', async ({ page }) => {
  await page.goto('/')
  const pages: [string, string][] = [
    ['Evaluations', 'Evaluations'],
    ['Features & rules', 'Features & rules'],
    ['Telemetry', 'Telemetry'],
    ['Backend status', 'Backend status'],
    ['Overview', 'Call overview'],
  ]
  for (const [link, heading] of pages) {
    await page.getByRole('navigation', { name: 'Workspace' }).getByRole('link', { name: link }).click()
    await expect(page.getByRole('heading', { level: 1, name: heading })).toBeVisible()
  }
})

test('evaluation search narrows the log and reports no matches', async ({ page }) => {
  await page.goto('/evaluations')
  const results = page.getByRole('region', { name: 'Evaluation log results' })
  await expect(results.locator('tbody tr').first()).toBeVisible()
  await page.getByRole('searchbox').fill('no-such-request-id-xyz')
  await page.getByRole('button', { name: 'Search' }).click()
  await expect(page.getByText('No evaluations match these filters.')).toBeVisible()
})

test('client-side routes load directly from the server', async ({ page }) => {
  const response = await page.goto('/telemetry')
  expect(response?.status()).toBe(200)
  await expect(page.getByRole('heading', { level: 1, name: 'Telemetry' })).toBeVisible()
})
