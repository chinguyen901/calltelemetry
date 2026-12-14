import { test as base, expect } from '@playwright/test'

// Every test fails on any uncaught error in the browser.
export const test = base.extend<{ pageErrors: string[] }>({
  pageErrors: [async ({ page }, use) => {
    const errors: string[] = []
    page.on('pageerror', (error) => errors.push(error.message))
    await use(errors)
    expect(errors, 'uncaught errors in the page').toEqual([])
  }, { auto: true }],
})

export { expect }
