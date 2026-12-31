import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

const session = {
  authenticated: true,
  userId: '11111111-1111-4111-8111-111111111111',
  displayName: 'Fixture operator',
  role: 'owner',
  ownerAuthority: true,
  scope: 'general',
  capabilities: ['fleet.read', 'operations.read'],
  idleExpiresAt: '2099-12-10T12:00:00Z',
  absoluteExpiresAt: '2099-12-10T12:00:00Z',
}

test(
  'Packages and Operations save, open and delete views from one menu',
  { timeout: 90_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => server.close())
    await server.listen()
    const browser = await chromium.launch(browserLaunchOptions())
    t.after(() => browser.close())
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    const page = await browser.newPage({ serviceWorkers: 'block' })
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      return url.pathname === '/api/v1/session'
        ? route.fulfill({ json: session })
        : route.fulfill({ status: 503, json: {} })
    })
    const menu = page.locator('details', {
      has: page.getByText('Saved views', { exact: true }),
    })
    const button = (name) => menu.getByRole('button', { name, exact: true })

    for (const { path, filtered, param } of [
      { path: '/software', filtered: '?outdated=true', param: 'outdated' },
      { path: '/activity', filtered: '?state=cancelled', param: 'state' },
    ]) {
      await t.test(path, async () => {
        await page.goto(`${origin}${path}${filtered}`)
        await menu.locator('summary').click()
        await expect(menu.getByText('No saved views yet.')).toBeVisible()
        await expect(button('Save view')).toBeDisabled()
        await menu.getByLabel('Save current view as').fill('Kept')
        await button('Save view').click()
        await expect(button('Kept')).toHaveAttribute('aria-current', 'true')
        await menu.getByLabel('Save current view as').fill('Kept')
        await expect(button('Save view')).toBeDisabled()

        await page.goto(`${origin}${path}`)
        await menu.locator('summary').click()
        await button('Kept').click()
        await expect
          .poll(() => new URL(page.url()).searchParams.has(param))
          .toBe(true)
        await button('Delete Kept').click()
        await expect(menu.getByText('No saved views yet.')).toBeVisible()
      })
    }

    await t.test('a narrow filter checkbox keeps its size', async () => {
      await page.setViewportSize({ width: 390, height: 844 })
      await page.goto(`${origin}/software`)
      const filters = page.getByRole('region', { name: 'Package filters' })
      const moreFilters = filters.getByRole('button', {
        name: 'More filters',
        exact: true,
      })
      const checkbox = filters.getByRole('checkbox', {
        name: 'Outdated installations only',
        exact: true,
      })
      await expect(moreFilters).toHaveAttribute('aria-expanded', 'false')
      await expect(checkbox).toBeHidden()
      await moreFilters.click()
      await expect(moreFilters).toHaveAttribute('aria-expanded', 'true')
      await expect(checkbox).toBeVisible()
      const box = await checkbox.boundingBox()
      assert.ok(box.width <= 32, `checkbox is ${box.width}px wide`)
      await checkbox.click()
      await expect(page).toHaveURL(`${origin}/software?outdated=true`)
      await expect(checkbox).toBeChecked()
      await moreFilters.click()
      await expect(checkbox).toBeHidden()
      await moreFilters.click()
      await expect(checkbox).toBeChecked()
    })
  },
)
