import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

test(
  'a cold Groups route shows the console loading state without a hydration warning',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    const routeModule = Promise.withResolvers()
    let browser
    try {
      await server.listen()
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage()
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      const csrf = 'fixture-router-csrf'
      await page.addInitScript((value) => {
        document.cookie = `__Host-brewmdm-csrf=${value}; Path=/; Secure`
      }, csrf)
      await page.route('**/api/v1/**', (route) => {
        switch (new URL(route.request().url()).pathname) {
          case '/api/v1/session':
            return route.fulfill({
              json: {
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
                authenticated: true,
                capabilities: ['device-groups.read'],
                displayName: 'Fixture operator',
                idleExpiresAt: '2099-01-01T01:00:00Z',
                ownerAuthority: false,
                role: 'operator',
                scope: 'general',
                userId: '11111111-1111-4111-8111-111111111111',
              },
            })
          case '/api/v1/device-groups':
            return route.request().headers()['x-csrf-token'] === csrf
              ? route.fulfill({ json: { items: [], nextCursor: null } })
              : route.fulfill({ status: 403, json: {} })
          default:
            return route.fulfill({ status: 503 })
        }
      })

      // Hold the lazy module until the real authenticated RouterProvider renders.
      // Otherwise the module can arrive before the session and hide the warning.
      await page.route(
        (url) =>
          url.pathname === '/src/features/fleet-groups/FleetGroupsPage.tsx',
        async (route) => {
          await routeModule.promise
          await route.continue()
        },
      )
      const warning = Promise.withResolvers()
      const warnings = []
      page.on('console', (message) => {
        const text = message.text()
        if (
          /No `?HydrateFallback`? element provided to render during initial hydration/.test(
            text,
          )
        ) {
          warnings.push(text)
          warning.resolve()
        }
      })
      const loading = page.getByRole('status', { name: 'Loading console' })
      await page.goto(`${origin}/devices/groups`, { waitUntil: 'commit' })
      await Promise.race([
        warning.promise,
        loading.waitFor({ state: 'visible', timeout: 30_000 }),
      ])
      assert.deepEqual(warnings, [], 'cold route hydration emitted a warning')

      routeModule.resolve()
      await expect(
        page.getByRole('heading', { name: 'Groups', exact: true, level: 1 }),
      ).toBeVisible({ timeout: 30_000 })
      await expect(
        page
          .locator('#console-content')
          .getByRole('heading', { name: 'No saved groups', exact: true }),
      ).toBeVisible({ timeout: 30_000 })
      await expect(loading).toHaveCount(0)
      assert.deepEqual(warnings, [], 'cold route hydration emitted a warning')
    } finally {
      routeModule.resolve()
      await browser?.close()
      await server.close()
    }
  },
)
