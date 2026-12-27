import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

let server
let browser
let origin
before(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})
after(async () => {
  await browser?.close()
  await server?.close()
})

const scoped = {
  id: '11111111-1111-4111-8111-111111111111',
  customRoleId: '22222222-2222-4222-8222-222222222222',
  limited: true,
  capabilities: ['fleet.read'],
}
const policy = {
  id: '33333333-3333-4333-8333-333333333333',
  customRoleId: '44444444-4444-4444-8444-444444444444',
  limited: false,
  capabilities: ['policy.read'],
}
for (const [name, assignments, destination] of [
  [
    'scoped operations',
    [{ ...scoped, capabilities: ['operations.read'] }],
    '/activity',
  ],
  ['mixed grants', [scoped, policy], '/devices'],
  ['policy only', [policy], '/software/admission'],
  ['fleet reader', [{ ...scoped, limited: false }], '/'],
  ['no sections', [{ ...scoped, capabilities: [] }], null],
]) {
  test(`console landing: ${name}`, async (t) => {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    t.after(() => page.close())
    const dashboardReads = []
    await page.route('**/*', (route) => {
      const url = new URL(route.request().url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '55555555-5555-4555-8555-555555555555',
              displayName: 'Fixture operator',
              ownerAuthority: false,
              role: 'custom',
              scope: 'general',
              assignments,
              capabilities: assignments.flatMap((a) => a.capabilities),
              ...(assignments.some((a) => a.limited)
                ? { deviceGroupScoped: true }
                : {}),
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        case '/api/v1/dashboard':
          dashboardReads.push(url.pathname)
          return route.fulfill({
            json: ownerFixture.ownerResponses.getFleetDashboard,
          })
        case '/api/v1/operations':
          return route.fulfill({
            json: { schemaVersion: 1, items: [], nextCursor: null },
          })
        default:
          return route.fulfill({ status: 404, json: { error: 'not-found' } })
      }
    })
    await page.goto(origin)
    await expect(page.locator('#console-content')).toBeVisible()
    if (destination === '/') {
      await expect.poll(() => dashboardReads.length).toBeGreaterThan(0)
      await expect(
        page.getByRole('link', { name: 'Dashboard', exact: true }).first(),
      ).toBeVisible()
    } else {
      if (destination === null)
        await expect(
          page.getByRole('heading', { name: 'No console sections assigned' }),
        ).toBeVisible()
      else
        await expect(page, `Expected landing at ${destination}`).toHaveURL(
          origin + destination,
        )
      if (destination === '/activity')
        await expect(
          page.getByText('No operations yet', { exact: true }),
        ).toBeVisible()
      await expect(
        page.getByRole('link', { name: 'Dashboard', exact: true }),
      ).toHaveCount(0)
      assert.deepEqual(dashboardReads, [], 'unexpected fleet dashboard request')
    }
    assert.equal(new URL(page.url()).pathname, destination ?? '/')
  })
}
