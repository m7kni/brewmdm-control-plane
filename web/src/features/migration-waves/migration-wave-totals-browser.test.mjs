import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const owner = ownerFixture.ownerResponses
const at = '2026-12-01T09:00:00Z'
const wave = (moved) => ({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Pilot',
  note: null,
  plannedDeadline: at,
  revision: 1,
  createdAt: at,
  updatedAt: at,
  closedAt: null,
  deviceCount: 3,
  counts: { waiting: 3 - moved, moved, failed: 0 },
})
let server
let origin
let browser

before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, hmr: false, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

test(
  'Refresh on the device list reads the wave totals again',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    let moved = null
    await page.route('**/api/v1/**', (route) => {
      switch (new URL(route.request().url()).pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              ...ownerFixture.authResponses.getSession,
              capabilities: ['fleet.read'],
            },
          })
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: owner.getOIDCConnection })
        case '/api/v1/devices':
          return route.fulfill({ json: owner.listDevices })
        case '/api/v1/mdm/migration-waves':
          return moved === null
            ? route.fulfill({ json: {}, status: 503 })
            : route.fulfill({
                json: { waves: [wave(moved)], nextCursor: null },
              })
        default:
          return route.fulfill({ json: {}, status: 503 })
      }
    })
    await page.goto(origin, { waitUntil: 'domcontentloaded' })
    await page
      .getByRole('complementary')
      .getByRole('navigation')
      .getByRole('link', { name: 'Devices', exact: true })
      .click()
    const unread = page.getByText('Migration wave counts could not be read.')
    await check(unread).toBeVisible()

    const refresh = () =>
      page.getByRole('button', { name: 'Refresh', exact: true }).click()
    moved = 1
    await refresh()
    await check(page.getByText(/moved 1 device,/u)).toBeVisible()
    await check(unread).toHaveCount(0)

    moved = 2
    await refresh()
    await check(page.getByText(/moved 2 devices,/u)).toBeVisible()

    // A failed refresh keeps the last counts and says they may be old.
    moved = null
    await refresh()
    await check(
      page.getByText('Migration wave counts could not be updated.'),
    ).toBeVisible()
    await check(page.getByText(/moved 2 devices,/u)).toBeVisible()
  },
)
