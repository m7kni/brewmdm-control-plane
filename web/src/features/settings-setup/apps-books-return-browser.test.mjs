import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const asOf = '2026-08-08T10:00:00Z'
const reads = new Map([
  [
    '/api/v1/session',
    {
      ...ownerFixture.authResponses.getSession,
      idleExpiresAt: '2099-01-01T12:00:00Z',
      absoluteExpiresAt: '2099-01-01T13:00:00Z',
    },
  ],
  ['/api/v1/dashboard', ownerFixture.ownerResponses.getFleetDashboard],
  [
    '/api/v1/maintenance/health',
    ownerFixture.ownerResponses.getMaintenanceHealth,
  ],
  ['/api/v1/oidc/connection', ownerFixture.ownerResponses.getOIDCConnection],
  ['/api/v1/mdm/credential-alarms', { asOf, alarms: [] }],
  ['/api/v1/notifications/sinks', { items: [] }],
  [
    '/api/v1/settings/runtime',
    { settings: [], features: [], writeAvailable: true },
  ],
  ['/api/v1/mdm/apps-catalogue/locations', { asOf, locations: [] }],
])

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

for (const colorScheme of ['light', 'dark']) {
  test(
    `browser: Settings Setup finds Apps and Books and restores the search and connector row (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const context = await browser.newContext({
        colorScheme,
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
      })
      t.after(() => context.close())
      await context.route('**/*', (route) => {
        const request = route.request()
        const { origin: destination, pathname } = new URL(request.url())
        if (destination !== origin || request.method() !== 'GET')
          return route.abort()
        if (!pathname.startsWith('/api/')) return route.continue()
        if (pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: reads.get(pathname),
          })
        return reads.has(pathname)
          ? route.fulfill({ json: reads.get(pathname) })
          : route.fulfill({ status: 404, json: { error: 'not-found' } })
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      const check = expect.configure({ timeout: 10_000 })
      await page.goto(`${origin}/`, { waitUntil: 'domcontentloaded' })
      const rail = page.getByRole('complementary').getByRole('navigation', {
        name: 'Sections',
      })
      await rail.getByRole('link', { name: 'Settings', exact: true }).click()
      await page
        .getByRole('navigation', { name: 'Settings navigation' })
        .getByRole('link', { name: 'Setup', exact: true })
        .click()
      await check(page).toHaveURL(`${origin}/settings`)
      const theme = page.locator('html')
      await check(theme).toHaveCSS('color-scheme', colorScheme)

      const query = 'app store licences'
      const queryString = new URLSearchParams({ q: query })
      const finder = page.getByRole('searchbox', { name: 'Find a setting' })
      const find = page.getByRole('button', { name: 'Find', exact: true })
      const back = page.getByRole('link', {
        name: 'Back to Setup',
        exact: true,
      })
      const results = page.getByRole('table', {
        name: 'Enrolment and Apple setup settings',
      })
      const checkFilteredResults = async () => {
        await check(page).toHaveURL(`${origin}/settings/all?${queryString}`)
        await check(results.getByRole('link')).toHaveText(['Apps and Books'])
      }
      await finder.fill(query)
      await find.click()
      await checkFilteredResults()

      // Find filters All settings. Return to Setup to take the contextual
      // connector action rather than the directory's direct editor link.
      await back.click()
      await check(finder).toHaveValue(query)
      const connector = page
        .getByRole('table', { name: 'Connector status' })
        .getByRole('row')
        .filter({ hasText: 'Apps and Books token' })
      const action = connector.getByRole('link', {
        name: 'Set up Apps and Books',
      })
      await action.click()
      await check(page).toHaveURL(`${origin}/settings/apps-and-books`)
      await check(
        page.getByRole('heading', { name: 'Apps and Books', exact: true }),
      ).toBeVisible()
      await check(
        page.getByText('No Apps and Books location is registered.', {
          exact: true,
        }),
      ).toBeVisible()
      await check(theme).toHaveCSS('color-scheme', colorScheme)

      await back.click()
      await check(page).toHaveURL(
        `${origin}/settings?${queryString}#connector-apps-token`,
      )
      await check(finder).toHaveValue(query)
      await check(action).toBeVisible()
      await check(connector).toBeInViewport()
      await find.click()
      await checkFilteredResults()
    },
  )
}
