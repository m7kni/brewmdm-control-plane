import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const profilesPath = '/api/v1/mdm/ade-local-admin-policies'
const reads = new Map([
  ['/api/v1/dashboard', ownerFixture.ownerResponses.getFleetDashboard],
  ['/api/v1/devices', ownerFixture.ownerResponses.listDevices],
  [profilesPath, { profiles: [] }],
])

test(
  'Managed administrator shows a successful empty ADE profile list',
  { timeout: 60_000 },
  async () => {
    const server = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
        reducedMotion: 'reduce',
      })
      await context.route('**/*', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              ...ownerFixture.authResponses.getSession,
              idleExpiresAt: '2099-01-01T12:00:00Z',
              absoluteExpiresAt: '2099-01-01T13:00:00Z',
            },
          })
        return reads.has(url.pathname)
          ? route.fulfill({ json: reads.get(url.pathname) })
          : route.fulfill({ status: 404 })
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      const check = expect.configure({ timeout: 10_000 })
      await page.goto(origin)
      await page
        .getByRole('navigation', { name: 'Sections', exact: true })
        .getByRole('link', { name: 'Devices', exact: true })
        .click()
      await page
        .getByRole('navigation', { name: 'Devices navigation', exact: true })
        .getByRole('button', { name: 'More', exact: true })
        .click()
      const [profilesResponse] = await Promise.all([
        page.waitForResponse(
          (response) =>
            response.request().method() === 'GET' &&
            response.url() === `${origin}${profilesPath}`,
        ),
        page
          .getByRole('menuitem', { name: 'Managed administrator', exact: true })
          .click(),
      ])
      check(profilesResponse.status()).toBe(200)
      await check(page).toHaveURL(`${origin}/devices/enrolment/local-admin`)
      await check(
        page.getByRole('heading', {
          level: 1,
          name: 'Managed administrator',
          exact: true,
        }),
      ).toBeVisible()
      const empty = page.getByText(
        'No macOS ADE profile is defined on this server yet.',
        { exact: true },
      )
      const search = page.getByRole('searchbox', { name: 'Search profiles' })
      await check(search).toHaveValue('')
      await check(empty).toBeVisible()
      await check(
        page.getByRole('heading', {
          name: 'The ADE profiles could not be loaded',
        }),
      ).toHaveCount(0)
      await check(
        page.getByRole('button', { name: 'Retry ADE profiles' }),
      ).toHaveCount(0)

      // With no profiles to begin with, typing must not turn this into a no-match result.
      await search.fill('Training Macs')
      await check(empty).toBeVisible()
      await check(
        page.getByText('No profiles match these filters', { exact: true }),
      ).toHaveCount(0)
      await check(
        page.getByRole('button', { name: 'Clear filters', exact: true }),
      ).toHaveCount(0)
    } finally {
      try {
        await browser?.close()
      } finally {
        await server.close()
      }
    }
  },
)
