import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../e2e/fixtures/owner-device-fixture.ts'

const anonymousSession = {
  absoluteExpiresAt: null,
  authenticated: false,
  capabilities: [],
  displayName: null,
  idleExpiresAt: null,
  role: null,
  ownerAuthority: false,
  scope: null,
  userId: null,
}

const operatorSession = {
  ...anonymousSession,
  absoluteExpiresAt: '2099-01-01T02:00:00Z',
  authenticated: true,
  displayName: 'Fixture operator',
  idleExpiresAt: '2099-01-01T01:00:00Z',
  role: 'operator',
  ownerAuthority: false,
  scope: 'general',
  userId: '11111111-1111-4111-8111-111111111111',
}

async function withConsole(run) {
  const server = await createServer({ server: { host: '127.0.0.1', port: 0 } })
  let browser
  try {
    await server.listen()
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    const context = await browser.newContext({
      viewport: { width: 1280, height: 900 },
    })
    const page = await context.newPage()
    await run(page, `http://127.0.0.1:${server.httpServer.address().port}`)
  } finally {
    await browser?.close()
    await server.close()
  }
}

test(
  'global search binds the signed-in view and clears every source on refusal',
  { timeout: 60_000 },
  async () => {
    await withConsole(async (page, url) => {
      let fixtureProof = 'fixture-search-csrf'
      await page.addInitScript((value) => {
        document.cookie = `__Host-brewmdm-csrf=${value}; Path=/; Secure`
      }, fixtureProof)
      const firstPage = ownerReadResponseFixtures.listDevices
      const device = { ...firstPage.items[0], name: 'Lifecycle Mac' }
      const nextDevice = {
        ...device,
        id: '44444444-4444-4444-8444-444444444444',
        name: 'Lifecycle second Mac',
      }
      const group = {
        id: '22222222-2222-4222-8222-222222222222',
        name: 'Lifecycle group',
        description: null,
        ownership: null,
        currentRevision: 1,
        kind: 'static',
        memberCount: 1,
        endpointCount: 1,
        createdAt: '2026-08-25T08:00:00Z',
        updatedAt: '2026-08-25T08:00:00Z',
      }
      const searchSession = {
        ...operatorSession,
        capabilities: ['fleet.read', 'device-groups.read'],
      }
      let boundView = true
      let boundReads = true
      let secondTabRead = false
      let rechecked = false
      let refreshed = false
      let continued = 0
      let refusal = null
      await page.context().route('**/api/v1/**', async (route) => {
        const request = route.request()
        const { pathname, searchParams } = new URL(request.url())
        const proved = request.headers()['x-csrf-token'] === fixtureProof
        if (pathname === '/api/v1/session') {
          boundView &&= proved
          if (request.frame().page() !== page) secondTabRead = proved
          else if (refusal === 401) rechecked = proved
          return route.fulfill({ json: searchSession })
        }
        if (pathname === '/api/v1/session/refresh') {
          refreshed = proved
          return route.fulfill({ json: { session: searchSession } })
        }
        if (pathname === '/api/v1/session/logout')
          return route.fulfill({ json: { status: 'logged-out' } })
        if (pathname === '/api/v1/mdm/enrolments') {
          boundReads &&= proved
          return route.fulfill({ json: { enrolments: [], nextCursor: null } })
        }
        if (pathname === '/api/v1/mdm/ade-devices') {
          boundReads &&= proved
          return route.fulfill({ json: ownerReadResponseFixtures['ade.list'] })
        }
        if (pathname === '/api/v1/inventory/homebrew/package-rollups') {
          boundReads &&= proved
          return route.fulfill({ json: { items: [], truncated: false } })
        }
        if (pathname === '/api/v1/device-groups') {
          boundReads &&= proved
          return route.fulfill({ json: { items: [group], nextCursor: null } })
        }
        if (pathname === '/api/v1/devices') {
          boundReads &&= proved
          if (searchParams.has('cursor')) {
            continued += 1
            return refusal === null
              ? route.fulfill({ json: { ...firstPage, items: [nextDevice] } })
              : route.fulfill({ status: refusal })
          }
          return route.fulfill({
            json: { ...firstPage, items: [device], nextCursor: 'fixture-next' },
          })
        }
        return route.fulfill({ status: 503 })
      })
      await page.goto(url)
      const dialog = page.getByRole('dialog', { name: 'Search BrewMDM' })
      const openSearch = page.getByRole('button', { name: /^Search / })
      await openSearch.click({ timeout: 30_000 })
      const input = dialog.getByRole('combobox')
      const deviceRow = dialog.getByRole('option', { name: /Lifecycle Mac/ })
      const groupRow = dialog.getByRole('option', { name: /Lifecycle group/ })
      const continuation = dialog.getByRole('button', {
        name: 'Load more devices',
      })
      await input.fill('lifecycle')
      await expect(deviceRow).toBeVisible()
      await expect(groupRow).toBeVisible()
      expect(boundView && boundReads).toBe(true)
      await continuation.click()
      await expect(
        dialog.getByRole('option', { name: /Lifecycle second Mac/ }),
      ).toBeVisible()
      await expect(deviceRow).toBeVisible()
      await expect(groupRow).toBeVisible()
      await input.press('Escape')

      // A second tab receives a new cookie. The first tab's normal refresh
      // must use it and allow search to continue under the refreshed view.
      fixtureProof = 'fixture-search-renewed-csrf'
      const secondTab = await page.context().newPage()
      await secondTab.addInitScript((value) => {
        document.cookie = `__Host-brewmdm-csrf=${value}; Path=/; Secure`
      }, fixtureProof)
      await secondTab.goto(url)
      await expect(
        secondTab.getByRole('button', { name: /^Search / }),
      ).toBeVisible({ timeout: 30_000 })
      expect(secondTabRead).toBe(true)
      await secondTab.close()

      const footer = page.locator('[data-slot="app-shell-sidebar-footer"]')
      const menu = footer
        .locator('summary')
        .filter({ hasText: 'Fixture operator' })
      await menu.click()
      await footer.getByRole('button', { name: 'Refresh session' }).click()
      await expect(footer.getByRole('status')).toHaveText(
        'Your session was refreshed.',
      )
      expect(refreshed).toBe(true)
      await menu.click()
      await openSearch.click()
      await input.fill('lifecycle')
      await expect(deviceRow).toBeVisible()
      await expect(groupRow).toBeVisible()

      for (const [index, status] of [403, 401].entries()) {
        refusal = status
        await input.fill(index === 0 ? 'Lifecycle' : 'LIFECYCLE')
        await expect(deviceRow).toBeVisible()
        await expect(groupRow).toBeVisible()
        await continuation.click()
        await expect(dialog.getByRole('status')).toHaveText(
          'Search is temporarily unavailable.',
        )
        expect(continued).toBe(index + 2)
        expect(boundReads).toBe(true)
        await expect(deviceRow).toHaveCount(0)
        await expect(groupRow).toHaveCount(0)
        await expect(continuation).toHaveCount(0)
      }
      await expect.poll(() => rechecked).toBe(true)
      expect(boundView).toBe(true)
      await input.press('Escape')
      await menu.click()
      await footer.getByRole('button', { name: 'Sign out' }).click()
      await expect(
        page.getByRole('heading', { name: 'Sign in', exact: true }),
      ).toBeVisible()
      await expect(dialog).toHaveCount(0)
    })
  },
)

// #1567 AC2: a signed-in console whose session the server has ended (here an
// Owner shortened the idle timeout) re-reads the session on the next refused
// read and lands on the sign-in page saying why.
test(
  'a session ended by its idle timeout lands on the sign-in page saying why',
  { timeout: 60_000 },
  async () => {
    await withConsole(async (page, url) => {
      let ended = false
      await page.route('**/api/v1/**', async (route) => {
        const path = new URL(route.request().url()).pathname
        if (path === '/api/v1/session') {
          return route.fulfill({
            json: ended
              ? { ...anonymousSession, endReason: 'idle-timeout' }
              : operatorSession,
          })
        }
        return route.fulfill({ status: ended ? 401 : 503, json: {} })
      })
      await page.goto(url)
      const footer = page.locator('[data-slot="app-shell-sidebar-footer"]')
      const menu = footer.locator('summary').filter({
        has: page.getByText('Fixture operator', { exact: true }),
      })
      // The dev server compiles the console on its first request.
      await expect(menu).toBeVisible({ timeout: 30_000 })
      ended = true
      // The refused refresh re-reads the session, which has ended.
      await menu.click()
      await footer.getByRole('button', { name: 'Refresh session' }).click()
      await expect(
        page.getByRole('heading', { name: 'Sign in', exact: true }),
      ).toBeVisible()
      await expect(
        page.getByRole('status').filter({
          hasText:
            'You were signed out because your session was inactive for too long.',
        }),
      ).toBeVisible()
      await expect(page.getByText('No active browser session.')).toHaveCount(0)
    })
  },
)

// #1567 AC2: opening the console with a session that reached its absolute
// lifetime shows the sign-in page with that reason.
test(
  'a session past its absolute lifetime opens on the sign-in page saying why',
  { timeout: 60_000 },
  async () => {
    await withConsole(async (page, url) => {
      await page.route('**/api/v1/**', async (route) => {
        const path = new URL(route.request().url()).pathname
        if (path === '/api/v1/session') {
          return route.fulfill({
            json: { ...anonymousSession, endReason: 'absolute-lifetime' },
          })
        }
        return route.fulfill({ status: 401, json: {} })
      })
      await page.goto(url)
      await expect(
        page.getByRole('heading', { name: 'Sign in', exact: true }),
      ).toBeVisible({ timeout: 30_000 })
      await expect(
        page.getByRole('status').filter({
          hasText:
            'You were signed out because your session reached its maximum length.',
        }),
      ).toBeVisible()
    })
  },
)

// A plain anonymous visit says nothing about a timeout.
test(
  'an anonymous visit with no ended session shows no timeout message',
  { timeout: 60_000 },
  async () => {
    await withConsole(async (page, url) => {
      await page.route('**/api/v1/**', async (route) => {
        const path = new URL(route.request().url()).pathname
        if (path === '/api/v1/session')
          return route.fulfill({ json: anonymousSession })
        return route.fulfill({ status: 401, json: {} })
      })
      await page.goto(url)
      await expect(page.getByText('No active browser session.')).toBeVisible({
        timeout: 30_000,
      })
      await expect(page.getByText('You were signed out because')).toHaveCount(0)
    })
  },
)

test(
  'a failed session check gives a next step and retry restores sign-in',
  { timeout: 60_000 },
  async () => {
    await withConsole(async (page, url) => {
      let available = false
      await page.route('**/api/v1/session', (route) =>
        available
          ? route.fulfill({ json: anonymousSession })
          : route.fulfill({ status: 503, json: {} }),
      )
      await page.goto(url)
      const alert = page.getByRole('alert')
      await expect(alert).toContainText(/check your connection/i)
      const signIn = page.getByRole('button', {
        name: 'Sign in with organisation account',
      })
      await expect(signIn).toHaveCount(0)
      available = true
      await alert.getByRole('button', { name: 'Try again' }).click()
      await expect(signIn).toBeVisible()
      await expect(alert).toHaveCount(0)
    })
  },
)
