import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import postureFixture from '../mdm-posture/fleet.fixture.json' with { type: 'json' }

const now = '2026-11-02T12:00:00Z'
const recent = '2026-11-02T11:30:00Z'
const old = '2026-10-30T11:30:00Z'
const empty = {
  liveness: {
    current: 0,
    stale: 0,
    neverSeen: 0,
    retired: 0,
    observedAt: null,
  },
  outdatedPackages: { count: 0, observedAt: null, packages: [] },
}
const mdm = { agentOnly: 0, mdmOnly: 1, dualChannel: 0 }
const checkedIn = {
  ...empty,
  liveness: {
    ...empty.liveness,
    current: 1,
    currentByManagement: mdm,
    observedAt: recent,
  },
}
const declarationReport = {
  invalid: 0,
  firstIdentifier: null,
  observedAt: recent,
}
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
    `Dashboard separates fleet check-ins from declaration evidence (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const page = await browser.newPage({
        colorScheme,
        viewport: { width: 1280, height: 900 },
      })
      t.after(() => page.close())
      const check = expect.configure({ timeout: 10_000 })
      let snapshot = checkedIn
      await page.clock.setFixedTime(new Date(now))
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
                absoluteExpiresAt: '2026-11-02T15:00:00Z',
                idleExpiresAt: '2026-11-02T14:00:00Z',
                capabilities: ['fleet.read'],
              },
            })
          case '/api/v1/oidc/connection':
            return route.fulfill({
              json: ownerFixture.ownerResponses.getOIDCConnection,
            })
          case '/api/v1/dashboard':
            return snapshot === null
              ? route.fulfill({ status: 503, json: {} })
              : route.fulfill({ json: snapshot })
          case '/api/v1/mdm/credential-alarms':
            return route.fulfill({ json: { asOf: now, alarms: [] } })
          case '/api/v1/posture/devices':
            return route.fulfill({ json: postureFixture })
          default:
            return route.fulfill({ status: 503, json: {} })
        }
      })
      await page.goto(origin, { waitUntil: 'domcontentloaded' })
      const content = page.locator('#console-content')
      const noIssues = content.getByText('No issues recorded', { exact: true })
      const noObservations = content.getByText('No fleet observations yet', {
        exact: true,
      })
      await check(page.locator('html')).toHaveAttribute(
        'data-theme',
        colorScheme,
      )
      await check(content.getByRole('heading', { level: 1 })).toHaveText(
        'Fleet health',
      )
      await check(
        content.getByText('0 agent only · 1 MDM only · 0 agent + MDM').first(),
      ).toBeVisible()
      await check(
        content.getByText('Partial evidence', { exact: true }),
        'Missing device-reported declaration status must make fleet coverage partial',
      ).toBeVisible()
      await check(noIssues).toHaveCount(0)
      await content
        .getByRole('link', { name: 'Review device posture', exact: true })
        .click()
      await check(page).toHaveURL(/\/compliance\/device-posture$/u)
      await check(
        content.getByRole('table', { name: 'Devices', exact: true }),
      ).toBeVisible()

      snapshot = { ...checkedIn, mdmDeclarations: declarationReport }
      await page
        .getByRole('complementary')
        .getByRole('navigation')
        .getByRole('link', { name: 'Dashboard', exact: true })
        .click()
      await check(noIssues).toBeVisible()
      await check(
        content.getByRole('link', {
          name: 'Review device posture',
          exact: true,
        }),
      ).toHaveCount(0)

      const reload = async (next) => {
        snapshot = next
        await page.reload({ waitUntil: 'domcontentloaded' })
      }
      await reload({
        ...empty,
        liveness: {
          ...empty.liveness,
          stale: 1,
          staleByManagement: mdm,
          observedAt: old,
        },
        mdmDeclarations: declarationReport,
      })
      await check(
        content.getByText('Older evidence', { exact: true }),
      ).toBeVisible()
      const staleRow = content
        .getByRole('table', { name: 'Attention findings' })
        .getByRole('row')
        .filter({ hasText: 'Stale devices' })
      await check(
        staleRow.getByRole('link', { name: 'Stale devices' }),
      ).toHaveAttribute('href', '/devices?liveness=stale&showHidden=1')
      await check(staleRow.locator('time')).toHaveAttribute(
        'datetime',
        new Date(old).toISOString(),
      )
      await check(
        staleRow.getByText('Agent activity and MDM check-ins'),
      ).toBeVisible()

      await reload(null)
      await check(
        content.getByText('Fleet read failed', { exact: true }),
      ).toBeVisible()
      await check(noIssues).toHaveCount(0)
      await check(noObservations).toHaveCount(0)
      snapshot = empty
      await content
        .getByRole('button', { name: 'Try again', exact: true })
        .click()
      await check(noObservations).toBeVisible()
      await check(noIssues).toHaveCount(0)
    },
  )
}
