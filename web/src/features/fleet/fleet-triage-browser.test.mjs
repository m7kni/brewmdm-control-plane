import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import mdmFixture from '../../../../internal/httpapi/testdata/mdm-enrolment-read/list.json' with { type: 'json' }
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import postureFixture from '../mdm-posture/fleet.fixture.json' with { type: 'json' }

const owner = ownerFixture.ownerResponses
const agent = {
  ...owner.listDevices.items[0],
  deviceName: 'Triage Mac',
  logicalName: null,
}
const stalePosture = postureFixture.devices.find(
  (device) => device.verdict.state === 'stale',
)
const mdm = {
  ...mdmFixture.enrolments[0],
  enrolmentId: stalePosture.enrolmentId,
  platform: 'macos',
  modelFamily: 'Mac',
  deviceName: 'Triage MDM Mac',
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

function serveConsole(page, mode, beforeDevices = async () => {}) {
  return page.route('**/api/v1/**', async (route) => {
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
      case '/api/v1/dashboard':
        return route.fulfill({ json: owner.getFleetDashboard })
      case '/api/v1/mdm/credential-alarms':
        return route.fulfill({
          json: { asOf: postureFixture.asOf, alarms: [] },
        })
      case '/api/v1/devices':
        await beforeDevices(new URL(route.request().url()))
        return mode() === 'fleet-failed'
          ? route.fulfill({ json: {}, status: 503 })
          : route.fulfill({
              json: {
                ...owner.listDevices,
                items: mode() === 'empty' ? [] : [agent],
              },
            })
      case '/api/v1/mdm/enrolments':
        return route.fulfill({
          json: {
            ...mdmFixture,
            enrolments: mode() === 'empty' ? [] : [mdm],
          },
        })
      case '/api/v1/posture/devices':
        return mode() === 'posture-failed'
          ? route.fulfill({ json: {}, status: 503 })
          : route.fulfill({
              json: {
                ...postureFixture,
                complete: mode() !== 'partial',
              },
            })
      default:
        return route.fulfill({ json: {}, status: 503 })
    }
  })
}

for (const colorScheme of ['light', 'dark']) {
  test(
    `triage distinguishes missing evidence from an unavailable read (${colorScheme})`,
    { timeout: 60_000 },
    async (t) => {
      const page = await browser.newPage({
        colorScheme,
        viewport: { width: 1280, height: 900 },
      })
      t.after(() => page.close())
      const check = expect.configure({ timeout: 10_000 })
      let mode = 'complete'
      await serveConsole(page, () => mode)
      await page.goto(origin, { waitUntil: 'domcontentloaded' })
      const rail = page.getByRole('complementary').getByRole('navigation')
      const devices = rail.getByRole('link', { name: 'Devices', exact: true })
      await check(devices).toBeVisible()
      await devices.click()
      const views = page.getByRole('navigation', { name: 'Device views' })
      await views.getByRole('link', { name: 'Triage', exact: true }).click()
      await check(page).toHaveURL(/\/devices\?view=triage$/u)
      await check(page.locator('html')).toHaveAttribute(
        'data-theme',
        colorScheme,
      )
      const table = page.getByRole('table', {
        name: 'Devices by follow-up priority',
      })
      const rowFor = (name) =>
        table
          .getByRole('row')
          .filter({ has: page.getByRole('link', { name, exact: true }) })
      const agentRow = rowFor('Triage Mac')
      const mdmRow = rowFor('Triage MDM Mac')
      const compliance = (row) => row.locator('[data-label="Compliance"]')
      await check(compliance(agentRow)).toHaveText('Not evaluated')
      await check(compliance(mdmRow)).toHaveText('Stale')
      await check(mdmRow.getByRole('link')).toHaveAttribute(
        'href',
        `/devices/enrolments/${mdm.enrolmentId}`,
      )

      const refresh = async (next) => {
        mode = next
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      }
      await refresh('partial')
      await check(
        page.getByText(/Compliance covers part of the fleet only/u),
      ).toBeVisible()
      await check(
        compliance(agentRow),
        'Partial posture is not proof that the device was not evaluated',
      ).toHaveText('Not confirmed')
      await check(compliance(mdmRow)).toHaveText('Stale')
      for (const [row, source, observedAt] of [
        [agentRow, 'Agent activity', agent.lastSeenAt],
        [mdmRow, 'MDM check-in', mdm.lastSeenAt],
      ]) {
        const contact = row.getByRole('cell').filter({ hasText: source })
        await check(contact.locator('time')).toHaveAttribute(
          'datetime',
          new Date(observedAt).toISOString(),
        )
      }

      await refresh('posture-failed')
      await check(compliance(agentRow)).toHaveText('Not available')
      await check(compliance(mdmRow)).toHaveText('Not available')

      // Re-enter through the normal link to exercise a failed first device read,
      // rather than the query boundary's retained-data state on refresh.
      await views.getByRole('link', { name: 'Full list' }).click()
      mode = 'fleet-failed'
      await views.getByRole('link', { name: 'Triage', exact: true }).click()
      await check(
        page.getByText('The devices could not be loaded', { exact: true }),
      ).toBeVisible()
      await check(table).toHaveCount(0)
      await check(
        page.getByText('No devices yet', { exact: true }),
      ).toHaveCount(0)
      mode = 'empty'
      await page.getByRole('button', { name: 'Try again', exact: true }).click()
      await check(
        page.getByText('No devices yet', { exact: true }),
      ).toBeVisible()

      await rail.getByRole('link', { name: 'Dashboard', exact: true }).click()
      await page
        .getByRole('link', {
          name: 'Previous triage (includes inactive records)',
          exact: true,
        })
        .click()
      await check(page).toHaveURL(/\/devices\?view=triage&filter=attention$/u)
      await check(
        page.getByRole('heading', { name: 'Fleet triage', exact: true }),
      ).toBeVisible()
    },
  )
}

test(
  'device search keeps the cursor while each result loads',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const waiting = new Map()
    let release = () => {}
    const held = new Promise((resolve) => (release = resolve))
    t.after(() => release())
    const searched = (value) =>
      new Promise((resolve) => waiting.set(value, resolve))
    await serveConsole(
      page,
      () => 'complete',
      async (url) => {
        const value = url.searchParams.get('search')
        if (value === null) return
        waiting.get(value)?.()
        await held
      },
    )
    await page.goto(`${origin}/devices`, { waitUntil: 'domcontentloaded' })
    await check(
      page.getByRole('link', { name: 'Triage Mac', exact: true }),
    ).toBeVisible()
    const search = page.getByPlaceholder(
      'Name, model, serial, ID, or device details',
    )
    await search.click()

    const first = searched('T')
    await page.keyboard.type('T')
    await first
    await check(
      page.getByRole('link', { name: 'Triage Mac', exact: true }),
    ).toHaveCount(0)
    await expect(search).toBeFocused()

    const second = searched('Tri')
    await page.keyboard.type('ri')
    await second
    await expect(search).toHaveValue('Tri')
    release()
    await check(
      page.getByRole('link', { name: 'Triage Mac', exact: true }),
    ).toBeVisible()
    await expect(search).toBeFocused()
    await check(page).toHaveURL(/[?&]search=Tri(?:&|$)/u)
  },
)
