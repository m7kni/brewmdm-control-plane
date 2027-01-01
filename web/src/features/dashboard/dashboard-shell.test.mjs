import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const dashboardPath = '/api/v1/dashboard'
const alarmPath = '/api/v1/mdm/credential-alarms'
const pushStatusPath = '/api/v1/mdm/onboarding/status'
const expired = {
  expiresAt: '2026-11-01T00:00:00Z',
  observedAt: '2026-11-01T01:00:00Z',
}
const renewed = {
  expiresAt: '2027-11-01T00:00:00Z',
  observedAt: '2026-11-02T02:00:00Z',
}
const oldAlarm = {
  asOf: '2026-11-02T01:00:00Z',
  alarms: [
    {
      kind: 'push-certificate',
      expiresAt: expired.expiresAt,
      window: 'expired',
      recordedAt: '2026-11-02T00:00:00Z',
    },
  ],
}
const cleared = { asOf: '2026-11-02T03:00:00Z', alarms: [] }
const fleet = ownerFixture.ownerResponses.getFleetDashboard
const refreshedPackage = 'homebrew/core/fixture-refresh'
const refreshedFleet = {
  ...fleet,
  outdatedPackages: {
    ...fleet.outdatedPackages,
    packages: [
      { ...fleet.outdatedPackages.packages[0], identity: refreshedPackage },
    ],
  },
}
const fixture = '/src/features/dashboard/dashboard-shell.fixture.html'
let server
let browser
let origin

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

async function mount(
  t,
  { owner = false, holdPushStatus = false, appleMDMDisabled = false } = {},
) {
  const page = await browser.newPage({ timezoneId: 'America/New_York' })
  t.after(() => page.close())
  const pending = new Map([
    [dashboardPath, []],
    [alarmPath, []],
    ...(holdPushStatus ? [[pushStatusPath, []]] : []),
  ])
  await page.addInitScript(() => {
    document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
  })
  let pushStatusRequests = 0
  let alarmRequests = 0
  await page.route('**/api/v1/**', async (route) => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/v1/session')
      return route.fulfill({ json: ownerFixture.authResponses.getSession })
    if (path === '/api/v1/oidc/connection')
      return route.fulfill({
        json: ownerFixture.ownerResponses.getOIDCConnection,
      })
    if (path === pushStatusPath) {
      pushStatusRequests += 1
      if (!holdPushStatus) return route.fulfill({ json: {}, status: 503 })
    }
    if (path === alarmPath) {
      alarmRequests += 1
      if (appleMDMDisabled) return route.fulfill({ status: 404, json: {} })
    }
    const queue = pending.get(path)
    if (queue === undefined) return route.fulfill({ json: { items: [] } })
    queue.push(route)
  })
  await page.clock.install({ time: new Date('2026-11-02T04:00:00Z') })
  const params = new URLSearchParams()
  if (owner) params.set('owner', '')
  if (appleMDMDisabled) params.set('apple-mdm-disabled', '')
  await page.goto(origin + fixture + '?' + params, { waitUntil: 'commit' })
  await expect(
    page.getByRole('heading', { name: 'Fleet health', exact: true }),
  ).toBeVisible({ timeout: 15_000 })
  await page.clock.pauseAt(
    new Date((await page.evaluate(() => Date.now())) + 1000),
  )

  const waitForRead = (path) =>
    expect
      .poll(() => pending.get(path).length, { message: `pending ${path}` })
      .toBe(1)
  return {
    page,
    pushStatusRequests: () => pushStatusRequests,
    alarmRequests: () => alarmRequests,
    waitForRead,
    async settle(path, json, status = 200) {
      await waitForRead(path)
      const route = pending.get(path).shift()
      const [response] = await Promise.all([
        page.waitForResponse(
          (response) =>
            new URL(response.url()).pathname === path &&
            response.status() === status,
        ),
        route.fulfill({ json, status }),
      ])
      await response.finished()
    },
    refresh: () =>
      page.evaluate(() =>
        document.dispatchEvent(new Event('visibilitychange')),
      ),
    strip: page.getByRole('region', {
      name: 'Platform health needs attention',
    }),
    ok: page.getByRole('link', { name: /^Platform health OK/u }),
    renewal: page.getByText('Expired, renewal required', { exact: true }),
  }
}

test('shell health skips unconfigured Apple alarms, even after refresh', async (t) => {
  const { page, settle, ok, refresh, alarmRequests } = await mount(t, {
    appleMDMDisabled: true,
  })
  await settle(dashboardPath, {
    ...fleet,
    liveness: { ...fleet.liveness, linuxOnly: true },
  })
  await expect(ok).toBeVisible({ timeout: 3000 })
  await refresh()
  await page.clock.runFor(31_000)
  await expect(ok).toBeVisible()
  if (alarmRequests() !== 0) throw new Error('Unexpected Apple alarm read')
})

test('a missing alarm route remains a fault when Apple MDM is configured', async (t) => {
  const { page, settle } = await mount(t)
  await settle(alarmPath, {}, 404)
  await expect(
    page.getByRole('link', { name: /^Platform health unavailable/u }),
  ).toBeVisible()
})

test(
  'mounted Dashboard does not publish a fleet reply issued before shared refusal',
  { timeout: 30_000 },
  async (t) => {
    const { page, settle, refresh, ok, waitForRead } = await mount(t)
    const oldPackage = page.getByRole('link', {
      name: 'homebrew/core/tree',
      exact: true,
    })
    // The refusal coverage badge also starts with "Fleet read".
    const snapshot = page
      .locator('header', {
        has: page.getByRole('heading', { name: 'Fleet health', exact: true }),
      })
      .getByRole('status')
    const refused = page.getByText(
      /This session is not permitted to read fleet observations/u,
    )
    await waitForRead(dashboardPath)
    await settle(alarmPath, {}, 403)
    await expect(
      page.getByRole('link', { name: /^Platform health unavailable/u }),
    ).toBeVisible()
    await settle(dashboardPath, fleet)
    await expect(refused.or(snapshot).first()).toBeVisible()
    await expect(snapshot).toHaveCount(0)
    await expect(refused).toBeVisible()
    await expect(oldPackage).toHaveCount(0)
    await refresh()
    await settle(alarmPath, {}, 503)
    await refresh()
    await settle(alarmPath, cleared)
    await expect(ok).toBeVisible()
    // The post-refusal Dashboard request is still held; only the old one could show here.
    await expect(snapshot).toHaveCount(0)
    await expect(oldPackage).toHaveCount(0)
    await settle(dashboardPath, fleet)
    await expect(snapshot).toBeVisible()
    await page
      .getByText('Device counts, package details and observation sources')
      .click()
    await expect(oldPackage).toBeVisible()
    const readAt = await page.evaluate(() => new Date().toISOString())
    const time = snapshot.locator('time')
    await expect(snapshot).toContainText(/^Fleet read /u)
    await expect(time).toHaveAttribute('datetime', readAt)
    await expect(time).toHaveText('1 Nov 2026, 23:00')
    await expect(time).toHaveAttribute(
      'title',
      '2 Nov 2026, ' + readAt.slice(11, 19) + ' UTC',
    )
  },
)

test(
  'mounted Dashboard and shell agree when newer push metadata supersedes an old alarm',
  { timeout: 30_000 },
  async (t) => {
    const { page, settle, strip, ok, renewal } = await mount(t)
    const expiredWarning = strip.getByText(
      'MDM push certificate has expired.',
      { exact: true },
    )
    await settle(alarmPath, oldAlarm)
    await expect(expiredWarning).toBeVisible()
    await settle(dashboardPath, { ...fleet, mdmPushExpiry: renewed })
    await expect(
      page.getByText('Expiry recorded for the current push certificate.', {
        exact: true,
      }),
    ).toBeVisible()
    await expect(renewal).toHaveCount(0)
    await expect(expiredWarning).toHaveCount(0)
    await expect(ok).toBeVisible()

    // The other page has only the shell's alarm read, not the Dashboard record.
    await page.getByRole('link', { name: 'Leave Dashboard' }).click()
    await expect(
      page.getByRole('heading', { name: 'Other console page' }),
    ).toBeVisible()
    await expect(expiredWarning).toBeVisible()
  },
)

test(
  'mounted Dashboard keeps the Owner push credential warning after commissioning',
  { timeout: 30_000 },
  async (t) => {
    const operator = await mount(t)
    await operator.settle(alarmPath, cleared)
    await operator.settle(dashboardPath, { ...fleet, mdmPushExpiry: renewed })
    await expect(operator.ok).toBeVisible()
    await expect(
      operator.page.getByText(
        'Expiry recorded for the current push certificate.',
      ),
    ).toBeVisible()
    expect(operator.pushStatusRequests()).toBe(0)
    await expect(
      operator.page.getByText(/The push credential is unavailable/u),
    ).toHaveCount(0)
    await expect(
      operator.page.getByRole('link', { name: 'Review push certificate' }),
    ).toHaveCount(0)

    const { page, settle, ok, renewal } = await mount(t, {
      owner: true,
      holdPushStatus: true,
    })
    await settle(alarmPath, cleared)
    await settle(dashboardPath, { ...fleet, mdmPushExpiry: renewed })
    await settle(pushStatusPath, {
      readAt: '2026-11-02T04:00:00Z',
      certificate: {
        status: 'active',
        topic: 'com.apple.mgmt.fixture',
        expiresAt: renewed.expiresAt,
        accountHint: null,
      },
      pending: false,
      readiness: {
        assetOriginConfigured: true,
        hostedAssetKeyLoaded: true,
        scepAuthorityReady: true,
        signingCredentialAvailable: true,
        pushCredentialReady: false,
      },
    })
    await expect(ok).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Set up BrewMDM' }),
    ).toHaveCount(0)
    await expect(renewal).toHaveCount(0)
    const finding = page
      .getByRole('region', { name: 'Attention findings' })
      .getByRole('row')
      .filter({ hasText: /The push credential is unavailable/u })
    await expect(finding).toHaveCount(1)
    await expect(
      finding.getByText('Push certificate status read'),
    ).toBeVisible()
    await expect(
      finding.getByRole('link', {
        name: 'Review push certificate',
        exact: true,
      }),
    ).toHaveAttribute('href', '/settings/mdm-onboarding')
  },
)

test(
  'mounted Dashboard retires the renewal prompt when a newer successful alarm read clears it',
  { timeout: 30_000 },
  async (t) => {
    const { page, settle, refresh, strip, ok, renewal } = await mount(t, {
      owner: true,
    })
    const prompt = page.getByText(/Renew it to restore contact/u)
    const renewLink = page
      .getByRole('link', { name: /Apple push certificate/u })
      .and(page.locator('a[href="/settings/mdm-onboarding"]'))
    await settle(alarmPath, oldAlarm)
    await settle(dashboardPath, { ...fleet, mdmPushExpiry: expired })
    const expiredFinding = strip.getByRole('listitem').filter({
      hasText: /^MDM push certificate has expired\.(?:\s|$)/u,
    })
    await expect(expiredFinding).toBeVisible()
    await expect(
      expiredFinding.getByRole('link', { name: 'Review', exact: true }),
    ).toBeVisible()
    await expect(renewal).toBeVisible()
    await expect(prompt).toBeVisible()
    await expect(renewLink).toBeVisible()

    await refresh()
    await settle(alarmPath, {}, 503)
    await expect(
      page.getByText(
        'Credential alarms could not be refreshed. The last read is retained.',
      ),
    ).toBeVisible()
    await expect(renewal).toBeVisible()
    await settle(dashboardPath, { ...fleet, mdmPushExpiry: expired })

    await refresh()
    await settle(alarmPath, cleared)
    await expect(strip).toHaveCount(0)
    await expect(renewal).toHaveCount(0)
    await expect(prompt).toHaveCount(0)
    await expect(renewLink).toHaveCount(0)
    await expect(
      page.getByRole('link', { name: /^Platform health unavailable/u }),
    ).toBeVisible()
    await expect(
      page.getByText('Partial evidence', { exact: true }),
    ).toBeVisible()
    await settle(dashboardPath, { ...refreshedFleet, mdmPushExpiry: expired })
    await page
      .getByText('Device counts, package details and observation sources')
      .click()
    await expect(
      page.getByRole('link', { name: refreshedPackage, exact: true }),
    ).toBeVisible()
    await expect(renewal).toHaveCount(0)
    await expect(prompt).toHaveCount(0)

    await refresh()
    await settle(alarmPath, cleared)
    await settle(dashboardPath, { ...fleet, mdmPushExpiry: renewed })
    await expect(
      page.getByText('Expiry recorded for the current push certificate.', {
        exact: true,
      }),
    ).toBeVisible()
    await expect(prompt).toHaveCount(0)
    await expect(renewLink).toHaveCount(0)
    await expect(ok).toBeVisible()
  },
)
