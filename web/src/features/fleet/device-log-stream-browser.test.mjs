import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect as playwrightExpect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import fixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const expect = playwrightExpect.configure({ timeout: 10_000 })
const owner = fixture.ownerResponses
const device = owner.getDevice
const devicePath = `/api/v1/devices/${device.id}`
const streamPath = `${devicePath}/endpoint-log-stream`
const recordsPath = `${streamPath}/records`
const csrf = 'fixture'

const diagnosticsDefaults = {
  levels: { daemon: 'info', containment: 'info', rootHelper: 'info' },
  issuedAt: Date.parse('2099-01-02T00:00:00Z') / 1000,
  expiresAt: Date.parse('2099-01-02T01:00:00Z') / 1000,
  source: 'default',
}

const emptyPage = { deviceId: device.id, items: [], nextCursor: null }
const staticReads = new Map([
  ['/api/v1/oidc/connection', owner.getOIDCConnection],
  ['/api/v1/dashboard', owner.getFleetDashboard],
  ['/api/v1/devices', owner.listDevices],
  ['/api/v1/mdm/enrolments', { enrolments: [], nextCursor: null }],
  [devicePath, device],
  [`${devicePath}/inventory/homebrew`, owner.getHomebrewInventory],
  [`${devicePath}/compliance/homebrew`, owner.getHomebrewCompliance],
  [
    `${devicePath}/inventory/homebrew/history`,
    owner.getHomebrewInventoryHistory,
  ],
  [
    `${devicePath}/compliance/homebrew/history`,
    owner.getHomebrewComplianceHistory,
  ],
  [`${devicePath}/timeline`, owner.getDeviceTimeline],
  [`${devicePath}/packages/adoption`, owner.getPackageAdoption],
  [`${devicePath}/endpoint-update`, { assignment: null }],
  ['/api/v1/diagnostics-levels', diagnosticsDefaults],
  [`${devicePath}/diagnostics-levels`, diagnosticsDefaults],
  ['/api/v1/external-device-metadata/providers', { providers: [] }],
  [
    `${devicePath}/custodians`,
    {
      ...emptyPage,
      directory: { holder: 'unassigned', current: null, history: [] },
    },
  ],
  [`${devicePath}/notes`, emptyPage],
])

let server
let browser
let origin

test.before(async () => {
  server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
})

test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function openAttributes(t, capabilities, handlers = {}) {
  const context = await browser.newContext({
    serviceWorkers: 'block',
    viewport: { width: 1440, height: 900 },
  })
  t.after(() => context.close())
  const session = {
    ...fixture.authResponses.getSession,
    role: 'custom',
    ownerAuthority: false,
    capabilities,
    idleExpiresAt: '2099-01-01T01:00:00Z',
    absoluteExpiresAt: '2099-01-01T02:00:00Z',
  }
  const streamRequests = []
  const recordQueries = []
  let configuration = handlers.initialConfiguration ?? {
    state: 'disabled',
    revision: 0,
  }

  await context.route('**/*', (route) => {
    const request = route.request()
    const { origin: target, pathname, searchParams } = new URL(request.url())
    if (target !== origin) return route.abort()
    if (!pathname.startsWith('/api/')) return route.continue()

    const method = request.method()
    const headers = request.headers()
    if (pathname === streamPath) {
      streamRequests.push({
        method,
        csrf: headers['x-csrf-token'],
        contentType: headers['content-type'],
        idempotencyKey: headers['idempotency-key'],
        body: method === 'PUT' ? request.postDataJSON() : null,
      })
      if (method === 'GET') {
        const override = handlers.onGet?.(streamRequests.length, configuration)
        if (override !== undefined) return override(route)
        return route.fulfill({ json: { configuration } })
      }
      if (method === 'PUT') {
        const result = handlers.onPut?.(request.postDataJSON(), configuration)
        if (result?.status === 409) {
          configuration = result.nextConfiguration
          return route.fulfill({ status: 409, json: { error: 'conflict' } })
        }
        const body = request.postDataJSON()
        const issued = new Date('2099-01-02T00:00:00Z')
        const expires = new Date(
          issued.getTime() + body.expiresInSeconds * 1000,
        )
        configuration = {
          state: body.state,
          revision: body.expectedRevision + 1,
          issuedAt: issued.toISOString(),
          expiresAt: expires.toISOString(),
        }
        return route.fulfill({ json: { configuration } })
      }
      return route.fulfill({ status: 405 })
    }

    if (pathname === recordsPath) {
      const query = {
        method,
        csrf: headers['x-csrf-token'],
        contentType: headers['content-type'],
        idempotencyKey: headers['idempotency-key'],
        params: Object.fromEntries(searchParams.entries()),
      }
      recordQueries.push(query)
      if (method !== 'GET') return route.fulfill({ status: 405 })
      if (handlers.onQueryRoute !== undefined) {
        return handlers.onQueryRoute(route, query)
      }
      return route.fulfill({
        json: handlers.onQuery?.(query) ?? { records: [], truncated: false },
      })
    }

    if (method === 'POST' && pathname === `${devicePath}/notes/search`) {
      return route.fulfill({ json: emptyPage })
    }
    if (method !== 'GET') return route.fulfill({ status: 405 })
    if (pathname === '/api/v1/session') {
      return route.fulfill({
        headers: {
          'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
        },
        json: session,
      })
    }
    return staticReads.has(pathname)
      ? route.fulfill({ json: staticReads.get(pathname) })
      : route.fulfill({ status: 404 })
  })

  const page = await context.newPage()
  page.setDefaultTimeout(10_000)
  await page.goto(origin, { waitUntil: 'domcontentloaded' })
  await page
    .getByRole('complementary')
    .getByRole('navigation')
    .getByRole('link', { name: 'Devices', exact: true })
    .click()
  const main = page.getByRole('main')
  await main
    .getByRole('table', { name: 'All devices', exact: true })
    .getByRole('link', { name: device.name, exact: true })
    .click()
  await expect(page).toHaveURL(`${origin}/devices/${device.id}?tab=overview`)
  assert.deepEqual(streamRequests, [])
  assert.deepEqual(recordQueries, [])
  await main
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Attributes', exact: true })
    .click()
  await expect(page).toHaveURL(`${origin}/devices/${device.id}?tab=attributes`)
  return { page, main, streamRequests, recordQueries }
}

const timeout = { timeout: 60_000 }

test(
  'session without diagnostics.manage sees no stream panel and makes zero stream requests',
  timeout,
  async (t) => {
    const { main, streamRequests, recordQueries } = await openAttributes(t, [
      'fleet.read',
      'endpoint.update.read',
    ])
    await expect(
      main.getByRole('heading', { name: 'Effective log levels', exact: true }),
    ).toBeVisible()
    await expect(
      main.getByRole('heading', { name: 'Device log stream', exact: true }),
    ).toHaveCount(0)
    assert.deepEqual(streamRequests, [])
    assert.deepEqual(recordQueries, [])
  },
)

test(
  'session with diagnostics.manage configures stream state, handles 409 conflicts, serializes refreshes with writes, and does not poll',
  timeout,
  async (t) => {
    let forceConflict = false
    let holdNextGet = false
    let pendingGet = null
    const { page, main, streamRequests, recordQueries } = await openAttributes(
      t,
      ['fleet.read', 'diagnostics.manage'],
      {
        onGet() {
          if (!holdNextGet) return undefined
          holdNextGet = false
          return (route) => {
            pendingGet = route
          }
        },
        onPut() {
          if (!forceConflict) return undefined
          forceConflict = false
          return {
            status: 409,
            nextConfiguration: {
              state: 'enabled',
              revision: 5,
              issuedAt: '2099-01-02T00:00:00Z',
              expiresAt: '2099-01-02T04:00:00Z',
            },
          }
        },
      },
    )

    await expect(
      main.getByRole('heading', { name: 'Device log stream', exact: true }),
    ).toBeVisible()
    const summary = main.getByLabel('Device log stream configuration', {
      exact: true,
    })
    await expect(summary).toContainText('Disabled')
    await expect(summary).toContainText('Not active')
    await expect(summary).toContainText('0')
    assert.equal(streamRequests.length, 1)
    assert.equal(streamRequests[0].method, 'GET')
    assert.deepEqual(recordQueries, [])

    await page.waitForTimeout(250)
    assert.equal(streamRequests.length, 1)
    assert.deepEqual(recordQueries, [])

    await main
      .getByLabel('Stream duration', { exact: true })
      .selectOption('86400')
    await main
      .getByRole('button', { name: 'Turn on stream', exact: true })
      .click()

    await expect(summary).toContainText('Enabled')
    await expect(summary).toContainText('1')
    assert.equal(streamRequests.length, 2)
    assert.equal(streamRequests[1].method, 'PUT')
    assert.equal(streamRequests[1].idempotencyKey, undefined)
    assert.deepEqual(streamRequests[1].body, {
      state: 'enabled',
      expiresInSeconds: 86400,
      expectedRevision: 0,
    })

    await main
      .getByRole('button', { name: 'Turn off stream', exact: true })
      .click()
    await expect(summary).toContainText('Disabled')
    await expect(summary).toContainText('Not active')
    await expect(summary).toContainText('2')
    assert.deepEqual(streamRequests[2].body, {
      state: 'disabled',
      expiresInSeconds: 86400,
      expectedRevision: 1,
    })

    forceConflict = true
    await main
      .getByRole('button', { name: 'Turn on stream', exact: true })
      .click()
    await expect(
      main.getByRole('alert').filter({ hasText: /Revision conflict/u }),
    ).toBeVisible()
    await expect(summary).toContainText('Enabled')
    await expect(summary).toContainText('5')
    assert.equal(streamRequests.length, 5)
    assert.equal(streamRequests[3].method, 'PUT')
    assert.equal(streamRequests[4].method, 'GET')

    await main
      .getByRole('button', { name: 'Update stream duration', exact: true })
      .click()
    await expect(summary).toContainText('6')
    assert.equal(streamRequests[5].body.expectedRevision, 5)

    holdNextGet = true
    await main
      .getByRole('button', { name: 'Refresh stream state', exact: true })
      .click()
    await expect.poll(() => pendingGet !== null).toBe(true)
    await main
      .getByRole('button', { name: 'Turn off stream', exact: true })
      .click()
    await expect(summary).toContainText('Disabled')
    await expect(summary).toContainText('7')
    await pendingGet.fulfill({
      json: {
        configuration: {
          state: 'enabled',
          revision: 6,
          issuedAt: '2099-01-02T00:00:00Z',
          expiresAt: '2099-01-02T04:00:00Z',
        },
      },
    })
    await page.waitForTimeout(100)
    await expect(summary).toContainText('Disabled')
    await expect(summary).toContainText('7')
    assert.deepEqual(recordQueries, [])
  },
)

test(
  'record view enforces 7-day cap, queries only on submit with filters, and displays truncation notice',
  timeout,
  async (t) => {
    const { main, recordQueries } = await openAttributes(
      t,
      ['fleet.read', 'endpoint.update.read', 'diagnostics.manage'],
      {
        onQuery() {
          return {
            records: [
              {
                deviceId: device.id,
                occurredAt: '2026-08-02T12:00:00Z',
                component: 'daemon',
                event: 'endpoint-update-poll-failed',
                stage: 'resolve',
                cause: 'invalid-response',
                disposition: 'executed-with-admitted-divergence',
              },
            ],
            truncated: true,
          }
        },
      },
    )

    await expect(
      main.getByRole('heading', { name: 'Device log stream', exact: true }),
    ).toBeVisible()
    assert.deepEqual(recordQueries, [])

    await main.getByLabel('Time range', { exact: true }).selectOption('custom')
    await main.getByLabel('From', { exact: true }).fill('2026-08-01T00:00')
    await main.getByLabel('To', { exact: true }).fill('2026-08-09T00:00')
    await main
      .getByRole('button', { name: 'Read records', exact: true })
      .click()
    await expect(
      main.getByRole('alert').filter({ hasText: /7 days/u }),
    ).toBeVisible()
    assert.deepEqual(recordQueries, [])

    await main.getByLabel('To', { exact: true }).fill('2026-08-03T00:00')
    await main.getByLabel('Component', { exact: true }).selectOption('daemon')
    await main
      .getByLabel('Event', { exact: true })
      .selectOption('endpoint-update-poll-failed')
    await main.getByLabel('Stage', { exact: true }).selectOption('resolve')
    await main
      .getByLabel('Cause', { exact: true })
      .selectOption('resolve-content-type')
    await main
      .getByLabel('Result', { exact: true })
      .selectOption('executed-with-admitted-divergence')
    assert.deepEqual(recordQueries, [])

    await main
      .getByRole('button', { name: 'Read records', exact: true })
      .click()
    assert.equal(recordQueries.length, 1)
    assert.equal(recordQueries[0].contentType, undefined)
    assert.equal(recordQueries[0].idempotencyKey, undefined)
    const params = recordQueries[0].params
    assert.equal(
      Date.parse(params.to) - Date.parse(params.from),
      2 * 86_400 * 1000,
    )
    assert.equal(params.component, 'daemon')
    assert.equal(params.event, 'endpoint-update-poll-failed')
    assert.equal(params.stage, 'resolve')
    assert.equal(params.cause, 'resolve-content-type')
    assert.equal(params.disposition, 'executed-with-admitted-divergence')

    await expect(
      main.getByText(/Only the newest 1,000 records in this range are shown/u),
    ).toBeVisible()
    const table = main.getByRole('table', {
      name: 'Device log stream records',
      exact: true,
    })
    await expect(table).toContainText('endpoint-update-poll-failed')
    await expect(table).toContainText('Executed with permitted divergence')
  },
)

test(
  'refreshing stream state while a record query is in flight keeps the query active and clears busy on completion',
  timeout,
  async (t) => {
    let pendingQuery = null
    const { main, streamRequests, recordQueries } = await openAttributes(
      t,
      ['fleet.read', 'diagnostics.manage'],
      {
        onQueryRoute(route) {
          pendingQuery = route
        },
      },
    )

    const readButton = main.getByRole('button', {
      name: 'Read records',
      exact: true,
    })
    const refreshButton = main.getByRole('button', {
      name: 'Refresh stream state',
      exact: true,
    })

    await readButton.click()
    await expect.poll(() => pendingQuery !== null).toBe(true)
    await expect(readButton).toBeDisabled()
    await expect(main.getByText('Reading device log records...')).toBeVisible()

    await refreshButton.click()
    await expect.poll(() => streamRequests.length).toBe(2)
    await expect(refreshButton).toBeEnabled()
    await expect(readButton).toBeDisabled()

    await pendingQuery.fulfill({
      json: {
        records: [
          {
            deviceId: device.id,
            occurredAt: '2026-08-02T12:00:00Z',
            component: 'daemon',
            event: 'daemon-started',
          },
        ],
        truncated: false,
      },
    })

    await expect(readButton).toBeEnabled()
    await expect(
      main.getByRole('table', {
        name: 'Device log stream records',
        exact: true,
      }),
    ).toContainText('daemon-started')
    assert.equal(recordQueries.length, 1)
  },
)

test(
  'failed refresh after initial load displays a warning alongside cached configuration and clears on retry',
  timeout,
  async (t) => {
    let nextGetStatus = null
    let currentConfiguration = {
      state: 'enabled',
      revision: 3,
      issuedAt: '2099-01-02T00:00:00Z',
      expiresAt: '2099-01-02T04:00:00Z',
    }
    const { main, streamRequests } = await openAttributes(
      t,
      ['fleet.read', 'diagnostics.manage'],
      {
        initialConfiguration: currentConfiguration,
        onGet() {
          if (nextGetStatus === null) {
            return (route) =>
              route.fulfill({ json: { configuration: currentConfiguration } })
          }
          const status = nextGetStatus
          nextGetStatus = null
          return (route) => route.fulfill({ status, json: {} })
        },
      },
    )

    const summary = main.getByLabel('Device log stream configuration', {
      exact: true,
    })
    await expect(summary).toContainText('Enabled')
    await expect(summary).toContainText('3')
    assert.equal(streamRequests.length, 1)

    nextGetStatus = 503
    await main
      .getByRole('button', { name: 'Refresh stream state', exact: true })
      .click()

    const refreshAlert = main
      .getByRole('alert')
      .filter({ hasText: /Stream state could not be refreshed/u })
    await expect(refreshAlert).toBeVisible()
    await expect(refreshAlert).toContainText(/may be out of date/u)
    await expect(summary).toContainText('Enabled')
    await expect(summary).toContainText('3')

    currentConfiguration = {
      state: 'disabled',
      revision: 4,
      issuedAt: '2099-01-02T01:00:00Z',
      expiresAt: '2099-01-03T01:00:00Z',
    }
    await refreshAlert
      .getByRole('button', { name: 'Try again', exact: true })
      .click()

    await expect(refreshAlert).toHaveCount(0)
    await expect(summary).toContainText('Disabled')
    await expect(summary).toContainText('4')
    assert.equal(streamRequests.length, 3)
  },
)
