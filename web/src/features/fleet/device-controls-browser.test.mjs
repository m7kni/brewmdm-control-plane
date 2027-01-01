import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect as playwrightExpect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import fixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import posture from '../mdm-posture/device.fixture.json' with { type: 'json' }

const expect = playwrightExpect.configure({ timeout: 10_000 })
const owner = fixture.ownerResponses
const device = owner.getDevice
const devicePath = `/api/v1/devices/${device.id}`
const providersPath = '/api/v1/external-device-metadata/providers'
const diagnosticsPath = '/api/v1/diagnostics-levels'
const historyPath = `${devicePath}/inventory/homebrew/history`
const csrf = 'fixture'

const providerKind = 'microsoft_intune_graph'
const sources = new Map([
  [
    '22222222-2222-4222-8222-222222222222',
    { state: 'current', compliance: 'compliant' },
  ],
  [
    '33333333-3333-4333-8333-333333333333',
    { state: 'failed', compliance: 'noncompliant' },
  ],
])
const providerList = {
  providers: [...sources.keys()].map((id) => ({
    id,
    providerKind,
    enabled: true,
    secretReferenceConfigured: true,
  })),
}
function intuneMetadata(id, { state, compliance }) {
  const importedAt = '2026-08-08T11:00:00Z'
  return {
    endpointId: device.id,
    agentObserved: null,
    correlation: null,
    external: {
      source: providerKind,
      observedAt: importedAt,
      publishedAt: importedAt,
      record: { complianceState: compliance, lastCheckInAt: importedAt },
    },
    provider: {
      providerConfigurationId: id,
      providerKind,
      state,
      lastSuccessfulAt: importedAt,
      lastAttemptAt: state === 'failed' ? '2026-08-08T12:00:00Z' : importedAt,
      failureClass:
        state === 'failed' ? 'external-device-metadata-sync-failed' : null,
    },
  }
}

const issuedAt = Date.parse('2099-01-02T00:00:00Z') / 1000
const override = {
  levels: { daemon: 'debug', containment: 'error', rootHelper: 'debug' },
  expiresInSeconds: 14_400,
}
const fleetOverride = {
  levels: override.levels,
  issuedAt,
  expiresAt: issuedAt + override.expiresInSeconds,
  source: 'fleet',
}
const diagnosticsDefaults = {
  levels: { daemon: 'info', containment: 'info', rootHelper: 'info' },
  issuedAt,
  expiresAt: issuedAt + 3600,
  source: 'default',
}

const history = {
  ...owner.getHomebrewInventoryHistory,
  items: [4, 3, 2, 1].map((day) => {
    const observedAt = `2026-08-0${day}T10:00:00Z`
    return {
      ...owner.getHomebrewInventoryHistory.items[0],
      observationId: `44444444-4444-4444-8444-44444444444${day}`,
      collectedAt: observedAt,
      acceptedAt: observedAt,
      lastSeenCollectedAt: observedAt,
      lastSeenAcceptedAt: observedAt,
      projectionOutcome: day === 1 ? 'baseline' : 'advanced-changed',
      changesComplete: day > 2,
    }
  }),
}
const [latest, to, from, oldest] = history.items
const agedOutComparison = {
  ...owner.getHomebrewInventoryHistoryDiff,
  fromObservationId: from.observationId,
  toObservationId: to.observationId,
  changesComplete: false,
}
const emptyPage = { deviceId: device.id, items: [], nextCursor: null }
const reads = new Map([
  ['/api/v1/oidc/connection', owner.getOIDCConnection],
  ['/api/v1/dashboard', owner.getFleetDashboard],
  ['/api/v1/devices', owner.listDevices],
  ['/api/v1/mdm/enrolments', { enrolments: [], nextCursor: null }],
  [devicePath, device],
  [`${devicePath}/inventory/homebrew`, owner.getHomebrewInventory],
  [`${devicePath}/compliance/homebrew`, owner.getHomebrewCompliance],
  [
    `${devicePath}/compliance/homebrew/history`,
    owner.getHomebrewComplianceHistory,
  ],
  [`${devicePath}/timeline`, owner.getDeviceTimeline],
  [`${devicePath}/packages/adoption`, owner.getPackageAdoption],
  [`${devicePath}/endpoint-update`, { assignment: null }],
  [historyPath, history],
  [providersPath, providerList],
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
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function withDeviceRecord(t, theme, role, customRead, customWrite) {
  const context = await browser.newContext({
    colorScheme: theme,
    serviceWorkers: 'block',
    viewport: { width: 1440, height: 900 },
  })
  t.after(() => context.close())
  const session = {
    ...fixture.authResponses.getSession,
    idleExpiresAt: '2099-01-01T01:00:00Z',
    absoluteExpiresAt: '2099-01-01T02:00:00Z',
    ...(role === 'auditor' && {
      role,
      ownerAuthority: false,
      capabilities: [
        'fleet.read',
        'fleet.metadata.read',
        'endpoint.update.read',
      ],
    }),
  }
  const writes = []
  const sourceReads = []
  const comparisons = []
  let diagnostics = role === 'auditor' ? fleetOverride : diagnosticsDefaults
  await context.route('**/*', (route) => {
    const request = route.request()
    const { origin: target, pathname, searchParams } = new URL(request.url())
    if (target !== origin) return route.abort()
    const method = request.method()
    // Opening the record reads notes using a POST search, not a mutation.
    if (method === 'POST' && pathname === `${devicePath}/notes/search`) {
      assert.deepEqual(request.postDataJSON(), { search: '' })
      return route.fulfill({ json: emptyPage })
    }
    if (method !== 'GET') {
      const write = { method, pathname }
      writes.push(write)
      const result = customWrite?.(write, request)
      if (result !== undefined) return route.fulfill(result)
      // Simulate the one allowed write and read it back through both GETs.
      if (role !== 'owner' || method !== 'PUT' || pathname !== diagnosticsPath)
        return route.fulfill({ status: 405 })
      write.body = request.postDataJSON()
      write.csrf = request.headers()['x-csrf-token']
      diagnostics = fleetOverride
      return route.fulfill({ status: 204 })
    }
    if (!pathname.startsWith('/api/')) return route.continue()
    const override = customRead?.(pathname, searchParams)
    if (override !== undefined) return route.fulfill(override)
    switch (pathname) {
      case '/api/v1/session':
        return route.fulfill({
          headers: {
            'Set-Cookie': `__Host-brewmdm-csrf=${csrf}; Path=/; Secure; SameSite=Strict`,
          },
          json: session,
        })
      case diagnosticsPath:
      case `${devicePath}/diagnostics-levels`:
        return route.fulfill({ json: diagnostics })
      case `${devicePath}/external-device-metadata`: {
        const id = searchParams.get('providerConfigurationId')
        sourceReads.push(id)
        const source = sources.get(id)
        return source === undefined
          ? route.fulfill({ status: 404 })
          : route.fulfill({ json: intuneMetadata(id, source) })
      }
      case `${historyPath}/diff`:
        comparisons.push([
          searchParams.get('fromObservationId'),
          searchParams.get('toObservationId'),
        ])
        return route.fulfill({ json: agedOutComparison })
      default:
        return reads.has(pathname)
          ? route.fulfill({ json: reads.get(pathname) })
          : route.fulfill({ status: 404 })
    }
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
  await expect(
    main.getByRole('heading', { level: 1, name: device.name, exact: true }),
  ).toBeVisible()
  await expect(page.locator('html')).toHaveAttribute('data-theme', theme)
  const openTab = (name) =>
    main
      .getByRole('navigation', { name: 'Device record tabs' })
      .getByRole('link', { name, exact: true })
      .click()
  return { page, main, openTab, writes, sourceReads, comparisons }
}

async function expectFleetOverride(main) {
  const effective = main.getByLabel('Effective diagnostics levels', {
    exact: true,
  })
  await expect(
    effective.getByRole('definition').filter({ hasText: /^Fleet override$/u }),
  ).toBeVisible()
  for (const [label, level] of [
    ['Daemon', 'Debug'],
    ['Containment', 'Error'],
    ['Root helper', 'Debug'],
  ]) {
    const value = effective
      .getByText(label, { exact: true })
      .locator('..')
      .getByRole('definition')
    await expect(value).toHaveText(level)
  }
  await expect(effective.locator('time')).toHaveAttribute(
    'datetime',
    new Date(fleetOverride.expiresAt * 1000).toISOString(),
  )
}

const timeout = { timeout: 60_000 }

test(
  'device Overview explains a Homebrew breach and displays the failing rule evidence',
  timeout,
  async (t) => {
    const auditRun = {
      ...owner.getHomebrewComplianceHistory.items[0],
      acceptedAt: '2026-10-28T10:00:00Z',
      outcome: 'containment-breach',
      status: 'non-compliant',
    }
    const searches = []
    const { page, main, writes } = await withDeviceRecord(
      t,
      'dark',
      'auditor',
      (pathname, query) => {
        if (pathname === `${devicePath}/compliance/homebrew`)
          return {
            json: {
              ...owner.getHomebrewCompliance,
              status: 'non-compliant',
              latestExecutionId: auditRun.executionId,
              latestOutcome: auditRun.outcome,
              firstViolationAt: auditRun.acceptedAt,
              lastViolationAt: auditRun.acceptedAt,
            },
          }
        if (pathname === `/api/v1/posture/devices/${device.id}`)
          return {
            json: {
              ...posture,
              device: { ...posture.device, deviceId: device.id },
            },
          }
        if (pathname === `${devicePath}/compliance/homebrew/history`) {
          searches.push(query.get('search'))
          return { json: { ...emptyPage, items: [auditRun] } }
        }
      },
    )
    const breach = main.getByRole('link', { name: /Non-compliant/u })
    await expect(breach).toBeVisible()
    await expect(breach.locator('time')).toHaveAttribute(
      'datetime',
      new Date(auditRun.acceptedAt).toISOString(),
    )
    await expect(
      main.getByText(/later clean runs do not clear/iu),
    ).toBeVisible()
    const rules = main.getByRole('table', { name: 'Failing rules' })
    const row = rules.getByRole('row').filter({ hasText: 'FileVault on' })
    await expect(
      rules.getByRole('columnheader', { name: 'Compliance', exact: true }),
    ).toBeVisible()
    await expect(
      rules.getByRole('columnheader', { name: 'Report time', exact: true }),
    ).toBeVisible()
    await expect(row).toContainText('Non-compliant')
    await expect(row).toContainText('Yes')
    await expect(row).toContainText('No')
    await expect(row.locator('time')).toHaveAttribute(
      'datetime',
      '2026-10-30T10:00:00.000Z',
    )
    await expect(rules.getByRole('row')).toHaveCount(2)
    await expect(rules).toBeInViewport()
    await breach.click()
    await expect(page).toHaveURL(/tab=compliance.*complianceHistorySearch=/u)
    await expect(
      main.getByRole('table', { name: 'Compliance history' }),
    ).toContainText('Containment breach')
    assert.equal(searches.at(-1), auditRun.executionId)
    assert.deepEqual(writes, [])
  },
)

test(
  'Homebrew clearance replaces a stale review and records the reviewed run',
  timeout,
  async (t) => {
    const path = `${devicePath}/compliance/homebrew`
    const first = '90111111-1111-4111-8111-111111111111'
    const latest = '90222222-2222-4222-8222-222222222222'
    const occurredAt = '2026-10-28T10:00:00Z'
    let executionId = first
    let reason
    const responses = (pathname) => {
      if (pathname === path) {
        return {
          json: {
            ...owner.getHomebrewCompliance,
            status: reason === undefined ? 'non-compliant' : 'not-evaluated',
            latestExecutionId: executionId,
            latestOutcome: 'containment-breach',
            firstViolationAt: reason === undefined ? occurredAt : null,
            lastViolationAt: reason === undefined ? occurredAt : null,
          },
        }
      }
      if (pathname === `${path}/breach`) {
        return {
          json: {
            executionId,
            outcome: 'containment-breach',
            acceptedAt: occurredAt,
            operation: 'install',
            targetKind: 'formula',
            targetIdentity:
              executionId === first
                ? 'first/fixture/app'
                : 'latest/fixture/app',
            inventoryCollectedAt: occurredAt,
            changes: [
              {
                kind: 'formula',
                identity: 'test/tap/unexpected',
                changeKind: 'added',
                admission: 'denied',
                presence: 'installed',
              },
            ],
            statusAfterClearance: 'not-evaluated',
            smartGroupChanges: [
              ...(executionId === first
                ? [
                    {
                      groupId: '11991199-1199-4199-8199-119911991199',
                      groupName: 'Breach response',
                      change: 'leave',
                    },
                  ]
                : []),
              {
                groupId: '22992299-2299-4299-8299-229922992299',
                groupName: 'Directory team',
                change: 'unavailable',
              },
            ],
          },
        }
      }
      if (pathname === `${path}/history`) {
        return {
          json: {
            ...emptyPage,
            items: [
              {
                ...owner.getHomebrewComplianceHistory.items[0],
                executionId,
                outcome: 'containment-breach',
                status: 'non-compliant',
                ...(reason === undefined
                  ? {}
                  : {
                      clearance: {
                        actorUserId: '28332833-2833-4833-8833-283328332833',
                        clearedAt: occurredAt,
                        reason,
                      },
                    }),
              },
            ],
          },
        }
      }
    }
    const auditor = await withDeviceRecord(t, 'light', 'auditor', responses)
    await auditor.openTab('Compliance')
    await expect(
      auditor.main.getByText('Non-compliant', { exact: true }).first(),
    ).toBeVisible()
    await expect(
      auditor.main.getByRole('button', { name: 'Review breach' }),
    ).toHaveCount(0)

    const { page, main, openTab, writes } = await withDeviceRecord(
      t,
      'dark',
      'owner',
      responses,
      (write, request) => {
        if (
          write.method !== 'POST' ||
          write.pathname !== `${path}/breach/clear`
        )
          return
        assert.equal(request.headers()['x-csrf-token'], csrf)
        assert.equal(request.headers()['idempotency-key'], undefined)
        write.body = request.postDataJSON()
        if (write.body.executionId === first) {
          executionId = latest
          return { status: 409, json: { error: 'invalid-state' } }
        }
        assert.equal(write.body.executionId, latest)
        reason = write.body.reason
        return { json: { executionId } }
      },
    )
    await openTab('Compliance')
    await main.getByRole('button', { name: 'Review breach' }).click()
    const drawer = page.getByRole('dialog', { name: 'Review Homebrew breach' })
    const input = drawer.getByRole('textbox', { name: 'Reason for clearance' })
    const clear = drawer.getByRole('button', { name: 'Clear reviewed breach' })
    await expect(drawer.getByText('Install first/fixture/app')).toBeVisible()
    await expect(
      drawer.getByText(/test\/tap\/unexpected.*Installed/u),
    ).toBeVisible()
    await expect(drawer.getByText('Leave Breach response')).toBeVisible()
    const unavailable = drawer.getByText(
      'Directory team · Membership prediction unavailable',
    )
    await expect(unavailable).toBeVisible()
    await expect(clear).toBeDisabled()
    const reload = Promise.withResolvers()
    await page.route(
      (url) => url.pathname === `${path}/breach`,
      async (route) => {
        assert.equal(route.request().method(), 'GET')
        await reload.promise
        await route.fulfill(responses(`${path}/breach`))
      },
      { times: 1 },
    )
    await input.fill('Initial review')
    await clear.click()
    try {
      await expect(drawer.getByRole('status')).toHaveText([
        /The active breach changed/u,
        'Loading breach…',
      ])
      await expect(clear).toHaveCount(0)
    } finally {
      reload.resolve()
    }
    await expect(drawer.getByText('Install latest/fixture/app')).toBeVisible()
    await expect(drawer.getByRole('status')).toContainText(
      'The active breach changed',
    )
    await expect(drawer.getByText('Leave Breach response')).toHaveCount(0)
    await expect(unavailable).toBeVisible()
    await expect(drawer.getByText(/No membership changes/u)).toHaveCount(0)
    await expect(
      drawer.getByText(/Directory data is unavailable/u),
    ).toBeVisible()
    await expect(input).toHaveValue('')
    await expect(clear).toBeDisabled()
    await input.fill('Latest inventory checked')
    await clear.click()
    await expect(drawer).toHaveCount(0)
    await expect(
      main.getByText('Not evaluated', { exact: true }).first(),
    ).toBeVisible()
    await expect(
      main.getByRole('table', { name: 'Compliance history' }),
    ).toContainText('Latest inventory checked')
    assert.deepEqual(
      writes.map((write) => write.body),
      [
        { executionId: first, reason: 'Initial review' },
        { executionId: latest, reason: 'Latest inventory checked' },
      ],
    )
    assert.deepEqual(auditor.writes, [])
  },
)

test(
  'Linux inventory distinguishes an unreported version from an outdated package',
  timeout,
  async (t) => {
    const inventory = owner.getHomebrewInventory
    const tree = { ...inventory.items[0], currentVersion: null }
    const other = {
      ...tree,
      token: 'hello',
      currentVersion: '2.1',
      outdated: true,
    }
    const { main, openTab } = await withDeviceRecord(
      t,
      'light',
      'owner',
      (path) => {
        if (path === devicePath)
          return {
            json: {
              ...device,
              platform: 'linux',
              facts: null,
              scriptReadiness: null,
            },
          }
        if (path === `${devicePath}/inventory/homebrew`)
          return {
            json: { ...inventory, catalogueMetadata: [], items: [tree, other] },
          }
      },
    )
    await openTab('Software')
    const table = main.getByRole('table', { name: 'Homebrew inventory' })
    const row = table.getByRole('row').filter({ hasText: 'homebrew/core/tree' })
    await expect(row).toContainText('Package: current')
    await expect(row.getByRole('cell').nth(2)).toHaveText('2.0.0')
    await expect(row.getByRole('cell').nth(3)).toHaveText('Not reported')
    const outdated = table
      .getByRole('row')
      .filter({ hasText: 'homebrew/core/hello' })
    await expect(outdated).toContainText('Package: outdated')
    await expect(outdated.getByRole('cell').nth(3)).toHaveText('2.1')
  },
)

test(
  'a refused directory assignment keeps the name for correction',
  timeout,
  async (t) => {
    const { page, main, openTab } = await withDeviceRecord(t, 'light', 'owner')
    await openTab('Attributes')
    await page.route(`${origin}${devicePath}/directory`, (route) => {
      if (route.request().postDataJSON().userName !== 'corrected')
        return route.fulfill({ status: 422 })
      return route.fulfill({
        json: {
          deviceId: device.id,
          subjectId: '11111111-1111-4111-8111-111111111111',
          action: 'directory.assign',
          recordedAt: '2026-08-01T01:00:00Z',
          replayed: false,
        },
      })
    })
    const name = main.getByLabel('Directory user name', { exact: true })
    const assign = main.getByRole('button', { name: 'Assign to user' })
    await name.fill('unresolved')
    await assign.click()
    await expect(
      main.getByText(/No single active directory user/u),
    ).toBeVisible()
    await expect(name).toHaveValue('unresolved')
    await name.fill('corrected')
    await assign.click()
    await expect(name).toHaveValue('')
  },
)

test(
  'device record keeps identity and recovery above investigation tabs',
  timeout,
  async (t) => {
    let deviceRead = 'stale'
    const { page, main, openTab, writes } = await withDeviceRecord(
      t,
      'dark',
      'auditor',
      (path) => {
        if (path === `${devicePath}/inventory/homebrew`) return { status: 404 }
        if (path !== devicePath) return undefined
        return deviceRead === 'failed'
          ? { status: 503 }
          : { json: { ...device, liveness: deviceRead } }
      },
    )
    const title = main.getByRole('heading', { level: 1, name: device.name })
    const tabs = main.getByRole('navigation', { name: 'Device record tabs' })
    const actions = main.getByRole('button', { name: 'Actions', exact: true })
    const stale = main.getByText('Stale', { exact: true })
    await expect(main.getByRole('heading', { level: 1 })).toHaveCount(1)
    await expect(stale).toBeVisible()
    await openTab('Software')
    await expect(
      main.getByText('No inventory reported', { exact: true }),
    ).toBeVisible()
    await expect(title).toBeVisible()
    await actions.click()
    deviceRead = 'failed'
    await page
      .getByRole('button', { name: 'Refresh device', exact: true })
      .click()
    await page.keyboard.press('Escape')
    const recovery = main.getByRole('status').filter({
      has: page.getByRole('heading', { name: 'Refresh is partial' }),
    })
    const retry = recovery.getByRole('button', { name: 'Try again' })
    await expect(retry).toBeVisible()
    const [recoveryBox, tabsBox] = await Promise.all([
      recovery.boundingBox(),
      tabs.boundingBox(),
    ])
    assert.ok(
      recoveryBox && tabsBox && recoveryBox.y < tabsBox.y,
      'Device refresh feedback must appear before investigation tabs',
    )
    await expect(title).toBeVisible()
    await expect(stale).toBeVisible()
    await expect(tabs.getByRole('link', { name: 'Software' })).toHaveAttribute(
      'aria-current',
      'page',
    )
    deviceRead = 'current'
    await retry.click()
    await expect(stale).toHaveCount(0)
    await expect(recovery).toHaveCount(0)

    await page.setViewportSize({ width: 375, height: 800 })
    await expect(actions).toBeVisible()
    assert.ok(
      await tabs.evaluate((nav) => nav.scrollWidth <= nav.clientWidth),
      'Device record tabs must fit without horizontal scrolling at 375 px',
    )
    await openTab('Overview')
    await expect(title).toBeVisible()

    deviceRead = 'failed'
    await page.reload()
    await expect(
      main.getByText('The device could not be loaded', { exact: true }),
    ).toBeVisible()
    await expect(actions).toHaveCount(0)
    await expect(tabs).toHaveCount(0)
    assert.deepEqual(writes, [])
  },
)

for (const theme of ['light', 'dark']) {
  test(
    `device controls: Attributes switch Intune sources and raise fleet diagnostics (${theme})`,
    timeout,
    async (t) => {
      const { main, openTab, writes, sourceReads } = await withDeviceRecord(
        t,
        theme,
        'owner',
      )
      await openTab('Attributes')
      const metadata = main.getByRole('region', {
        name: 'Device custodian and operator notes',
      })
      const source = metadata.getByLabel('Intune source', { exact: true })
      await expect(source).toHaveValue('')
      const [first, second] = [...sources.keys()]
      for (const [selected, other] of [
        [first, second],
        [second, first],
        [first, second],
      ]) {
        await source.selectOption(selected)
        const status = sources.get(selected)
        const unselected = sources.get(other)
        await expect(
          metadata.getByText(status.state, { exact: true }),
        ).toBeVisible()
        await expect(
          metadata.getByText(status.compliance, { exact: true }),
        ).toBeVisible()
        await expect(
          metadata.getByText(unselected.state, { exact: true }),
        ).toHaveCount(0)
        await expect(
          metadata.getByText(unselected.compliance, { exact: true }),
        ).toHaveCount(0)
      }
      assert.deepEqual(sourceReads, [first, second, first])

      await expect(
        main.getByLabel('Apply override to', { exact: true }),
      ).toHaveValue('device')
      for (const [label, option] of [
        ['Apply override to', 'Fleet'],
        ['Daemon level', 'Debug'],
        ['Containment level', 'Error'],
        ['Root helper level', 'Debug'],
        ['Expiry', '4 hours'],
      ]) {
        await main
          .getByLabel(label, { exact: true })
          .selectOption({ label: option })
      }
      await main
        .getByRole('button', { name: 'Raise diagnostics level', exact: true })
        .click()
      await expect(
        main.getByText('Fleet diagnostics levels raised.', { exact: true }),
      ).toBeVisible()
      assert.deepEqual(writes, [
        { method: 'PUT', pathname: diagnosticsPath, body: override, csrf },
      ])
      await expectFleetOverride(main)
    },
  )

  test(
    `device controls: Attributes show effective diagnostics without editing for an Auditor (${theme})`,
    timeout,
    async (t) => {
      const { main, openTab, writes } = await withDeviceRecord(
        t,
        theme,
        'auditor',
      )
      await openTab('Attributes')
      await expectFleetOverride(main)
      for (const label of [
        'Apply override to',
        'Daemon level',
        'Containment level',
        'Root helper level',
        'Expiry',
      ]) {
        await expect(main.getByLabel(label, { exact: true })).toHaveCount(0)
      }
      await expect(
        main.getByRole('button', {
          name: 'Raise diagnostics level',
          exact: true,
        }),
      ).toHaveCount(0)
      assert.deepEqual(writes, [])
    },
  )

  test(
    `device controls: Software compares selected observations and reports aged-out history (${theme})`,
    timeout,
    async (t) => {
      const { main, openTab, comparisons, writes } = await withDeviceRecord(
        t,
        theme,
        'owner',
      )
      await openTab('Software')
      const fromControl = main.getByRole('combobox', {
        name: 'From',
        exact: true,
      })
      const toControl = main.getByRole('combobox', { name: 'To', exact: true })
      await expect(fromControl).toHaveValue(oldest.observationId)
      await expect(toControl).toHaveValue(latest.observationId)
      await fromControl.selectOption(from.observationId)
      await toControl.selectOption(to.observationId)
      assert.deepEqual(comparisons, [])
      await main
        .getByRole('button', { name: 'Compare points', exact: true })
        .click()
      await expect(
        main.getByText(/outside the complete retained package-diff window/u),
      ).toBeVisible()
      await expect(
        main
          .getByRole('table', { name: 'Inventory comparison', exact: true })
          .getByText('homebrew/core/tree', { exact: true }),
      ).toBeVisible()
      assert.deepEqual(comparisons, [[from.observationId, to.observationId]])
      assert.deepEqual(writes, [])
    },
  )
}

test('a queued Mac message survives an unavailable first receipt', async (t) => {
  const { page, main, openTab } = await withDeviceRecord(t, 'light', 'owner')
  const queued = {
    id: '33333333-3333-4333-8333-333333333333',
    recipients: 1,
    excludedMembers: 0,
    sentAt: '2026-08-08T10:00:00Z',
  }
  const content = {
    title: 'Missing Mac',
    body: 'Please contact the help desk.',
  }
  let sends = 0
  let available = true
  await page.route(`**/api/v1/device-messages/device/${device.id}`, (route) => {
    const request = route.request()
    assert.equal(request.method(), 'POST')
    assert.deepEqual(request.postDataJSON(), content)
    sends++
    available = false
    return route.fulfill({ status: 201, json: queued })
  })
  await page.route(`**${devicePath}/messages`, (route) => {
    if (!available) return route.fulfill({ status: 503 })
    const message = {
      ...queued,
      ...content,
      deadlineText: null,
      expiresAt: '2026-08-09T10:00:00Z',
      withdrawnAt: null,
      deliveredAt: null,
      receipts: [],
    }
    return route.fulfill({ json: { items: sends === 0 ? [] : [message] } })
  })
  await openTab('Activity')
  await expect(
    main.getByText('No messages have been queued for this Mac.'),
  ).toBeVisible()
  await main.getByRole('button', { name: 'Send companion message' }).click()
  const dialog = page.getByRole('dialog', { name: 'Send companion message' })
  await dialog.getByLabel('Title', { exact: true }).fill(content.title)
  await dialog.getByLabel('Message', { exact: true }).fill(content.body)
  await dialog.getByRole('button', { name: 'Queue message' }).click()
  await expect(main.getByText(/Queued for 1 device/)).toBeVisible()
  const panel = main.locator('#record-group-messages')
  const retry = panel.getByRole('button', { name: 'Try again' })
  await expect(retry).toBeVisible()
  await expect(panel).not.toContainText('Nothing on the server was changed.')
  available = true
  await retry.click()
  await expect(panel.getByText(content.title)).toBeVisible()
  assert.equal(sends, 1)
})
