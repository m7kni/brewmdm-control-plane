import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import currentDDM from '../../../../internal/httpapi/testdata/mdm-enrolment-read/current-ddm.json' with { type: 'json' }
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerContract from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

const {
  getDevice,
  getFleetDashboard,
  listDevices,
  'ade.list': adeList,
} = ownerReadResponseFixtures
const before = {
  observedAt: '2026-12-01T17:50:00.000Z',
  reportId: '11111111-1111-4111-8111-111111111112',
}
const later = {
  observedAt: '2026-12-01T18:10:00.000Z',
  reportId: '11111111-1111-4111-8111-111111111113',
}
const latest = {
  observedAt: '2026-12-01T18:30:00.000Z',
  reportId: '11111111-1111-4111-8111-111111111114',
}

// Preserve the full, versioned Owner response shape. Only replace the item
// evidence that the operator reads, not the parser or the routed page.
function withReportedFacts(document, values, report) {
  return {
    ...document,
    items: document.items.map((item) =>
      Object.hasOwn(values, item.statusItem)
        ? {
            ...item,
            ...report,
            state: 'reported',
            value: values[item.statusItem],
          }
        : item,
    ),
  }
}

async function openFleetInventory(t, enrolment, document, report) {
  const server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  let browser
  t.after(async () => {
    try {
      await browser?.close()
    } finally {
      await server.close()
    }
  })
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch(browserLaunchOptions())
  const page = await browser.newPage({
    viewport: { width: 1440, height: 900 },
    serviceWorkers: 'block',
  })
  const { enrolmentId, deviceName, platform } = enrolment
  const record = `/devices/enrolments/${enrolmentId}`
  const detail = {
    ...currentDDM,
    enrolment,
    inventory: { status: 'unavailable', items: [] },
    inventoryAnswers: {},
    installedApplications:
      platform === 'macos'
        ? null
        : {
            status: 'unavailable',
            observedAt: null,
            observedCount: 0,
            items: [],
          },
    actions: currentDDM.actions.filter(
      ({ action }) => !['lock', 'erase', 'clear-passcode'].includes(action),
    ),
  }
  delete detail.statusFacts
  let snapshot = { document, report }
  await page.route('**/*', (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (request.method() !== 'GET') return route.abort()
    switch (url.pathname) {
      case '/api/v1/session':
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            ...ownerContract.authResponses.getSession,
            role: 'custom',
            displayName: 'Fixture operator',
            ownerAuthority: false,
            capabilities: ['fleet.read'],
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
          },
        })
      case '/api/v1/dashboard':
        return route.fulfill({ json: getFleetDashboard })
      case '/api/v1/devices':
        return route.fulfill({ json: { ...listDevices, items: [] } })
      case '/api/v1/mdm/enrolments':
        return route.fulfill({
          json: { enrolments: [enrolment], nextCursor: null },
        })
      case '/api/v1/mdm/ade-devices':
        return route.fulfill({
          json: { ...adeList, devices: [], nextCursor: null },
        })
      case `/api/v1/mdm/enrolments/${enrolmentId}`:
        return route.fulfill({
          json: {
            ...detail,
            deviceFacts: snapshot.document,
            declarativeChannel: {
              ...currentDDM.declarativeChannel,
              enrolmentId,
              supervised: true,
              capabilities: 'advertised',
              lastReportAt: snapshot.report.observedAt,
              deviceFacts: snapshot.document,
            },
          },
        })
      default:
        return route.fulfill({ status: 404 })
    }
  })
  await page.goto(origin)
  await page
    .getByRole('navigation', { name: 'Sections', exact: true })
    .getByRole('link', { name: 'Devices', exact: true })
    .click()
  await page
    .getByRole('table', { name: 'All devices' })
    .getByRole('link', { name: deviceName, exact: true })
    .click()
  await page
    .getByRole('navigation', { name: 'Device record tabs' })
    .getByRole('link', { name: 'Inventory', exact: true })
    .click()
  await expect(page).toHaveURL(`${origin}${record}?tab=inventory`)
  return {
    facts: page.getByRole('region', { name: 'Typed device facts' }),
    async refresh(document, report) {
      snapshot = { document, report }
      await page
        .getByRole('button', { name: 'Refresh enrolment', exact: true })
        .click()
    },
  }
}

async function expectObservation(scope, report) {
  await expect(scope.locator('time')).toHaveAttribute(
    'datetime',
    report.observedAt,
  )
  await expect(scope.getByText(report.reportId, { exact: true })).toBeVisible()
}

test(
  'Fleet DDM evidence: browse and search a large device report through its final entry',
  { timeout: 60_000 },
  async (t) => {
    const enrolment = {
      ...currentDDM.enrolment,
      deviceName: 'Background task lab Mac',
      platform: 'macos',
      modelFamily: 'Mac',
      supervised: true,
      osVersion: '26.0',
      lastSeenAt: latest.observedAt,
    }
    const count = 2375
    const finalPath = '/Library/LaunchDaemons/com.example.fixture.final.plist'
    const registrations = Array.from({ length: count }, (_, index) => ({
      identifier: `fixture-task-${String(index + 1).padStart(4, '0')}`,
      uid: 0,
      path:
        index + 1 === count
          ? finalPath
          : '/Library/LaunchDaemons/com.example.fixture.task.plist',
      state: 'enabled',
      type: 'daemon',
      ...(index + 1 === count ? later : before),
    }))
    const document = withReportedFacts(
      getDevice.ddmFacts.deviceFacts,
      { 'services.background-task': registrations },
      latest,
    )
    const { facts } = await openFleetInventory(t, enrolment, document, latest)
    const tasks = facts.getByRole('region', {
      name: 'services.background-task',
      exact: true,
    })
    const table = tasks.getByRole('table', {
      name: 'services.background-task entries',
    })
    const first = table.getByRole('cell', { name: 'fixture-task-0001' })
    const last = table.getByRole('row').filter({ hasText: 'fixture-task-2375' })
    await expect(first).toBeVisible()
    await expect(last).toHaveCount(0)
    await expect(tasks.getByText(/of 2375$/u)).toBeVisible()

    await tasks.getByRole('button', { name: 'Next page' }).click()
    await expect(first).toHaveCount(0)
    await tasks.getByRole('button', { name: 'Previous page' }).click()
    await expect(first).toBeVisible()

    const search = tasks.getByRole('searchbox', { name: 'Search results' })
    await search.fill('missing-fixture-path')
    await expect(table.getByText('No results match your search.')).toBeVisible()
    await search.fill('FIXTURE.FINAL')
    await expect(last.getByText(finalPath, { exact: true })).toBeVisible()
    await expectObservation(last, later)
    await expect(
      tasks.getByRole('button', { name: 'Next page' }),
    ).toBeDisabled()
    await search.clear()
    await expect(first).toBeVisible()
  },
)

test(
  'Fleet DDM evidence: a system-channel LDAP account links to its declaration until the account is removed',
  { timeout: 60_000 },
  async (t) => {
    const enrolment = {
      ...currentDDM.enrolment,
      deviceName: 'Directory lab iPhone',
      supervised: true,
      osVersion: '27.2',
      lastSeenAt: latest.observedAt,
    }
    const statusItem = 'account.list.ldap'
    const account = {
      identifier: 'ldap-managed-fixture',
      'declaration-identifier': 'com.example.release-ldap',
      hostname: 'ldap.example.test',
      'is-enabled': true,
      ...before,
    }
    const other = {
      identifier: 'ldap-other-fixture',
      hostname: 'other-ldap.example.test',
      'is-enabled': true,
      ...before,
    }
    const populated = withReportedFacts(
      currentDDM.deviceFacts,
      { [statusItem]: [account, other] },
      before,
    )
    const { facts, refresh } = await openFleetInventory(
      t,
      enrolment,
      populated,
      before,
    )
    const ldap = facts
      .getByRole('region', { name: 'Managed accounts' })
      .getByRole('region', { name: 'LDAP accounts', exact: true })
    const table = ldap.getByRole('table', { name: 'LDAP accounts entries' })
    const row = table.getByRole('row').filter({ hasText: account.identifier })
    const accountCell = row.getByRole('cell', {
      name: account.identifier,
      exact: true,
    })
    await expect(accountCell).toBeVisible()
    const declaration = row
      .locator('dl > div')
      .filter({ hasText: 'declaration identifier' })
    await expect(
      declaration.getByText(account['declaration-identifier'], { exact: true }),
    ).toBeVisible()
    await expect(row.getByText(account.hostname, { exact: true })).toBeVisible()
    await expectObservation(row, before)

    // This is the projection after an incremental removal, not an empty list
    // or evidence that an unlinked account belonged to the same declaration.
    await refresh(
      withReportedFacts(populated, { [statusItem]: [other] }, later),
      later,
    )
    await expect(ldap.getByText(later.reportId, { exact: true })).toBeVisible()
    await expect(accountCell).toHaveCount(0)
    await expect(
      ldap.getByText(account['declaration-identifier'], { exact: true }),
    ).toHaveCount(0)
    const survivor = table
      .getByRole('row')
      .filter({ hasText: other.identifier })
    await expect(
      survivor.getByRole('cell', { name: other.identifier, exact: true }),
    ).toBeVisible()
    await expectObservation(survivor, before)
  },
)

test(
  'Fleet DDM evidence: a failed or cleared update is not the observed OS version or build',
  { timeout: 60_000 },
  async (t) => {
    const enrolment = {
      ...currentDDM.enrolment,
      deviceName: 'Update lab Mac',
      platform: 'macos',
      modelFamily: 'Mac',
      supervised: true,
      osVersion: '26.0',
      lastSeenAt: latest.observedAt,
    }
    const currentOS = withReportedFacts(
      getDevice.ddmFacts.deviceFacts,
      {
        'device.operating-system.version': '26.0',
        'device.operating-system.build-version': '25A100',
      },
      before,
    )
    const reason = 'Synthetic installation failed'
    const failed = withReportedFacts(
      currentOS,
      {
        'softwareupdate.install-state': 'failed',
        'softwareupdate.install-reason': {
          reason: ['declaration'],
          'declaration-id': 'constructed-update',
        },
        'softwareupdate.pending-version': {
          'os-version': '26.1',
          'build-version': '25B100',
          'target-local-date-time': '2026-12-01T18:00:00',
        },
        'softwareupdate.failure-reason': {
          count: 1,
          reason,
          timestamp: '2026-12-01T18:05:00Z',
        },
      },
      later,
    )
    const { facts, refresh } = await openFleetInventory(
      t,
      enrolment,
      failed,
      later,
    )
    const updates = facts.getByRole('region', { name: 'Software updates' })
    const os = facts.getByRole('region', { name: 'Operating system' })
    const install = updates.getByRole('region', { name: 'Install state' })
    const pending = updates.getByRole('region', { name: 'Pending version' })
    const failure = updates.getByRole('region', { name: 'Failure reason' })
    const expectCurrentOS = async () => {
      for (const [label, value] of [
        ['OS version', '26.0'],
        ['OS build', '25A100'],
      ]) {
        const item = os.getByRole('region', { name: label, exact: true })
        await expect(item.getByText(value, { exact: true })).toBeVisible()
        await expectObservation(item, before)
      }
    }
    await expect(install.getByText('failed', { exact: true })).toBeVisible()
    await expect(pending.getByText('26.1', { exact: true })).toBeVisible()
    await expect(pending.getByText('25B100', { exact: true })).toBeVisible()
    await expect(failure.getByText(reason, { exact: true })).toBeVisible()
    await expect(
      failure.getByText('2026-12-01T18:05:00Z', { exact: true }),
    ).toBeVisible()
    await expectObservation(failure, later)
    await expectCurrentOS()

    const cleared = withReportedFacts(
      failed,
      {
        'softwareupdate.install-state': 'none',
        'softwareupdate.install-reason': { reason: [] },
        'softwareupdate.pending-version': {
          'os-version': '',
          'build-version': '',
        },
        'softwareupdate.failure-reason': { count: 0 },
      },
      latest,
    )
    await refresh(cleared, latest)
    await expectObservation(failure, latest)
    await expect(failure.getByText('0', { exact: true })).toBeVisible()
    await expect(failure.getByText(reason, { exact: true })).toHaveCount(0)
    await expect(install.getByText('none', { exact: true })).toBeVisible()
    await expect(pending.getByText('26.1', { exact: true })).toHaveCount(0)
    await expectCurrentOS()
  },
)
