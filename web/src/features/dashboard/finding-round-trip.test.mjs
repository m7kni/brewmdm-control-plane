import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures as fixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'
import postureFixture from '../mdm-posture/device.fixture.json' with { type: 'json' }

const name = 'Workshop Mac with a long shared name for the fixture'
const agentId = fixtures.getDevice.id
const nativeId = fixtures.getMDMEnrolment.enrolment.enrolmentId
const otherAgent = '99999999-9999-4999-8999-999999999999'
const actor = '44444444-4444-4444-8444-444444444444'
const recent = '2026-11-02T11:30:00.000Z'
const old = '2026-10-30T11:30:00.000Z'
const now = '2026-11-02T12:00:00.000Z'
const fleet = {
  liveness: {
    current: 2,
    stale: 1,
    neverSeen: 0,
    retired: 1,
    observedAt: recent,
  },
  policyDeviation: {
    count: 3,
    observedAt: recent,
    stalePosture: 1,
    unknownPosture: 0,
    byManagement: { agentOnly: 1, mdmOnly: 1, dualChannel: 1 },
    devices: [
      {
        id: otherAgent,
        name,
        source: 'agent',
        homebrew: true,
        mdm: true,
        observedAt: recent,
      },
      {
        id: nativeId,
        name,
        source: 'enrolment',
        homebrew: false,
        mdm: true,
        observedAt: recent,
      },
      {
        id: agentId,
        name,
        source: 'agent',
        homebrew: true,
        mdm: false,
        observedAt: old,
      },
    ],
  },
  outdatedPackages: { count: 0, observedAt: null, packages: [] },
  mdmDeclarations: { invalid: 0, observedAt: recent, firstIdentifier: null },
}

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
  await browser?.close()
  await server?.close()
})

async function openDashboard(
  t,
  { viewport, colorScheme, capabilities, limited = false },
) {
  const page = await browser.newPage({
    viewport,
    colorScheme,
    isMobile: viewport?.width === 390,
    hasTouch: viewport?.width === 390,
    serviceWorkers: 'block',
  })
  await page.clock.setFixedTime(new Date(now))
  const reads = []
  const writes = []
  const returnRead = Promise.withResolvers()
  let holdDashboard = false
  t.after(async () => {
    returnRead.resolve()
    await page.close()
  })
  await page.route('**/*', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname
    if (url.origin !== origin) return route.abort()
    if (!path.startsWith('/api/')) return route.continue()
    if (request.method() !== 'GET') {
      writes.push(path)
      return route.abort()
    }
    reads.push(path)
    if (path === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: actor,
          displayName: 'Fixture reader',
          role: 'custom',
          ownerAuthority: false,
          scope: 'general',
          idleExpiresAt: '2099-12-31T10:00:00Z',
          absoluteExpiresAt: '2099-12-31T11:00:00Z',
          capabilities,
          ...(limited
            ? {
                deviceGroupScoped: true,
                assignments: [
                  {
                    id: '11111111-1111-4111-8111-111111111111',
                    customRoleId: '22222222-2222-4222-8222-222222222222',
                    limited: true,
                    capabilities,
                  },
                ],
              }
            : {}),
        },
      })
    if (path === '/api/v1/dashboard') {
      if (holdDashboard) await returnRead.promise
      return route.fulfill({ json: fleet })
    }
    if (path === `/api/v1/devices/${agentId}`)
      return route.fulfill({
        json: {
          ...fixtures.getDevice,
          livenessEvaluation: fixtures.listDevices.livenessEvaluation,
        },
      })
    if (path === `/api/v1/posture/devices/${agentId}`)
      return route.fulfill({
        json: {
          ...postureFixture,
          device: {
            ...postureFixture.device,
            deviceId: agentId,
            verdict: {
              ...postureFixture.device.verdict,
              state: 'stale',
              reason: 'fact-stale',
            },
          },
        },
      })
    const body = consoleAnswer(path, url)
    return body === undefined
      ? route.fulfill({ status: 404 })
      : route.fulfill({ json: body })
  })
  await page.goto(`${origin}/`)
  return {
    page,
    reads,
    writes,
    returnRead,
    deferReturn: () => {
      holdDashboard = true
    },
  }
}

const reviewName = 'Devices with recorded policy deviations'
const rowAnchor = (source, id) => `policy-deviation-${source}-${id}`

async function openDeviations(page) {
  await page
    .getByRole('table', { name: 'Attention findings' })
    .getByRole('link', { name: 'Review policy deviations' })
    .click()
  return page.getByRole('table', { name: reviewName })
}

test(
  'Overview returns from Homebrew and stale posture evidence to the exact duplicate-name Mac',
  { timeout: 60_000 },
  async (t) => {
    const { page, reads, writes, returnRead, deferReturn } =
      await openDashboard(t, {
        viewport: { width: 1280, height: 720 },
        colorScheme: 'light',
        capabilities: ['fleet.read', 'policy.read'],
      })
    const table = await openDeviations(page)
    const target = page.getByRole('link', {
      name: `${name} Agent record ${agentId.slice(-12)}`,
      exact: true,
    })
    await expect(
      target,
      'same-named agents need distinct accessible record links',
    ).toBeVisible()
    const attention = page.getByRole('table', { name: 'Attention findings' })
    await expect(
      attention.getByRole('link', { name: 'Stale devices', exact: true }),
    ).toHaveAttribute('href', '/devices?liveness=stale&showHidden=1')
    await expect(
      page
        .getByRole('navigation', { name: 'Lifecycle history' })
        .getByRole('link', { name: 'Retired devices', exact: true }),
    ).toHaveAttribute('href', '/devices?retired=true&showHidden=1')
    const row = table.getByRole('row').filter({ has: target })
    await expect(row).toContainText('Homebrew')
    await expect(row.locator('time')).toHaveAttribute('datetime', old)
    const anchor = rowAnchor('agent', agentId)
    await expect(target).toHaveAttribute('id', anchor)
    await target.click()
    await expect(page).toHaveURL(
      new RegExp(`/devices/${agentId}\\?tab=compliance`, 'u'),
    )
    const record = page.locator('.device-record')
    await expect(
      record.getByRole('heading', { name: 'Compliance', exact: true }),
    ).toBeVisible()
    await record.getByRole('link', { name: 'View device posture' }).click()
    const posture = record.getByRole('region', {
      name: 'Device posture detail',
    })
    await expect(
      posture.getByText('Stale', { exact: true }).first(),
    ).toBeVisible()
    await expect(posture).toBeInViewport()
    const back = record.getByRole('link', { name: 'Back to results' })
    await expect(back).toHaveAttribute('href', `/#${anchor}`)
    deferReturn()
    await back.click()
    await expect(page).toHaveURL(`${origin}/#${anchor}`)
    returnRead.resolve()
    await expect(target).toBeFocused()
    await expect(target).toBeInViewport({ ratio: 1 })
    assert.ok(reads.includes(`/api/v1/devices/${agentId}/compliance/homebrew`))
    assert.ok(reads.includes(`/api/v1/posture/devices/${agentId}`))
    assert.equal(reads.includes(`/api/v1/devices/${otherAgent}`), false)
    assert.deepEqual(writes, [])
  },
)

test(
  'Overview fits duplicate records on a phone and opens the MDM evidence before returning',
  { timeout: 60_000 },
  async (t) => {
    const { page, reads, writes } = await openDashboard(t, {
      viewport: { width: 390, height: 844 },
      colorScheme: 'dark',
      capabilities: ['fleet.read', 'policy.read'],
    })
    const table = await openDeviations(page)
    const target = page.getByRole('link', {
      name: `${name} Enrolment ${nativeId.slice(-12)}`,
      exact: true,
    })
    await expect(
      target,
      'native enrolment uses a short, typed reference',
    ).toBeVisible()
    await expect(target).not.toContainText(nativeId)
    const row = table.getByRole('row').filter({ has: target })
    await expect(row.locator('time')).toHaveAttribute('datetime', recent)
    assert.equal(
      await row.evaluate(
        (row) => row.getBoundingClientRect().right <= innerWidth,
      ),
      true,
    )
    const scrollArea = page.getByRole('region', { name: reviewName })
    assert.equal(
      await scrollArea.evaluate(
        (region) => region.scrollWidth <= region.clientWidth,
      ),
      true,
    )
    await target.click()
    await expect(page).toHaveURL(
      new RegExp(`/devices/enrolments/${nativeId}.*#device-posture$`, 'u'),
    )
    const record = page.locator('.device-record')
    const posture = record.getByRole('region', {
      name: 'Device posture',
      exact: true,
    })
    await expect(
      posture.getByText('FileVault', { exact: false }).first(),
    ).toBeVisible()
    await expect(
      posture.getByRole('heading', { name: 'Device posture' }),
    ).toBeInViewport()
    const back = record.getByRole('link', { name: 'Back to results' })
    const anchor = rowAnchor('enrolment', nativeId)
    await expect(back).toHaveAttribute('href', `/#${anchor}`)
    await back.click()
    await expect(target).toBeFocused()
    await expect(target).toBeInViewport({ ratio: 1 })
    assert.ok(reads.includes(`/api/v1/posture/devices/${nativeId}`))
    assert.deepEqual(writes, [])
  },
)

test(
  'Overview does not surface policy evidence for fleet-only or device-group scoped readers',
  { timeout: 60_000 },
  async (t) => {
    const fleetReader = await openDashboard(t, { capabilities: ['fleet.read'] })
    await expect(
      fleetReader.page.getByRole('link', {
        name: 'Stale devices',
        exact: true,
      }),
    ).toBeVisible()
    await expect(
      fleetReader.page.getByRole('link', {
        name: 'Review policy deviations',
        exact: true,
      }),
    ).toHaveCount(0)
    await expect(
      fleetReader.page.getByRole('table', { name: reviewName }),
    ).toHaveCount(0)
    assert.equal(
      fleetReader.reads.some((path) =>
        path.startsWith('/api/v1/posture/devices/'),
      ),
      false,
    )

    const scoped = await openDashboard(t, {
      capabilities: ['fleet.read', 'policy.read'],
      limited: true,
    })
    await expect(scoped.page).toHaveURL(`${origin}/devices`)
    await expect(
      scoped.page.getByRole('table', { name: reviewName }),
    ).toHaveCount(0)
    assert.equal(scoped.reads.includes('/api/v1/dashboard'), false)
    assert.deepEqual(scoped.writes, [])
  },
)

test('policy result return addresses allow only typed, canonical dashboard fragments', async () => {
  const { deviceRecordReturnTo } = await server.ssrLoadModule(
    '/src/features/device-record/device-record-addressing.ts',
  )
  for (const source of ['agent', 'enrolment']) {
    const target = `/#${rowAnchor(source, agentId)}`
    assert.equal(deviceRecordReturnTo(target), target)
  }
  assert.equal(
    deviceRecordReturnTo('/#policy-deviations'),
    '/#policy-deviations',
  )
  for (const target of [
    `/?search=anything#${rowAnchor('agent', agentId)}`,
    `/#${rowAnchor('automated', agentId)}`,
    `/#${rowAnchor('agent', `${agentId}/extra`)}`,
    `/#${rowAnchor('agent', 'not-a-record')}`,
    `/#${encodeURIComponent(rowAnchor('agent', `${agentId}#other`))}`,
    `//console.invalid/#${rowAnchor('agent', agentId)}`,
  ])
    assert.equal(deviceRecordReturnTo(target), null, target)
})
