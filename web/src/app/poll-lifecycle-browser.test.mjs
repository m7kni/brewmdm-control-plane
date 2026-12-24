import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import roles from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }

const id = '22222222-2222-4222-8222-222222222222'
const empty = { items: [], nextCursor: null }
const active = {
  schemaVersion: 1,
  state: 'active',
  createdAt: 1786183200,
  operation: {
    kind: 'homebrew-install',
    target: { kind: 'formula', identity: 'jq' },
  },
  targetCounts: {
    queued: 1,
    offered: 0,
    acknowledged: 0,
    running: 0,
    succeeded: 0,
    failed: 0,
    cancelled: 0,
    expired: 0,
    targetAuthorityRevoked: 0,
  },
}
const operation = {
  ...active,
  operationId: id,
  creator: { kind: 'console-user', userId: id },
  targetSnapshotDigest: 'a'.repeat(64),
  targets: [],
  nextCursor: null,
}
const campaign = {
  ...active,
  campaignId: id,
  currentStage: 1,
  stages: [],
  children: [],
  targets: [{ ordinal: 0 }],
  targetCounts: { ...active.targetCounts, pending: 0 },
  updatedAt: active.createdAt,
}

let server
let browser
let origin

before(async () => {
  server = await preview({ preview: { host: '127.0.0.1', port: 0 } })
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({ headless: true, ...browserLaunchOptions() })
})

after(async () => {
  await browser?.close()
  await server?.close()
})

async function mount(t, routePath, source, json, scoped = false) {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  t.after(() => page.close())
  await page.clock.install({ time: new Date('2026-08-08T10:00:00Z') })
  await page.clock.pauseAt(new Date('2026-08-08T10:01:00Z'))
  await page.route('**/*', (route) => {
    const url = new URL(route.request().url())
    if (url.origin !== origin) return route.abort()
    if (!url.pathname.startsWith('/api/')) return route.continue()
    if (url.pathname === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
        },
        json: {
          authenticated: true,
          userId: id,
          displayName: 'Fixture owner',
          role: scoped ? 'operator' : 'owner',
          ...(scoped
            ? { deviceGroupScoped: true, ownerAuthority: false }
            : { ownerAuthority: true }),
          scope: 'general',
          capabilities: scoped ? roles.operator : roles.owner,
          idleExpiresAt: '2099-01-01T01:00:00Z',
          absoluteExpiresAt: '2099-01-01T02:00:00Z',
        },
      })
    if (json instanceof Map && json.has(url.pathname))
      return route.fulfill({ json: json.get(url.pathname) })
    if (url.pathname === source && json && !(json instanceof Map))
      return route.fulfill({ json })
    return route.fulfill({ status: 404, json: { error: 'not-found' } })
  })
  // Observe starts synchronously, so a duplicate cannot hide behind routing
  // latency. Hold the second read until the test releases it.
  await page.addInitScript(
    ({ path, hold }) => {
      const send = window.fetch.bind(window)
      window.reads = []
      window.fetch = async (url, init) => {
        const request = url instanceof Request ? url : new Request(url, init)
        if (new URL(request.url).pathname === path) {
          window.reads.push(request.headers.get('X-BrewMDM-Background'))
          if (hold && window.reads.length === 2)
            await new Promise((resolve) => {
              window.releaseRead = resolve
            })
        }
        return send(url, init)
      }
    },
    { path: source, hold: !(json instanceof Map) },
  )
  const response = page.waitForResponse(
    (r) => new URL(r.url()).pathname === source,
  )
  await page.goto(origin + routePath)
  await (await response).finished()
  return page
}

for (const [route, path, body] of [
  ['/activity', '/advisory/health', { items: [] }],
  ['/', '/dashboard', ownerFixture.ownerResponses.getFleetDashboard],
  ['/activity', '/operations', { schemaVersion: 1, ...empty }],
  [`/activity/operations/${id}`, `/operations/${id}`, { operation }],
  [`/activity/campaigns/${id}`, `/operation-campaigns/${id}`, { campaign }],
  ['/activity/releases', '/endpoint-update/releases', empty],
  [
    '/devices/enrolment?platform=mac&method=agent',
    '/device-enrollment/claims',
    empty,
  ],
  ['/activity/audit-export', '/audit-events/stream', null],
]) {
  test(
    `a slow ${path} poll survives later timer ticks`,
    { timeout: 30_000 },
    async (t) => {
      const source = '/api/v1' + path
      const page = await mount(t, route, source, body)
      const reads = () => page.evaluate(() => window.reads)
      const advance = async () => {
        await page.clock.fastForward(30_000)
        return (await reads()).length
      }
      await expect.poll(advance).toBe(2)
      await page.clock.fastForward(30_000)
      await page.clock.fastForward(30_000)
      assert.deepEqual(await reads(), [null, '1'])
      const response = page.waitForResponse(
        (r) => new URL(r.url()).pathname === source,
      )
      await page.evaluate(() => window.releaseRead())
      await (await response).finished()
      await expect.poll(advance).toBe(3)
      assert.deepEqual(await reads(), [null, '1', '1'])
    },
  )
}

test(
  'the audit destination pauses while hidden and reads on return',
  { timeout: 30_000 },
  async (t) => {
    const page = await mount(
      t,
      '/activity/audit-export',
      '/api/v1/audit-events/stream',
      null,
    )
    const visibility = (hidden) =>
      page.evaluate((value) => {
        Object.defineProperty(document, 'hidden', { configurable: true, value })
        document.dispatchEvent(new Event('visibilitychange'))
      }, hidden)
    await visibility(true)
    await page.clock.runFor(300_000)
    assert.deepEqual(await page.evaluate(() => window.reads), [null])
    await visibility(false)
    await expect
      .poll(() => page.evaluate(() => window.reads))
      .toEqual([null, '1'])
  },
)

const requestsPath = '/api/v1/mdm/self-service/requests'
async function awaitingInstall(t) {
  const item = {
    id,
    source: 'signed-package',
    itemId: id,
    itemDisplayName: 'Drawing tools',
    offerId: id,
    revisionId: id,
    targetVersion: '1',
    deviceId: id,
    enrolmentId: id,
    localUid: 501,
    approval: 'required',
    requestedAt: '2026-08-08T09:00:00Z',
    state: 'awaiting-confirmation',
    stateAt: '2026-08-08T09:01:00Z',
    reason: null,
    decidedByUserId: id,
    deliveryId: id,
  }
  const responses = new Map([
    [requestsPath, { ...empty, items: [item] }],
    ['/api/v1/mdm/self-service/store-requests', empty],
    ['/api/v1/catalogue', empty],
    [
      '/api/v1/catalogue/requests',
      {
        ...empty,
        limits: {
          justificationUtf8BytesMaximum: 1024,
          rejectionReasonUtf8BytesMaximum: 1024,
        },
      },
    ],
  ])
  const page = await mount(t, '/software/requests', requestsPath, responses)
  await expect(page.getByText('Awaiting device confirmation')).toBeVisible()
  item.state = 'confirmed'
  return page
}

test('Requests shows inventory confirmation on the next visible tick', async (t) => {
  const page = await awaitingInstall(t)
  await page.clock.fastForward(30000)
  await expect(page.getByText('Confirmed installed')).toBeVisible()
  assert.deepEqual(await page.evaluate(() => window.reads), [null, '1'])
})

test('a live decision preserves the open draft, selection and scroll', async (t) => {
  const page = await awaitingInstall(t)
  await page.getByRole('button', { name: 'New software request' }).click()
  const draft = page.getByRole('dialog').locator('textarea')
  await draft.fill('Reason for this request\n'.repeat(25))
  const position = await draft.evaluate((el) => {
    el.setSelectionRange(10, 23)
    el.scrollTop = 45
    return el.scrollTop
  })
  assert.ok(position > 0)
  await page.clock.fastForward(30000)
  await expect(page.getByText('Confirmed installed')).toHaveCount(1)
  await expect(draft).toBeVisible()
  await expect(draft).toHaveValue('Reason for this request\n'.repeat(25))
  assert.deepEqual(
    await draft.evaluate((el) => [
      el.selectionStart,
      el.selectionEnd,
      el.scrollTop,
    ]),
    [10, 23, position],
  )
})

test('device detail shows the next liveness observation', async (t) => {
  const device = { ...ownerFixture.ownerResponses.getDevice }
  const source = '/api/v1/devices/' + device.id
  const page = await mount(
    t,
    '/devices/' + device.id,
    source,
    new Map([[source, device]]),
  )
  await expect(page.getByText('Current', { exact: true }).first()).toBeVisible()
  device.liveness = 'stale'
  await page.clock.fastForward(30000)
  await expect(page.getByText('Stale', { exact: true }).first()).toBeVisible()
  assert.deepEqual(await page.evaluate(() => window.reads), [null, '1'])
})

test('Operations catches up after a hidden interval without renewing idle time', async (t) => {
  const source = '/api/v1/operations'
  const { targets: _targets, nextCursor, ...row } = operation
  const page = await mount(
    t,
    '/activity',
    source,
    new Map([[source, { schemaVersion: 1, items: [row], nextCursor }]]),
  )
  const shown = page.getByRole('row').filter({ hasText: 'jq' })
  await expect(shown).toBeVisible()
  const visibility = (hidden) =>
    page.evaluate((value) => {
      Object.defineProperty(document, 'hidden', { configurable: true, value })
      document.dispatchEvent(new Event('visibilitychange'))
    }, hidden)
  await visibility(true)
  row.state = 'terminal'
  row.targetCounts = { ...row.targetCounts, queued: 0, succeeded: 1 }
  await page.clock.fastForward(90000)
  assert.deepEqual(await page.evaluate(() => window.reads), [null])
  await visibility(false)
  await expect(shown).toContainText(/Complete|Succeeded/i)
  assert.deepEqual(await page.evaluate(() => window.reads), [null, '1'])
})

test('a scoped device disappearing retires the record without a fleet lookup', async (t) => {
  const device = ownerFixture.ownerResponses.getDevice
  const source = '/api/v1/devices/' + device.id
  const responses = new Map([[source, device]])
  const page = await mount(t, '/devices/' + device.id, source, responses, true)
  const heading = page.getByRole('heading', { name: device.name, exact: true })
  await expect(heading).toBeVisible()
  await page.waitForLoadState('networkidle')
  const paths = []
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (path.startsWith('/api/v1/devices')) paths.push(path)
  })
  responses.delete(source)
  await page.clock.fastForward(30000)
  await expect(heading).toHaveCount(0)
  await page.clock.fastForward(30000)
  assert.deepEqual(paths, [source])
})
