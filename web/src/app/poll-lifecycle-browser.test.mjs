import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { preview } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import enrolmentDetail from '../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }
import roles from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }

const id = '22222222-2222-4222-8222-222222222222'
const empty = { items: [], nextCursor: null }
const auditDelivery = '/activity/audit-export?view=delivery'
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
  await Promise.all([
    response.then((read) => read.finished()),
    routePath === auditDelivery
      ? expect(
          page.getByRole('link', { name: 'Log stream destination' }),
        ).toHaveAttribute('aria-current', 'page')
      : undefined,
  ])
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
  [auditDelivery, '/audit-events/stream', null],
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
      auditDelivery,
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
async function managedRequest(t, state) {
  const item = {
    id,
    source: 'signed-package',
    itemId: id,
    itemDisplayName: 'Drawing tools',
    offerId: id,
    revisionId: id,
    targetVersion: '1',
    deviceId: id,
    deviceDisplayName: 'Drawing Mac',
    enrolmentId: id,
    localUid: 501,
    approval: 'required',
    requestedAt: '2026-08-08T09:00:00Z',
    state,
    stateAt: '2026-08-08T09:01:00Z',
    reason: null,
    decidedByUserId: state === 'awaiting-approval' ? null : id,
    deliveryId: state === 'awaiting-approval' ? null : id,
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
  const page = await mount(
    t,
    '/software/requests?view=all',
    requestsPath,
    responses,
  )
  return { page, item }
}

async function awaitingInstall(t) {
  const { page, item } = await managedRequest(t, 'awaiting-confirmation')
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
    if (path.startsWith('/api/v1/devices'))
      paths.push(path + new URL(request.url()).search)
  })
  responses.delete(source)
  await page.clock.fastForward(30000)
  await expect(heading).toHaveCount(0)
  // The current record and its identity-only projection share one poll.
  assert.deepEqual([...paths].sort(), [source, source + '/mdm?view=identity'])
  paths.length = 0
  await page.clock.fastForward(30000)
  assert.deepEqual(paths, [])
})

async function delivery(t) {
  const { enrolmentId } = enrolmentDetail.enrolment
  const source =
    '/api/v1/mdm/profiles/enrolments/' + enrolmentId + '/delivery-actions'
  const issue = {
    actionId: id,
    failedCommandUuid: '33333333-3333-4333-8333-333333333333',
    profileIdentifier: 'app.example.profile',
    action: 'declarative_apply',
    state: 'parked',
    status: 'Error',
    errorCode: 12021,
    observedAt: '2026-08-08T09:00:00Z',
  }
  const page = await mount(
    t,
    '/devices/enrolments/' + enrolmentId + '?tab=configuration',
    source,
    new Map([
      ['/api/v1/mdm/enrolments/' + enrolmentId, enrolmentDetail],
      [source, { issues: [issue] }],
    ]),
  )
  const row = page.getByRole('row').filter({ hasText: issue.profileIdentifier })
  const retry = row.getByRole('button', { name: 'Retry', exact: true })
  await expect(retry).toBeVisible()
  const commands = []
  await page.route('**' + source + '/' + id + '/retry', (route) => {
    commands.push(route.request().postDataJSON().failedCommandUuid)
    return route.fulfill({ status: 202 })
  })
  async function request() {
    await retry.click()
    await expect(row.getByText('Retry requested.')).toBeVisible()
  }
  return { page, source, issue, row, retry, commands, request }
}

test('a resolved profile retry replaces pending feedback', async (t) => {
  const { page, issue, row, request } = await delivery(t)
  await request()
  issue.state = 'resolved'
  await page.clock.fastForward(30000)
  await expect(row).toContainText('No longer blocked')
  await expect(row).not.toContainText('Retry requested')
})

test('a failed profile retry offers the new command for retry', async (t) => {
  const { page, issue, retry, request, commands } = await delivery(t)
  await request()
  issue.state = 'failed'
  issue.failedCommandUuid = '44444444-4444-4444-8444-444444444444'
  await page.clock.fastForward(30000)
  await expect(retry).toBeEnabled()
  await request()
  assert.deepEqual(commands, [
    '33333333-3333-4333-8333-333333333333',
    issue.failedCommandUuid,
  ])
})

test(
  'a slow profile read from before retry cannot replace its feedback or evidence',
  { timeout: 30000 },
  async (t) => {
    const { page, source, issue, row, request } = await delivery(t)
    const held = Promise.withResolvers()
    await page.route('**' + source, (route) => held.resolve(route), {
      times: 1,
    })
    await page.clock.fastForward(30000)
    const route = await held.promise
    await request()
    await route.fulfill({ json: { issues: [{ ...issue, errorCode: 12022 }] } })
    await page.waitForLoadState('networkidle')
    await expect(row).toContainText('Retry requested.')
    assert.match(await row.innerText(), /12021/)
  },
)

function auditDestination() {
  const source = '/api/v1/audit-events/stream'
  const stream = {
    kind: 'https',
    host: 'logs.example.test',
    hasPath: true,
    hasSecret: true,
    state: 'active',
    lastDeliveredEventId: id,
    lastDeliveredAt: '2026-08-08T09:00:01Z',
    lastFailureAt: null,
    lastFailureCode: null,
    consecutiveFailures: 0,
    nextAttemptAt: '2026-08-08T09:00:06Z',
    pendingEvents: 0,
    lagSeconds: 0,
    gap: null,
    updatedAt: '2026-08-08T09:00:00Z',
  }
  return { source, stream }
}

test('reading the audit destination does not erase a failed change', async (t) => {
  const { source, stream } = auditDestination()
  const page = await mount(
    t,
    auditDelivery,
    source,
    new Map([[source, stream]]),
  )
  await page.route('**' + source + '/pause', (route) =>
    route.fulfill({ status: 503, json: {} }),
  )
  await page.getByRole('button', { name: 'Pause stream' }).click()
  const error = page
    .getByRole('region', { name: 'Log stream destination' })
    .getByRole('alert')
  await expect(error).toBeVisible()
  const polled = page.waitForResponse('**' + source)
  await page.clock.fastForward(30000)
  await (await polled).finished()
  await page.waitForLoadState('networkidle')
  await expect(error).toBeVisible()
})

test('a slow audit read cannot undo a pause', async (t) => {
  const { source, stream } = auditDestination()
  const page = await mount(t, auditDelivery, source, stream)
  await page.route('**' + source + '/pause', (route) =>
    route.fulfill({ json: { ...stream, state: 'paused' } }),
  )
  const pause = page.getByRole('button', { name: 'Pause stream' })
  await expect(pause).toBeVisible()
  await page.clock.fastForward(30000)
  await pause.click()
  const resume = page.getByRole('button', { name: 'Resume stream' })
  await expect(resume).toBeVisible()
  const response = page.waitForResponse('**' + source)
  await page.evaluate(() => window.releaseRead())
  await (await response).finished()
  await page.waitForLoadState('networkidle')
  await expect(resume).toBeVisible()
})

for (const immediate of [false, true]) {
  test(`managed app progress keeps approval and retires the queue wording on ${immediate ? 'readback' : 'poll'}`, async (t) => {
    const { page, item } = await managedRequest(t, 'awaiting-approval')
    await page.route('**' + requestsPath + '/' + id + '/approval', (route) => {
      item.state = immediate ? 'awaiting-confirmation' : 'queued'
      item.deliveryId = id
      item.decidedByUserId = id
      return route.fulfill({ json: { ...item, state: 'queued' } })
    })
    await page
      .getByRole('button', { name: 'Approve', exact: true })
      .click({ timeout: 5000 })
    const notice = page.getByText(/Approved\. /)
    await page.waitForLoadState('networkidle')
    await expect(notice).toBeVisible()
    if (immediate) {
      await expect(
        page
          .getByRole('row')
          .filter({ hasText: 'Drawing tools' })
          .getByText('Awaiting device confirmation'),
      ).toBeVisible()
      await expect(notice).not.toContainText('is queued')
    }
    item.state = 'confirmed'
    await page.clock.fastForward(30000)
    await expect(page.getByText('Confirmed installed')).toBeVisible()
    await expect(notice).toBeVisible()
    await expect(notice).not.toContainText('is queued')
    if (immediate) {
      await page.getByRole('button', { name: 'Dismiss notice' }).click()
      await expect(notice).toHaveCount(0)
    } else {
      item.state = 'failed'
      item.reason = 'install-refused'
      await page.clock.fastForward(30000)
      await expect(page.getByText('The Mac refused the install.')).toBeVisible()
      await expect(notice).toHaveCount(0)
    }
  })
}

test('a halt notice survives reads until the release resumes', async (t) => {
  const source = '/api/v1/endpoint-update/releases/' + id
  const ring = (state) => ({
    state,
    counts: { assigned: 1, staged: 0, applied: 0, failed: 0 },
    failureRatio: {
      basisPoints: 0,
      limitBasisPoints: 1000,
      denominator: 10000,
    },
    terminalFailureCauses: [],
    lastRefusalCauses: [],
    stuckCount: 0,
  })
  const activeRings = {
    canary: ring('active'),
    early: ring('pending'),
    broad: ring('pending'),
  }
  const identity = { id, version: '1.2.3', endpointUpdateVariant: 'test' }
  const release = {
    ...identity,
    state: 'active',
    createdAt: '2026-08-08T09:00:00Z',
    rings: activeRings,
    transitionHistory: [],
  }
  const page = await mount(
    t,
    '/activity/releases/' + id,
    source,
    new Map([[source, { release }]]),
  )
  await page.route('**' + source + '/halt', (route) => {
    release.state = 'halted'
    release.rings = {
      canary: ring('halted'),
      early: ring('halted'),
      broad: ring('halted'),
    }
    return route.fulfill({
      json: {
        release: {
          ...identity,
          rings: { canary: 'halted', early: 'halted', broad: 'halted' },
        },
      },
    })
  })
  const halt = page.getByRole('button', { name: 'Halt release', exact: true })
  await halt.click({ timeout: 5000 })
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Halt release', exact: true })
    .click({ timeout: 5000 })
  const notice = page.getByText('Release is now halted.')
  await expect(notice).toBeVisible()
  const polled = page.waitForResponse('**' + source)
  await page.clock.fastForward(30000)
  await (await polled).finished()
  await page.waitForLoadState('networkidle')
  await expect(notice).toBeVisible()
  release.state = 'active'
  release.rings = activeRings
  await page.clock.fastForward(30000)
  await expect(halt).toBeVisible()
  await expect(notice).toHaveCount(0)
})

test('a slow operation read cannot undo a cancellation', async (t) => {
  const source = '/api/v1/operations/' + id
  const page = await mount(
    t,
    '/activity/operations/' + id + '?sort=endpointId&direction=asc',
    source,
    { operation },
  )
  await page.route('**' + source + '/cancel', (route) =>
    route.fulfill({
      json: {
        operation: {
          ...operation,
          state: 'cancelled',
          targetCounts: { ...operation.targetCounts, queued: 0, cancelled: 1 },
        },
      },
    }),
  )
  const cancel = page.getByRole('button', {
    name: 'Cancel operation',
    exact: true,
  })
  await expect(cancel).toBeVisible()
  await page.clock.fastForward(30000)
  await cancel.click()
  await page
    .getByRole('dialog')
    .getByRole('button', { name: 'Cancel operation', exact: true })
    .click({ timeout: 5000 })
  const ended = page.getByText(
    /Updates stopped because the operation has ended/,
  )
  await expect(ended).toBeVisible()
  const response = page.waitForResponse(
    (r) => new URL(r.url()).pathname === source,
  )
  await page.evaluate(() => window.releaseRead())
  await (await response).finished()
  await page.waitForLoadState('networkidle')
  await expect(ended).toBeVisible()
})
