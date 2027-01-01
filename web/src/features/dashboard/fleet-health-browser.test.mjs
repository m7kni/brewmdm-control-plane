import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import postureFixture from '../mdm-posture/fleet.fixture.json' with { type: 'json' }
import { consoleAnswer } from '../../../test/fixtures/console-walk-api.mjs'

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

const catalogueRequests = '/api/v1/catalogue/requests'
const managedRequests = '/api/v1/mdm/self-service/requests'
const remediation = '/api/v1/remediation'
const operationId = '55555555-5555-4555-8555-555555555555'
const softwareFinding = 'Software requests awaiting approval'
const remediationFinding = 'Automatic remediation halted'

async function openAttentionSession(t, capabilities, flags = {}) {
  const page = await browser.newPage({
    viewport: { width: 1280, height: 900 },
    serviceWorkers: 'block',
  })
  t.after(() => page.close())
  await page.clock.setFixedTime(new Date(now))
  const calls = []
  const state = { pending: true, halted: true, dashboardReads: 0 }
  await page.route('**/api/v1/**', (route) => {
    const url = new URL(route.request().url())
    const path = url.pathname
    const body = consoleAnswer(path, url)
    if ([catalogueRequests, managedRequests, remediation].includes(path))
      calls.push(`${path}${url.search}`)
    switch (path) {
      case '/api/v1/session':
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '11111111-1111-4111-8111-111111111111',
            displayName: 'Fixture reader',
            role: 'custom',
            ownerAuthority: false,
            scope: 'general',
            idleExpiresAt: '2026-11-02T14:00:00Z',
            absoluteExpiresAt: '2026-11-02T15:00:00Z',
            capabilities,
            ...flags,
          },
        })
      case '/api/v1/dashboard':
        state.dashboardReads++
        return route.fulfill({
          json: {
            ...empty,
            operations: {
              running: 1,
              queued: 0,
              recentlyFailed: 1,
              observedAt: recent,
              latestFailure: { operationId, observedAt: recent },
            },
          },
        })
      case '/api/v1/mdm/credential-alarms':
        return route.fulfill({ json: { asOf: now, alarms: [] } })
      case catalogueRequests:
        return route.fulfill({
          json: {
            ...body,
            items:
              state.pending || url.searchParams.get('state') !== 'pending'
                ? [
                    {
                      requestId: url.searchParams.has('cursor')
                        ? 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
                        : 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
                      kind: 'formula',
                      identity: url.searchParams.has('cursor')
                        ? 'homebrew/core/other-tool'
                        : 'homebrew/core/example-tool',
                      globalPopularity: null,
                      creator: { kind: 'console-user', userId: 'fixture-user' },
                      justification: 'Required for a fixture',
                      state: state.pending ? 'pending' : 'withdrawn',
                      createdAt: Date.parse(recent) / 1000,
                      stateChangedAt: Date.parse(recent) / 1000,
                      stateChangedByUserId: null,
                      rejectionReason: null,
                      proposedPolicyRevisionId: null,
                      activatedPolicyRevision: null,
                    },
                  ]
                : [],
            nextCursor:
              state.pending && !url.searchParams.has('cursor')
                ? 'next-page'
                : null,
          },
        })
      case managedRequests:
        return route.fulfill({
          json: {
            ...body,
            items: state.pending
              ? [
                  {
                    ...body.items[0],
                    state: 'awaiting-approval',
                    deliveryId: null,
                    decidedByUserId: null,
                  },
                ]
              : url.searchParams.get('state') === 'awaiting-approval'
                ? []
                : body.items,
          },
        })
      case remediation:
        return route.fulfill({
          json: {
            ...body,
            globalEnabled: true,
            failureHalted: state.halted,
            manualHalted: !state.halted,
          },
        })
      default:
        return body === undefined
          ? route.fulfill({ status: 404, json: {} })
          : route.fulfill({ json: body })
    }
  })
  await page.goto(origin, { waitUntil: 'domcontentloaded' })
  const content = page.locator('#console-content')
  const attention = content.getByRole('table', { name: 'Attention findings' })
  return { page, content, attention, calls, state }
}

async function attentionDashboard(t, capabilities, flags) {
  const session = await openAttentionSession(t, capabilities, flags)
  await expect(
    session.content.getByRole('heading', { name: 'Fleet health', exact: true }),
  ).toBeVisible({ timeout: 15_000 })
  return session
}

test(
  'Dashboard approval and remediation attention opens the destination pages',
  { timeout: 60_000 },
  async (t) => {
    const { page, content, attention, calls, state } = await attentionDashboard(
      t,
      [
        'catalogue.requests.read',
        'fleet.read',
        'operations.read',
        'remediation.manage',
      ],
    )
    const requestsLink = attention.getByRole('link', {
      name: softwareFinding,
      exact: true,
    })
    const remediationLink = attention.getByRole('link', {
      name: remediationFinding,
      exact: true,
    })
    const check = expect.configure({ timeout: 10_000 })
    await check(
      requestsLink,
      'Dashboard is missing the software approval finding',
    ).toBeVisible()
    await check(
      attention
        .getByRole('row')
        .filter({
          has: page.getByRole('link', { name: softwareFinding, exact: true }),
        })
        .getByRole('cell', { name: '3', exact: true }),
    ).toBeVisible()
    await check(
      remediationLink,
      'Dashboard is missing the remediation failure halt',
    ).toBeVisible()
    await check(
      attention.getByRole('link', {
        name: 'Recently failed operation targets',
        exact: true,
      }),
    ).toHaveAttribute(
      'href',
      `/activity/operations/${operationId}?state=failed`,
    )
    assert.ok(calls.includes(`${catalogueRequests}?state=pending`))
    assert.ok(calls.includes(`${managedRequests}?state=awaiting-approval`))

    await requestsLink.click()
    await check(page).toHaveURL(/\/software\/requests\?requestState=pending$/u)
    await check(
      content.getByRole('table', { name: 'Software requests' }),
    ).toContainText('homebrew/core/example-tool')
    await check(
      content.getByRole('table', { name: 'Software requests' }),
    ).toContainText('Example Tool')
    await check(
      content.getByRole('table', { name: 'Software requests' }),
    ).toContainText('homebrew/core/other-tool')
    await check(content.getByText('3 awaiting approval')).toBeVisible()
    await page.goBack()
    await remediationLink.click()
    await check(page).toHaveURL(/\/compliance\/remediation$/u)
    await check(
      content.getByRole('button', { name: 'Clear failure halt' }),
    ).toBeVisible()

    state.pending = false
    state.halted = false
    await page.goBack()
    await check(
      content.getByRole('heading', { name: 'Fleet health', exact: true }),
    ).toBeVisible()
    await check(
      content.getByText('Review items', { exact: true }),
    ).toBeVisible()
    await check(requestsLink).toHaveCount(0)
    await check(remediationLink).toHaveCount(0)
  },
)

test(
  'Dashboard approval and remediation attention uses the rights of each source',
  { timeout: 60_000 },
  async (t) => {
    const check = expect.configure({ timeout: 10_000 })
    const fleetReader = await attentionDashboard(t, [
      'fleet.read',
      'operations.read',
    ])
    const managedOnly = fleetReader.attention.getByRole('link', {
      name: softwareFinding,
      exact: true,
    })
    await check(
      managedOnly,
      'Dashboard is missing the managed app approval finding',
    ).toBeVisible()
    await check(
      fleetReader.attention
        .getByRole('row')
        .filter({
          has: fleetReader.page.getByRole('link', {
            name: softwareFinding,
            exact: true,
          }),
        })
        .getByRole('cell', { name: '1', exact: true }),
    ).toBeVisible()
    await check(
      fleetReader.attention.getByRole('link', {
        name: remediationFinding,
        exact: true,
      }),
    ).toHaveCount(0)
    assert.deepEqual(
      [...new Set(fleetReader.calls)],
      [`${managedRequests}?state=awaiting-approval`],
    )

    // Dashboard requires fleet-wide read. With Apple MDM off, that grant
    // does not also supply a managed app approval finding.
    const operationsReader = await attentionDashboard(
      t,
      ['fleet.read', 'operations.read'],
      { appleMDMDisabled: true },
    )
    await check(
      operationsReader.attention.getByRole('link', {
        name: 'Recently failed operation targets',
        exact: true,
      }),
    ).toBeVisible()
    await check(
      operationsReader.attention.getByRole('link', {
        name: softwareFinding,
        exact: true,
      }),
    ).toHaveCount(0)
    await check(
      operationsReader.attention.getByRole('link', {
        name: remediationFinding,
        exact: true,
      }),
    ).toHaveCount(0)
    assert.deepEqual(operationsReader.calls, [])
  },
)

test(
  'Dashboard approval and remediation attention requires fleet-wide fleet read',
  { timeout: 60_000 },
  async (t) => {
    for (const [capabilities, flags, path] of [
      [['operations.read'], {}, '/compliance/os-updates'],
      [['operations.read'], { deviceGroupScoped: true }, '/activity'],
      [
        [
          'fleet.read',
          'operations.read',
          'catalogue.requests.read',
          'remediation.manage',
        ],
        { deviceGroupScoped: true },
        '/devices',
      ],
    ]) {
      const { page, content, attention, calls, state } =
        await openAttentionSession(t, capabilities, flags)
      await expect(page).toHaveURL(`${origin}${path}`, { timeout: 15_000 })
      await expect(
        content.getByRole('heading', { name: 'Fleet health', exact: true }),
      ).toHaveCount(0)
      await expect(attention).toHaveCount(0)
      assert.equal(state.dashboardReads, 0)
      assert.deepEqual(calls, [])
    }
  },
)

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
          case managedRequests:
            return route.fulfill({ json: { items: [], nextCursor: null } })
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
        .getByRole('navigation', { name: 'Sections' })
        .locator('a[href="/"]')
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

test(
  'the software queue combines decisions and keeps pre-approved App Store history read-only',
  { timeout: 60000 },
  async (t) => {
    const { page, attention, content } = await attentionDashboard(t, [
      'catalogue.requests.read',
      'catalogue.requests.manage',
      'fleet.read',
      'operations.create',
    ])
    const link = attention.getByRole('link', {
      name: softwareFinding,
      exact: true,
    })
    await expect(link).toBeVisible()
    const mutations = []
    const catalogue = {
      requestId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      kind: 'formula',
      identity: 'homebrew/core/example-tool',
      globalPopularity: null,
      creator: { kind: 'console-user', userId: 'fixture-user' },
      justification: 'Tools',
      state: 'pending',
      createdAt: Date.parse(recent) / 1000,
      stateChangedAt: Date.parse(recent) / 1000,
      stateChangedByUserId: null,
      rejectionReason: null,
      proposedPolicyRevisionId: null,
      activatedPolicyRevision: null,
    }
    const managed = {
      ...consoleAnswer(managedRequests, new URL(origin + managedRequests))
        .items[0],
      state: 'awaiting-approval',
      deliveryId: null,
      decidedByUserId: null,
    }
    await page.route('**/api/v1/catalogue/requests**', (route) => {
      const url = new URL(route.request().url())
      if (route.request().method() === 'POST') {
        mutations.push([url.pathname, route.request().postDataJSON()])
        Object.assign(catalogue, {
          state: 'approved',
          stateChangedByUserId: 'fixture-reviewer',
          proposedPolicyRevisionId: 'fixture-proposal',
        })
        return route.fulfill({ json: catalogue })
      }
      return route.fulfill({
        json: {
          ...consoleAnswer(url.pathname, url),
          items:
            catalogue.state === 'pending' || !url.searchParams.has('state')
              ? [catalogue]
              : [],
        },
      })
    })
    let unavailable = false
    await page.route('**/api/v1/mdm/self-service/requests**', (route) => {
      if (unavailable) return route.fulfill({ status: 503 })
      const url = new URL(route.request().url())
      if (route.request().method() === 'POST') {
        mutations.push([url.pathname, route.request().postDataJSON()])
        Object.assign(managed, {
          state: 'rejected',
          reason: 'Already supplied',
          decidedByUserId: '11111111-1111-4111-8111-111111111111',
        })
        return route.fulfill({ json: managed })
      }
      return route.fulfill({
        json: {
          items:
            managed.state === 'awaiting-approval' ||
            !url.searchParams.has('state')
              ? [managed]
              : [],
          nextCursor: null,
        },
      })
    })
    await link.click()
    const queue = content.getByRole('table', { name: 'Software requests' })
    await expect(queue).toContainText('homebrew/core/example-tool')
    await expect(queue).toContainText('Example Tool')
    const count = content.getByText('2 awaiting approval', { exact: true })
    await expect(count).toBeVisible()
    unavailable = true
    const poll = () =>
      page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
    const stopped = content.getByText(/Managed apps.*Updates stopped/u)
    await poll()
    await expect(stopped).toBeVisible()
    await expect(queue).toContainText('Example Tool')
    await expect(count).toHaveCount(0)
    unavailable = false
    await poll()
    await expect(stopped).toHaveCount(0)
    await expect(count).toBeVisible()
    await expect(content.getByRole('table')).toHaveCount(1)
    await expect(content.getByText('Example Store App')).toHaveCount(0)
    await content
      .getByRole('link', { name: 'All requests', exact: true })
      .click()
    const store = queue
      .getByRole('row')
      .filter({ hasText: 'Example Store App' })
    await expect(store).toContainText('Not required')
    await expect(store.getByRole('button')).toHaveCount(0)
    await expect(queue.locator('tbody tr')).toHaveCount(3)
    await content.getByRole('link', { name: 'Pending', exact: true }).click()
    const approve = queue
      .getByRole('row')
      .filter({ hasText: 'homebrew/core/example-tool' })
      .getByRole('button', { name: 'Approve', exact: true })
    await approve.focus()
    await page.keyboard.press('Enter')
    await expect(queue).not.toContainText('homebrew/core/example-tool')
    const decline = queue
      .getByRole('row')
      .filter({ hasText: 'Example Tool' })
      .getByRole('button', { name: 'Decline' })
    await decline.focus()
    await page.keyboard.press('Space')
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('textbox').fill('Already supplied')
    await dialog.getByRole('button', { name: 'Decline request' }).press('Enter')
    await expect(dialog).toHaveCount(0)
    await expect(
      content.getByText('No requests awaiting approval.'),
    ).toBeVisible()
    assert.deepEqual(mutations, [
      [catalogueRequests + '/' + catalogue.requestId + '/approve', {}],
      [
        managedRequests + '/' + managed.id + '/rejection',
        { reason: 'Already supplied' },
      ],
    ])
  },
)
