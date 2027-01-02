import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import managedRequests from '../../../internal/httpapi/testdata/mdm-package-catalogue/self-service-requests.json' with { type: 'json' }
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const responses = new Map([
  ['/api/v1/advisory/health', { items: [] }],
  ['/api/v1/dashboard', ownerFixture.ownerResponses.getFleetDashboard],
  [
    '/api/v1/maintenance/health',
    ownerFixture.ownerResponses.getMaintenanceHealth,
  ],
  [
    '/api/v1/mdm/credential-alarms',
    { asOf: '2026-01-01T00:00:00Z', alarms: [] },
  ],
  ['/api/v1/mdm/self-service/requests', { items: [], nextCursor: null }],
  ['/api/v1/notifications/sinks', { items: [] }],
  [
    '/api/v1/system/nodes',
    {
      committedSchemaDigest: 'a'.repeat(64),
      maintenanceLease: { holderNodeId: null, expiresAt: null },
      nodes: [],
      warnings: [],
    },
  ],
])
// One read of each, so a repeated request fails.
const paths = [...responses.keys()].sort()

test('network timers share the background scheduler', () => {
  for (const path of [
    './HealthBanner.tsx',
    '../features/dashboard/DashboardPage.tsx',
    '../features/fleet/EnrollmentClaimQueue.tsx',
    '../features/operations/OperationsPage.tsx',
    '../features/operations/OperationDetailPage.tsx',
    '../features/operations/CampaignDetailPage.tsx',
    '../features/releases/ReleasesPage.tsx',
    '../features/audit-export/AuditStreamPanel.tsx',
  ]) {
    const source = readFileSync(new URL(path, import.meta.url), 'utf8')
    assert.match(source, /(?:use|schedule)ConsolePoll\(/, path)
    assert.doesNotMatch(source, /setInterval\(\s*\(\) => (?!setNow)/, path)
  }
})

test(
  'shell and dashboard read each path once, and only autonomous reads are marked',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    let browser
    try {
      await server.listen()
      const url = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const page = await browser.newPage()
      await page.addInitScript(() => {
        document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
      })
      const reads = []
      let pending = false
      await page.route('**/api/v1/**', async (route) => {
        const request = route.request()
        const path = new URL(request.url()).pathname
        reads.push({
          path,
          method: request.method(),
          headers: request.headers(),
        })
        if (path === '/api/v1/mdm/self-service/requests') {
          pending = !pending
          if (pending)
            return route.fulfill({
              json: {
                items: [
                  {
                    ...managedRequests.items[0],
                    state: 'awaiting-approval',
                    deliveryId: null,
                    decidedByUserId: null,
                  },
                ],
                nextCursor: null,
              },
            })
        }
        await route.fulfill({ json: responses.get(path) ?? {} })
      })
      const checkReads = async (background) => {
        await expect
          .poll(() => reads.map(({ path }) => path).sort())
          .toEqual(paths)
        // An intercepted request can still be in flight. Wait for the dashboard
        // to consume its reply before advancing the clock or resuming the tab.
        await expect(
          page.getByRole('link', {
            name: /Software requests awaiting approval/,
          }),
        ).toHaveCount(pending ? 1 : 0)
        assert.deepEqual(reads.map(({ path }) => path).sort(), paths)
        for (const { path, method, headers } of reads) {
          assert.equal(method, 'GET', path)
          assert.equal(headers['x-csrf-token'], 'fixture-csrf', path)
          assert.equal(headers['x-brewmdm-background'], background, path)
        }
        reads.length = 0
      }

      await page.clock.install()
      await page.goto(`${url}/test/fixtures/console-poll.fixture.html`)
      await checkReads(undefined)
      await page.clock.fastForward(30_000)
      await checkReads('1')
      await page.evaluate(() =>
        document.dispatchEvent(new Event('visibilitychange')),
      )
      await checkReads('1')
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)

test(
  'mounted notification health drops refused facts in either refresh order',
  { timeout: 60_000 },
  async (t) => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    const sink = {
      id: 'fixture-paused-sink',
      kind: 'webhook',
      destinationSource: 'sealed',
      destination: '',
      host: '',
      createdAt: '2026-01-01T00:00:00Z',
      lastSuccessAt: null,
      lastFailureAt: null,
      pausedAt: '2026-01-01T01:00:00Z',
      consecutiveFailures: 1,
      droppedWhilePaused: 0,
    }
    let browser
    try {
      await server.listen()
      const url = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      for (const scenario of [
        'transient',
        'refusal-first',
        'refusal-last',
        'new-session',
      ]) {
        await t.test(scenario, async () => {
          const page = await browser.newPage()
          try {
            const pending = []
            await page.addInitScript(() => {
              document.cookie =
                '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
            })
            await page.route('**/api/v1/**', async (route) => {
              const path = new URL(route.request().url()).pathname
              if (path !== '/api/v1/notifications/sinks')
                return route.fulfill({ json: responses.get(path) ?? {} })
              pending.push(route)
            })
            const settle = async (index, status, items = []) => {
              const response = page.waitForResponse(
                (candidate) =>
                  new URL(candidate.url()).pathname ===
                  '/api/v1/notifications/sinks',
              )
              const [received] = await Promise.all([
                response,
                pending[index].fulfill({ status, json: { items } }),
              ])
              await received.finished()
            }
            const refresh = () =>
              page.evaluate(() =>
                document.dispatchEvent(new Event('visibilitychange')),
              )
            const finding = page.getByText('1 paused.', { exact: true })
            const banner = page.getByText(
              'webhook notification destination is paused.',
            )
            const retained = page.getByText(
              'Notification destinations could not be refreshed. The last read is retained.',
            )
            await page.clock.install({ time: new Date('2026-01-02T00:00:00Z') })
            await page.clock.pauseAt(new Date('2026-01-02T00:01:00Z'))
            await page.goto(`${url}/test/fixtures/console-poll.fixture.html`)
            await expect.poll(() => pending.length).toBe(1)
            await settle(0, 200, [sink])
            await expect(finding).toBeVisible()
            await expect(banner).toHaveCount(0)
            await page
              .getByRole('button', { name: /^Platform health WARN/u })
              .click()
            await expect(banner).toBeVisible()
            await refresh()
            await expect.poll(() => pending.length).toBe(2)

            if (scenario === 'transient') {
              await settle(1, 503)
              await expect(retained).toBeVisible()
              await expect(finding).toBeVisible()
              await expect(banner).toBeVisible()
              return
            }
            if (scenario === 'new-session') {
              await page.evaluate(() =>
                window.dispatchEvent(new Event('fixture-replace-session')),
              )
              await expect.poll(() => pending.length).toBe(3)
              await expect(finding).toHaveCount(0)
              await expect(banner).toHaveCount(0)
              await settle(2, 200)
              await settle(1, 200, [sink])
              await expect(retained).toHaveCount(0)
              await expect(finding).toHaveCount(0)
              await expect(banner).toHaveCount(0)
              return
            }

            await refresh()
            await expect.poll(() => pending.length).toBe(3)
            if (scenario === 'refusal-first') {
              await settle(1, 403)
              await expect(finding).toHaveCount(0)
              await expect(banner).toHaveCount(0)
              await settle(2, 503)
            } else {
              await settle(2, 503)
              await expect(retained).toBeVisible()
              await settle(1, 403)
            }
            await expect(finding).toHaveCount(0)
            await expect(banner).toHaveCount(0)
            await expect(retained).toHaveCount(0)
            await expect(
              page.getByRole('link', { name: /^Platform health unavailable/u }),
            ).toBeVisible()
            await expect(
              page.getByText('Partial evidence', { exact: true }),
            ).toBeVisible()
            await refresh()
            await expect.poll(() => pending.length).toBe(4)
            await settle(3, 200, [sink])
            await expect(finding).toBeVisible()
            await expect(banner).toHaveCount(0)
            await page
              .getByRole('button', { name: /^Platform health WARN/u })
              .click()
            await expect(banner).toBeVisible()
          } finally {
            await page.close()
          }
        })
      }
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)

test(
  'emergency-use alerts follow Audit read access and Owner acknowledgement across browsers',
  { timeout: 60_000 },
  async () => {
    const server = await createServer({
      server: { host: '127.0.0.1', port: 0 },
    })
    const signIn = 'oidc.emergency.signed-in'
    const elevated = 'oidc.emergency.elevated'
    const ordinary = 'user.authenticated'
    const denied = 'oidc.emergency.denied'
    const event = (id, eventType, occurredAt) => ({
      id,
      eventType,
      occurredAt,
      actorUserId: 'fixture-actor',
      actorDeviceId: null,
      subjectId: 'fixture-subject',
    })
    const signInEvent = event(
      '11111111-1111-4111-8111-111111111112',
      signIn,
      '2026-01-01T00:00:01Z',
    )
    const elevatedEvent = event(
      '11111111-1111-4111-8111-111111111113',
      elevated,
      '2026-01-01T00:00:02Z',
    )
    const newConfirmation = {
      ...elevatedEvent,
      id: '11111111-1111-4111-8111-111111111114',
      subjectId: 'fixture-other-subject',
    }
    const missingId = '11111111-1111-4111-8111-111111111115'
    const wrongResultId = '11111111-1111-4111-8111-111111111116'
    let events = [
      event('fixture-ordinary', ordinary, '2026-01-01T00:00:00Z'),
      event('fixture-denied', denied, '2026-01-01T00:00:00Z'),
    ]
    const acknowledged = new Set()
    let hasMoreEmergencyEvents = false
    let browser
    try {
      await server.listen()
      const url = `http://127.0.0.1:${server.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      async function open(capabilities, owner = false) {
        const page = await browser.newPage()
        const timelineReads = []
        const emergencyReads = []
        const auditWrites = []
        await page.addInitScript(() => {
          document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
        })
        await page.route('**/api/v1/**', async (route) => {
          const request = route.request()
          const { pathname, searchParams } = new URL(request.url())
          if (
            pathname.startsWith('/api/v1/audit-events/') &&
            request.method() !== 'GET'
          ) {
            auditWrites.push({ pathname, method: request.method() })
          }
          switch (pathname) {
            case '/api/v1/session':
              return route.fulfill({
                json: {
                  absoluteExpiresAt: '2099-01-01T02:00:00Z',
                  authenticated: true,
                  capabilities,
                  displayName: 'Fixture reader',
                  idleExpiresAt: '2099-01-01T01:00:00Z',
                  role: owner ? 'owner' : 'auditor',
                  ownerAuthority: owner,
                  scope: 'general',
                  userId: '11111111-1111-4111-8111-111111111111',
                },
              })
            case '/api/v1/audit-events/emergency': {
              emergencyReads.push(request.headers())
              if (!capabilities.includes('audit.read'))
                return route.fulfill({ status: 403, json: {} })
              return route.fulfill({
                json: {
                  events: events
                    .filter(
                      ({ id, eventType }) =>
                        !acknowledged.has(id) &&
                        [signIn, elevated].includes(eventType),
                    )
                    .map(({ id, eventType, occurredAt }) => ({
                      eventId: id,
                      kind: eventType === signIn ? 'sign-in' : 'confirmation',
                      occurredAt,
                    })),
                  hasMore: hasMoreEmergencyEvents,
                },
              })
            }
            case '/api/v1/audit-events/timeline': {
              const names = searchParams.get('eventNames')
              const eventId = searchParams.get('eventId')
              timelineReads.push({ names, eventId, headers: request.headers() })
              if (!capabilities.includes('audit.read'))
                return route.fulfill({ status: 403, json: {} })
              const hasMore = hasMoreEmergencyEvents && names !== null
              return route.fulfill({
                json: {
                  items:
                    eventId === wrongResultId
                      ? [elevatedEvent]
                      : events.filter(
                          ({ id, eventType }) =>
                            (eventId === null || id === eventId) &&
                            (names === null ||
                              names.split(',').includes(eventType)),
                        ),
                  hasMore,
                  windowTruncated: false,
                  windowToken: hasMore ? 'fixture-window' : '',
                  nextCursor: hasMore ? 'fixture-next' : '',
                },
              })
            }
            case '/api/v1/audit-events/export-event-types':
              return route.fulfill({
                json: { items: [ordinary, signIn, elevated] },
              })
            default:
              if (
                pathname.startsWith('/api/v1/audit-events/emergency/') &&
                pathname.endsWith('/acknowledge')
              ) {
                if (!owner || request.method() !== 'POST')
                  return route.fulfill({ status: 403 })
                acknowledged.add(pathname.split('/').at(-2))
                return route.fulfill({ status: 204 })
              }
              return route.fulfill({ json: responses.get(pathname) ?? {} })
          }
        })
        await page.clock.install()
        // The audit reader lands on Audit log at /, which also reads the
        // unfiltered timeline. Isolate the shell poll on a shared page.
        await page.goto(`${url}/settings/all`)
        return { page, timelineReads, emergencyReads, auditWrites }
      }
      const { page, timelineReads, emergencyReads, auditWrites } = await open(
        ['audit.read'],
        true,
      )
      const healthStrip = (view) =>
        view.getByRole('region', { name: 'Platform health needs attention' })
      const strip = healthStrip(page)
      const summary = strip.getByRole('listitem')
      const auditLink = (banner) =>
        banner.getByRole('link', { name: 'Open Audit log' })
      const auditPath = '/activity/audit-export'
      const endByOccurrence = {
        '2026-01-01T00:00:01Z': '2026-01-01T00:00:01.001Z',
        '2026-01-01T00:00:02Z': '2026-01-01T00:00:02.001Z',
      }
      const eventPath = ({ id, occurredAt }) =>
        `${auditPath}?${new URLSearchParams({
          eventId: id,
          from: occurredAt,
          until: endByOccurrence[occurredAt],
        })}`
      const healthy = (view) =>
        view.getByRole('link', { name: /^Platform health OK/ })
      await expect(healthy(page)).toBeVisible({ timeout: 30_000 })
      await expect(strip).toHaveCount(0)

      events = [signInEvent, ...events]
      await page.clock.fastForward(30_000)
      await expect(auditLink(strip)).toHaveAttribute(
        'href',
        eventPath(signInEvent),
      )
      await expect(summary).toHaveCount(1)
      await expect(summary.locator('time')).toHaveAttribute(
        'datetime',
        new Date(signInEvent.occurredAt).toISOString(),
      )
      assert.ok(
        emergencyReads.some(
          (headers) =>
            headers['x-brewmdm-background'] === '1' &&
            headers['x-csrf-token'] === 'fixture-csrf',
        ),
      )

      events = [elevatedEvent, ...events]
      await page.clock.fastForward(30_000)
      await expect(
        strip.locator(`a[href="${eventPath(elevatedEvent)}"]`),
      ).toBeVisible()
      await expect(summary, 'both emergency events share one row').toHaveCount(
        1,
      )
      await expect(summary).toContainText('2 emergency access events')
      await expect(summary.locator('time')).toHaveAttribute(
        'datetime',
        new Date(elevatedEvent.occurredAt).toISOString(),
      )
      await expect(strip).not.toContainText(
        /fixture-(actor|subject|sign-in|elevated)/u,
      )
      await expect(strip).not.toContainText(signInEvent.id)
      await expect(strip).not.toContainText(elevatedEvent.id)
      await expect(
        strip.getByRole('button', { name: /Acknowledge/u }),
      ).toHaveCount(0)
      for (const item of [elevatedEvent, signInEvent]) {
        await expect(auditLink(strip)).toHaveAttribute('href', eventPath(item))
        await auditLink(strip).click()
        const timeline = page.getByRole('table', {
          name: 'Audit event timeline',
        })
        await timeline.getByRole('button', { name: 'View' }).click()
        const eventDetails = page.getByRole('dialog', {
          name: 'Audit event details',
        })
        await expect(eventDetails).toContainText(item.id)
        assert.ok(!acknowledged.has(item.id))
        await eventDetails
          .getByRole('button', { name: 'Acknowledge this event' })
          .click()
        await expect(eventDetails.getByRole('status')).toContainText(
          'Acknowledged',
        )
        assert.ok(acknowledged.has(item.id))
        await page.keyboard.press('Escape')
      }
      await expect(strip).toHaveCount(0)

      await Promise.all([
        page.waitForResponse((response) => {
          return (
            new URL(response.url()).pathname ===
              '/api/v1/audit-events/emergency' && response.ok()
          )
        }),
        page.reload(),
      ])
      await expect(healthy(page)).toBeVisible()
      await expect(strip).toHaveCount(0)

      // A different browser receives the same server acknowledgements.
      const independent = await open(['audit.read'])
      await expect(healthy(independent.page)).toBeVisible()
      await expect(healthStrip(independent.page)).toHaveCount(0)
      assert.deepEqual(independent.auditWrites, [])
      await independent.page.context().close()
      await expect(strip).toHaveCount(0)

      // A new event with the same kind and time still needs acknowledgement.
      events = [newConfirmation, ...events]
      await page.clock.fastForward(30_000)
      await expect(summary).toContainText('1 emergency access event.')
      hasMoreEmergencyEvents = true
      await page.clock.fastForward(30_000)
      await expect(
        summary,
        'the partial Audit page counts only shown events',
      ).toContainText('1 emergency access event shown.')
      hasMoreEmergencyEvents = false
      await expect(summary).toHaveCount(1)
      await expect(strip).not.toContainText(newConfirmation.id)
      await expect(strip).not.toContainText(newConfirmation.subjectId)
      const selectedPath = eventPath(newConfirmation)
      await expect(auditLink(strip)).toHaveAttribute('href', selectedPath)
      await auditLink(strip).click()
      await expect(page).toHaveURL(`${url}${selectedPath}`)
      await expect(
        page.getByRole('heading', { name: 'Event timeline' }),
      ).toBeVisible()
      const timeline = page.getByRole('table', { name: 'Audit event timeline' })
      const row = timeline.getByRole('row').filter({
        has: page.getByRole('button', { name: 'View' }),
      })
      const details = page.getByRole('dialog', {
        name: 'Audit event details',
      })
      function assertExactRead(selectedId) {
        assert.ok(
          timelineReads.some(
            ({ eventId, names, headers }) =>
              eventId === selectedId &&
              names === null &&
              headers['x-csrf-token'] === 'fixture-csrf' &&
              headers['x-brewmdm-background'] === undefined,
          ),
        )
      }
      async function expectExactEvent(selected) {
        await expect(row).toHaveCount(1)
        await row.getByRole('button', { name: 'View' }).click()
        await expect(details).toContainText(selected.subjectId)
        assertExactRead(selected.id)
      }
      await expectExactEvent(newConfirmation)
      await expect(details).not.toContainText(elevatedEvent.subjectId)
      await expect(auditLink(strip)).toHaveAttribute('href', selectedPath)

      // An acknowledgement does not remove the original event from Audit.
      for (const dismissed of [signInEvent, elevatedEvent]) {
        await page.goto(`${url}${eventPath(dismissed)}`)
        await expectExactEvent(dismissed)
        await expect(details).not.toContainText(newConfirmation.subjectId)
      }
      assert.deepEqual(
        auditWrites,
        [elevatedEvent, signInEvent].map(({ id }) => ({
          method: 'POST',
          pathname: `/api/v1/audit-events/emergency/${id}/acknowledge`,
        })),
      )

      for (const selection of [missingId, wrongResultId, '', 'malformed']) {
        await page.goto(`${url}${auditPath}?eventId=${selection}`)
        await expect(page.getByText('Audit event unavailable.')).toBeVisible()
        await expect(row).toHaveCount(0)
        await expect(details).toHaveCount(0)
      }
      assertExactRead(missingId)
      assertExactRead(wrongResultId)
      assert.ok(
        timelineReads.every(
          ({ eventId, names }) =>
            eventId !== '' && eventId !== 'malformed' && (eventId || names),
        ),
      )

      await page.close()
      const unauthorised = await open([])
      await expect(healthy(unauthorised.page)).toBeVisible()
      await Promise.all([
        unauthorised.page.waitForResponse(
          (response) =>
            new URL(response.url()).pathname === '/api/v1/advisory/health' &&
            response.request().headers()['x-brewmdm-background'] === '1',
        ),
        unauthorised.page.clock.fastForward(30_000),
      ])
      await expect(
        unauthorised.page.getByRole('region', {
          name: 'Platform health needs attention',
        }),
      ).toHaveCount(0)
      await unauthorised.page.goto(`${url}${eventPath(elevatedEvent)}`)
      const denied = unauthorised.page
        .locator('#console-content')
        .getByRole('status')
        .filter({ hasText: 'audit.read' })
      await expect(denied).toBeVisible()
      await expect(denied).toContainText(
        'This session is not permitted to read this data.',
      )
      await expect(
        unauthorised.page.getByRole('dialog', {
          name: 'Audit event details',
        }),
      ).toHaveCount(0)
      await expect(
        unauthorised.page.getByRole('table', { name: 'Audit event timeline' }),
      ).toHaveCount(0)
      assert.deepEqual(unauthorised.timelineReads, [])
      assert.deepEqual(unauthorised.emergencyReads, [])
    } finally {
      await browser?.close()
      await server.close()
    }
  },
)
