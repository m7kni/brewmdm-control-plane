import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer, preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import ownerDeviceContract from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const fixtureUser = '11111111-1111-4111-8111-111111111111'
const auditPath = '/activity/audit-export'
const timelinePath = '/api/v1/audit-events/timeline'
const exportPath = '/api/v1/audit-events/export'
const digest = 'a'.repeat(64)

// Drive the mounted console and its real links. Only the HTTP edge is faked.
async function withConsole(capabilities, api, exercise, session = {}) {
  const server = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  let browser
  try {
    const origin = `http://127.0.0.1:${server.httpServer.address().port}`
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    const context = await browser.newContext({ serviceWorkers: 'block' })
    const page = await context.newPage()
    page.setDefaultTimeout(7_500)
    await context.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session' && request.method() === 'GET') {
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: fixtureUser,
            displayName: 'Fixture operator',
            role: 'owner',
            ownerAuthority: true,
            scope: 'general',
            capabilities,
            idleExpiresAt: '2099-01-01T01:00:00Z',
            absoluteExpiresAt: '2099-01-01T02:00:00Z',
            ...session,
          },
        })
      }
      return route.fulfill((await api(url, request)) ?? { status: 404 })
    })
    await exercise(page, origin)
  } finally {
    await browser?.close()
    await server.close()
  }
}

function auditEvent(eventType, id, actorUserId = null) {
  return {
    id,
    eventType,
    actorUserId,
    actorDeviceId: null,
    subjectId: null,
    occurredAt: '2026-11-26T09:11:12.123456Z',
  }
}

const scopedAuditAssignment = {
  id: '22222222-2222-4222-8222-222222222222',
  role: 'auditor',
  limited: true,
  capabilities: ['fleet.read', 'audit.read'],
}

for (const [name, capabilities, session, address] of [
  [
    'a reader without an Audit grant',
    ['fleet.read'],
    { role: 'operator', ownerAuthority: false },
    auditPath,
  ],
  [
    'an Auditor with a group-scoped grant',
    scopedAuditAssignment.capabilities,
    {
      role: 'auditor',
      ownerAuthority: false,
      deviceGroupScoped: true,
      assignments: [scopedAuditAssignment],
    },
    auditPath,
  ],
  [
    'a scoped Auditor opening a legacy exact-event bookmark',
    scopedAuditAssignment.capabilities,
    {
      role: 'auditor',
      ownerAuthority: false,
      deviceGroupScoped: true,
      assignments: [scopedAuditAssignment],
    },
    '/audit-export?eventId=33333333-3333-4333-8333-333333333333',
  ],
]) {
  test(`Audit refuses ${name} before protected reads`, async () => {
    const auditRequests = []
    await withConsole(
      capabilities,
      (url) => {
        if (!url.pathname.startsWith('/api/v1/audit-events/')) return
        auditRequests.push(url.pathname)
        return { status: 403 }
      },
      async (page, origin) => {
        await page.goto(origin + address)
        if (address.startsWith('/audit-export?'))
          await expect(page).toHaveURL(
            origin + auditPath + new URL(address, origin).search,
          )
        const denied = page
          .locator('#console-content')
          .getByRole('status')
          .filter({ hasText: 'audit.read' })
        await expect
          .poll(
            async () =>
              auditRequests.length > 0
                ? auditRequests.slice()
                : (await denied.isVisible())
                  ? []
                  : null,
            {
              message:
                'a denied Audit bookmark must not start a protected read',
            },
          )
          .toEqual([])
        await expect(denied).toBeVisible()
      },
      session,
    )
  })
}

test('a fleet Audit reader with scoped operations can read events without export or delivery', async () => {
  const event = auditEvent('operation.created', 'fixture-event')
  const exportReads = []
  await withConsole(
    ['fleet.read', 'audit.read', 'operations.read'],
    (url, request) => {
      if (url.pathname === timelinePath)
        return {
          json: {
            items: [event],
            hasMore: false,
            windowTruncated: false,
            windowToken: 'fixture-window',
            nextCursor: '',
          },
        }
      if (url.pathname === '/api/v1/audit-events/people')
        return { json: { items: [] } }
      if (url.pathname === '/api/v1/audit-events/export-event-types')
        return { json: { items: [event.eventType] } }
      // The shell polls outstanding emergency events with fleet Audit read.
      // Acknowledgement and other Audit requests still hit the guard below.
      if (
        url.pathname === '/api/v1/audit-events/emergency' &&
        request.method() === 'GET'
      )
        return { json: { events: [], hasMore: false } }
      if (url.pathname.startsWith('/api/v1/audit-events/')) {
        exportReads.push(url.pathname)
        return { status: 403 }
      }
    },
    async (page, origin) => {
      await page.goto(origin + auditPath)
      await expect(
        page.getByRole('table', { name: 'Audit event timeline' }),
      ).toContainText('Operation created')
      for (const view of ['history', 'delivery']) {
        await page.goto(`${origin}${auditPath}?view=${view}`)
        const denied = page
          .locator('#console-content')
          .getByRole('status')
          .filter({ hasText: 'audit.export' })
        await expect
          .poll(
            async () =>
              exportReads.length > 0
                ? exportReads.slice()
                : (await denied.isVisible())
                  ? []
                  : null,
            {
              message: `a reader without export authority must not start an Audit ${view} read`,
            },
          )
          .toEqual([])
        await expect(denied).toBeVisible()
        const views = page.getByRole('navigation', { name: 'Audit workspaces' })
        await expect(views.locator('a[href*="view="]')).toHaveCount(0)
      }
    },
    {
      role: 'auditor',
      ownerAuthority: false,
      deviceGroupScoped: true,
      assignments: [
        { ...scopedAuditAssignment, limited: false },
        {
          id: '44444444-4444-4444-8444-444444444444',
          role: 'operator',
          limited: true,
          capabilities: ['fleet.read', 'operations.read'],
        },
      ],
    },
  )
})

test('an Audit reader filters sign-in names without guessing unnamed actors', async () => {
  const name = 'Fixture Sign-In Person'
  const deletedActor = '22222222-2222-4222-8222-222222222222'
  const eventType = 'user.authenticated'
  const named = {
    ...auditEvent(eventType, 'fixture-sso-event', fixtureUser),
    actorUserName: name,
  }
  const unnamed = auditEvent(eventType, 'fixture-removed-event', deletedActor)
  const timelineActors = []
  await withConsole(
    ['audit.read'],
    (url) => {
      if (url.pathname === timelinePath) {
        const actor = url.searchParams.get('actor')
        timelineActors.push(actor)
        return {
          json: {
            items: actor === fixtureUser ? [named] : [named, unnamed],
            hasMore: false,
            windowTruncated: false,
            windowToken: 'fixture-window',
            nextCursor: '',
          },
        }
      }
      if (url.pathname === '/api/v1/audit-events/people')
        return {
          json: {
            items:
              url.searchParams.get('q') === 'sign-in pers'
                ? [{ id: fixtureUser, name }]
                : [],
          },
        }
      if (url.pathname === '/api/v1/audit-events/export-event-types')
        return { json: { items: [eventType] } }
    },
    async (page, origin) => {
      await page.goto(origin + auditPath)
      const table = page.getByRole('table', { name: 'Audit event timeline' })
      await expect(table.getByText(name, { exact: true })).toBeVisible()
      await expect(
        table.getByText('Person (name unavailable)', { exact: true }),
      ).toBeVisible()
      const person = page.getByRole('searchbox', { name: 'Find a person' })
      await person.fill('sign-in pers')
      await page
        .getByRole('combobox', { name: 'Actor', exact: true })
        .selectOption({ label: name })
      await page.getByRole('button', { name: 'Apply actor' }).click()
      await expect(
        table.getByText('Person (name unavailable)', { exact: true }),
      ).toHaveCount(0)
      await expect(table.getByText(name, { exact: true })).toBeVisible()
      assert.equal(timelineActors.at(-1), fixtureUser)
      assert.equal(new URL(page.url()).searchParams.get('actor'), fixtureUser)
      assert.ok(!page.url().includes('sign-in+pers'))
    },
    { role: 'auditor', ownerAuthority: false },
  )
})

test(
  'the Audit log shows local command outcomes from the reporting device',
  { timeout: 60_000 },
  async () => {
    const device = '22222222-2222-4222-8222-222222222222'
    const eventType = 'package.local-command.outcome'
    const rows = [
      ['update', 'executed-contained'],
      ['upgrade-all', 'completed'],
      ['install', 'denied'],
    ].map(([commandKind, disposition], index) => ({
      ...auditEvent(eventType, `33333333-3333-4333-8333-33333333333${index}`),
      actorDeviceId: device,
      actorDeviceName: 'Fixture Mac',
      subjectId: device,
      subjectName: 'Fixture Mac',
      subjectKind: 'device',
      localCommandOutcome: { commandKind, disposition },
    }))
    await withConsole(
      ['audit.read', 'operations.read'],
      async (url) => {
        if (url.pathname === timelinePath)
          return {
            json: {
              items: rows,
              hasMore: false,
              windowTruncated: false,
              windowToken: 'fixture-window',
              nextCursor: '',
            },
          }
        if (url.pathname === '/api/v1/audit-events/people')
          return { json: { items: [] } }
        if (url.pathname === '/api/v1/audit-events/export-event-types')
          return { json: { items: [eventType] } }
      },
      async (page, origin) => {
        await page.goto(`${origin}/activity`)
        await page.getByRole('link', { name: 'Audit log', exact: true }).click()
        await expect(page).toHaveURL(new RegExp(`${auditPath}$`, 'u'))
        const table = page.getByRole('table', { name: 'Audit event timeline' })
        for (const [index, command, disposition] of [
          [0, 'Update', 'Executed and contained'],
          [1, 'Upgrade all', 'No packages to upgrade'],
          [2, 'Install', 'Denied'],
        ]) {
          await table
            .getByRole('button', { name: 'View', exact: true })
            .nth(index)
            .click()
          const details = page.getByRole('dialog', {
            name: 'Audit event details',
          })
          await expect(
            details.getByText(command, { exact: true }),
          ).toBeVisible()
          await expect(
            details.getByText(disposition, { exact: true }),
          ).toBeVisible()
          await expect(
            details.getByText('Reported by the device'),
          ).toBeVisible()
          await expect(
            details.getByText('Fixture Mac', { exact: true }).first(),
          ).toBeVisible()
          await details
            .getByRole('button', { name: 'Close Audit event details' })
            .click()
        }
      },
    )
  },
)

test(
  'the Audit log tab opens a new timeline window and exports it',
  { timeout: 60_000 },
  async () => {
    const timelineQueries = []
    const exports = []
    const newWindowResponse = Promise.withResolvers()
    const first = auditEvent('operation.created', 'fixture-first', fixtureUser)
    const second = auditEvent(
      'operation.created',
      'fixture-second',
      fixtureUser,
    )
    const fresh = auditEvent('device.enrollment.approved', 'fixture-fresh')
    await withConsole(
      ['audit.read', 'audit.export'],
      async (url, request) => {
        if (url.pathname === timelinePath) {
          const query = Object.fromEntries(url.searchParams)
          timelineQueries.push(query)
          if (!query.category && query.cursor) return { status: 400 }
          const filtered = query.category === 'operation'
          const hasMore = filtered && !query.cursor
          if (!filtered) await newWindowResponse.promise
          return {
            json: {
              items: [filtered ? (hasMore ? first : second) : fresh],
              hasMore,
              windowTruncated: filtered,
              windowToken: filtered
                ? 'fixture-old-window'
                : 'fixture-new-window',
              nextCursor: hasMore ? 'fixture-old-cursor' : '',
            },
          }
        }
        if (url.pathname === '/api/v1/audit-events/people')
          return {
            json: { items: [{ id: fixtureUser, name: 'Fixture Auditor' }] },
          }
        if (url.pathname === '/api/v1/audit-events/export-event-types')
          return { json: { items: [first.eventType, fresh.eventType] } }
        if (url.pathname === '/api/v1/audit-events/exports')
          return { json: { items: [] } }
        if (url.pathname === exportPath && request.method() === 'POST') {
          const body = request.postDataJSON()
          exports.push(body)
          if (body.scope.windowToken !== 'fixture-new-window')
            return { status: 400 }
          return {
            status: 201,
            contentType: 'application/json',
            body: '[]',
            headers: {
              'Content-Disposition':
                'attachment; filename="fixture-audit.json"',
              'X-BrewMDM-Audit-Evidence-Digest': digest,
              'X-BrewMDM-Audit-Row-Count': '0',
              'X-BrewMDM-Audit-Maximum-Rows': '10000',
              'X-BrewMDM-Audit-Truncated': 'false',
              'X-BrewMDM-Audit-Expires-At': '2026-11-27T09:00:00Z',
            },
          }
        }
      },
      async (page, origin) => {
        const filter = `category=operation&actor=${fixtureUser}&name=operation.created&search=operation`
        await page.goto(`${origin}${auditPath}?${filter}`)
        const timeline = page.getByRole('region', { name: 'Event timeline' })
        const actor = page.getByRole('combobox', { name: 'Actor', exact: true })
        const exportButton = page.getByRole('button', {
          name: 'Export current filters',
        })
        await expect(actor).toHaveValue(fixtureUser)
        await expect(exportButton).toBeEnabled()
        await timeline.getByRole('button', { name: 'Next' }).click()
        await expect(exportButton).toBeEnabled()
        await expect(
          timeline.getByText('Page 2', { exact: true }),
        ).toBeVisible()
        assert.equal(timelineQueries.at(-1).cursor, 'fixture-old-cursor')
        await timeline
          .getByRole('button', { name: 'View', exact: true })
          .click()
        const details = page.getByRole('dialog', {
          name: 'Audit event details',
        })
        await expect(
          details.getByRole('link', { name: second.id }),
        ).toBeVisible()
        await page.keyboard.press('Escape')
        await expect(details).toHaveCount(0)
        await actor.selectOption({ label: 'System' })
        await expect(exportButton).toBeDisabled()

        const firstNewRead = page.waitForRequest((request) => {
          const url = new URL(request.url())
          return (
            url.pathname === timelinePath && !url.searchParams.has('category')
          )
        })
        await page
          .getByRole('navigation', { name: 'Activity navigation' })
          .getByRole('link', { name: 'Audit log', exact: true })
          .click()
        try {
          assert.equal(
            new URL((await firstNewRead).url()).search,
            '',
            'new filters must never send the old cursor',
          )
          await expect(page).toHaveURL(`${origin}${auditPath}`)
          await expect(actor).toHaveValue('')
          await expect(
            timeline.getByText('Page 1', { exact: true }),
          ).toBeVisible()
          await expect(
            timeline.getByRole('button', { name: 'Previous' }),
          ).toBeDisabled()
          await expect(
            page.getByRole('dialog', {
              name: 'Audit event details',
            }),
          ).toHaveCount(0)
          await expect(exportButton).toBeDisabled()
        } finally {
          newWindowResponse.resolve()
        }
        await expect(
          timeline
            .getByRole('table', { name: 'Audit event timeline', exact: true })
            .getByRole('row')
            .filter({
              has: page.getByRole('cell', {
                name: 'Device enrolment approved',
                exact: true,
              }),
            }),
        ).toBeVisible()
        await expect(exportButton).toBeEnabled()
        await page
          .getByRole('button', { name: 'Export retained history' })
          .click()
        const retained = page.getByRole('dialog', {
          name: 'Retained-history export',
        })
        await retained.getByLabel('Format').selectOption('csv')
        await retained
          .getByRole('button', { name: 'Cancel', exact: true })
          .click()
        await expect(retained).toHaveCount(0)
        assert.deepEqual(
          exports,
          [],
          'closing a draft does not request an export',
        )
        // The retained export draft must not affect the filtered export request.
        const [download] = await Promise.all([
          page.waitForEvent('download'),
          exportButton.click(),
        ])
        assert.equal(download.suggestedFilename(), 'fixture-audit.json')
        assert.deepEqual(exports, [
          {
            format: 'json',
            scope: { eventTypes: [], windowToken: 'fixture-new-window' },
          },
        ])
        await expect(
          page
            .getByRole('region', { name: 'Export receipt' })
            .getByText(digest),
        ).toBeVisible()
        await page
          .getByRole('button', { name: 'Export retained history' })
          .click()
        await expect(retained.getByLabel('Format')).toHaveValue('csv')
      },
    )
  },
)

test(
  'an audit event opens in view and Escape returns focus to its row',
  { timeout: 60_000 },
  async () => {
    const eventType = 'operation.created'
    const events = Array.from({ length: 40 }, (_, index) =>
      auditEvent(eventType, `fixture-event-${index}`),
    )
    await withConsole(
      ['audit.read'],
      (url) => {
        if (url.pathname === timelinePath)
          return {
            json: {
              items: events,
              hasMore: false,
              windowTruncated: false,
              windowToken: 'fixture-window',
              nextCursor: '',
            },
          }
        if (url.pathname === '/api/v1/audit-events/people')
          return { json: { items: [] } }
        if (url.pathname === '/api/v1/audit-events/export-event-types')
          return { json: { items: [eventType] } }
      },
      async (page, origin) => {
        await page.setViewportSize({ width: 1280, height: 800 })
        await page.goto(origin + auditPath)
        const table = page.getByRole('table', { name: 'Audit event timeline' })
        const rowAction = table
          .getByRole('button', { name: 'View', exact: true })
          .first()
        await expect(rowAction).toBeInViewport()
        const currentScroll = () =>
          page
            .locator('tbody tr')
            .first()
            .evaluate((row) => {
              const positions = [window.scrollY]
              for (
                let parent = row.parentElement;
                parent;
                parent = parent.parentElement
              )
                positions.push(parent.scrollTop)
              return positions
            })
        const before = await currentScroll()
        await rowAction.click()
        await expect(
          page.getByRole('link', { name: events[0].id }),
        ).toBeInViewport()
        assert.deepEqual(await currentScroll(), before)
        const details = page.getByRole('dialog', {
          name: 'Audit event details',
        })
        await expect(
          details.getByRole('heading', { name: 'Audit event details' }),
        ).toBeInViewport()
        await page.keyboard.press('Escape')
        await expect(details).toHaveCount(0)
        await expect(rowAction).toBeFocused()
        assert.deepEqual(await currentScroll(), before)
      },
      { role: 'auditor', ownerAuthority: false },
    )
  },
)

test(
  'Audit log fits the compact controls and first event in the initial desktop viewport',
  { timeout: 60_000 },
  async () => {
    const viewport = { width: 1440, height: 900 }
    const initialRead = Promise.withResolvers()
    const person = { id: fixtureUser, name: 'Fixture Auditor' }
    const events = Array.from({ length: 12 }, (_, index) => ({
      ...auditEvent('operation.created', `fixture-event-${index}`, person.id),
      actorUserName: person.name,
      subjectId: `fixture-subject-${index}`,
    }))
    await withConsole(
      ['audit.read', 'audit.export'],
      async (url) => {
        if (url.pathname === timelinePath) {
          const query = url.searchParams.get('q')
          if (query === 'failed') return { status: 503 }
          if (query === 'operation') await initialRead.promise
          return {
            json: {
              items: query === 'empty' ? [] : events,
              hasMore: false,
              windowTruncated: false,
              windowToken: 'fixture-window',
              nextCursor: '',
            },
          }
        }
        if (url.pathname === '/api/v1/audit-events/people')
          return { json: { items: [person] } }
        if (url.pathname === '/api/v1/audit-events/export-event-types')
          return { json: { items: ['operation.created'] } }
        if (url.pathname === '/api/v1/audit-events/exports')
          return { json: { items: [] } }
      },
      async (page, origin) => {
        await page.setViewportSize(viewport)
        try {
          await page.goto(`${origin}${auditPath}?search=operation`)
          await expect(
            page.getByRole('status', { name: 'Loading audit events' }),
          ).toBeVisible()
          await expect(page.getByText('No matching events.')).toHaveCount(0)
        } finally {
          initialRead.resolve()
        }

        const search = page.getByLabel('Search event names', { exact: true })
        const table = page.getByRole('table', { name: 'Audit event timeline' })
        const rows = table.locator('tbody tr')
        await expect(rows).toHaveCount(events.length)
        await expect(
          page.getByRole('combobox', { name: 'Actor', exact: true }),
        ).toContainText(person.name)
        const geometry = await table.evaluate((element) => {
          const scroller = element.closest('[data-slot="table-container"]')
          const clip = scroller.getBoundingClientRect()
          const rowBounds = [...element.querySelectorAll('tbody tr')].map(
            (row) => row.getBoundingClientRect(),
          )
          const action = element
            .querySelector('tbody button')
            .getBoundingClientRect()
          const firstRow = rowBounds[0]
          return {
            firstRowTop: firstRow.top,
            firstRowBottom: firstRow.bottom,
            firstRowHeight: firstRow.height,
            fullRows: rowBounds.filter(
              (row) =>
                row.top >= clip.top &&
                row.bottom <= Math.min(clip.bottom, window.innerHeight),
            ).length,
            detailsInFrame:
              action.left >= clip.left &&
              action.right <= Math.min(clip.right, window.innerWidth) &&
              action.bottom <= Math.min(clip.bottom, window.innerHeight),
          }
        })
        console.log('audit-density', JSON.stringify(geometry))
        const scope = page.locator('#audit-current-export-scope')
        await expect(
          scope,
          'export scope should be folded on arrival',
        ).toBeHidden()
        assert.ok(
          geometry.fullRows > 0,
          'at least one complete event is in frame',
        )
        assert.ok(
          geometry.detailsInFrame,
          'the first Details action is in frame',
        )
        await page.getByText('Export scope', { exact: true }).click()
        await expect(scope).toBeVisible()
        await expect(scope).toContainText('Search: operation.')
        await expect(scope).toContainText('across all pages, up to 10,000 rows')
        await page.getByText('Export scope', { exact: true }).click()

        await rows
          .first()
          .getByRole('button', { name: 'View', exact: true })
          .click()
        const details = page.getByRole('dialog', {
          name: 'Audit event details',
        })
        await expect(
          details.getByText(events[0].id, { exact: true }),
        ).toBeVisible()
        await details
          .getByRole('button', { name: 'Close Audit event details' })
          .click()
        await expect(details).toHaveCount(0)
        await expect(search).toHaveValue('operation')
        await expect(rows).toHaveCount(events.length)

        await search.fill('empty')
        await expect(table.getByText('No matching events.')).toBeVisible()
        await search.fill('failed')
        await expect(
          page.getByText('The audit events could not be loaded'),
        ).toBeVisible()
        await expect(table).toHaveCount(0)

        await search.fill('operation')
        await expect(rows).toHaveCount(events.length)
        // Type and delete a letter before the router shows the first address.
        await search.evaluate(async (input) => {
          const { set } = Object.getOwnPropertyDescriptor(
            HTMLInputElement.prototype,
            'value',
          )
          for (const value of ['operationx', 'operation']) {
            set.call(input, value)
            input.dispatchEvent(new Event('input', { bubbles: true }))
          }
          await new Promise((resolve) => setTimeout(resolve, 500))
        })
        await expect(search).toHaveValue('operation')
        assert.equal(
          new URL(page.url()).searchParams.get('search'),
          'operation',
          'the address must hold the text shown in the search field',
        )
      },
    )
  },
)

test(
  'Sensitive access keeps matching exact names in the mounted Audit log',
  { timeout: 60_000 },
  async () => {
    const location = 'mdm.location.read'
    const downloaded = 'export.downloaded'
    const retired = 'mdm.enrolment.retired'
    const sensitiveRead = 'sensitive.value.read'
    const from = '2026-11-26T00:00:00Z'
    const until = '2026-11-27T00:00:00Z'
    const timelineQueries = []
    await withConsole(
      ['audit.read'],
      (url, request) => {
        if (request.method() !== 'GET') return { status: 405 }
        if (url.pathname === '/api/v1/audit-events/export-event-types')
          return {
            json: { items: [location, downloaded, retired, sensitiveRead] },
          }
        if (url.pathname === '/api/v1/audit-events/people')
          return { json: { items: [] } }
        if (url.pathname === timelinePath) {
          timelineQueries.push(Object.fromEntries(url.searchParams))
          return {
            json: {
              items: [],
              hasMore: false,
              windowTruncated: false,
              windowToken: 'fixture-window',
              nextCursor: '',
            },
          }
        }
      },
      async (page, origin) => {
        const filters = new URLSearchParams([
          ['name', location],
          ['name', retired],
          ['from', from],
          ['until', until],
        ])
        await page.goto(`${origin}${auditPath}?${filters}`)
        await page
          .locator('summary')
          .filter({ hasText: 'Exact event names' })
          .click()
        const picker = page.getByRole('group', { name: 'Exact event names' })
        const checkbox = (name) =>
          picker
            .locator('label')
            .filter({ hasText: name })
            .getByRole('checkbox')
        await expect(checkbox(location)).toBeChecked()
        await expect(checkbox(retired)).toBeChecked()

        await page
          .getByRole('combobox', { name: 'Category' })
          .selectOption('sensitive')
        const selectedNames = () =>
          new URL(page.url()).searchParams.getAll('name')
        await expect.poll(selectedNames).toEqual([location])
        await expect(checkbox(location)).toBeChecked()
        await expect(checkbox(retired)).toHaveCount(0)
        // The router must commit the URL before this controlled input stays checked.
        await checkbox(downloaded).click()
        await expect.poll(selectedNames).toEqual([location, downloaded])
        await expect(checkbox(downloaded)).toBeChecked()
        await expect
          .poll(() => timelineQueries.at(-1))
          .toEqual({
            category: 'sensitive',
            eventNames: `${downloaded},${location}`,
            from,
            until,
          })
      },
    )
  },
)

test(
  'text typed while another filter applies stays in the operations search',
  { timeout: 60_000 },
  async () => {
    await withConsole(
      ['operations.read', 'fleet.read'],
      async (url) => {
        if (url.pathname === '/api/v1/operations')
          return { json: { schemaVersion: 1, items: [], nextCursor: null } }
      },
      async (page, origin) => {
        await page.goto(`${origin}/activity`)
        const search = page.getByLabel('Package identity', { exact: true })
        await expect(search).toBeEnabled()
        // One task, so the text is in the box before the address has the state.
        await page.evaluate(() => {
          const enter = (label, prototype, event, value) => {
            const field = [...document.querySelectorAll('label')].find(
              (item) => item.textContent.trim() === label,
            ).control
            Object.getOwnPropertyDescriptor(prototype, 'value').set.call(
              field,
              value,
            )
            field.dispatchEvent(new Event(event, { bubbles: true }))
          }
          enter('State', HTMLSelectElement.prototype, 'change', 'active')
          enter('Package identity', HTMLInputElement.prototype, 'input', 'tree')
        })
        await expect(page).toHaveURL(/\/activity\?.*state=active.*search=tree/u)
        await expect(search).toHaveValue('tree')
      },
    )
  },
)

describe('mounted audit export completion', { timeout: 90_000 }, () => {
  let server
  let browser
  let origin
  test.before(async () => {
    server = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    await server.listen()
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

  async function withAuditFixture(exercise, query = '') {
    const context = await browser.newContext({
      acceptDownloads: false,
      serviceWorkers: 'block',
    })
    try {
      await context.route('**/*', (route) => {
        const url = new URL(route.request().url())
        return url.origin === origin && !url.pathname.startsWith('/api/')
          ? route.continue()
          : route.abort()
      })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      const response = await page.goto(
        `${origin}/src/features/audit-export/export-completion.fixture.html${query}`,
      )
      assert.equal(response?.status(), 200, 'audit fixture HTML must be served')
      await expect(page.getByLabel('Fixture session')).toHaveText('first')
      await exercise(page)
    } finally {
      await context.close()
    }
  }

  const currentExport = (page) =>
    page.getByRole('button', { name: 'Export current filters' })
  const receipt = (page) => page.getByRole('region', { name: 'Export receipt' })
  const allEventsScope = { eventTypes: [], windowToken: 'fixture-window-all' }

  async function assertRequest(page, expected) {
    await expect
      .poll(() => page.evaluate(() => window.auditFixture.requests))
      .toEqual([expected])
  }

  async function assertSuppressed(page) {
    await page.evaluate(() => window.auditFixture.release())
    await expect
      .poll(() => page.evaluate(() => window.auditFixture.settled))
      .toBe(1)
    assert.deepEqual(
      await page.evaluate(() => window.auditFixture.downloads),
      [],
      'the late response must not click a download link',
    )
    await expect(receipt(page)).toHaveCount(0)
  }

  async function applyActor(page) {
    await page
      .getByRole('searchbox', { name: 'Find a person' })
      .fill('Fixture Auditor')
    await page
      .getByRole('combobox', { name: 'Actor', exact: true })
      .selectOption({ label: 'Fixture Auditor' })
    await page.getByRole('button', { name: 'Apply actor' }).click()
    await expect(page.locator('#audit-current-export-scope')).toContainText(
      'Actor: Fixture Auditor.',
    )
    await expect(page.getByText('No matching events.')).toBeVisible()
  }

  const oldActorName = 'Fixture prior operator'
  const oldActorReference = (root) =>
    root.getByTitle('fixture-old-actor', { exact: true })
  const oldActor = (page) =>
    page
      .getByRole('cell', { name: oldActorName, exact: true })
      .or(page.getByRole('cell').filter({ has: oldActorReference(page) }))
  async function expectOldActor(page) {
    const cell = oldActor(page)
    await expect(cell).toHaveText(oldActorName)
    await expect(oldActorReference(cell)).toBeVisible()
  }
  const replacementActor = (page) =>
    page
      .getByRole('cell', { name: 'Fixture replacement operator', exact: true })
      .getByTitle('fixture-replacement-actor', { exact: true })
  const historyDownload = (page) =>
    page.getByRole('button', { name: 'Download JSON', exact: true })

  async function replaceSession(page) {
    await page.evaluate(() => window.auditFixture.replaceSession())
    await expect(page.getByLabel('Fixture session')).toHaveText('second')
  }

  async function releaseFirstTimeline(page) {
    await page.evaluate(() => window.auditFixture.releaseInitialTimeline())
    await expectOldActor(page)
  }

  async function assertSaved(page) {
    await expect
      .poll(() => page.evaluate(() => window.auditFixture.settled))
      .toBe(1)
    assert.deepEqual(
      await page.evaluate(() => window.auditFixture.downloads),
      ['fixture-audit.json'],
      'the first timeline token must not retire a retained download',
    )
    await expect(receipt(page).getByText('b'.repeat(64))).toBeVisible()
  }

  async function startRetainedExport(page) {
    await page.clock.setFixedTime(new Date('2099-01-01T01:00:00Z'))
    await expect(currentExport(page)).toBeDisabled()
    await page.getByRole('button', { name: 'Export retained history' }).click()
    const dialog = page.getByRole('dialog', { name: 'Retained-history export' })
    await dialog
      .getByRole('button', { name: 'Create and download export' })
      .click()
    await assertRequest(page, {
      eventTypes: [],
      from: '2098-12-31T01:00:00.000Z',
      until: '2099-01-01T01:00:00.000Z',
    })
    return dialog
  }

  test('retained-history creation survives the first timeline token', async () => {
    await withAuditFixture(async (page) => {
      const dialog = await startRetainedExport(page)
      await releaseFirstTimeline(page)
      await page.evaluate(() => window.auditFixture.release())
      await assertSaved(page)
      await expect(dialog).toHaveCount(0)
    }, '?holdInitialTimeline')
  })

  test('a history re-download is independent of the timeline and stays busy until completion', async () => {
    await withAuditFixture(async (page) => {
      await expect(currentExport(page)).toHaveCount(0)
      await historyDownload(page).click()
      await assertRequest(page, 'fixture-job')
      assert.deepEqual(
        await page.evaluate(() =>
          window.auditFixture.reads.map(({ kind }) => kind),
        ),
        ['history'],
      )
      await expect(historyDownload(page)).toBeDisabled()
      await page.evaluate(() => window.auditFixture.release())
      await assertSaved(page)
      await expect(historyDownload(page)).toBeEnabled()
    }, '?openHistory&holdInitialTimeline')
  })

  test('a retained-history failure remains visible after the first timeline token', async () => {
    await withAuditFixture(async (page) => {
      const dialog = await startRetainedExport(page)
      await releaseFirstTimeline(page)
      await page.evaluate(() => window.auditFixture.release())
      await expect(dialog.getByRole('alert')).toHaveText(
        'The server is temporarily unavailable.',
      )
      await expect(receipt(page)).toHaveCount(0)
      assert.deepEqual(
        await page.evaluate(() => window.auditFixture.downloads),
        [],
      )
    }, '?holdInitialTimeline&failDownload')
  })

  test('a replacement session cannot export the old timeline window', async () => {
    await withAuditFixture(async (page) => {
      await openNextPage(page)
      await expectOldActor(page)
      await expect(currentExport(page)).toBeEnabled()
      await page.getByRole('button', { name: 'View', exact: true }).click()
      await expect(
        page.getByRole('dialog', { name: 'Audit event details' }),
      ).toContainText(oldActorName)
      await replaceSession(page)

      // A DOM click does not wait for an enabled button as Playwright would.
      await currentExport(page).evaluate((button) => button.click())
      assert.deepEqual(
        await page.evaluate(() => window.auditFixture.requests),
        [],
        'replacement must not POST the previous timeline window',
      )
      await expect(currentExport(page)).toBeDisabled()
      await expect(oldActor(page)).toHaveCount(0)
      await expect(
        page.getByRole('dialog', { name: 'Audit event details' }),
      ).toHaveCount(0)
      await expect(page.getByText('Page 1', { exact: true })).toBeVisible()
      await expect
        .poll(() =>
          page.evaluate(() =>
            window.auditFixture.reads.filter(
              ({ session, kind }) =>
                session === 'second' && kind === 'timeline',
            ),
          ),
        )
        .toEqual([{ kind: 'timeline', session: 'second', cursor: null }])
      await page.evaluate(() => window.auditFixture.releaseReplacementReads())
      await expect(replacementActor(page)).toBeVisible()
      await currentExport(page).click()
      await assertRequest(page, {
        eventTypes: [],
        windowToken: 'fixture-window-replacement',
      })
      await page.evaluate(() => window.auditFixture.release())
      await expect(receipt(page)).toBeVisible()
    }, '?holdReplacementReads')
  })

  test('a replacement session cannot re-download an old history row', async () => {
    await withAuditFixture(async (page) => {
      await expect(historyDownload(page)).toBeEnabled()
      await replaceSession(page)
      await historyDownload(page).evaluateAll((buttons) => {
        for (const button of buttons) button.click()
      })
      assert.deepEqual(
        await page.evaluate(() => window.auditFixture.requests),
        [],
        'replacement must not request the previous session’s export job',
      )
      await expect(historyDownload(page)).toHaveCount(0)
      await expect(
        page.getByRole('cell', { name: 'fixture-user', exact: true }),
      ).toHaveCount(0)
      await page.evaluate(() => window.auditFixture.releaseReplacementReads())
      await expect(
        page.getByRole('cell', { name: 'fixture-replacement-user' }),
      ).toBeVisible()
      await historyDownload(page).click()
      await assertRequest(page, 'fixture-fresh-job')
      await page.evaluate(() => window.auditFixture.release())
      await expect(receipt(page)).toBeVisible()
    }, '?openHistory&holdReplacementReads')
  })

  test('a replacement session cannot submit the old retained-history draft', async () => {
    await withAuditFixture(async (page) => {
      const open = page.getByRole('button', { name: 'Export retained history' })
      const dialog = page.getByRole('dialog', {
        name: 'Retained-history export',
      })
      const format = dialog.getByLabel('Format')
      const submit = dialog.getByRole('button', {
        name: 'Create and download export',
      })
      await open.click()
      await format.selectOption('csv')
      await expect(submit).toBeEnabled()
      await replaceSession(page)
      await submit.evaluateAll((buttons) => {
        for (const button of buttons) button.click()
      })
      assert.deepEqual(
        await page.evaluate(() => window.auditFixture.requests),
        [],
        'replacement must not POST the previous session’s retained-history draft',
      )
      await expect(dialog).toHaveCount(0)
      await open.click()
      await expect(format).toHaveValue('json')
    }, '?holdReplacementReads')
  })

  for (const kind of ['timeline', 'history']) {
    test(`a late ${kind} read cannot populate the replacement session`, async () => {
      const showingHistory = kind === 'history'
      await withAuditFixture(
        async (page) => {
          const readKinds = (collection, session) =>
            page.evaluate(
              ([collection, session]) =>
                window.auditFixture[collection]
                  .filter((read) => read.session === session)
                  .map(({ kind }) => kind),
              [collection, session],
            )
          await expect.poll(() => readKinds('reads', 'first')).toEqual([kind])
          await replaceSession(page)
          await page.evaluate(() => window.auditFixture.releaseInitialReads())
          await expect
            .poll(() => readKinds('settledReads', 'first'))
            .toEqual([kind])
          if (!showingHistory) {
            assert.equal(
              await page.evaluate(
                () =>
                  window.auditFixture.settledReads.find(
                    (read) =>
                      read.kind === 'timeline' && read.session === 'first',
                  )?.aborted,
              ),
              true,
              'replacement must retire the pending timeline read',
            )
            await expect(currentExport(page)).toBeDisabled()
          }
          await expect(oldActor(page)).toHaveCount(0)
          await expect(historyDownload(page)).toHaveCount(0)
          await expect.poll(() => readKinds('reads', 'second')).toEqual([kind])
          await page.evaluate(() =>
            window.auditFixture.releaseReplacementReads(),
          )
          if (showingHistory) {
            await expect(
              page.getByRole('cell', { name: 'fixture-replacement-user' }),
            ).toBeVisible()
            await expect(
              page.getByRole('cell', { name: 'fixture-user', exact: true }),
            ).toHaveCount(0)
          } else {
            await expect(replacementActor(page)).toBeVisible()
            await expect(oldActor(page)).toHaveCount(0)
            await expect(currentExport(page)).toBeEnabled()
          }
        },
        `?holdInitialReads&holdReplacementReads${showingHistory ? '&openHistory' : ''}`,
      )
    })
  }

  test('current export cannot save after exact session replacement', async () => {
    await withAuditFixture(async (page) => {
      await currentExport(page).click()
      await assertRequest(page, allEventsScope)
      await page.evaluate(() => window.auditFixture.replaceSession())
      await expect(page.getByLabel('Fixture session')).toHaveText('second')
      await expect(currentExport(page)).toBeVisible()
      await assertSuppressed(page)
    })
  })

  test('retained-history creation cannot save after export capability is revoked', async () => {
    await withAuditFixture(async (page) => {
      await page
        .getByRole('button', { name: 'Export retained history' })
        .click()
      await page
        .getByRole('button', { name: 'Create and download export' })
        .click()
      await expect
        .poll(() =>
          page.evaluate(() =>
            window.auditFixture.requests.map(
              ({ eventTypes, from, until, windowToken }) => ({
                eventTypes,
                hasRange: Boolean(from && until),
                boundedByTimeline: windowToken !== undefined,
              }),
            ),
          ),
        )
        .toEqual([{ eventTypes: [], hasRange: true, boundedByTimeline: false }])
      await page.evaluate(() => window.auditFixture.revokeExport())
      await expect(currentExport(page)).toHaveCount(0)
      await expect(
        page.getByRole('heading', { name: 'Event timeline' }),
      ).toBeVisible()
      await assertSuppressed(page)
    })
  })

  test('retained artifact re-download cannot save after leaving the audit page', async () => {
    await withAuditFixture(async (page) => {
      await page
        .getByRole('button', { name: 'Download JSON', exact: true })
        .click()
      await assertRequest(page, 'fixture-job')
      await page.evaluate(() => window.auditFixture.leaveAudit())
      await expect(
        page.getByRole('heading', { name: 'Outside audit' }),
      ).toBeVisible()
      await assertSuppressed(page)
    }, '?openHistory')
  })

  test('the previous exact window cannot save after applying a different actor', async () => {
    await withAuditFixture(async (page) => {
      await currentExport(page).click()
      await assertRequest(page, allEventsScope)
      await applyActor(page)
      await assertSuppressed(page)
    })
  })

  test('a new audit route entry discards a pending response even at the same query', async () => {
    await withAuditFixture(async (page) => {
      await currentExport(page).click()
      await assertRequest(page, allEventsScope)
      const route = page.getByLabel('Fixture route')
      const initialKey = await route.textContent()
      await page.evaluate(() => window.auditFixture.reopenAudit())
      await expect(route).not.toHaveText(initialKey)
      await assertSuppressed(page)
    })
  })

  async function openNextPage(page) {
    await page.getByRole('button', { name: 'Next', exact: true }).click()
    await expect(
      page.getByRole('cell', { name: 'Operation created', exact: true }),
    ).toBeVisible()
  }

  test('resetting the same filters discards a pending response even if the token repeats', async () => {
    await withAuditFixture(async (page) => {
      await openNextPage(page)
      await currentExport(page).click()
      await assertRequest(page, allEventsScope)
      await page.getByRole('button', { name: 'Apply actor' }).click()
      await expect(
        page.getByRole('cell', {
          name: 'Device enrolment approved',
          exact: true,
        }),
      ).toBeVisible()
      await assertSuppressed(page)
    })
  })

  test('an accepted exact-window receipt survives paging but not an applied actor change', async () => {
    await withAuditFixture(async (page) => {
      await currentExport(page).click()
      await assertRequest(page, allEventsScope)
      await openNextPage(page)
      await page.evaluate(() => window.auditFixture.release())
      await expect(receipt(page).getByText('b'.repeat(64))).toBeVisible()
      assert.deepEqual(
        await page.evaluate(() => window.auditFixture.downloads),
        ['fixture-audit.json'],
      )
      await applyActor(page)
      await expect(receipt(page)).toHaveCount(0)
      await expect(currentExport(page)).toBeEnabled()
    })
  })
})

function operationDetail(state, ...targetStates) {
  const count = (targetState) =>
    targetStates.filter((candidate) => candidate === targetState).length
  return {
    operation: {
      schemaVersion: 1,
      operationId: 'fixture-operation',
      operation: {
        kind: 'homebrew-uninstall',
        target: { kind: 'cask', identity: 'homebrew/cask/example' },
      },
      createdAt: Date.parse('2026-11-26T09:00:00Z'),
      creator: { kind: 'console-user', userId: fixtureUser },
      targetSnapshotDigest: 'fixture-snapshot',
      state,
      targetCounts: {
        queued: count('queued'),
        offered: 0,
        acknowledged: 0,
        running: 0,
        succeeded: count('succeeded'),
        failed: count('failed'),
        cancelled: count('cancelled'),
        expired: 0,
        targetAuthorityRevoked: 0,
      },
      targets: targetStates.map((targetState, index) => ({
        endpointId:
          index === 0 ? 'fixture-endpoint' : `fixture-endpoint-${index}`,
        state: targetState,
        attemptCount:
          targetState === 'succeeded' || targetState === 'failed' ? 1 : 0,
        terminalDisposition: targetState === 'queued' ? null : targetState,
        outputManifest: null,
        outputSummary: null,
      })),
      nextCursor: null,
    },
  }
}

test(
  'an operation opened from an exact audit event can return to the filtered timeline',
  { timeout: 60_000 },
  async () => {
    const eventId = '22222222-2222-4222-8222-222222222222'
    const operationId = '33333333-3333-4333-8333-333333333333'
    const event = {
      ...auditEvent('operation.created', eventId, fixtureUser),
      subjectId: operationId,
      subjectKind: 'operation',
      subjectName: 'Fixture package operation',
    }
    const from = '2026-11-26T00:00:00Z'
    const until = '2026-11-27T00:00:00Z'
    const query = new URLSearchParams({
      category: 'operation',
      name: event.eventType,
      from,
      until,
    })
    const exactQuery = new URLSearchParams({ eventId, from, until })
    const timelineQuery = new URLSearchParams({
      category: 'operation',
      eventNames: event.eventType,
      from,
      until,
    })
    await withConsole(
      ['audit.read', 'operations.read'],
      (url, request) => {
        if (request.method() !== 'GET') return { status: 405 }
        if (url.pathname === timelinePath) {
          const exact = url.searchParams.has('eventId')
          const expected = exact ? exactQuery : timelineQuery
          if (
            url.searchParams.size !== expected.size ||
            [...expected].some(
              ([key, value]) => url.searchParams.get(key) !== value,
            )
          )
            return { status: 400 }
          return {
            json: {
              items: [event],
              hasMore: false,
              windowTruncated: false,
              windowToken: exact ? '' : 'fixture-window',
              nextCursor: '',
            },
          }
        }
        if (url.pathname === '/api/v1/audit-events/export-event-types')
          return { json: { items: [event.eventType] } }
        if (url.pathname === '/api/v1/audit-events/people')
          return { json: { items: [] } }
        if (url.pathname === `/api/v1/operations/${operationId}`) {
          // A settled operation has no Cancel control, irrespective of authority.
          const detail = operationDetail('terminal', 'succeeded', 'failed')
          return {
            json: {
              operation: {
                ...detail.operation,
                operationId,
                createdAt: Math.floor(Date.parse(event.occurredAt) / 1_000),
              },
            },
          }
        }
      },
      async (page, origin) => {
        await page.goto(`${origin}${auditPath}?${query}`)
        await page.getByRole('button', { name: 'View', exact: true }).click()
        const [exactRead] = await Promise.all([
          page.waitForRequest((request) => {
            const url = new URL(request.url())
            return (
              url.pathname === timelinePath && url.searchParams.has('eventId')
            )
          }),
          page.getByRole('link', { name: eventId }).click(),
        ])
        await expect(page).toHaveURL(`${origin}${auditPath}?${exactQuery}`)
        assert.deepEqual(
          Object.fromEntries(new URL(exactRead.url()).searchParams),
          Object.fromEntries(exactQuery),
        )
        await page.getByRole('button', { name: 'View', exact: true }).click()
        const details = page.getByRole('dialog', {
          name: 'Audit event details',
        })
        await expect(
          details.getByText(event.occurredAt, { exact: true }),
        ).toBeVisible()
        await details
          .getByRole('link', { name: 'View operation outcomes' })
          .click()
        const outcomes = page.getByRole('table', {
          name: 'Operation target outcomes',
        })
        await expect(outcomes).toBeVisible()
        await expect(
          outcomes.getByText('Target: Completed', { exact: true }),
        ).toBeVisible()
        await expect(
          outcomes.getByText('Target: Failed', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByRole('button', { name: 'Cancel operation', exact: true }),
        ).toHaveCount(0)
        const back = page.getByRole('link', { name: 'Back to Audit log' })
        await expect(back).toBeVisible()
        const [returnedRead] = await Promise.all([
          page.waitForRequest((request) => {
            const url = new URL(request.url())
            return (
              url.pathname === timelinePath && !url.searchParams.has('eventId')
            )
          }),
          back.click(),
        ])
        await expect(page).toHaveURL(`${origin}${auditPath}?${query}`)
        assert.deepEqual(
          Object.fromEntries(new URL(returnedRead.url()).searchParams),
          Object.fromEntries(timelineQuery),
        )
        await expect(
          page.getByRole('button', { name: 'Export current filters' }),
        ).toHaveCount(0)
        await page.getByRole('link', { name: event.subjectName }).click()
        await expect(
          page.getByRole('link', { name: 'Back to Audit log' }),
        ).toHaveAttribute('href', `${auditPath}?${query}`)
      },
    )
  },
)

test(
  'a read-only session cannot cancel an active operation',
  { timeout: 60_000 },
  async () => {
    const urlPath = '/activity/operations/fixture-operation'
    const writes = []
    await withConsole(
      ['audit.read', 'operations.read'],
      (url, request) => {
        if (request.method() !== 'GET') {
          writes.push(`${request.method()} ${url.pathname}`)
          return { status: 405 }
        }
        if (url.pathname === '/api/v1/operations/fixture-operation')
          return { json: operationDetail('active', 'queued') }
      },
      async (page, origin) => {
        await page.goto(`${origin}${urlPath}`)
        const outcomes = page.getByRole('table', {
          name: 'Operation target outcomes',
        })
        await expect(
          outcomes.getByText('Target: Queued', { exact: true }),
        ).toBeVisible()
        await expect(
          page.getByRole('button', { name: 'Refresh', exact: true }),
        ).toBeEnabled()
        const name = 'Cancel operation'
        const cancel = page.getByRole('button', { name, exact: true })
        await expect(cancel).toBeVisible()
        await expect(cancel).toBeDisabled()
        // A native click tests the disabled control without waiting for it to enable.
        await cancel.evaluate((button) => button.click())
        await expect(page.getByRole('dialog', { name })).toHaveCount(0)
      },
    )
    assert.deepEqual(writes, [], 'the read-only journey must not write')
  },
)

test(
  'only fresh cancellation detail advances the outcomes read time',
  { timeout: 60_000 },
  async () => {
    const urlPath =
      '/activity/operations/fixture-operation?sort=endpointId&direction=asc'
    const detailPath = '/api/v1/operations/fixture-operation'
    const initialRead = '2026-11-26T09:02:00.000Z'
    const refusedAt = '2026-11-26T09:03:00.000Z'
    const acceptedAt = '2026-11-26T09:04:00.000Z'
    let cancelAttempts = 0
    let reads = 0
    await withConsole(
      ['operations.read', 'operations.cancel'],
      (url, request) => {
        if (url.pathname === detailPath && request.method() === 'GET') {
          reads++
          return { json: operationDetail('active', 'queued') }
        }
        if (
          url.pathname === `${detailPath}/cancel` &&
          request.method() === 'POST'
        ) {
          return ++cancelAttempts === 1
            ? { status: 409 }
            : { json: operationDetail('cancelled', 'cancelled') }
        }
      },
      async (page, origin) => {
        await page.clock.setFixedTime(initialRead)
        await page.goto(`${origin}${urlPath}`)
        const readTime = page
          .getByRole('status')
          .filter({ hasText: 'Outcomes last read' })
          .locator('time')
        await expect(readTime).toHaveAttribute('datetime', initialRead)
        const cancelOperation = async () => {
          const name = 'Cancel operation'
          await page.getByRole('button', { name, exact: true }).click()
          await page
            .getByRole('dialog', { name })
            .getByRole('button', { name, exact: true })
            .click()
        }
        await page.clock.setFixedTime(refusedAt)
        await cancelOperation()
        await expect(
          page.getByText(
            'This operation can no longer be cancelled because its state changed.',
          ),
        ).toBeVisible()
        await expect(readTime).toHaveAttribute('datetime', initialRead)

        await page.clock.setFixedTime(acceptedAt)
        await cancelOperation()
        await expect(page.getByText('Cancellation was recorded.')).toBeVisible()
        await expect(
          page.getByRole('button', { name: 'Cancel operation', exact: true }),
        ).toHaveCount(0)
        await expect(readTime).toHaveAttribute('datetime', acceptedAt)
        assert.equal(
          reads,
          1,
          'the timestamp must come from the returned detail, not another read',
        )
      },
    )
  },
)

for (const theme of ['light', 'dark']) {
  test(
    `operations, device observations, audit row detail and export states verify in ${theme} theme while preserving filters`,
    { timeout: 60_000 },
    async () => {
      const deviceId = ownerDeviceContract.ownerDevice.id
      const actorUserId = '88888888-8888-4888-8888-888888888888'
      const endpointAccepted = '22222222-2222-4222-8222-222222222222'
      const endpointQueued = '33333333-3333-4333-8333-333333333333'
      const endpointRefused = '44444444-4444-4444-8444-444444444444'
      const treeOperationId = '55555555-5555-4555-8555-555555555555'
      const otherOperationId = '66666666-6666-4666-8666-666666666666'
      const eventId = '77777777-7777-4777-8777-777777777777'
      const queuedAt = Math.floor(Date.parse('2026-11-26T09:01:00Z') / 1_000)
      const acceptedAt = Math.floor(Date.parse('2026-11-26T09:02:00Z') / 1_000)
      const completedAt = Math.floor(Date.parse('2026-11-26T09:03:00Z') / 1_000)

      const treeSummary = {
        schemaVersion: 1,
        operationId: treeOperationId,
        operation: {
          kind: 'homebrew-install',
          target: { kind: 'formula', identity: 'homebrew/core/tree' },
        },
        createdAt: Math.floor(Date.parse('2026-11-26T09:00:00Z') / 1_000),
        creator: { kind: 'console-user', userId: actorUserId },
        targetSnapshotDigest: 'b'.repeat(64),
        state: 'active',
        targetCounts: {
          queued: 1,
          offered: 0,
          acknowledged: 1,
          running: 0,
          succeeded: 1,
          failed: 1,
          cancelled: 0,
          expired: 0,
          targetAuthorityRevoked: 0,
        },
      }
      const otherSummary = {
        schemaVersion: 1,
        operationId: otherOperationId,
        operation: {
          kind: 'homebrew-uninstall',
          target: { kind: 'cask', identity: 'homebrew/cask/example' },
        },
        createdAt: Math.floor(Date.parse('2026-11-25T09:00:00Z') / 1_000),
        creator: { kind: 'console-user', userId: actorUserId },
        targetSnapshotDigest: 'c'.repeat(64),
        state: 'terminal',
        targetCounts: {
          queued: 0,
          offered: 0,
          acknowledged: 0,
          running: 0,
          succeeded: 1,
          failed: 0,
          cancelled: 0,
          expired: 0,
          targetAuthorityRevoked: 0,
        },
      }
      const treeDetail = {
        ...treeSummary,
        targets: [
          {
            endpointId: endpointQueued,
            state: 'queued',
            attemptCount: 0,
            initialQueueEvidence: { at: queuedAt, source: 'queue-record' },
            terminalDisposition: null,
            outputManifest: null,
            outputSummary: null,
          },
          {
            endpointId: endpointAccepted,
            state: 'acknowledged',
            attemptCount: 1,
            initialQueueEvidence: { at: queuedAt, source: 'queue-record' },
            acceptanceEvidence: {
              at: acceptedAt,
              source: 'agent-acknowledgement',
            },
            terminalDisposition: null,
            outputManifest: null,
            outputSummary: null,
          },
          {
            endpointId: deviceId,
            state: 'succeeded',
            attemptCount: 1,
            initialQueueEvidence: { at: queuedAt, source: 'queue-record' },
            acceptanceEvidence: {
              at: acceptedAt,
              source: 'agent-acknowledgement',
            },
            terminalEvidence: { at: completedAt, source: 'terminal-record' },
            terminalDisposition: 'succeeded',
            outputManifest: {
              disposition: 'captured',
              chunkCount: 1,
              redactedBytes: 128,
              truncated: false,
              digest: 'd'.repeat(64),
            },
            outputSummary: {
              stdoutCategories: ['progress-install'],
              stderrCategories: [],
              termination: 'succeeded',
            },
          },
          {
            endpointId: endpointRefused,
            state: 'failed',
            attemptCount: 1,
            initialQueueEvidence: { at: queuedAt, source: 'queue-record' },
            terminalEvidence: { at: completedAt, source: 'terminal-record' },
            terminalDisposition: 'policy-changed',
            outputManifest: null,
            outputSummary: null,
          },
        ],
        nextCursor: null,
      }

      const operationEvent = {
        ...auditEvent('operation.created', eventId, actorUserId),
        occurredAt: '2026-11-26T09:00:00Z',
        actorUserName: 'Fixture Operator',
        subjectId: treeOperationId,
        subjectKind: 'operation',
        subjectName: 'Install homebrew/core/tree',
        changes: { field: 'state', before: null, after: 'active' },
      }
      const enrolmentEvent = {
        ...auditEvent(
          'device.enrollment.approved',
          '77777777-7777-4777-8777-777777777778',
          actorUserId,
        ),
        actorUserName: 'Fixture Operator',
        subjectId: deviceId,
        subjectKind: 'device',
        subjectName: ownerDeviceContract.ownerDevice.name,
      }
      const historyItems = [
        {
          id: '99999999-9999-4999-8999-999999999991',
          requestedByUserId: actorUserId,
          format: 'json',
          scope: {
            eventTypes: ['operation.created'],
            category: 'operation',
            search: 'operation',
            windowToken: 'fixture-window-filtered',
            windowLower: { at: '2026-11-26T08:00:00Z', id: 'event-0' },
            windowUpper: { at: '2026-11-26T09:11:12Z', id: eventId },
            windowTruncated: false,
          },
          rowCount: 2,
          maximumRows: 10_000,
          truncated: false,
          state: 'available',
          createdAt: '2026-11-26T09:10:00Z',
          expiresAt: '2026-12-03T09:10:00Z',
        },
        {
          id: '99999999-9999-4999-8999-999999999992',
          requestedByUserId: actorUserId,
          format: 'csv',
          scope: {
            eventTypes: [],
            from: '2026-11-17T09:10:00Z',
            until: '2026-11-18T09:10:00Z',
          },
          rowCount: 15,
          maximumRows: 10_000,
          truncated: false,
          state: 'expired',
          createdAt: '2026-11-18T09:10:00Z',
          expiresAt: '2026-11-25T09:10:00Z',
        },
      ]

      await withConsole(
        [
          'operations.read',
          'fleet.read',
          'audit.read',
          'audit.export',
          'reports.read',
        ],
        (url, request) => {
          if (
            url.pathname === '/api/v1/operations' &&
            request.method() === 'GET'
          ) {
            const stateFilter = url.searchParams.get('state')
            const searchFilter = url.searchParams.get('search') ?? ''
            const items = [treeSummary, otherSummary].filter(
              (item) =>
                (stateFilter === null || item.state === stateFilter) &&
                (searchFilter === '' ||
                  item.operation.target.identity.includes(searchFilter)),
            )
            return { json: { schemaVersion: 1, items, nextCursor: null } }
          }
          if (
            url.pathname === `/api/v1/operations/${treeOperationId}` &&
            request.method() === 'GET'
          )
            return { json: { operation: treeDetail } }
          if (url.pathname === `/api/v1/devices/${deviceId}`)
            return { json: ownerDeviceContract.ownerResponses.getDevice }
          if (url.pathname === `/api/v1/devices/${deviceId}/facts`)
            return { json: ownerDeviceContract.ownerResponses.getDeviceFacts }
          if (url.pathname === `/api/v1/devices/${deviceId}/inventory/homebrew`)
            return {
              json: {
                ...ownerDeviceContract.ownerResponses.getHomebrewInventory,
                collectedAt: '2026-11-26T09:04:00Z',
                acceptedAt: '2026-11-26T09:05:00Z',
              },
            }
          if (
            url.pathname ===
            `/api/v1/devices/${deviceId}/inventory/homebrew/history`
          )
            return {
              json: ownerDeviceContract.ownerResponses
                .getHomebrewInventoryHistory,
            }
          if (
            url.pathname === `/api/v1/devices/${deviceId}/compliance/homebrew`
          )
            return {
              json: ownerDeviceContract.ownerResponses.getHomebrewCompliance,
            }
          if (
            url.pathname ===
            `/api/v1/devices/${deviceId}/compliance/homebrew/history`
          )
            return {
              json: ownerDeviceContract.ownerResponses
                .getHomebrewComplianceHistory,
            }
          if (url.pathname === `/api/v1/devices/${deviceId}/timeline`)
            return {
              json: ownerDeviceContract.ownerResponses.getDeviceTimeline,
            }
          if (url.pathname === `/api/v1/devices/${deviceId}/packages/adoption`)
            return {
              json: ownerDeviceContract.ownerResponses.getPackageAdoption,
            }
          if (url.pathname === '/api/v1/devices')
            return {
              json: {
                items: [ownerDeviceContract.ownerDevice],
                nextCursor: null,
              },
            }
          if (url.pathname === '/api/v1/audit-events/export-event-types')
            return {
              json: {
                items: [
                  'operation.created',
                  'device.enrollment.approved',
                  'export.materialized',
                ],
              },
            }
          if (url.pathname === '/api/v1/audit-events/people')
            return {
              json: { items: [{ id: actorUserId, name: 'Fixture Operator' }] },
            }
          if (url.pathname === '/api/v1/audit-events/exports')
            return { json: { items: historyItems } }
          if (url.pathname === timelinePath) {
            const exact = url.searchParams.get('eventId')
            if (exact === eventId)
              return {
                json: {
                  items: [operationEvent],
                  hasMore: false,
                  windowTruncated: false,
                  windowToken: '',
                  nextCursor: '',
                },
              }
            const category = url.searchParams.get('category') ?? ''
            const queryText = url.searchParams.get('q') ?? ''
            const items = [operationEvent, enrolmentEvent].filter(
              (item) =>
                (category === '' ||
                  item.eventType.startsWith(`${category}.`)) &&
                (queryText === '' || item.eventType.includes(queryText)),
            )
            return {
              json: {
                items,
                hasMore: false,
                windowTruncated: false,
                windowToken:
                  category === 'operation'
                    ? 'fixture-window-filtered'
                    : 'fixture-window-all',
                nextCursor: '',
              },
            }
          }
          if (url.pathname === exportPath && request.method() === 'POST') {
            return {
              status: 201,
              contentType: 'application/json',
              body: '[]',
              headers: {
                'Content-Disposition':
                  'attachment; filename="fixture-audit-filtered.json"',
                'X-BrewMDM-Audit-Evidence-Digest': digest,
                'X-BrewMDM-Audit-Row-Count': '2',
                'X-BrewMDM-Audit-Maximum-Rows': '10000',
                'X-BrewMDM-Audit-Truncated': 'false',
                'X-BrewMDM-Audit-Expires-At': '2026-11-27T09:00:00Z',
              },
            }
          }
        },
        async (page, origin) => {
          await page.emulateMedia({
            colorScheme: theme,
            reducedMotion: 'reduce',
          })
          await page.goto(`${origin}/activity`)
          const root = page.locator('html')
          await expect(root).toHaveAttribute('data-theme', theme)
          if (theme === 'dark') await expect(root).toHaveClass(/\bdark\b/u)
          else await expect(root).not.toHaveClass(/\bdark\b/u)

          await page
            .getByRole('button', { name: 'Export', exact: true })
            .click()
          await expect(
            page.locator('#operations-visible-export-scope'),
          ).toContainText('CSV of the loaded rows and visible columns only.')
          await expect(
            page.getByText(
              'Exports prepares a fresh CSV using these filters, not a saved snapshot or scheduled report.',
            ),
          ).toBeVisible()
          await page.keyboard.press('Escape')

          const listState = page.getByLabel('State', { exact: true })
          const listSearch = page.getByLabel('Package identity', {
            exact: true,
          })
          await listState.selectOption('active')
          await listSearch.fill('tree')
          await expect(page).toHaveURL(
            /\/activity\?.*state=active.*search=tree/u,
          )
          const filteredOperations = page.url()
          const operationPath = `/activity/operations/${treeOperationId}`
          await expect(
            page.getByRole('link', { name: /Install homebrew\/core\/tree/ }),
          ).toBeVisible()
          await expect(
            page.getByRole('link', {
              name: /Uninstall homebrew\/cask\/example/,
            }),
          ).toHaveCount(0)

          await page
            .getByRole('link', { name: /Install homebrew\/core\/tree/ })
            .click()
          await expect(page).toHaveURL(
            `${origin}/activity/operations/${treeOperationId}`,
          )
          await expect(root).toHaveAttribute('data-theme', theme)
          await expect(
            page.getByText(
              'Partial failure: some targets completed successfully and others did not.',
            ),
          ).toBeVisible()
          await page
            .getByText('Operation record and CSV', { exact: true })
            .click()
          await expect(
            page.locator('#operation-target-export-scope'),
          ).toBeVisible()
          await expect(
            page.locator('#operation-target-export-scope'),
          ).toContainText(
            'Loaded targets only: device ID, state, attempts and disposition. Not diagnostic output.',
          )

          const outcomes = page.getByRole('table', {
            name: 'Operation target outcomes',
          })
          await expect(
            outcomes.getByText('Target: Queued', { exact: true }),
          ).toBeVisible()
          await expect(
            outcomes.getByText('Target: Accepted', { exact: true }),
          ).toBeVisible()
          await expect(
            outcomes.getByText('Target: Completed', { exact: true }),
          ).toBeVisible()
          await expect(
            outcomes.getByText('Target: Refused', { exact: true }),
          ).toBeVisible()
          await expect(
            outcomes.getByText(
              'Initial queue entry (operation service queue record):',
            ),
          ).toHaveCount(4)
          await expect(
            outcomes.getByText(
              'Device agent acknowledgement received by the server:',
            ),
          ).toHaveCount(2)
          await expect(
            outcomes.getByText(
              'Target outcome recorded by the operation service:',
            ),
          ).toHaveCount(2)
          await expect(
            outcomes.getByText(
              'Policy changed, or a version ceiling holds the package back',
              { exact: true },
            ),
          ).toBeVisible()

          const succeededRow = outcomes
            .locator('tbody tr')
            .filter({ hasText: deviceId })
          const softwareLink = succeededRow.getByRole('link', {
            name: 'Check observed state in device software',
          })
          await softwareLink.click()
          await expect(page).toHaveURL(
            `${origin}/devices/${deviceId}?` +
              new URLSearchParams({
                tab: 'software',
                inventorySearch: 'homebrew/core/tree',
                inventoryKind: 'formula',
                returnTo: operationPath,
              }),
          )
          await expect(root).toHaveAttribute('data-theme', theme)
          await expect(
            page
              .getByRole('navigation', { name: 'Device record tabs' })
              .getByRole('link', { name: 'Software', exact: true }),
          ).toHaveAttribute('aria-current', 'page')
          const inventoryControls = page.getByRole('region', {
            name: 'Current inventory list controls',
            exact: true,
          })
          await expect(
            inventoryControls.getByLabel('Search packages', { exact: true }),
          ).toHaveValue('homebrew/core/tree')
          await expect(
            inventoryControls.getByLabel('Kind', { exact: true }),
          ).toHaveValue('formula')
          await expect(
            page
              .getByRole('table', { name: 'Homebrew inventory', exact: true })
              .getByRole('row', { name: /tree/u })
              .getByText('2.0.0', { exact: true })
              .first(),
          ).toBeVisible()
          await expect(
            page.getByText(/Inventory accepted/u).locator('time'),
          ).toHaveAttribute('datetime', '2026-11-26T09:05:00.000Z')

          await page.goBack()
          await expect(page).toHaveURL(
            `${origin}/activity/operations/${treeOperationId}`,
          )
          await page.getByRole('link', { name: 'Back to Operations' }).click()
          await expect(page).toHaveURL(filteredOperations)
          await expect(listState).toHaveValue('active')
          await expect(listSearch).toHaveValue('tree')

          await page
            .getByRole('link', { name: /Install homebrew\/core\/tree/ })
            .click()
          await softwareLink.click()
          const deviceTabs = page.getByRole('navigation', {
            name: 'Device record tabs',
          })
          await deviceTabs
            .getByRole('link', { name: 'Activity', exact: true })
            .click()
          await page.getByRole('link', { name: 'Back to results' }).click()
          await expect(page).toHaveURL(origin + operationPath)
          await page.getByRole('link', { name: 'Back to Operations' }).click()
          await expect(page).toHaveURL(filteredOperations)
          await expect(listState).toHaveValue('active')
          await expect(listSearch).toHaveValue('tree')

          await page
            .getByRole('navigation', { name: 'Activity navigation' })
            .getByRole('link', { name: 'Audit log', exact: true })
            .click()
          await expect(page).toHaveURL(`${origin}${auditPath}`)
          await expect(root).toHaveAttribute('data-theme', theme)

          const category = page.getByRole('combobox', {
            name: 'Category',
            exact: true,
          })
          const auditSearch = page.getByLabel('Search event names', {
            exact: true,
          })
          await category.selectOption('operation')
          await auditSearch.fill('operation')
          await expect(page).toHaveURL(
            /\/activity\/audit-export\?.*category=operation.*search=operation/u,
          )
          const exportCurrentButton = page.getByRole('button', {
            name: 'Export current filters',
          })
          await expect(exportCurrentButton).toBeEnabled()
          await expect(
            page.locator('#audit-current-export-scope'),
          ).toContainText(
            'JSON of matching events across the fixed recent timeline window across all pages, up to 10,000 rows.',
          )
          await expect(
            page.locator('#audit-current-export-scope'),
          ).toContainText('Category: operation.')
          await expect(
            page.locator('#audit-current-export-scope'),
          ).toContainText('Search: operation.')

          await page
            .getByRole('button', { name: 'Export retained history' })
            .click()
          const retainedDialog = page.getByRole('dialog', {
            name: 'Retained-history export',
          })
          await expect(retainedDialog).toContainText(
            'using the time range and event types below.',
          )
          await retainedDialog
            .getByRole('button', { name: 'Cancel', exact: true })
            .click()

          const auditViews = page.getByRole('navigation', {
            name: 'Audit workspaces',
          })
          const historySection = page.getByRole('region', {
            name: 'Audit export history',
          })
          await expect(historySection).toHaveCount(0)
          await auditViews.getByRole('link', { name: 'Export history' }).click()
          await expect(
            page.getByRole('region', { name: 'Event timeline' }),
          ).toHaveCount(0)
          await expect(
            page.getByRole('link', { name: 'Scheduled digests' }),
          ).toHaveAttribute('href', '/activity/reports?view=schedules')
          await expect(
            page.getByRole('link', { name: 'Saved fleet exports' }),
          ).toHaveAttribute('href', '/activity/exports')
          await expect(
            page.getByText(/Each file expires after 24 hours/u),
          ).toBeVisible()
          await expect(
            historySection.getByText('Filtered timeline'),
          ).toBeVisible()
          await expect(
            historySection.getByText('Retained history'),
          ).toBeVisible()
          await expect(
            historySection.getByRole('button', { name: 'Download JSON' }),
          ).toBeEnabled()
          await expect(
            historySection.getByRole('button', { name: 'Download CSV' }),
          ).toBeDisabled()

          await auditViews
            .getByRole('link', { name: 'Log stream destination' })
            .click()
          await expect(
            page.getByRole('heading', { name: 'Log stream destination' }),
          ).toBeVisible()
          await expect(historySection).toHaveCount(0)
          await expect(auditSearch).toHaveCount(0)
          await auditViews.getByRole('link', { name: 'Event timeline' }).click()
          await expect(category).toHaveValue('operation')
          await expect(auditSearch).toHaveValue('operation')
          const timeline = page.getByRole('region', { name: 'Event timeline' })
          await timeline
            .getByRole('button', { name: 'View', exact: true })
            .click()
          const details = page.getByRole('dialog', {
            name: 'Audit event details',
          })
          await expect(details).toContainText('Audit log record')
          await expect(details).toContainText('operation.created')
          await expect(details).toContainText('Recorded changes')
          await expect(details).toContainText(
            'This audit entry records creation, not a device outcome.',
          )

          await details
            .getByRole('link', { name: 'View operation outcomes' })
            .click()
          await expect(page).toHaveURL(
            `${origin}/activity/operations/${treeOperationId}`,
          )
          await succeededRow
            .getByRole('link', { name: `View device activity for ${deviceId}` })
            .click()
          const deviceActivityAddress =
            `${origin}/devices/${deviceId}?` +
            new URLSearchParams({
              tab: 'activity',
              deviceOperationsSearch: treeOperationId,
              returnTo: operationPath,
            })
          await expect(page).toHaveURL(deviceActivityAddress)
          await expect(page.getByLabel('Search operations')).toHaveValue(
            treeOperationId,
          )
          await deviceTabs
            .getByRole('link', { name: 'Software', exact: true })
            .click()
          await page.getByRole('link', { name: 'Back to results' }).click()
          await expect(page).toHaveURL(origin + operationPath)
          await page.getByRole('link', { name: 'Back to Audit log' }).click()
          await expect(page).toHaveURL(
            /\/activity\/audit-export\?.*category=operation.*search=operation/u,
          )

          const copiedDevice = await page.context().newPage()
          try {
            await copiedDevice.goto(deviceActivityAddress)
            await copiedDevice
              .getByRole('link', { name: 'Back to results' })
              .click()
            await expect(copiedDevice).toHaveURL(origin + operationPath)
            await expect(
              copiedDevice.getByRole('link', { name: 'Back to Audit log' }),
            ).toHaveCount(0)
            await expect(
              copiedDevice.getByRole('link', { name: 'Back to Operations' }),
            ).toHaveAttribute('href', '/activity')
          } finally {
            await copiedDevice.close()
          }
          await expect(category).toHaveValue('operation')
          await expect(auditSearch).toHaveValue('operation')

          await timeline
            .getByRole('button', { name: 'View', exact: true })
            .click()
          await details.getByRole('link', { name: eventId }).click()
          await expect(page).toHaveURL(
            `${origin}${auditPath}?eventId=${eventId}`,
          )
          await page
            .getByRole('link', { name: 'Back to filtered events' })
            .click()
          await expect(page).toHaveURL(
            /\/activity\/audit-export\?.*category=operation.*search=operation/u,
          )
          await expect(category).toHaveValue('operation')
          await expect(auditSearch).toHaveValue('operation')
          await expect(exportCurrentButton).toBeEnabled()

          const [download] = await Promise.all([
            page.waitForEvent('download'),
            exportCurrentButton.click(),
          ])
          assert.equal(
            download.suggestedFilename(),
            'fixture-audit-filtered.json',
          )
          await expect(
            page.getByRole('region', { name: 'Export receipt' }),
          ).toContainText('2 of 10000')
          await expect(
            page.getByRole('region', { name: 'Export receipt' }),
          ).toContainText(digest)
        },
      )
    },
  )
}
