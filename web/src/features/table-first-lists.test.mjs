import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'

const deviceID = '11111111-1111-4111-8111-111111111111'
const deferralID = '22222222-2222-4222-8222-222222222222'
const reportedAt = '2026-12-01T10:00:00Z'
const readAt = '2026-12-01T12:00:00Z'
const report = {
  deviceId: deviceID,
  deviceName: 'Design Mac',
  deferralId: deferralID,
  packageKind: 'formula',
  packageIdentity: 'fixture-editor',
  targetVersion: '2.0',
  state: 'deferred-blocking-process',
  deadlineAt: null,
  deadlineDisposition: 'not-reached',
  deferralCount: 3,
  blockingProcessEvidence: 'present',
  offerLeaseElapsed: null,
  acceptedAt: reportedAt,
}
const another = {
  ...report,
  deviceId: '33333333-3333-4333-8333-333333333333',
  deviceName: 'Accounting Mac',
  deferralId: '44444444-4444-4444-8444-444444444444',
  state: 'ready',
  acceptedAt: '2026-11-30T10:00:00Z',
}
const location = {
  unitId: deviceID,
  libraryUid: 'design-library',
  displayName: 'design-library',
  state: 'incomplete',
  expiresAt: null,
}
const otherLocation = {
  unitId: deferralID,
  libraryUid: 'accounting-library',
  displayName: 'Accounting Library',
  state: 'registered',
  expiresAt: '2027-12-01T10:00:00Z',
}
const cases = {
  upgrade: {
    endpoint: '/api/v1/policy/upgrade-deferrals',
    subject: 'upgrade safety reports',
    search: 'Search upgrade safety reports',
    empty: 'No upgrade safety reports',
    emptyBody: { items: [], truncated: false, asOf: readAt },
    body: { items: [report, another], truncated: true, asOf: readAt },
  },
  locations: {
    endpoint: '/api/v1/mdm/apps-catalogue/locations',
    subject: 'Apps and Books locations',
    search: 'Search locations',
    empty: 'No Apps and Books location is registered.',
    emptyBody: { asOf: reportedAt, locations: [] },
    body: { asOf: reportedAt, locations: [location, otherLocation] },
  },
}

let server, browser, origin
test.before(async () => {
  server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  await server.listen()
  origin = `http://127.0.0.1:${server.httpServer.address().port}`
  browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
    timeout: 15_000,
  })
})
test.after(async () => {
  try {
    await browser?.close()
  } finally {
    await server?.close()
  }
})

async function withList(view, owner, responses, check, post) {
  const page = await browser.newPage({ serviceWorkers: 'block' })
  const { endpoint } = cases[view]
  try {
    // Let Chromium set the Secure cookie on loopback before the app starts.
    // Playwright's URL-based addCookies derives Secure from the HTTP scheme.
    await page.addInitScript((fixtureOrigin) => {
      if (window.location.origin !== fixtureOrigin) return
      document.cookie =
        '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
    }, origin)
    await page.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin) return route.abort()
      if (
        url.pathname === endpoint &&
        request.method() === 'POST' &&
        post !== undefined
      ) {
        const [status, json] = post(request.postDataJSON())
        return route.fulfill({ status, json })
      }
      if (request.method() !== 'GET') return route.abort()
      if (url.pathname === endpoint) {
        const [status, json] = (await responses.shift()) ?? failure
        return route.fulfill({ status, json })
      }
      if (
        !/^\/api(?:\/|$)/u.test(url.pathname) &&
        ['document', 'script', 'stylesheet'].includes(request.resourceType())
      )
        return route.continue()
      return route.abort()
    })
    await page.goto(
      `${origin}/test/fixtures/table-first-lists.fixture.html?view=${view}&role=${owner ? 'owner' : 'reader'}`,
    )
    await check(page)
  } finally {
    await page.close()
  }
}

const failure = [503, { error: 'unavailable' }]

for (const [view, entry] of Object.entries(cases)) {
  test(
    `${view}: the search stays usable while loading, empty and failed`,
    { timeout: 30_000 },
    async () => {
      const first = Promise.withResolvers()
      await withList(view, true, [first.promise, failure], async (page) => {
        const search = page.getByRole('searchbox', { name: entry.search })
        try {
          await expect(
            page.getByRole('status', { name: `Loading ${entry.subject}` }),
          ).toHaveAttribute('aria-busy', 'true')
          await expect(search).toBeEditable()
          await search.fill('fixture')
        } finally {
          first.resolve([200, entry.emptyBody])
        }
        await expect(page.getByText(entry.empty, { exact: true })).toBeVisible()
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
        await expect(
          page.getByText(`The ${entry.subject} could not be loaded`, {
            exact: true,
          }),
        ).toBeVisible()
        await expect(page.getByText(entry.empty, { exact: true })).toBeHidden()
        await expect(search).toHaveValue('fixture')
      })
    },
  )
}

test(
  'upgrade reports can be sorted, filtered and inspected without losing the list',
  { timeout: 30_000 },
  async () => {
    await withList(
      'upgrade',
      true,
      [[200, cases.upgrade.body], failure, [200, cases.upgrade.body]],
      async (page) => {
        const table = page.getByRole('table', {
          name: 'Last accepted upgrade safety reports',
        })
        const rows = table.getByRole('row')
        await expect(rows.nth(1)).toContainText('Design Mac')
        const search = page.getByRole('searchbox', {
          name: cases.upgrade.search,
        })
        await expect(search).toBeEditable()
        await table.getByRole('button', { name: 'Device' }).click()
        await expect(rows.nth(1)).toContainText('Accounting Mac')
        await search.fill('no-such-fixture')
        await expect(
          table.getByText('No returned reports match these filters.'),
        ).toBeVisible()
        await search.fill('FIXTURE-EDIT')
        await expect(search).toHaveValue('FIXTURE-EDIT')
        // Both edits arrive before the first address change can render.
        await search.evaluate((input) => {
          input.setSelectionRange(input.value.length, input.value.length)
          document.execCommand('insertText', false, 'O')
          document.execCommand('insertText', false, 'R')
        })
        await expect(search).toHaveValue('FIXTURE-EDITOR')
        await page.getByLabel('Reported state').selectOption(report.state)
        await expect(rows.nth(1)).toContainText('Design Mac')
        await expect(rows).toHaveCount(2)
        await expect(
          table.getByRole('link', { name: 'Design Mac' }),
        ).toHaveAttribute('href', `/devices/${deviceID}`)
        await table.getByRole('button', { name: 'Report details' }).click()
        const details = page.getByRole('dialog', { name: 'Upgrade report' })
        await expect(
          details.getByText('Blocking app reported', { exact: true }),
        ).toBeVisible()
        await expect(
          details.getByText('Unknown - offer record unavailable', {
            exact: true,
          }),
        ).toBeVisible()
        await expect(
          details.getByRole('button', { name: 'Copy report ID' }),
        ).toBeVisible()
        await details
          .getByRole('button', { name: 'Close Upgrade report' })
          .click()
        await expect(search).toHaveValue('FIXTURE-EDITOR')
        await expect(page.getByLabel('Reported state')).toHaveValue(
          report.state,
        )
        await expect(
          table.getByRole('button', { name: 'Report details' }),
        ).toBeFocused()
        await expect(
          page.getByText(
            /Only the newest reports within the response limit are shown/u,
          ),
        ).toBeVisible()
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
        await expect(
          page.getByText(
            /The latest upgrade safety reports could not be loaded/u,
          ),
        ).toBeVisible()
        await expect(rows.nth(1)).toContainText('Design Mac')

        await page.goto(
          `${origin}/test/fixtures/table-first-lists.fixture.html?view=upgrade&role=owner&queueSearch`,
        )
        const apply = page.getByRole('button', { name: 'Apply next search' })
        const applied = page.getByLabel('Applied search')
        await expect(rows.nth(1)).toContainText('Design Mac')
        await search.pressSequentially('FI')
        await apply.click()
        await expect(applied).toHaveText('F')
        await expect(search).toHaveValue('FI')

        await search.press('End')
        await search.press('X')
        await apply.click()
        await expect(applied).toHaveText('FI')
        await apply.click()
        await expect(applied).toHaveText('FIX')
        await expect(search).toHaveValue('FIX')
      },
    )
  },
)

test(
  'an open upgrade report uses the later server read time for unchanged evidence',
  { timeout: 30_000 },
  async () => {
    const deadlineAt = '2026-12-01T12:34:56Z'
    const laterReadAt = '2026-12-02T12:00:00Z'
    const body = {
      items: [{ ...report, deadlineAt }],
      truncated: false,
      asOf: readAt,
    }
    const refresh = Promise.withResolvers()
    await withList(
      'upgrade',
      true,
      [[200, body], refresh.promise],
      async (page) => {
        // The drawer makes the table inert. Read the same row in the DOM while
        // the drawer is open, without closing or reselecting the report.
        const selected = page.locator('tr').filter({ hasText: 'Design Mac' })
        const details = page.getByRole('dialog', { name: 'Upgrade report' })
        try {
          await expect(selected).toContainText('Upcoming at read')
          await page
            .getByRole('button', { name: 'Refresh', exact: true })
            .click()
          await expect(
            page.getByText('Refreshing upgrade safety reports', {
              exact: true,
            }),
          ).toBeVisible()
          await selected.getByRole('button', { name: 'Report details' }).click()
          await expect(details).toContainText('Upcoming at read')
          await expect(
            details.locator(
              `time[datetime="${new Date(readAt).toISOString()}"]`,
            ),
          ).toBeVisible()
        } finally {
          refresh.resolve([200, { ...body, asOf: laterReadAt }])
        }
        await expect(selected).toContainText('Elapsed at read')
        await expect(details).toContainText('Elapsed at read')
        await expect(
          details.locator(
            `time[datetime="${new Date(laterReadAt).toISOString()}"]`,
          ),
        ).toBeVisible()
        await expect(
          details.locator(
            'time[datetime="2026-12-01T10:00:00.000Z"][title="1 Dec 2026, 10:00:00 UTC"]',
          ),
        ).toBeVisible()
        await expect(
          details.locator(
            `time[datetime="${new Date(deadlineAt).toISOString()}"]`,
          ),
        ).toBeVisible()
        await expect(details).toContainText('Not reached when reported')
        await expect(details.getByText(/Stale report snapshot/u)).toBeHidden()
      },
    )
  },
)

test(
  'an open upgrade report keeps its evidence when a pending refresh fails',
  { timeout: 30_000 },
  async () => {
    const deadlineAt = '2026-12-01T12:34:56Z'
    const refresh = Promise.withResolvers()
    await withList(
      'upgrade',
      true,
      [
        [
          200,
          {
            items: [{ ...report, deadlineAt }, another],
            truncated: false,
            asOf: readAt,
          },
        ],
        refresh.promise,
      ],
      async (page) => {
        const table = page.getByRole('table', {
          name: 'Last accepted upgrade safety reports',
        })
        const selected = table
          .getByRole('row')
          .filter({ hasText: 'Design Mac' })
        const details = page.getByRole('dialog', { name: 'Upgrade report' })
        try {
          await expect(selected).toBeVisible()
          await page
            .getByRole('button', { name: 'Refresh', exact: true })
            .click()
          await expect(
            page.getByText('Refreshing upgrade safety reports', {
              exact: true,
            }),
          ).toBeVisible()
          await selected.getByRole('button', { name: 'Report details' }).click()
          await expect(
            details.getByText('Design Mac', { exact: true }),
          ).toBeVisible()
        } finally {
          refresh.resolve(failure)
        }
        await expect(
          page.getByText(
            /The latest upgrade safety reports could not be loaded/u,
          ),
        ).toBeVisible()
        await expect(details).toBeVisible()
        await expect(details.getByText(/Stale report snapshot/u)).toBeVisible()
        await expect(
          details.locator(`time[datetime="${new Date(readAt).toISOString()}"]`),
        ).toBeVisible()
        await expect(details).toContainText('Upcoming at read')
        await expect(
          details.getByText('Design Mac', { exact: true }),
        ).toBeVisible()
        await expect(
          details.locator(
            `time[datetime="${new Date(deadlineAt).toISOString()}"]`,
          ),
        ).toBeVisible()
        await expect(
          details.getByText('Not reached when reported', { exact: false }),
        ).toBeVisible()
        await details
          .getByRole('button', { name: 'Close Upgrade report' })
          .click()
        await expect(selected).toBeVisible()
      },
    )
  },
)

test(
  'an open upgrade report is marked stale when a pending refresh changes its evidence',
  { timeout: 30_000 },
  async () => {
    const laterReadAt = '2026-12-02T12:00:00Z'
    const refresh = Promise.withResolvers()
    const refreshed = {
      ...report,
      state: 'started',
      blockingProcessEvidence: 'not-known',
      acceptedAt: '2026-12-01T11:00:00Z',
    }
    await withList(
      'upgrade',
      true,
      [[200, cases.upgrade.body], refresh.promise],
      async (page) => {
        const selected = page.locator('tr').filter({ hasText: 'Design Mac' })
        const details = page.getByRole('dialog', { name: 'Upgrade report' })
        const stale = details.getByText(/Stale report snapshot/u)
        try {
          await expect(selected).toBeVisible()
          await page
            .getByRole('button', { name: 'Refresh', exact: true })
            .click()
          await expect(
            page.getByText('Refreshing upgrade safety reports', {
              exact: true,
            }),
          ).toBeVisible()
          await selected.getByRole('button', { name: 'Report details' }).click()
          await expect(
            details.getByText('Blocking app reported', { exact: true }),
          ).toBeVisible()
          await expect(stale).toBeHidden()
        } finally {
          refresh.resolve([
            200,
            { items: [refreshed, another], truncated: true, asOf: laterReadAt },
          ])
        }
        await expect(
          selected.getByText('Start reported', { exact: true }),
        ).toBeVisible()
        await expect(
          details.getByText('Blocking app reported', { exact: true }),
        ).toBeVisible()
        await expect(stale).toBeVisible()
        await expect(
          details.locator(`time[datetime="${new Date(readAt).toISOString()}"]`),
        ).toBeVisible()

        await details
          .getByRole('button', { name: 'Close Upgrade report' })
          .click()
        await selected.getByRole('button', { name: 'Report details' }).click()
        await expect(
          details.getByText('Start reported', { exact: true }),
        ).toBeVisible()
        await expect(stale).toBeHidden()
        await expect(
          details.locator(
            `time[datetime="${new Date(laterReadAt).toISOString()}"]`,
          ),
        ).toBeVisible()
      },
    )
  },
)

test(
  'an open upgrade report is retained as stale when absent from a successful refresh',
  { timeout: 30_000 },
  async () => {
    const refresh = Promise.withResolvers()
    await withList(
      'upgrade',
      true,
      [[200, cases.upgrade.body], refresh.promise],
      async (page) => {
        const selected = page.locator('tr').filter({ hasText: 'Design Mac' })
        const details = page.getByRole('dialog', { name: 'Upgrade report' })
        try {
          await expect(selected).toBeVisible()
          await page
            .getByRole('button', { name: 'Refresh', exact: true })
            .click()
          await selected.getByRole('button', { name: 'Report details' }).click()
          await expect(
            details.locator(
              `time[datetime="${new Date(readAt).toISOString()}"]`,
            ),
          ).toBeVisible()
        } finally {
          refresh.resolve([
            200,
            { ...cases.upgrade.emptyBody, asOf: '2026-12-02T12:00:00Z' },
          ])
        }
        await expect(
          page.getByText(cases.upgrade.empty, { exact: true }),
        ).toBeVisible()
        await expect(details.getByText(/Stale report snapshot/u)).toBeVisible()
        await expect(
          details.locator(`time[datetime="${new Date(readAt).toISOString()}"]`),
        ).toBeVisible()
        await expect(details).toContainText('Blocking app reported')
      },
    )
  },
)

test(
  'Apps and Books keeps one pending location refresh and restores the action',
  { timeout: 30_000 },
  async () => {
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const { body, endpoint } = cases.locations
    const success = Promise.withResolvers()
    const failed = Promise.withResolvers()
    const newName = 'Updated Accounting Library'
    let response = [200, body]
    try {
      // Count at the browser's fetch boundary so a delayed route callback
      // cannot hide a second read while the first reply is held.
      await page.addInitScript((path) => {
        document.cookie =
          '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure; SameSite=Strict'
        const fetch = window.fetch.bind(window)
        window.fixtureLocationReads = 0
        window.fetch = (input, init) => {
          const request = input instanceof Request ? input : null
          const url = new URL(request?.url ?? input, window.location.href)
          const method = init?.method ?? request?.method ?? 'GET'
          if (
            url.origin === window.location.origin &&
            url.pathname === path &&
            method === 'GET'
          )
            window.fixtureLocationReads += 1
          return fetch(input, init)
        }
      }, endpoint)
      await page.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        if (url.pathname === '/api/v1/session')
          return route.fulfill({
            json: {
              authenticated: true,
              userId: deviceID,
              displayName: 'Fixture Owner',
              role: 'owner',
              ownerAuthority: true,
              capabilities: ['device.approve'],
              scope: 'general',
              idleExpiresAt: '2099-01-01T12:00:00Z',
              absoluteExpiresAt: '2099-01-01T13:00:00Z',
            },
          })
        if (url.pathname === endpoint) {
          const [status, json] = await response
          return route.fulfill({ status, json })
        }
        if (!url.pathname.startsWith('/api/')) return route.continue()
        return route.abort()
      })
      const url = `${origin}/settings/apps-and-books?search=accounting-library&status=registered`
      await page.goto(url)
      const table = page.getByRole('table', { name: cases.locations.subject })
      const refresh = page.getByRole('button', { name: 'Refresh', exact: true })
      const reads = () => page.evaluate(() => window.fixtureLocationReads)
      await expect(table.getByText(otherLocation.displayName)).toBeVisible()
      const before = await reads()

      response = success.promise
      await refresh.click()
      await expect.poll(reads).toBe(before + 1)
      // Native activation does not wait for the disabled button to re-enable.
      await refresh.evaluate(async (button) => {
        button.click()
        await new Promise((resolve) =>
          requestAnimationFrame(() => requestAnimationFrame(resolve)),
        )
      })
      expect((await reads()) - before, 'reads while Refresh is pending').toBe(1)
      await expect(refresh).toBeDisabled()
      await expect(table.getByText(otherLocation.displayName)).toBeVisible()
      await expect(table.getByText(location.displayName)).toBeHidden()

      success.resolve([
        200,
        {
          asOf: readAt,
          locations: [location, { ...otherLocation, displayName: newName }],
        },
      ])
      await expect(table.getByText(newName)).toBeVisible()
      await expect(refresh).toBeEnabled()

      response = failed.promise
      await refresh.click()
      await expect.poll(reads).toBe(before + 2)
      await expect(refresh).toBeDisabled()
      failed.resolve(failure)
      await expect(page.getByText(/this is the last one known/u)).toBeVisible()
      await expect(table.getByText(newName)).toBeVisible()
      await expect(refresh).toBeEnabled()
      await expect(page).toHaveURL(url)
    } finally {
      success.resolve([200, body])
      failed.resolve(failure)
      await page.close()
    }
  },
)

test(
  'location filters stay set and the token is checked before registration',
  { timeout: 30_000 },
  async () => {
    const unnamedLocation = 'Unnamed Apps and Books location'
    const posts = []
    const preview = {
      libraryUid: 'fixture-campus',
      locationName: 'Fixture Campus',
      expiresAt: '2027-12-01T10:00:00Z',
    }
    await withList(
      'locations',
      true,
      [[200, cases.locations.body], failure],
      async (page) => {
        const table = page.getByRole('table', {
          name: 'Apps and Books locations',
        })
        const rows = table.getByRole('row')
        const search = page.getByRole('searchbox', {
          name: cases.locations.search,
        })
        await expect(table).toBeVisible()
        await expect(search).toBeEditable()
        await expect(
          rows.nth(1).getByText(otherLocation.displayName, { exact: true }),
        ).toBeVisible()
        await table
          .getByRole('button', { name: 'Location', exact: true })
          .click()
        await expect(
          rows.nth(1).getByText(unnamedLocation, { exact: true }),
        ).toBeVisible()
        await search.fill('no-such-fixture')
        await expect(
          table.getByText('No locations match these filters.'),
        ).toBeVisible()
        await search.fill('library')
        await page.getByLabel('Location status').selectOption('incomplete')
        await expect(rows).toHaveCount(2)
        await table.getByRole('button', { name: 'Finish registration' }).click()
        const drawer = page.getByRole('dialog', { name: 'Register a location' })
        await expect(drawer.getByLabel('Library identifier')).toHaveCount(0)
        await expect(
          drawer.getByRole('radio', { name: /same token as before/u }),
        ).toBeChecked()
        await drawer
          .getByRole('button', { name: 'Close Register a location' })
          .click()
        await expect(search).toHaveValue('library')
        await expect(page.getByLabel('Location status')).toHaveValue(
          'incomplete',
        )
        await expect(
          table.getByRole('button', { name: 'Finish registration' }),
        ).toBeFocused()
        await page.getByRole('button', { name: 'Refresh', exact: true }).click()
        await expect(
          page.getByText(/this is the last one known/u),
        ).toBeVisible()
        await expect(
          rows.nth(1).getByText(unnamedLocation, { exact: true }),
        ).toBeVisible()
        await page.getByRole('button', { name: 'Register a location' }).click()
        const token = drawer.getByLabel('Content token', { exact: true })
        await token.fill('fixture-refused')
        const checkToken = drawer.getByRole('button', {
          name: 'Check token with Apple',
        })
        const register = drawer.getByRole('button', {
          name: 'Register location',
          exact: true,
        })
        await checkToken.click()
        await expect(
          drawer.getByText(/Apple did not accept this content token/u),
        ).toBeVisible()
        await expect(register).toHaveCount(0)
        await token.fill('fixture-accepted')
        await checkToken.click()
        await expect(
          drawer.getByText(preview.locationName, { exact: true }),
        ).toBeVisible()
        await expect(drawer.locator('time')).toHaveAttribute(
          'datetime',
          preview.expiresAt,
        )
        await expect(token).toHaveCount(0)
        const name = drawer.getByLabel('Display name')
        await expect(name).toHaveValue(preview.locationName)
        await expect(register).toBeDisabled()
        expect(posts).toEqual([
          { preview: true, contentToken: 'fixture-refused' },
          { preview: true, contentToken: 'fixture-accepted' },
        ])
        await name.fill('Campus apps')
        await drawer
          .getByRole('checkbox', { name: /Only this BrewMDM server/u })
          .check()
        await register.click()
        await expect(drawer).toBeHidden()
        expect(posts[2]).toEqual({
          expectedLibraryUid: preview.libraryUid,
          displayName: 'Campus apps',
          contentToken: 'fixture-accepted',
          confirmExclusiveLocation: true,
        })
      },
      (body) => {
        posts.push(body)
        if (body.contentToken === 'fixture-refused')
          return [400, { error: 'apps-books-token-rejected' }]
        if (body.preview) return [200, preview]
        return [
          200,
          {
            unitId: deviceID,
            libraryUid: preview.libraryUid,
            assetRefresh: 'pending',
          },
        ]
      },
    )
    await withList(
      'locations',
      false,
      [[200, cases.locations.body]],
      async (page) => {
        const table = page.getByRole('table', {
          name: 'Apps and Books locations',
        })
        const unnamedRow = table.getByRole('row').filter({
          has: page.getByText(unnamedLocation, { exact: true }),
        })
        await expect(
          unnamedRow.getByText(unnamedLocation, { exact: true }),
        ).toBeVisible()
        const reference = unnamedRow.getByText(location.libraryUid, {
          exact: true,
        })
        await expect(reference).toBeHidden()
        await unnamedRow
          .getByText('Connection details', { exact: true })
          .click()
        await expect(
          unnamedRow.getByText('Location reference', { exact: true }),
        ).toBeVisible()
        await expect(reference).toBeVisible()
        await expect(
          page.getByRole('button', { name: 'Register a location' }),
        ).toBeHidden()
        await expect(
          table.getByRole('button', { name: 'Finish registration' }),
        ).toBeHidden()
      },
    )
  },
)
