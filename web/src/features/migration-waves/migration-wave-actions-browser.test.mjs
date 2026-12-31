import { after, before, test } from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import waveLimits from '../../../../api/migration-wave-limits.v1.json' with { type: 'json' }
import appleLimits from '../../../../internal/mdm/applebusiness/businesslimits/apple-business-limits.v1.json' with { type: 'json' }
import ownerFixture from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const owner = ownerFixture.ownerResponses
const waveId = '11111111-1111-4111-8111-111111111111'
const at = '2026-12-01T09:00:00Z'
const wavePath = `/api/v1/mdm/migration-waves/${waveId}`
const device = (serialNumber, note) => ({
  serialNumber,
  note,
  addedAt: at,
  productFamily: null,
  state: 'waiting',
  reason: 'not-in-apple-business',
  flags: [],
  setup: null,
  enrolmentId: null,
  movedAt: null,
  deadline: null,
  refusal: null,
  appleCause: null,
  appleObservedAt: null,
})
const available = { available: 2, unavailable: 0, obstacles: [] }
const wave = {
  id: waveId,
  name: 'Pilot',
  note: null,
  plannedDeadline: null,
  revision: 1,
  createdAt: at,
  updatedAt: at,
  closedAt: null,
  deviceCount: 3,
  counts: { waiting: 3, moved: 0, failed: 0 },
  reasons: [{ state: 'waiting', reason: 'not-in-apple-business', count: 3 }],
  readiness: {
    items: [],
    schedulable: available,
    manageable: available,
    serverId: 'server-1',
  },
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

function session(route) {
  return route.fulfill({
    headers: {
      'Set-Cookie':
        '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
    },
    json: {
      ...ownerFixture.authResponses.getSession,
      capabilities: [
        'fleet.read',
        'device-groups.read',
        'device-groups.manage',
        'mdm.ade.manage',
      ],
    },
  })
}

test(
  'the wave page searches, removes the ticked rows once and checks the deadline',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10_000 })
    const removals = []
    await page.route('**/api/v1/**', (route) => {
      const { pathname } = new URL(route.request().url())
      switch (pathname) {
        case '/api/v1/session':
          return session(route)
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: owner.getOIDCConnection })
        case wavePath:
          return route.fulfill({ json: { wave } })
        case `${wavePath}/devices`:
          return route.fulfill({
            json: {
              devices: [
                device('SYN1', 'Front desk'),
                device('SYN2', null),
                device('SYN3', 'Front door'),
              ],
              nextCursor: null,
            },
          })
        case `${wavePath}/devices/remove`:
          removals.push(route.request().postDataJSON())
          return route.fulfill({ json: { removed: ['SYN1', 'SYN2'] } })
        default:
          return route.fulfill({ json: {}, status: 503 })
      }
    })
    await page.goto(`${origin}/devices/enrolment/migration/${waveId}`, {
      waitUntil: 'domcontentloaded',
    })

    const search = page.getByRole('searchbox', {
      name: 'Serial number or note',
    })
    const tick = (serial) =>
      page.getByRole('checkbox', { name: `Select ${serial}` })
    await search.fill('front')
    await check(tick('SYN3')).toBeVisible()
    await check(tick('SYN2')).toHaveCount(0)
    await tick('SYN1').check()
    await search.fill('syn2')
    await check(tick('SYN1')).toHaveCount(0)
    await tick('SYN2').check()
    await page.getByRole('button', { name: 'Remove selected' }).click()
    const dialog = page.getByRole('dialog')
    await check(
      dialog.getByText('2 rows of this wave, with their notes.'),
    ).toBeVisible()
    await dialog.getByRole('button', { name: 'Remove', exact: true }).click()
    await check(dialog).toHaveCount(0)
    await check
      .poll(() => removals)
      .toEqual([{ serialNumbers: ['SYN1', 'SYN2'] }])

    await page.getByRole('button', { name: 'Schedule migration' }).click()
    const deadline = dialog.getByLabel('Deadline (local time)')
    const confirm = dialog.getByRole('button', { name: 'Schedule migration' })
    const inHours = (hours) => {
      const when = new Date(Date.now() + hours * 3_600_000)
      return new Date(when.getTime() - when.getTimezoneOffset() * 60_000)
        .toISOString()
        .slice(0, 16)
    }
    const lead = waveLimits.scheduleMinimumLeadHours
    const days = appleLimits.migrationDeadlineMaxDays
    await deadline.fill(inHours(lead - 1))
    await check(dialog.getByRole('alert')).toContainText(
      `at least ${lead} hours`,
    )
    await check(confirm).toBeDisabled()
    await deadline.fill(inHours(days * 24 + 1))
    await check(dialog.getByRole('alert')).toContainText(`at most ${days} days`)
    await check(confirm).toBeDisabled()
    await deadline.fill(inHours(lead + 1))
    await check(dialog.getByRole('alert')).toHaveCount(0)
    await check(confirm).toBeEnabled()
  },
)

test(
  'check interrupted requests against synced results without resending',
  { timeout: 60000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const check = expect.configure({ timeout: 10000 })
    const posts = []
    let reconciled = false
    const reason = 'apple-request-unconfirmed'
    const held = {
      available: 0,
      unavailable: 3,
      obstacles: [{ obstacle: 'already-requested', count: 3 }],
    }
    const interrupted = {
      ...wave,
      counts: { waiting: 0, moved: 0, failed: 3 },
      reasons: [{ state: 'failed', reason, count: 3 }],
      readiness: { ...wave.readiness, schedulable: held, manageable: held },
    }
    await page.route('**/api/v1/**', (route) => {
      const { pathname } = new URL(route.request().url())
      if (route.request().method() === 'POST') posts.push(pathname)
      switch (pathname) {
        case '/api/v1/session':
          return session(route)
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: owner.getOIDCConnection })
        case wavePath:
          return route.fulfill({
            json: { wave: reconciled ? wave : interrupted },
          })
        case `${wavePath}/devices`:
          return route.fulfill({
            json: {
              devices: ['SYN1', 'SYN2', 'SYN3'].map((serial) => ({
                ...device(serial, null),
                ...(reconciled ? {} : { state: 'failed', reason }),
              })),
              nextCursor: null,
            },
          })
        default:
          return route.fulfill({ json: {}, status: 503 })
      }
    })
    await page.goto(`${origin}/devices/enrolment/migration/${waveId}`, {
      waitUntil: 'domcontentloaded',
    })
    const schedule = page.getByRole('button', {
      name: 'Schedule migration',
      exact: true,
    })
    await check(schedule).toBeDisabled()
    const refresh = page.getByRole('button', {
      name: 'Check synced Apple results',
    })
    await check(refresh).toBeVisible()
    await check(
      page.getByText(/3 devices have unconfirmed requests/),
    ).toBeVisible()
    reconciled = true
    await refresh.click()
    await check(schedule).toBeEnabled()
    await check(refresh).toHaveCount(0)
    expect(posts).toEqual([])
  },
)

test(
  'migration refusal and Apple acceptance stay separate from a device check-in',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const requests = []
    let accept = false
    let observed = false
    const enrolmentId = '44444444-4444-4444-8444-444444444444'
    await page.route('**/api/v1/**', (route) => {
      const { pathname } = new URL(route.request().url())
      switch (pathname) {
        case '/api/v1/session':
          return session(route)
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: owner.getOIDCConnection })
        case wavePath:
          return route.fulfill({ json: { wave } })
        case `${wavePath}/devices`:
          return route.fulfill({
            json: {
              devices: [
                observed
                  ? {
                      ...device('SYN1', null),
                      state: 'moved',
                      reason: 'managed-migration',
                      movedAt: at,
                      enrolmentId,
                    }
                  : device('SYN1', null),
                device('SYN2', null),
              ],
              nextCursor: null,
            },
          })
        case `${wavePath}/apple-business-activities`:
          requests.push(route.request().postDataJSON())
          return route.fulfill({
            json: {
              activity: accept
                ? { outcome: 'submitted', cause: null }
                : { outcome: 'refused', cause: 'fixture-refusal' },
              submittedDevices: 2,
              remainingDevices: 0,
              skipped: [],
            },
          })
        default:
          return route.fulfill({ status: 503 })
      }
    })
    await page.goto(`${origin}/devices/enrolment/migration/${waveId}`)
    const schedule = async () => {
      await page
        .getByRole('button', { name: 'Schedule migration', exact: true })
        .click()
      const dialog = page.getByRole('dialog')
      const later = new Date(Date.now() + 72 * 3_600_000)
      const local = new Date(
        later.getTime() - later.getTimezoneOffset() * 60_000,
      )
      await dialog
        .getByLabel('Deadline (local time)')
        .fill(local.toISOString().slice(0, 16))
      await expect(dialog).toContainText('2 devices in the wave Pilot.')
      await dialog
        .getByRole('button', { name: 'Schedule migration', exact: true })
        .click()
    }
    await schedule()
    await expect(page.getByText(/was refused: fixture refusal/)).toBeVisible()
    expect(requests).toHaveLength(1)
    accept = true
    await schedule()
    await expect(
      page.getByText(/Apple accepted the request for 2 devices/),
    ).toBeVisible()
    const table = page.getByRole('table', { name: 'Devices in this wave' })
    await expect(
      table.getByRole('link', { name: 'SYN1', exact: true }),
    ).toHaveCount(0)
    await expect(
      table.getByRole('row').filter({ hasText: 'SYN1' }),
    ).toContainText('Waiting')

    observed = true
    await page.getByRole('button', { name: 'Refresh', exact: true }).click()
    await expect(
      table.getByRole('link', { name: 'SYN1', exact: true }),
    ).toHaveAttribute('href', `/devices/enrolments/${enrolmentId}`)
    await expect(
      table.getByRole('link', { name: 'SYN2', exact: true }),
    ).toHaveCount(0)
    expect(requests).toHaveLength(2)
    expect(
      requests.map(({ type, confirmedServerId, expectedRevision }) => ({
        type,
        confirmedServerId,
        expectedRevision,
      })),
    ).toEqual([
      { type: 'schedule', confirmedServerId: 'server-1', expectedRevision: 1 },
      { type: 'schedule', confirmedServerId: 'server-1', expectedRevision: 1 },
    ])
  },
)

test(
  'a closed migration wave returns to the same closed list filter',
  { timeout: 60_000 },
  async (t) => {
    const page = await browser.newPage()
    t.after(() => page.close())
    const closedWave = { ...wave, closedAt: at, name: 'Closed pilot' }
    await page.route('**/api/v1/**', (route) => {
      const url = new URL(route.request().url())
      switch (url.pathname) {
        case '/api/v1/session':
          return session(route)
        case '/api/v1/oidc/connection':
          return route.fulfill({ json: owner.getOIDCConnection })
        case '/api/v1/mdm/migration-waves':
          return route.fulfill({
            json: {
              waves:
                url.searchParams.get('closed') === 'true' ? [closedWave] : [],
              nextCursor: null,
            },
          })
        case wavePath:
          return route.fulfill({ json: { wave: closedWave } })
        case `${wavePath}/devices`:
          return route.fulfill({ json: { devices: [], nextCursor: null } })
        default:
          return route.fulfill({ status: 503 })
      }
    })
    const list = '/devices/enrolment/migration'
    await page.goto(origin + list)
    const filter = page.getByRole('combobox', { name: 'Show' })
    await filter.selectOption('closed')
    await expect(page).toHaveURL(`${origin}${list}?show=closed`)
    await page.getByRole('link', { name: 'Closed pilot', exact: true }).click()
    await expect(page).toHaveURL(`${origin}${list}/${waveId}?show=closed`)
    await page.locator(`a[href="${list}?show=closed"]`).click()
    await expect(filter).toHaveValue('closed')
    await expect(
      page.getByRole('link', { name: 'Closed pilot', exact: true }),
    ).toBeVisible()
  },
)
