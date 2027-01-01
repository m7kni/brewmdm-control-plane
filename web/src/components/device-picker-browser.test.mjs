import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../e2e/fixtures/browser-network-isolation.ts'
import ownerFixture from '../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }

const pageSize = 50
const groupId = '44444444-4444-4444-8444-444444444444'
const savedAt = '2026-12-01T10:00:00Z'
const padded = (index) => String(index).padStart(3, '0')
const deviceId = (index) => `00000000-0000-4000-8000-000000000${padded(index)}`
const fleet = Array.from({ length: 120 }, (_, index) => ({
  ...ownerFixture.ownerDevice,
  id: deviceId(index + 1),
  name: `Fleet Mac ${padded(index + 1)}`,
  facts: {
    ...ownerFixture.ownerDevice.facts,
    serialNumber: `FLEET-${padded(index + 1)}`,
  },
}))
const group = {
  id: groupId,
  name: 'Lab Macs',
  description: null,
  ownership: null,
  kind: 'static',
  currentRevision: 1,
  memberCount: 1,
  endpointCount: 1,
  createdAt: savedAt,
  updatedAt: savedAt,
}
const scriptId = '55555555-5555-4555-8555-555555555555'
const scriptPath = `/api/v1/scripts/${scriptId}`
const revision = {
  interpreter: 'zsh',
  executionContext: 'root',
  body: 'true',
  parameters: [],
  timeoutMilliseconds: 45_000,
  outputBytesPerStream: 16_384,
}
const script = {
  id: scriptId,
  name: 'Fleet script',
  description: '',
  latestRevision: 1,
  interpreter: revision.interpreter,
  executionContext: revision.executionContext,
  createdAt: savedAt,
  archivedAt: null,
  assignments: 0,
  runs: 0,
  failedRuns: 0,
  latestRevisionApproved: true,
  assignmentList: [],
  revisions: [{ revision: 1, createdAt: savedAt, ...revision }],
  agentUpdateNeeded: 0,
  waitingForRoom: 0,
}

// Searches and pages the fleet as the device list route does.
function devicePage(params) {
  const search = (params.get('search') ?? '').toLowerCase()
  const matches = fleet.filter((device) =>
    [device.name, device.facts.serialNumber, device.id].some((value) =>
      value.toLowerCase().includes(search),
    ),
  )
  const start = Number(params.get('cursor') ?? 0)
  const end = start + pageSize
  return {
    items: matches.slice(start, end),
    nextCursor: end < matches.length ? String(end) : null,
    livenessEvaluation:
      ownerFixture.ownerResponses.getDevice.livenessEvaluation,
  }
}

async function openConsole(t, session = ownerFixture.authResponses.getSession) {
  const server = await createServer({
    server: { host: '127.0.0.1', port: 0, ws: false },
  })
  t.after(() => server.close())
  await server.listen()
  const browser = await chromium.launch({
    headless: true,
    ...browserLaunchOptions(),
  })
  t.after(() => browser.close())
  const page = await browser.newPage({ serviceWorkers: 'block' })
  const origin = `http://127.0.0.1:${server.httpServer.address().port}`
  const state = {
    deviceReads: [],
    saved: [],
    runs: [],
    commands: [],
    failDevices: false,
  }
  await page.route('**/*', async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    const path = url.pathname
    if (url.origin !== origin) return route.abort()
    if (!path.startsWith('/api/')) return route.continue()
    if (path === `/api/v1/device-groups/${groupId}/revisions`) {
      state.saved.push(request.postDataJSON())
      return route.fulfill({ status: 503, json: {} })
    }
    if (request.method() === 'POST' && path === `${scriptPath}/runs`) {
      state.runs.push(request.postDataJSON())
      return route.fulfill({
        status: 201,
        json: {
          requests: [
            {
              id: scriptId,
              deviceId: deviceId(117),
              scriptRevision: 1,
              expiresAt: savedAt,
              agentUpdateNeeded: true,
            },
          ],
        },
      })
    }
    if (request.method() !== 'GET') return route.abort()
    if (path === scriptPath) return route.fulfill({ json: script })
    if (path === `${scriptPath}/runs`)
      return route.fulfill({ json: { items: [], waitingForUser: [] } })
    const named = fleet.find(({ id }) => path === `/api/v1/devices/${id}`)
    if (named !== undefined)
      return route.fulfill({
        json: {
          ...ownerFixture.ownerResponses.getDevice,
          id: named.id,
          name: named.name,
        },
      })
    if (path === '/api/v1/session')
      return route.fulfill({
        headers: {
          'Set-Cookie':
            '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
        },
        json: {
          ...session,
          idleExpiresAt: '2099-12-10T12:00:00Z',
          absoluteExpiresAt: '2099-12-10T12:00:00Z',
        },
      })
    if (path === '/api/v1/devices') {
      state.deviceReads.push(url.searchParams)
      return state.failDevices
        ? route.fulfill({ status: 503, json: {} })
        : route.fulfill({ json: devicePage(url.searchParams) })
    }
    if (path === '/api/v1/mdm/enrolments')
      return route.fulfill({ json: { enrolments: [], nextCursor: null } })
    if (path === '/api/v1/commands')
      return route.fulfill({ json: { items: state.commands } })
    if (path === '/api/v1/device-groups')
      return route.fulfill({ json: { items: [group], nextCursor: null } })
    if (path === '/api/v1/inventory/homebrew/package-rollups')
      return route.fulfill({ json: { items: [], truncated: false } })
    if (path === `/api/v1/device-groups/${groupId}`)
      return route.fulfill({
        json: {
          result: {
            group,
            revision: {
              groupId,
              revision: 1,
              name: group.name,
              description: null,
              membershipDigest: 'a'.repeat(43),
              endpointIds: [deviceId(2)],
              mdmMembers: [],
              createdByUserId: ownerFixture.authResponses.getSession.userId,
              createdAt: savedAt,
            },
            replayed: false,
            endpointMembers: [
              {
                endpointId: deviceId(2),
                name: fleet[1].name,
                platform: 'macos',
                liveness: 'current',
              },
            ],
          },
        },
      })
    return route.fulfill({ status: 404, json: { error: 'not-found' } })
  })
  return { page, origin, state }
}

const pagesAfterTheFirst = (reads) =>
  reads.filter((params) => params.has('cursor')).length
const searches = (reads) => [
  ...new Set(reads.map((params) => params.get('search') ?? '')),
]

test('a command reader reaches empty history without a run prompt or picker reads', async (t) => {
  const { page, origin } = await openConsole(t, {
    ...ownerFixture.authResponses.getSession,
    role: 'auditor',
    ownerAuthority: false,
    capabilities: ['commands.read', 'operations.read'],
  })
  const pickerReads = []
  page.on('request', (request) => {
    const path = new URL(request.url()).pathname
    if (
      [
        '/api/v1/device-groups',
        '/api/v1/inventory/homebrew/package-rollups',
      ].includes(path)
    )
      pickerReads.push(path)
  })
  await page.goto(origin + '/activity')
  await page
    .getByRole('link', { name: 'Homebrew commands', exact: true })
    .click({ timeout: 15000 })
  await expect(page.getByText('No command invocations yet')).toBeVisible()
  await expect(
    page.getByRole('button', { name: 'New Homebrew command' }),
  ).toHaveCount(0)
  await expect(page.getByText(/Choose New Homebrew command/)).toHaveCount(0)
  await expect(
    page.getByRole('button', { name: 'Refresh', exact: true }),
  ).toBeVisible()
  assert.deepEqual(pickerReads, [])
})

test(
  'the Commands device picker searches the server and keeps chosen devices',
  { timeout: 90_000 },
  async (t) => {
    const { page, origin, state } = await openConsole(t)
    await page.goto(`${origin}/activity/commands`)
    await page
      .getByRole('button', { name: 'New Homebrew command' })
      .first()
      .click()
    const drawer = page.getByRole('dialog', { name: 'New Homebrew command' })
    const picker = drawer.getByRole('group', { name: 'Target devices' })
    const select = (index) =>
      picker.getByRole('checkbox', {
        name: `Select Fleet Mac ${padded(index)}`,
      })
    const chosen = picker.getByRole('list', { name: 'Selected devices' })
    const search = picker.getByRole('searchbox')
    await expect(select(1)).toBeVisible()
    assert.equal(
      pagesAfterTheFirst(state.deviceReads),
      0,
      'opening the picker must not read the whole fleet page by page',
    )
    await expect(picker).toContainText('50 devices shown. There are more')
    assert.equal(state.deviceReads.at(-1).get('platform'), 'macos')
    assert.equal(state.deviceReads.at(-1).get('status'), 'active')

    await search.fill('FLEET-117')
    await select(117).check()
    assert.deepEqual(searches(state.deviceReads), ['', 'FLEET-117'])
    await expect(picker).toContainText('1 device found.')

    await search.fill('Mac 003')
    await expect(select(3)).toBeVisible()
    await expect(select(117)).toHaveCount(0)
    await expect(chosen).toContainText('Fleet Mac 117')
    await select(3).check()

    state.failDevices = true
    await search.fill('Mac 00')
    await expect(picker).toContainText(
      'Devices could not be loaded. Existing selections are unchanged.',
    )
    await expect(chosen.getByRole('listitem')).toHaveCount(2)
    state.failDevices = false
    await drawer.getByRole('button', { name: 'Retry loading devices' }).click()
    await expect(picker).toContainText('9 devices found.')

    await search.fill('')
    await expect(select(1)).toBeVisible()
    await drawer.getByRole('button', { name: 'Load more devices' }).click()
    await expect(picker).toContainText('100 devices shown. There are more')
    await drawer.getByRole('button', { name: 'Load more devices' }).click()
    await expect(picker).toContainText('120 devices found.')
    await expect(chosen).toContainText('Fleet Mac 117')
    await expect(chosen).toContainText('Fleet Mac 003')
  },
)

test(
  'the group member picker searches the server and says what it leaves out',
  { timeout: 90_000 },
  async (t) => {
    const { page, origin, state } = await openConsole(t)
    await page.goto(`${origin}/devices/groups/${groupId}`)
    await page
      .getByRole('button', { name: 'Add devices', exact: true })
      .first()
      .click()
    const drawer = page.getByRole('dialog', { name: 'Add devices' })
    const select = (index) =>
      drawer.getByRole('checkbox', {
        name: `Select Fleet Mac ${padded(index)}`,
      })
    await expect(select(1)).toBeVisible()
    assert.equal(
      pagesAfterTheFirst(state.deviceReads),
      0,
      'opening the picker must not read the whole fleet page by page',
    )
    await expect(drawer).toContainText('49 devices shown. There are more')
    await expect(drawer).toContainText('Not listed: 1 already in the group.')
    await expect(select(2)).toHaveCount(0)

    await drawer.getByRole('searchbox').fill('FLEET-090')
    await select(90).check()
    await drawer
      .getByRole('textbox', { name: 'Paste serial numbers, one per line' })
      .fill('fleet-110\nFLEET-002\nNO-MATCH')
    await drawer.getByRole('button', { name: 'Select serial matches' }).click()
    await expect(drawer).toContainText('1 already in this group.')
    await expect(drawer).toContainText('No device matched these serial numbers')
    const chosen = drawer.getByRole('list', { name: 'Selected devices' })
    await expect(chosen).toContainText('Fleet Mac 090')
    await expect(chosen).toContainText('Fleet Mac 110')
    assert.equal(pagesAfterTheFirst(state.deviceReads), 0)

    await drawer.getByRole('button', { name: 'Review membership' }).click()
    const review = drawer.getByRole('region', {
      name: 'Review membership change',
    })
    await expect(review).toContainText(
      'Add 2 devices to Lab Macs at revision 1. Everyone already in this group stays.',
    )
    assert.deepEqual(state.saved, [])
    await review.getByRole('button', { name: 'Save membership' }).click()
    await expect.poll(() => state.saved.length).toBe(1)
    assert.deepEqual(
      [...state.saved[0].endpointIds].sort(),
      [2, 90, 110].map(deviceId),
    )
  },
)

test(
  'a script run finds its Mac on the server and keeps the agent warning',
  { timeout: 90_000 },
  async (t) => {
    const { page, origin, state } = await openConsole(t)
    await page.goto(`${origin}/library/scripts/${scriptId}`)
    await page.getByRole('button', { name: 'Run now', exact: true }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('searchbox').fill('FLEET-117')
    await dialog.getByRole('checkbox', { name: 'Select Fleet Mac 117' }).check()
    assert.equal(pagesAfterTheFirst(state.deviceReads), 0)
    assert.equal(state.deviceReads.at(-1).get('platform'), 'macos')
    await dialog.getByRole('button', { name: 'Run now (1)' }).click()
    await expect(dialog).toBeHidden()
    assert.deepEqual(state.runs, [
      { deviceIds: [deviceId(117)], approvedRevision: 1 },
    ])
    await expect(
      page.getByRole('table', { name: 'Run now receipts' }),
    ).toContainText('Update the agent to run scripts')
  },
)

test(
  'command results name a Mac that ended without a result',
  { timeout: 90_000 },
  async (t) => {
    const { page, origin, state } = await openConsole(t)
    state.commands = [
      {
        id: scriptId,
        subcommand: 'list',
        targetEndpointIds: [deviceId(117)],
        results: [],
        failures: [{ endpointId: deviceId(117), reason: 'attempts-exhausted' }],
      },
    ]
    await page.goto(`${origin}/activity/commands`)
    await page.getByRole('button', { name: 'View results' }).click()
    await expect(page.getByRole('dialog')).toContainText(
      'Fleet Mac 117: Delivery attempts ended without a report from the Mac. Execution could not be confirmed.',
    )
  },
)

test(
  'select all takes every device whatever the search shows',
  { timeout: 90_000 },
  async (t) => {
    const { page, origin, state } = await openConsole(t)
    await page.goto(`${origin}/activity?create=1`)
    const dialog = page.getByRole('dialog', { name: 'New operation' })
    const button = (name) => dialog.getByRole('button', { name, exact: true })
    await expect(dialog).toContainText('50 devices shown. There are more')
    await expect(button('Select all devices')).toBeEnabled()
    assert.equal(pagesAfterTheFirst(state.deviceReads), 0)

    await dialog.getByRole('searchbox').fill('FLEET-117')
    await expect(dialog).toContainText('1 device found.')
    state.failDevices = true
    const all = button('Select all devices, not only the matches')
    await all.click()
    await expect(dialog).toContainText(
      'Not every device was selected. The earlier selection is unchanged.',
    )
    await expect(dialog).toContainText('Selected: 0 devices.')
    state.failDevices = false
    await all.click()
    await expect(dialog).toContainText('Selected: 120 devices.')
    // The list still shows what the search found, and nothing was unnamed.
    await expect(dialog).toContainText('1 device found.')
    await expect(dialog.getByText(/Unknown device/u)).toHaveCount(0)
    await expect(
      dialog.getByRole('list', { name: 'Selected devices' }),
    ).toContainText('Fleet Mac 120')

    await button('Clear selection').click()
    await dialog.getByRole('searchbox').fill('')
    await expect(dialog).toContainText('50 devices shown. There are more')
    await button('Load more devices').click()
    await expect(dialog).toContainText('100 devices shown. There are more')
    await expect(dialog).toContainText('Selected: 0 devices.')
  },
)
