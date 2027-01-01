import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer, preview } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'
import { ownerReadResponseFixtures } from '../../../e2e/fixtures/owner-device-fixture.ts'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/mdm-update-latest/update-latest-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/mdm-update-latest/MDMUpdateLatestPage.tsx',
)
test.after(async () => {
  await server.close()
})

const fixture = (name) =>
  JSON.parse(readFileSync(new URL(`./${name}.fixture.json`, import.meta.url)))
const clone = (value) => structuredClone(value)

test('bootstrap readiness is unavailable on incomplete or failed reads', async () => {
  const roleFields = {
    delayDays: [],
    delayUnspecified: 0,
    delayUnknown: 0,
    delayPerClass: 0,
    delayNotApplicable: 0,
    deadlines: [],
    enforcementConflicts: 0,
    notificationsEnabled: 0,
    notificationsSuppressed: 0,
    notificationsUnspecified: 0,
    notificationsUnknown: 0,
  }
  const preview = {
    asOf: '2026-11-01T00:00:00Z',
    complete: true,
    catalogue: {},
    policies: [],
    devices: [],
    latest: [],
    roles: [
      {
        ...roleFields,
        role: 'laptop',
        deviceCount: 4,
        bootstrap: { escrowed: 1, notRequired: 1, missing: 1, unknown: 1 },
      },
      {
        ...roleFields,
        role: 'server',
        deviceCount: 0,
        bootstrap: { escrowed: 0, notRequired: 0, missing: 0, unknown: 0 },
      },
    ],
  }
  assert.equal(api.parseBootstrapPreview(preview).roles[0].bootstrap.missing, 1)
  assert.deepEqual(api.parseBootstrapPreview(preview).mobileDevices, [])
  const mobile = {
    ...preview,
    devices: [
      {
        id: 'synthetic-tablet',
        name: 'Test tablet',
        role: 'ios',
        os: { version: '27.0' },
        applicability: { state: 'applicable' },
        targets: [{ targetOSVersion: '27.1' }],
        osObservedAt: '2026-11-01T00:00:00Z',
      },
      {
        id: 'synthetic-phone',
        name: 'Test phone',
        role: 'ios',
        os: { version: null },
        applicability: { state: 'no-enforcement' },
        targets: [],
        updateRefusal: 'Requires a supervised device enrolment.',
      },
    ],
  }
  assert.deepEqual(api.parseBootstrapPreview(mobile).mobileDevices, [
    {
      id: 'synthetic-tablet',
      name: 'Test tablet',
      version: '27.0',
      observedAt: '2026-11-01T00:00:00Z',
      installState: null,
      installObservedAt: null,
      targets: ['27.1'],
      applicability: 'applicable',
      refusal: '',
    },
    {
      id: 'synthetic-phone',
      name: 'Test phone',
      version: null,
      observedAt: null,
      installState: null,
      installObservedAt: null,
      targets: [],
      applicability: 'no-enforcement',
      refusal: 'Requires a supervised device enrolment.',
    },
  ])
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  try {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ...preview, complete: false }))
    assert.equal(await api.loadBootstrapReadiness(), null)
    globalThis.fetch = async () => new Response('', { status: 403 })
    assert.equal(await api.loadBootstrapReadiness(), null)
    const malformed = structuredClone(preview)
    delete malformed.roles[0].bootstrap.missing
    globalThis.fetch = async () => new Response(JSON.stringify(malformed))
    assert.equal(await api.loadBootstrapReadiness(), null)
  } finally {
    delete globalThis.fetch
  }
})

test('the captured view, resolution and set bodies parse', () => {
  const view = api.parseView(fixture('view'))
  assert.deepEqual(
    view.roles.map(({ role }) => role),
    ['laptop', 'server', 'ios'],
  )
  assert.equal(view.roles[0].preview.state, 'held')
  assert.deepEqual(view.roles[0].preview.hold, {
    version: '27.0.1',
    beforeDeadline: '2026-10-02T17:00:00',
    afterDeadline: '2026-11-03T17:00:00',
  })
  assert.equal(view.roles[1].intent, null)
  assert.equal(
    api.parseResolveResult(fixture('resolve')).roles[0].resolution.state,
    'resolved',
  )
  assert.equal(api.parseSetResponse(fixture('set-server')).intentRevision, 1)
})

test('group policies keep their targets beside the default roles', () => {
  const input = fixture('view-grouped')
  const pilot = '5ae9accc-de30-4249-ac9f-1c0131f1836e'
  const groupIndex = input.roles.length
  input.roles.push({
    ...input.roles[1],
    role: pilot,
    groupName: 'Pilot ring',
    groupPriority: 20,
  })
  const parsed = api.parseView(input)
  assert.deepEqual(
    parsed.roles.map((cohort) => cohort.role),
    ['laptop', 'server', 'ios', pilot],
  )
  assert.equal(parsed.roles[groupIndex].groupName, 'Pilot ring')
  assert.equal(parsed.roles[groupIndex].groupPriority, 20)
  assert.deepEqual(
    parsed.roles[groupIndex].groups.map((group) => group.key),
    ['27.0.1', '26.7.1'],
  )
  input.roles[groupIndex].groupPriority = 0
  delete input.roles[groupIndex].groupName
  assert.equal(api.parseView(input).roles[groupIndex].groupPriority, 0)
  delete input.roles[groupIndex].groupPriority
  assert.throws(() => api.parseView(input))
})

test('a cohort grouped by hardware parses with its groups and held devices', () => {
  const server = api.parseView(fixture('view-grouped')).roles[1]
  assert.equal(server.preview.state, 'grouped')
  assert.equal(server.preview.effective, null)
  assert.deepEqual(
    server.groups.map((group) => group.key),
    ['27.0.1', '26.7.1'],
  )
  assert.equal(server.heldDevices[0].reason, 'hardware-unknown')
  assert.equal(server.groups[1].holdReason, 'group-prior-unpersisted')
  assert.equal(server.groups[1].resolution.effective, null)
  assert.deepEqual(server.groups[0].aheadDeviceIds, [
    '88888888-8888-4888-8888-888888888888',
  ])
  const enforcedWithReason = clone(fixture('view-grouped'))
  enforcedWithReason.roles[1].groups[0].holdReason = 'group-prior-unpersisted'
  assert.throws(
    () => api.parseView(enforcedWithReason),
    undefined,
    'a hold reason on an enforced group',
  )
  const heldWithoutReason = clone(fixture('view-grouped'))
  heldWithoutReason.roles[1].groups[1].holdReason = ''
  assert.throws(
    () => api.parseView(heldWithoutReason),
    undefined,
    'a held group with no reason',
  )
  const grouped = clone(fixture('view-grouped'))
  grouped.roles[1].preview.effective = clone(
    grouped.roles[1].groups[0].resolution.effective,
  )
  assert.throws(
    () => api.parseView(grouped),
    undefined,
    'a grouped cohort with one enforcement',
  )
  const badReason = clone(fixture('view-grouped'))
  badReason.roles[1].heldDevices[0].reason = 'guessed'
  assert.throws(
    () => api.parseView(badReason),
    undefined,
    'an unknown held reason',
  )
})

test('stored hardware group targets parse and are checked', () => {
  const view = api.parseView(fixture('view-grouped'))
  const server = view.roles[1]
  assert.deepEqual(
    server.storedGroups.map((stored) => [stored.key, stored.vacatedAt]),
    [
      ['27.0.1', null],
      ['27', '2026-09-28T09:00:00Z'],
    ],
  )
  assert.equal(server.storedGroups[0].accepted.deadline, '2026-11-09T03:00:00')
  assert.equal(
    view.roles[0].storedGroups[0].hold.afterDeadline,
    '2026-11-03T17:00:00',
  )
  const lowered = clone(fixture('view-grouped'))
  lowered.roles[1].heldDevices[0].reason = 'target-lowered'
  assert.equal(
    api.parseView(lowered).roles[1].heldDevices[0].reason,
    'target-lowered',
  )
  const refusals = {
    'missing storedGroups': (v) => (delete v.roles[1].storedGroups, v),
    'unknown stored member': (v) => ((v.roles[1].storedGroups[0].extra = 1), v),
    'hold on another deadline': (v) => (
      (v.roles[0].storedGroups[0].hold.beforeDeadline = '2026-10-01T17:00:00'),
      v
    ),
    'hold on another version': (v) => (
      (v.roles[0].storedGroups[0].hold.version = '27.0.2'),
      v
    ),
    'current group with no hardware': (v) => (
      (v.roles[1].storedGroups[0].hardware = []),
      v
    ),
    'bad stored time': (v) => (
      (v.roles[1].storedGroups[0].resolvedAt = 'later'),
      v
    ),
    'stored groups without an intent': (v) => {
      const set = clone(fixture('set-server'))
      set.cohort.intent = null
      set.cohort.intentRevision = 0
      set.cohort.intentSetAt = null
      set.cohort.storedGroups = clone(v.roles[1].storedGroups)
      return { set }
    },
  }
  for (const [name, mutate] of Object.entries(refusals)) {
    const mutated = mutate(clone(fixture('view-grouped')))
    assert.throws(
      () =>
        mutated.set
          ? api.parseSetResponse(mutated.set)
          : api.parseView(mutated),
      undefined,
      name,
    )
  }
})

test('a provisional group is only a resolved group with no hold reason', () => {
  const provisional = clone(fixture('view-grouped'))
  provisional.roles[1].groups[0].provisional = true
  assert.equal(api.parseView(provisional).roles[1].groups[0].provisional, true)
  const heldProvisional = clone(fixture('view-grouped'))
  heldProvisional.roles[1].groups[1].provisional = true
  assert.throws(() => api.parseView(heldProvisional), undefined, 'held')
  const extensionProvisional = clone(fixture('view-grouped'))
  extensionProvisional.roles[0].groups[0].provisional = true
  assert.throws(
    () => api.parseView(extensionProvisional),
    undefined,
    'held extension',
  )
  const missing = clone(fixture('view-grouped'))
  delete missing.roles[1].groups[0].provisional
  assert.throws(() => api.parseView(missing), undefined, 'missing')
})

test('exact-key parsers refuse an unknown or missing member at every level', () => {
  const mutations = {
    'unknown top-level member': (v) => ((v.extra = 1), v),
    'missing top-level member': (v) => (delete v.complete, v),
    'unknown cohort member': (v) => ((v.roles[0].extra = 1), v),
    'unknown intent member': (v) => ((v.roles[0].intent.extra = 1), v),
    'unknown target member': (v) => ((v.roles[0].accepted.extra = 1), v),
    'unknown group member': (v) => ((v.roles[0].groups[0].extra = 1), v),
    'missing groups': (v) => (delete v.roles[0].groups, v),
    'groups without an intent': (v) => (
      (v.roles[1].groups = clone(v.roles[0].groups)),
      v
    ),
    'unknown hold member': (v) => ((v.roles[0].preview.hold.extra = 1), v),
    'unknown catalogue member': (v) => ((v.catalogue.extra = 1), v),
    'wrong schema version': (v) => ((v.schemaVersion = 2), v),
    'delay beyond the bound': (v) => ((v.roles[0].intent.delayDays = 91), v),
    'bad deadline time': (v) => (
      (v.roles[0].intent.deadlineTime = '25:00:00'),
      v
    ),
    'unknown major mode': (v) => (
      (v.roles[0].intent.majorUpgrades = 'always'),
      v
    ),
    'bad local deadline': (v) => ((v.roles[0].accepted.deadline = 'soon'), v),
    'unknown state': (v) => ((v.roles[0].preview.state = 'stuck'), v),
    'bad catalogue state': (v) => ((v.catalogue.state = 'stale'), v),
    'cohort order': (v) => (v.roles.reverse(), v),
    'wrong limit echoed': (v) => ((v.maximumDelayDays = 30), v),
    'held without a hold': (v) => ((v.roles[0].preview.hold = null), v),
    'hold on a resolved cohort': (v) => (
      (v.roles[0].preview.state = 'resolved'),
      v
    ),
    'intent without a revision': (v) => ((v.roles[0].intentRevision = 0), v),
    'target without an intent': (v) => (
      (v.roles[1].accepted = clone(v.roles[0].accepted)),
      v
    ),
  }
  for (const [name, mutate] of Object.entries(mutations))
    assert.throws(
      () => api.parseView(mutate(clone(fixture('view')))),
      undefined,
      name,
    )
})

test('a hold is only equal to the same version and deadline pair', () => {
  const hold = api.parseView(fixture('view')).roles[0].preview.hold
  assert.equal(api.holdsEqual(hold, { ...hold }), true)
  assert.equal(
    api.holdsEqual(hold, { ...hold, afterDeadline: '2026-11-04T17:00:00' }),
    false,
  )
  assert.equal(
    api.holdsEqual(hold, { ...hold, beforeDeadline: '2026-10-03T17:00:00' }),
    false,
  )
  assert.equal(api.holdsEqual(hold, { ...hold, version: '27.0.2' }), false)
  assert.equal(api.holdsEqual(hold, null), false)
  assert.equal(api.holdsEqual(null, null), false)
})

test('requests follow the owner header contract', async () => {
  const calls = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=csrf-token-fixture' }
  globalThis.fetch = async (url, init) => {
    calls.push({ url, ...init })
    const body =
      init.method === 'GET'
        ? fixture('view')
        : init.method === 'PUT'
          ? fixture('set-server')
          : fixture('resolve')
    return new Response(JSON.stringify(body), { status: 200 })
  }
  try {
    await api.loadView()
    await api.setIntent(
      'server',
      { delayDays: 10, deadlineTime: '03:00:00', majorUpgrades: 'exclude' },
      0,
    )
    await api.resolveAll({
      acknowledgements: {
        laptop: {
          version: '27.0.1',
          beforeDeadline: '2026-10-02T17:00:00',
          afterDeadline: '2026-11-03T17:00:00',
          reason: 'approved',
        },
      },
    })
  } finally {
    delete globalThis.fetch
  }
  const [get, put, post] = calls
  assert.equal(get.url, '/api/v1/mdm/update-latest')
  assert.equal(get.method, 'GET')
  assert.deepEqual(Object.keys(get.headers), ['X-CSRF-Token'])
  assert.equal(get.headers['X-CSRF-Token'], 'csrf-token-fixture')
  assert.equal(get.body, undefined)
  assert.equal(put.url, '/api/v1/mdm/update-latest/server')
  assert.equal(put.headers['Idempotency-Key'], undefined)
  assert.equal(put.headers['Content-Type'], 'application/json')
  assert.equal(put.headers['X-CSRF-Token'], 'csrf-token-fixture')
  assert.deepEqual(JSON.parse(put.body), {
    delayDays: 10,
    deadlineTime: '03:00:00',
    majorUpgrades: 'exclude',
    expectedRevision: 0,
  })
  assert.equal(post.url, '/api/v1/mdm/update-latest/resolutions')
  assert.ok(post.headers['Idempotency-Key'].length >= 16)
  assert.equal(post.headers['X-CSRF-Token'], 'csrf-token-fixture')
  assert.equal(JSON.parse(post.body).acknowledgements.laptop.reason, 'approved')
})

test('a request without the CSRF cookie never reaches the network', async () => {
  globalThis.document = { cookie: '' }
  let reached = false
  globalThis.fetch = async () => ((reached = true), new Response('{}'))
  try {
    await assert.rejects(api.loadView())
  } finally {
    delete globalThis.fetch
  }
  assert.equal(reached, false)
})

test('a network failure or an unparseable body is a ConsoleAPIError, never a bare error', async () => {
  globalThis.document = { cookie: '__Host-brewmdm-csrf=csrf-token-fixture' }
  try {
    globalThis.fetch = async () => {
      throw new TypeError('Failed to fetch')
    }
    await assert.rejects(
      api.loadView(),
      (error) => error.cause?.kind === 'transport-failure',
    )
    globalThis.fetch = async () => new Response('not json', { status: 200 })
    await assert.rejects(
      api.loadView(),
      (error) => error.cause?.kind === 'invalid-response',
    )
  } finally {
    delete globalThis.fetch
  }
})

test("saving one cohort keeps the other cohort's draft", () => {
  const { roles } = api.parseView(fixture('view'))
  const stored = {
    laptop: {
      delayDays: '5',
      deadlineTime: '17:00:00',
      majorUpgrades: 'include',
    },
    server: { delayDays: '', deadlineTime: '', majorUpgrades: 'include' },
    ios: { delayDays: '', deadlineTime: '', majorUpgrades: 'include' },
  }
  assert.deepEqual(page.draftsAfterReload({}, roles, null), stored)

  const drafts = {
    laptop: { ...stored.laptop, delayDays: '005' },
    server: {
      delayDays: '10',
      deadlineTime: '03:00:00',
      majorUpgrades: 'exclude',
    },
    ios: {
      delayDays: '2',
      deadlineTime: '19:30:00',
      majorUpgrades: 'include',
    },
  }
  const reloaded = page.draftsAfterReload(
    drafts,
    roles,
    'laptop',
    drafts.laptop,
  )
  assert.deepEqual(reloaded.laptop, stored.laptop)
  assert.equal(reloaded.server, drafts.server)
  assert.equal(reloaded.ios, drafts.ios)
})

test('a failed save or a re-resolution keeps every draft', () => {
  const { roles } = api.parseView(fixture('view'))
  const drafts = {
    laptop: {
      delayDays: '9',
      deadlineTime: '18:00:00',
      majorUpgrades: 'exclude',
    },
    server: {
      delayDays: '10',
      deadlineTime: '03:00:00',
      majorUpgrades: 'exclude',
    },
  }
  const reloaded = page.draftsAfterReload(drafts, roles, null)
  assert.equal(reloaded.laptop, drafts.laptop)
  assert.equal(reloaded.server, drafts.server)

  const [laptop] = roles
  assert.deepEqual(page.draftsAfterReload(drafts, [laptop], null), {
    laptop: drafts.laptop,
  })
})

test('a save does not replace a newer edit to the submitted cohort', () => {
  const { roles } = api.parseView(fixture('view'))
  const submitted = {
    delayDays: '5',
    deadlineTime: '17:00:00',
    majorUpgrades: 'include',
  }
  const drafts = {
    laptop: { ...submitted, delayDays: '7' },
    server: {
      delayDays: '10',
      deadlineTime: '03:00:00',
      majorUpgrades: 'exclude',
    },
  }
  const reloaded = page.draftsAfterReload(drafts, roles, 'laptop', submitted)
  assert.equal(reloaded.laptop, drafts.laptop)
  assert.equal(reloaded.server, drafts.server)
})

test('an acknowledgement is reported stored only when the server applied it to this cohort', () => {
  const hold = api.parseView(fixture('view')).roles[0].preview.hold
  const result = api.parseResolveResult(fixture('resolve'))
  assert.deepEqual(page.acknowledgementOutcome(result, 'laptop', hold), {
    stored: true,
  })

  // The call succeeded but the cohort did not acknowledge this hold.
  const other = { ...hold, afterDeadline: '2026-11-04T17:00:00' }
  const wrongHold = page.acknowledgementOutcome(result, 'laptop', other)
  assert.equal(wrongHold.stored, false)
  assert.match(wrongHold.text, /not stored/u)

  const unacknowledged = clone(result)
  unacknowledged.roles[0].resolution.acknowledged = null
  unacknowledged.roles[0].resolution.state = 'held'
  unacknowledged.roles[0].resolution.reason = 'the extension is still held'
  const held = page.acknowledgementOutcome(unacknowledged, 'laptop', hold)
  assert.equal(held.stored, false)
  assert.match(held.text, /still held/u)
  assert.match(held.text, /held/u)

  // A cohort error is shown, even when an acknowledgement is present.
  const errored = clone(result)
  errored.roles[0].error =
    'enforce-latest state conflict: the update catalogue is not current'
  const failed = page.acknowledgementOutcome(errored, 'laptop', hold)
  assert.equal(failed.stored, false)
  assert.match(failed.text, /catalogue is not current/u)

  // No entry for the cohort at all.
  const none = page.acknowledgementOutcome(result, 'server', hold)
  assert.equal(none.stored, false)
  assert.match(none.text, /no result for Servers/u)
})

test('a re-resolution is described cohort by cohort, never as one result', () => {
  const result = api.parseResolveResult(fixture('resolve'))
  assert.equal(result.roles[0].outcome, 'committed')
  assert.deepEqual(page.resolveNotice(result), {
    tone: 'info',
    text: 'Re-resolved.',
  })

  const partial = clone(fixture('resolve'))
  const server = clone(partial.roles[0])
  server.role = 'server'
  server.outcome = 'refused'
  server.error = 'the session is no longer permitted to re-resolve this cohort'
  partial.roles.push(server)
  const mixed = page.resolveNotice(api.parseResolveResult(partial))
  assert.equal(mixed.tone, 'error')
  assert.equal(
    mixed.text,
    'Laptops re-resolved. Servers refused: the session is no longer permitted to re-resolve this cohort.',
  )

  partial.roles[0].outcome = 'refused'
  partial.roles[0].error = 'enforce-latest state conflict'
  const none = page.resolveNotice(api.parseResolveResult(partial))
  assert.match(none.text, /^No cohort was re-resolved\. Laptops refused/u)

  // A cohort cannot be both committed and carry a refusal, or refused with none.
  const contradictory = clone(fixture('resolve'))
  contradictory.roles[0].error = 'refused'
  assert.throws(() => api.parseResolveResult(contradictory))
  const silent = clone(fixture('resolve'))
  silent.roles[0].outcome = 'refused'
  assert.throws(() => api.parseResolveResult(silent))
  const unknown = clone(fixture('resolve'))
  unknown.roles[0].outcome = 'pending'
  assert.throws(() => api.parseResolveResult(unknown))
  const missing = clone(fixture('resolve'))
  delete missing.roles[0].outcome
  assert.throws(() => api.parseResolveResult(missing))
})

test('the acknowledgement reason is bounded by UTF-8 bytes, not characters', () => {
  assert.equal(page.reasonBytes('  approved  '), 8)
  // Two characters, five bytes (2 + 3).
  assert.equal(page.reasonBytes('\u00e9\u20ac'), 5)
  assert.equal(page.reasonBytes('a'.repeat(4096)), 4096)
  // 2049 two-byte characters are 4098 bytes, over the byte limit, while far
  // under 4096 characters.
  assert.equal(page.reasonBytes('\u00e9'.repeat(2049)), 4098)
  assert.ok('\u00e9'.repeat(2049).length < 4096)
})

test('deadline times normalise HH:MM to hh:mm:ss and reject invalid values', () => {
  assert.equal(page.normaliseDeadlineTime('03:00'), '03:00:00')
  assert.equal(page.normaliseDeadlineTime('17:45:00'), '17:45:00')
  assert.equal(page.normaliseDeadlineTime('23:59:59'), '23:59:59')
  assert.equal(page.normaliseDeadlineTime(''), null)
  assert.equal(page.normaliseDeadlineTime('24:00'), null)
  assert.equal(page.normaliseDeadlineTime('17:60'), null)
  assert.equal(page.normaliseDeadlineTime('not-a-time'), null)
})

function readinessFixture(view, devices = [], laptopBootstrap = {}) {
  return {
    asOf: view.asOf,
    complete: true,
    catalogue: view.catalogue,
    policies: [],
    roles: view.roles.map(({ role }) => ({
      role,
      deviceCount:
        role === 'ios'
          ? devices.length
          : role === 'laptop'
            ? Object.values(laptopBootstrap).reduce(
                (sum, count) => sum + count,
                0,
              )
            : 0,
      delayDays: [],
      delayUnspecified: 0,
      delayUnknown: 0,
      delayPerClass: 0,
      delayNotApplicable: 0,
      deadlines: [],
      enforcementConflicts: 0,
      notificationsEnabled: 0,
      notificationsSuppressed: 0,
      notificationsUnspecified: 0,
      notificationsUnknown: 0,
      bootstrap: {
        notRequired: 0,
        escrowed: 0,
        missing: 0,
        unknown: 0,
        ...(role === 'laptop' ? laptopBootstrap : {}),
      },
    })),
    devices,
    latest: [],
  }
}

async function withOSUpdateReads(reads, check) {
  const web = await preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
  let browser
  try {
    const origin = `http://127.0.0.1:${web.httpServer.address().port}`
    browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    const context = await browser.newContext({
      serviceWorkers: 'block',
      viewport: { width: 1440, height: 900 },
    })
    await context.route('**/*', async (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort('blockedbyclient')
      if (!url.pathname.startsWith('/api/')) return route.continue()
      if (url.pathname === '/api/v1/session') {
        const expiresAt = new Date(Date.now() + 300_000).toISOString()
        return route.fulfill({
          headers: {
            'Set-Cookie':
              '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
          },
          json: {
            authenticated: true,
            userId: '33333333-3333-4333-8333-333333333333',
            displayName: 'Fixture reader',
            role: 'auditor',
            ownerAuthority: false,
            capabilities: ['operations.read', 'fleet.read'],
            scope: 'general',
            idleExpiresAt: expiresAt,
            absoluteExpiresAt: expiresAt,
          },
        })
      }
      if (Object.hasOwn(reads, url.pathname))
        return route.fulfill(await reads[url.pathname]())
      return route.fulfill({ status: 404, json: { error: 'not-found' } })
    })
    const page = await context.newPage()
    page.setDefaultTimeout(10_000)
    await check(page, origin)
  } finally {
    try {
      await browser?.close()
    } finally {
      await web.close()
    }
  }
}

const updateLatestPath = '/api/v1/mdm/update-latest'
const updatePreviewPath = '/api/v1/mdm/cohorts/update-preview'

test(
  'OS updates names held and ahead Macs by enrolment and opens the held record',
  { timeout: 60_000 },
  async () => {
    const view = fixture('view-grouped')
    const servers = view.roles[1]
    const [held] = servers.heldDevices
    const malformed = { ...held, deviceId: '.', detail: 'No enrolment ID' }
    servers.heldDevices.push(malformed)
    const agents = ownerReadResponseFixtures.listDevices
    const agent = agents.items[0]
    assert.equal(
      agent.ddmFacts.enrolmentId,
      servers.groups[0].aheadDeviceIds[0],
    )
    assert.notEqual(agent.id, agent.ddmFacts.enrolmentId)
    const detail = {
      ...ownerReadResponseFixtures.getMDMEnrolment,
      enrolment: {
        ...ownerReadResponseFixtures.getMDMEnrolment.enrolment,
        enrolmentId: held.deviceId,
        platform: 'macos',
        modelFamily: 'Mac',
      },
      inventory: { status: 'unavailable', items: [] },
      installedApplications: null,
    }
    const enrolmentsPath = '/api/v1/mdm/enrolments'
    const detailPath = `/devices/enrolments/${held.deviceId}`
    const { serialNumber } = detail.enrolment
    const reads = {
      [updateLatestPath]: () => ({ json: view }),
      [updatePreviewPath]: () => ({ json: readinessFixture(view) }),
      '/api/v1/devices': () => ({ json: agents }),
      [enrolmentsPath]: () => ({
        json: { enrolments: [detail.enrolment], nextCursor: null },
      }),
      [`${enrolmentsPath}/${held.deviceId}`]: () => ({ json: detail }),
    }
    await withOSUpdateReads(reads, async (consolePage, origin) => {
      await consolePage.goto(`${origin}/compliance/os-updates`)
      await consolePage.getByRole('button', { name: 'Review Servers' }).click()
      const drawer = consolePage.getByRole('dialog', { name: 'Servers' })
      const table = drawer.getByRole('table', {
        name: 'Devices without a target',
      })
      const row = (detail) => table.getByRole('row').filter({ hasText: detail })
      const link = row(held.detail).getByRole('link')
      assert.equal(
        await link.getAttribute('href'),
        detailPath,
        'Held device must link to its MDM enrolment',
      )
      await expect(link).toHaveText(`Mac ${serialNumber}`)
      await expect(row(malformed.detail)).toContainText(
        'Device name unavailable',
      )
      await expect(row(malformed.detail).getByRole('link')).toHaveCount(0)

      const groups = drawer.getByRole('table', {
        name: 'Servers hardware groups',
      })
      await groups.getByText('1 device', { exact: true }).click()
      const ahead = groups.getByRole('listitem').filter({ hasText: agent.name })
      await expect(ahead).toBeVisible()

      await link.click()
      await expect(consolePage).toHaveURL(`${origin}${detailPath}?tab=overview`)
      await expect(
        consolePage.getByRole('heading', {
          name: `Mac · ${serialNumber}`,
          exact: true,
        }),
      ).toBeVisible()
    })
  },
)

test(
  'mobile update status opens the matching MDM enrolment',
  { timeout: 60_000 },
  async () => {
    const detail = JSON.parse(
      readFileSync(
        new URL(
          '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json',
          import.meta.url,
        ),
      ),
    )
    const { enrolmentId } = detail.enrolment
    const deviceName = 'Fixture phone'
    const detailPath = `/devices/enrolments/${enrolmentId}`
    const enrolmentRequest = `/api/v1/mdm/enrolments/${enrolmentId}`
    const view = fixture('view')
    const readiness = readinessFixture(
      view,
      [
        {
          id: enrolmentId,
          name: deviceName,
          role: 'ios',
          os: { version: '27.0' },
          applicability: { state: 'applicable' },
          targets: [{ targetOSVersion: '27.1' }],
        },
      ],
      { notRequired: 3, escrowed: 12, missing: 2, unknown: 1 },
    )
    const reads = {
      [updateLatestPath]: () => ({ json: view }),
      [updatePreviewPath]: () => ({ json: readiness }),
      [enrolmentRequest]: () => ({ json: detail }),
    }
    await withOSUpdateReads(reads, async (consolePage, origin) => {
      await consolePage.goto(`${origin}/compliance/os-updates`)
      const link = consolePage.getByRole('link', {
        name: deviceName,
        exact: true,
      })
      await expect(link).toBeVisible()
      const cohorts = await consolePage
        .getByRole('region', { name: 'Enforce-latest cohorts' })
        .boundingBox()
      const devices = await consolePage
        .getByRole('region', { name: 'iPhone and iPad update status' })
        .boundingBox()
      assert.ok(cohorts && devices, 'both OS update tables are visible')
      assert.ok(
        devices.y - (cohorts.y + cohorts.height) >= 8,
        'the two OS update tables have a visible gap',
      )
      const table = consolePage.getByRole('table', {
        name: 'Enforce-latest cohorts',
      })
      const rows = table.locator('tbody tr')
      const reviewButtons = rows.getByRole('button', { name: /^Review /u })
      const expectReviewOrder = async (names) => {
        await expect(reviewButtons).toHaveCount(names.length)
        for (const [index, name] of names.entries()) {
          await expect(reviewButtons.nth(index)).toHaveAccessibleName(name)
        }
      }
      await expectReviewOrder([
        'Review Laptops',
        'Review Servers',
        'Review iPhone and iPad',
      ])
      const bootstrap = rows
        .first()
        .getByRole('cell', { name: '15 ready, 3 may need approval' })
      await expect(bootstrap).toHaveCount(1)
      await consolePage.evaluate(() =>
        document.fonts.ready.then(() => undefined),
      )
      const geometry = await bootstrap.evaluate((cell) => {
        const table = cell.closest('table')
        const scroller = table.parentElement
        const frame = scroller.getBoundingClientRect()
        const header = table.tHead.rows[0].cells[cell.cellIndex]
        const textFits = (element) => {
          const range = document.createRange()
          range.selectNodeContents(element)
          const lines = Array.from(range.getClientRects())
          return (
            lines.length > 0 &&
            lines.every(
              (line) =>
                line.left >= Math.max(0, frame.left) &&
                line.right <= Math.min(frame.right, window.innerWidth),
            )
          )
        }
        return {
          width: window.innerWidth,
          height: window.innerHeight,
          firstRowTop: cell.parentElement.getBoundingClientRect().top,
          thirdRowBottom:
            table.tBodies[0].rows[2].getBoundingClientRect().bottom,
          wholeRows: Array.from(table.tBodies[0].rows).filter((row) => {
            const bounds = row.getBoundingClientRect()
            return bounds.top >= 0 && bounds.bottom <= window.innerHeight
          }).length,
          overflow: scroller.scrollWidth - scroller.clientWidth,
          bootstrapHeadingFits: textFits(header),
          bootstrapTextFits: textFits(cell),
        }
      })
      const mobileStatus = await consolePage
        .getByRole('region', { name: 'iPhone and iPad update status' })
        .boundingBox()
      console.log(
        'os-update-cohort-density',
        JSON.stringify({ ...geometry, mobileListTop: mobileStatus?.y }),
      )

      const search = consolePage.getByRole('searchbox', {
        name: 'Search cohorts',
      })
      await expect(search).toBeVisible()
      assert.ok(
        geometry.wholeRows >= 1,
        'a complete cohort row fits at 1440 by 900',
      )
      assert.equal(
        geometry.overflow,
        0,
        'cohort columns have no horizontal overflow',
      )
      assert.equal(
        geometry.bootstrapHeadingFits,
        true,
        'Bootstrap token heading fits',
      )
      assert.equal(
        geometry.bootstrapTextFits,
        true,
        'Bootstrap token summary fits',
      )
      await expect(consolePage.getByText('Update catalogue:')).toContainText(
        'current',
      )

      const scope = table.getByRole('button', {
        name: 'Policy scope',
        exact: true,
      })
      await scope.click()
      await expectReviewOrder([
        'Review iPhone and iPad',
        'Review Laptops',
        'Review Servers',
      ])
      await scope.click()
      await expectReviewOrder([
        'Review Servers',
        'Review Laptops',
        'Review iPhone and iPad',
      ])
      await search.fill('  LaPToPs  ')
      await expectReviewOrder(['Review Laptops'])
      await reviewButtons.first().click()
      const drawer = consolePage.getByRole('dialog', {
        name: 'Laptops',
        exact: true,
      })
      await expect(
        drawer.getByText(
          /12 escrowed and 3 not required .*2 missing and 1 unknown/u,
        ),
      ).toBeVisible()
      await expect(
        drawer.getByText(
          'Only an owner or admin can acknowledge an extension.',
        ),
      ).toBeVisible()
      await expect(
        drawer.getByRole('button', { name: 'Review and acknowledge' }),
      ).toHaveCount(0)
      await expect(
        drawer.getByText('No intent is set for this cohort.'),
      ).toHaveCount(0)
      await drawer.getByRole('button', { name: 'Close Laptops' }).click()
      await expectReviewOrder(['Review Laptops'])
      await search.fill('no matching update cohort')
      await expect(
        table.getByText('No cohorts match your search.'),
      ).toBeVisible()
      await expect(link).toBeVisible()
      await search.clear()
      await expectReviewOrder([
        'Review Servers',
        'Review Laptops',
        'Review iPhone and iPad',
      ])
      const state = table.getByRole('button', { name: 'State', exact: true })
      await state.click()
      await expectReviewOrder([
        'Review Laptops',
        'Review Servers',
        'Review iPhone and iPad',
      ])

      assert.equal(await link.getAttribute('href'), detailPath)
      await link.click()
      await expect(consolePage).toHaveURL(`${origin}${detailPath}?tab=overview`)
      await expect(
        consolePage.getByRole('heading', {
          name: `iPhone · ${detail.enrolment.serialNumber}`,
          exact: true,
        }),
      ).toBeVisible()
    })
  },
)

test(
  'OS updates keeps a cohort search through the initial read, retry and details',
  { timeout: 60_000 },
  async () => {
    const view = fixture('view')
    const unconfigured = view.roles.find(({ role }) => role === 'server')
    view.roles = view.roles.map(({ role }) => ({ ...unconfigured, role }))
    const readiness = readinessFixture(view)
    const initialRead = Promise.withResolvers()
    let available = false
    const reads = {
      [updateLatestPath]: async () => {
        if (available) return { json: view }
        await initialRead.promise
        return {
          status: 503,
          json: {
            error: 'unavailable',
            cause: 'A required service is unavailable.',
            retryable: true,
            requestId: '11111111-1111-4111-8111-111111111111',
          },
        }
      },
      [updatePreviewPath]: () => ({ json: readiness }),
    }
    await withOSUpdateReads(reads, async (page, origin) => {
      const search = page.getByRole('searchbox', { name: 'Search cohorts' })
      const loading = page.getByRole('status', {
        name: 'Loading enforce-latest intents',
      })
      const failure = page.getByText(
        'The enforce-latest intents could not be loaded.',
        { exact: true },
      )
      const empty = page.getByText('No enrolled iPhone or iPad was found.', {
        exact: true,
      })
      const catalogue = page.getByText('Update catalogue:')
      const noIntent = 'No intent is set for this cohort.'
      const table = page.getByRole('table', { name: 'Enforce-latest cohorts' })
      const noResultClaims = async () => {
        await expect(table).toHaveCount(0)
        await expect(
          page.getByText('No cohorts match your search.'),
        ).toHaveCount(0)
        await expect(page.getByText(noIntent)).toHaveCount(0)
        await expect(empty).toHaveCount(0)
        await expect(catalogue).toHaveCount(0)
      }

      try {
        await page.goto(origin)
        await page
          .getByRole('navigation', { name: 'Sections', exact: true })
          .getByRole('link', { name: 'Security', exact: true })
          .click()
        await Promise.all([
          page.waitForRequest(
            (request) =>
              request.method() === 'GET' &&
              request.url() === `${origin}${updateLatestPath}`,
          ),
          page
            .getByRole('navigation', { name: 'Security navigation' })
            .getByRole('link', { name: 'OS updates', exact: true })
            .click(),
        ])
        await expect(page).toHaveURL(`${origin}/compliance/os-updates`)
        await expect(loading).toBeVisible()
        await search.fill('Servers')
        await expect(loading).toBeVisible()
        await expect(failure).toHaveCount(0)
        await noResultClaims()
      } finally {
        initialRead.resolve()
      }

      await expect(failure).toBeVisible()
      await expect(loading).toHaveCount(0)
      await expect(search).toHaveValue('Servers')
      await noResultClaims()

      available = true
      await page.getByRole('button', { name: 'Try again', exact: true }).click()
      const reviews = table.getByRole('button', { name: /^Review /u })
      await expect(reviews).toHaveCount(1)
      await expect(reviews).toHaveAccessibleName('Review Servers')
      await expect(search).toHaveValue('Servers')
      await expect(catalogue).toContainText('current')
      await expect(empty).toBeVisible()
      await expect(failure).toHaveCount(0)

      await reviews.click()
      const drawer = page.getByRole('dialog', { name: 'Servers', exact: true })
      await expect(drawer.getByText(noIntent)).toBeVisible()
      await drawer.getByRole('button', { name: 'Close Servers' }).click()
      await expect(drawer).toBeHidden()
      await expect(search).toHaveValue('Servers')
      await expect(reviews).toHaveCount(1)
      await expect(reviews).toHaveAccessibleName('Review Servers')
    })
  },
)

test(
  'Mac cohort panels link to Group assignments once resolved and validate deadline time without a default',
  { timeout: 60_000 },
  async () => {
    const view = fixture('view')
    const grouped = fixture('view-grouped')
    view.roles[2] = {
      ...grouped.roles[1],
      role: 'ios',
      groups: [],
      heldDevices: [],
      storedGroups: [grouped.roles[1].storedGroups[0]],
    }
    const readiness = readinessFixture(view)
    const putBodies = []
    const web = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${web.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
      })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort('blockedbyclient')
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() === 'GET') {
          if (url.pathname === '/api/v1/session') {
            const expiresAt = new Date(Date.now() + 300_000).toISOString()
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '44444444-4444-4444-8444-444444444444',
                displayName: 'Fixture administrator',
                role: 'admin',
                ownerAuthority: false,
                capabilities: [
                  'fleet.read',
                  'operations.read',
                  'operations.create',
                ],
                scope: 'general',
                idleExpiresAt: expiresAt,
                absoluteExpiresAt: expiresAt,
              },
            })
          }
          if (url.pathname === updateLatestPath)
            return route.fulfill({ json: view })
          if (url.pathname === updatePreviewPath)
            return route.fulfill({ json: readiness })
          return route.fulfill({ status: 404, json: { error: 'not-found' } })
        }
        if (
          request.method() === 'PUT' &&
          url.pathname === `${updateLatestPath}/server`
        ) {
          putBodies.push(request.postDataJSON())
          const saved = fixture('set-server')
          view.roles[1] = saved.cohort
          return route.fulfill({ json: saved })
        }
        if (
          request.method() === 'POST' &&
          url.pathname === `${updateLatestPath}/resolutions`
        ) {
          view.roles[1] = grouped.roles[1]
          const resolved = fixture('resolve')
          resolved.roles[0].role = 'server'
          return route.fulfill({ json: resolved })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })
      const consolePage = await context.newPage()
      consolePage.setDefaultTimeout(10_000)
      await consolePage.goto(`${origin}/compliance/os-updates`)

      await consolePage
        .getByRole('button', { name: 'About this page', exact: true })
        .click()
      const introLink = consolePage.getByRole('link', {
        name: 'Group assignments',
        exact: true,
      })
      await expect(introLink).toHaveAttribute(
        'href',
        '/devices/groups/assignments',
      )
      await expect(
        consolePage.getByRole('link', { name: 'Cohorts', exact: true }),
      ).toHaveCount(0)
      await consolePage.keyboard.press('Escape')

      await consolePage
        .getByRole('button', { name: 'Review Laptops', exact: true })
        .click()
      const laptopsDrawer = consolePage.getByRole('dialog', {
        name: 'Laptops',
        exact: true,
      })
      await expect(
        laptopsDrawer.getByRole('link', {
          name: 'Group assignments',
          exact: true,
        }),
      ).toHaveAttribute('href', '/devices/groups/assignments')
      await laptopsDrawer
        .getByRole('button', { name: 'Close Laptops', exact: true })
        .click()

      await consolePage
        .getByRole('button', { name: 'Review iPhone and iPad', exact: true })
        .click()
      const iosDrawer = consolePage.getByRole('dialog', {
        name: 'iPhone and iPad',
        exact: true,
      })
      await expect(
        iosDrawer.getByRole('link', { name: 'Group assignments', exact: true }),
      ).toHaveCount(0)
      await iosDrawer
        .getByRole('button', { name: 'Close iPhone and iPad', exact: true })
        .click()

      await consolePage
        .getByRole('button', { name: 'Review Servers', exact: true })
        .click()
      const serversDrawer = consolePage.getByRole('dialog', {
        name: 'Servers',
        exact: true,
      })
      await expect(
        serversDrawer.getByRole('link', {
          name: 'Group assignments',
          exact: true,
        }),
      ).toHaveCount(0)

      const delayInput = serversDrawer.getByLabel('Servers delay (days)')
      const timeInput = serversDrawer.getByLabel('Servers deadline time')
      await expect(timeInput).toHaveAttribute('type', 'time')
      await expect(timeInput).toHaveValue('')

      await delayInput.fill('10')
      await serversDrawer
        .getByRole('button', { name: 'Save servers intent', exact: true })
        .click()
      await expect(serversDrawer.getByRole('alert')).toContainText(
        'Choose a device-local deadline time',
      )
      await expect(timeInput).toHaveAttribute('aria-invalid', 'true')
      assert.equal(putBodies.length, 0)

      await timeInput.fill('03:00')
      await serversDrawer
        .getByRole('button', { name: 'Save servers intent', exact: true })
        .click()
      await expect(serversDrawer.getByRole('status')).toContainText(
        'Servers intent saved.',
      )
      assert.equal(putBodies.length, 1)
      assert.equal(putBodies[0].deadlineTime, '03:00:00')
      await expect(timeInput).toHaveValue(/^03:00(?::00)?$/u)
      await serversDrawer
        .getByRole('button', { name: 'Close Servers', exact: true })
        .click()

      await consolePage
        .getByRole('button', { name: 'Re-resolve now', exact: true })
        .click()
      await expect(consolePage.getByRole('status')).toContainText(
        'Re-resolved.',
      )
      await consolePage
        .getByRole('button', { name: 'Review Servers', exact: true })
        .click()
      await expect(serversDrawer).toBeVisible()
      await expect(
        serversDrawer.getByRole('link', {
          name: 'Group assignments',
          exact: true,
        }),
      ).toHaveAttribute('href', '/devices/groups/assignments')
    } finally {
      try {
        await browser?.close()
      } finally {
        await web.close()
      }
    }
  },
)
