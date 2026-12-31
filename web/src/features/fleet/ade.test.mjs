import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
test.after(() => server.close())
const { parseADEPage, parseADEDetail, createADEAPI } =
  await server.ssrLoadModule('/src/features/fleet/ade-api.ts')
const { ADEObservation, ADEDeviceRecord, ADEDevicesBody } =
  await server.ssrLoadModule('/src/features/fleet/ade-surface.tsx')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { adeTokenRenewalRunbookHref } = await server.ssrLoadModule(
  '/src/lib/runbook-links.ts',
)
const fixture = JSON.parse(
  await readFile(new URL('./ade-page.fixture.json', import.meta.url), 'utf8'),
)
test('ADE token status rejects partial replies and resumes only the returned session', async () => {
  const pending = {
    sessionId: '11111111-1111-4111-8111-111111111111',
    mode: 'initial',
    certificatePem: 'public fixture',
    baseVersion: null,
    inventoryStale: false,
    priorKeyIncident: null,
  }
  const snapshot = {
    state: 'pending',
    pending,
    candidate: null,
    serverName: null,
    serverUUID: null,
    accountHint: null,
    expiresAt: null,
    activeVersion: null,
    inventoryStale: true,
    keyRotationRequired: false,
    renewalRequired: false,
  }
  const calls = []
  let reply = snapshot
  const api = createADEAPI(
    async () => reply,
    undefined,
    undefined,
    async (...args) => {
      calls.push(args)
      return pending
    },
  ).onboarding
  assert.deepEqual(await api.status(), snapshot)
  for (const partial of [
    { ...snapshot, pending: null },
    { ...snapshot, candidate: {} },
    { ...snapshot, pending: { ...pending, unexpected: 'not public' } },
    { ...snapshot, inventoryStale: null },
  ]) {
    reply = partial
    await assert.rejects(api.status())
  }
  const recovered = await api.recover()
  assert.deepEqual(recovered, pending)
  await api.abandon(recovered)
  assert.deepEqual(calls, [
    ['/api/v1/mdm/ade/onboarding/recover', {}, false, true],
    [
      `/api/v1/mdm/ade/onboarding/${pending.sessionId}/abandon`,
      { expectedBaseVersion: null, acknowledgePortalMayHaveChanged: true },
      true,
      false,
    ],
  ])
})

test('strict ADE parser accepts approved synthetic Go-wire fixture and rejects contract drift', () => {
  assert.deepEqual(parseADEPage(fixture), fixture)
  for (const mutate of [
    (p) => {
      p.secret = 'unexpected'
    },
    (p) => {
      delete p.sync
    },
    (p) => {
      p.devices[0].enrollment.pending.deadline = 'yesterday'
    },
    (p) => {
      p.devices[0].migrationDeadline = 'yesterday'
    },
    (p) => {
      delete p.devices[0].migrationDeadline
    },
    (p) => {
      p.devices[0].id = 'alias'
    },
    (p) => {
      p.devices[0].enrollment.active.agent.deviceId = 'not-uuid'
    },
    (p) => {
      p.devices[0].enrollment.history = null
    },
    (p) => {
      p.devices[0].enrollment.pending.extra = true
    },
    (p) => {
      p.devices[0].enrollment.state = 'unknown'
    },
    (p) => {
      p.devices[0].enrollment.active.agent.status = 'uncorrelated'
    },
    (p) => {
      p.devices[0].enrollment.state = 'pending'
    },
    (p) => {
      p.nextCursor = p.devices[0].id
    },
  ]) {
    const invalid = structuredClone(fixture)
    mutate(invalid)
    assert.throws(() => parseADEPage(invalid))
  }
  assert.throws(() =>
    parseADEDetail({ ...fixture, device: fixture.devices[0] }),
  )
  assert.throws(() =>
    parseADEDetail({
      status: 'observed',
      asOf: fixture.asOf,
      sync: fixture.sync,
      device: null,
    }),
  )
})
test('ADE API uses supplied shared read transport and verifies exact detail identity', async () => {
  const calls = []
  const api = createADEAPI(async (path) => {
    calls.push(path)
    return fixture
  })
  await api.list('QUNUSVZF')
  await api.forDevice('device/id')
  await api.forEnrolment('enrolment/id')
  assert.deepEqual(calls, [
    '/api/v1/mdm/ade-devices?cursor=QUNUSVZF',
    '/api/v1/devices/device%2Fid/ade',
    '/api/v1/mdm/enrolments/enrolment%2Fid/ade',
  ])
  await assert.rejects(
    createADEAPI(async () => ({
      status: fixture.status,
      asOf: fixture.asOf,
      sync: fixture.sync,
      device: fixture.devices[0],
    })).detail('REVMRVRFRA'),
  )
})
test('filtered ADE list sends exact predicates and distinguishes missing counts from zero', async () => {
  const path = '/api/v1/mdm/ade-devices'
  const observed = { ...fixture, devices: [], fleetNoProfileCount: 0 }
  const noToken = {
    ...observed,
    status: 'no-token',
    sync: { status: 'unknown', startedAt: null, completedAt: null },
    fleetNoProfileCount: null,
  }
  const filters = {
    serial: '  test+serial ',
    assignment: 'assigned',
    profile: 'profile:fixture/profile',
    enrolment: 'awaiting',
    model: 'MacBook Pro',
  }
  const read = (value) =>
    createADEAPI(async (request) => {
      const url = new URL(request, 'https://console.example.test')
      assert.equal(url.pathname, path)
      assert.deepEqual(Object.fromEntries(url.searchParams), {
        view: 'filtered',
        cursor: 'QUNUSVZF',
        ...filters,
        serial: 'test+serial',
      })
      return value
    }).filteredList('QUNUSVZF', filters)
  assert.deepEqual(await read(observed), observed)
  assert.deepEqual(await read(noToken), noToken)
  for (const invalid of [
    { ...fixture, devices: [] },
    { ...observed, fleetNoProfileCount: null },
    { ...observed, fleetNoProfileCount: -1 },
    { ...observed, fleetNoProfileCount: 1.5 },
    { ...noToken, fleetNoProfileCount: 0 },
  ]) {
    await assert.rejects(read(invalid), { name: 'ConsoleAPIError' })
  }
})
test('minimum macOS refusals expose only a closed reason, time and version projection', async () => {
  const refusal = {
    reason: 'software-update-required',
    receivedAt: '2026-11-25T12:34:56Z',
    minimumOS: '27.0',
    observedOS: '26.8',
    targetOS: '27.0.1',
  }
  const result = { configuredMinimumOS: '27.1', refusals: [refusal] }
  const read = (value) => createADEAPI(async () => value).minimumOSRefusals()
  assert.deepEqual(await read(result), result)
  for (const invalid of [
    { ...result, snapshotId: 'SYNTHETIC-SNAPSHOT' },
    { ...result, configuredMinimumOS: 'SYNTHETIC-SERIAL' },
    { ...result, refusals: null },
    { ...result, refusals: [refusal, refusal] },
    ...[
      { attemptId: 'SYNTHETIC-ATTEMPT' },
      { serial: 'SYNTHETIC-SERIAL', udid: 'SYNTHETIC-UDID' },
      { reason: 'SYNTHETIC-UDID' },
      { receivedAt: 'SYNTHETIC-UDID' },
      { minimumOS: 'SYNTHETIC-UDID' },
      { observedOS: 'SYNTHETIC-UDID' },
      { targetOS: 'SYNTHETIC-UDID' },
      { targetOS: undefined },
    ].map((drift) => ({ ...result, refusals: [{ ...refusal, ...drift }] })),
  ]) {
    await assert.rejects(read(invalid), { name: 'ConsoleAPIError' })
  }
})
function markup(page) {
  return renderToStaticMarkup(
    createElement(MemoryRouter, null, createElement(ADEObservation, { page })),
  )
}
test('ADE surface keeps active and pending independent, exposes detail links and local recency', () => {
  const html = markup(fixture)
  assert.match(html, /Active ADE enrolment/)
  assert.match(html, /Enrolment pending/)
  assert.match(html, /No completed ADE enrolment/)
  assert.doesNotMatch(html, /not enrolled|no MDM enrolment/i)
  assert.match(html, /Local sync: current/)
  assert.match(html, /href="\/devices\/automated\/QUNUSVZF"/)
  assert.match(html, /Signed-claim issuance lineage, not hardware verification/)
})
test('Automated observations show the observed profile name without using its UUID as a label', () => {
  const wire = structuredClone(fixture)
  wire.devices[0].profileUuid = 'fixture-profile-uuid'
  wire.devices[0].profileName = 'Fixture lab Macs'
  const html = markup(parseADEPage(wire))
  assert.match(html, /title="fixture-profile-uuid">Fixture lab Macs</u)
  assert.match(html, /title="profile">Profile name unavailable</u)
  assert.match(html, /No active profile observed/u)
})

test('strict parser accepts exact parent mounted-route TLS/session/Postgres capture bytes', async () => {
  // Parent supplied actual authenticated HTTP response; not proof of root UI wiring.
  const wire = JSON.parse(
    await readFile(
      new URL('./ade-actual-http-page.fixture.json', import.meta.url),
      'utf8',
    ),
  )
  const page = parseADEPage(wire)
  assert.deepEqual(page, wire)
  const active = page.devices.find((device) => device.serial === 'ACTIVE')
  assert.ok(active.enrollment.active)
  assert.ok(active.enrollment.pending)
  assert.equal(active.enrollment.active.agent.status, 'high')
  assert.equal(
    page.devices.find((device) => device.serial === 'UNKNOWN').enrollment.state,
    'unknown',
  )
  assert.match(markup(page), /same-origin pending attempt coexists/)
})
test('ADE no-token and empty observations are distinct shared states', () => {
  const empty = { ...fixture, devices: [] }
  assert.match(markup(empty), /No ADE records/)
  assert.match(
    markup({
      ...empty,
      status: 'no-token',
      sync: { status: 'unknown', startedAt: null, completedAt: null },
    }),
    /No ADE token registered/,
  )
})

function recordMarkup(device, search = '') {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [`/devices/automated/${device.id}${search}`] },
      createElement(ADEDeviceRecord, {
        page: { ...fixture, devices: [device], nextCursor: null },
        device,
      }),
    ),
  )
}
const pendingDevice = fixture.devices.find((d) => d.serial === 'PENDING')
const activeDevice = fixture.devices.find((d) => d.serial === 'ACTIVE')
const tabLabels = [
  'Overview',
  'Inventory',
  'Software',
  'Configuration',
  'Compliance',
  'Activity',
  'Attributes',
]
test('an ADE-pending device renders the device record frame', () => {
  assert.equal(pendingDevice.enrollment.active, null)
  const html = recordMarkup(pendingDevice)
  assert.match(html, /class="device-record"/)
  assert.match(html, /<h1[^>]*>PENDING<\/h1>/)
  assert.match(html, /MacBook Pro/)
  assert.match(html, /aria-label="Device record tabs"/)
  const tabs = [...html.matchAll(/console-navigation__tab-link[^>]*>([^<]+)</g)]
  assert.deepEqual(
    tabs.map((m) => m[1]),
    tabLabels,
  )
  for (const id of tabLabels.map((l) => l.toLowerCase()))
    assert.ok(
      html.includes(`href="/devices/automated/${pendingDevice.id}?tab=${id}"`),
      id,
    )
  assert.match(html, /macOS/)
  assert.match(html, /Enrolment pending/)
})
test('the pending header separates ADE sync observation from device contact', () => {
  const html = recordMarkup(pendingDevice, '?tab=software')
  const header = html.match(/<header[\s\S]*?<\/header>/u)?.[0]
  assert.ok(header)
  assert.match(header, />ADE pending</u)
  assert.doesNotMatch(header, />MDM</u)
  assert.match(header, /ADE sync, not device contact/u)
  const facts = header.match(
    /<details><summary>More device facts<\/summary>[\s\S]*?<\/details>/u,
  )?.[0]
  assert.ok(facts, 'the identifier is in a closed disclosure')
  assert.match(
    facts,
    new RegExp(
      `<dt>ADE record ID</dt><dd><span><code[^>]*>${pendingDevice.id}</code>`,
      'u',
    ),
  )
  assert.match(facts, />Copy ADE record ID<\/button>/u)
  assert.doesNotMatch(facts, /<dt>Enrolment ID<\/dt>/u)
})

test('every ADE-pending tab other than Overview says the device has not enrolled', () => {
  for (const label of tabLabels.slice(1)) {
    const html = recordMarkup(pendingDevice, `?tab=${label.toLowerCase()}`)
    assert.match(html, /data-device-record-missing="enrolment"/, label)
    assert.match(html, new RegExp(`${label} is not available yet`), label)
    assert.match(html, /This device has not enrolled yet/, label)
    assert.doesNotMatch(html, /Enrolment pending/, label)
  }
})
test('an ADE record with an active enrolment points its other tabs at the enrolment record', () => {
  const id = activeDevice.enrollment.active.enrolmentId
  const html = recordMarkup(activeDevice, '?tab=compliance')
  assert.doesNotMatch(html, /has not enrolled/)
  assert.match(html, /Compliance is on the enrolment record/)
  assert.ok(html.includes(`href="/devices/enrolments/${id}?tab=compliance"`))
  assert.match(recordMarkup(activeDevice), /Active ADE enrolment/)
})
test('the managed-migration deadline shows on the record only when Apple reported one', () => {
  const none = recordMarkup(pendingDevice)
  assert.doesNotMatch(none, /Migration deadline/)
  const reported = recordMarkup({
    ...pendingDevice,
    migrationDeadline: '2027-01-02T03:04:05Z',
  })
  assert.match(reported, /Migration deadline/)
  assert.match(reported, /dateTime="2027-01-02T03:04:05Z"/i)
  assert.doesNotMatch(reported, /countdown|days left|overdue/i)
})
test('the Automated body links directly to the profile editor and token renewal runbook', () => {
  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/devices/enrolment/automated'] },
      createElement(ADEDevicesBody, {
        api: { list: () => new Promise(() => {}) },
      }),
    ),
  )
  assert.ok(html.includes('href="/devices/enrolment/automated/profiles"'))
  assert.match(html, /aria-label="About this page"/u)
  assert.doesNotMatch(html, /renewed on the host, not here/u)
  assert.ok(
    html.includes(
      `<a href="${adeTokenRenewalRunbookHref}" target="_blank" rel="noopener noreferrer">ADE token renewal runbook</a>`,
    ),
  )
})

test('ADE records show only closed refusal evidence alongside current state', () => {
  const page = structuredClone(fixture)
  const refusal = {
    stage: 'authenticate',
    cause: 'bridge-candidates-changed',
    refusedAt: fixture.asOf,
  }
  page.devices[0].lastRefusal = refusal
  const parsed = parseADEPage(page)
  for (const html of [markup(parsed), recordMarkup(parsed.devices[0])]) {
    assert.match(html, /Last ADE refusal/)
    assert.match(html, /Authenticate/)
    assert.match(html, /bridge-candidates-changed/)
    assert.match(html, /Active ADE enrolment/)
  }
  for (const drift of [
    { cause: 'arbitrary-text' },
    { cause: 'sign-in-required' }, // Enrolment telemetry, not a per-device refusal.
    { stage: 'unknown' },
    { refusedAt: 'yesterday' },
    { channel: 'unexpected' },
  ]) {
    page.devices[0].lastRefusal = { ...refusal, ...drift }
    assert.throws(() => parseADEPage(page))
  }
})

test('an ADE record sets each block of facts in its own panel', () => {
  const html = recordMarkup(activeDevice)
  for (const label of ['Departure observations', 'Active ADE enrolment'])
    assert.match(
      html,
      new RegExp(
        `<section class="ui-panel ui-panel--default[^"]*" aria-label="${label}"`,
        'u',
      ),
    )
  assert.match(html, /<dt[^>]*>Apple Business migration status<\/dt>/u)
})

test('active ADE records retain the results context when opening MDM evidence', () => {
  const id = activeDevice.enrollment.active.enrolmentId
  const returnTo = '/compliance/device-posture?group=fixture#results'
  for (const tab of ['compliance', 'overview']) {
    const html = recordMarkup(
      activeDevice,
      '?' + new URLSearchParams({ tab, returnTo }),
    )
    const link = html.match(/href="([^"]*\/devices\/enrolments\/[^"]+)"/u)?.[1]
    assert.ok(link)
    const target = new URL(
      link.replaceAll('&amp;', '&'),
      'https://console.invalid',
    )
    assert.equal(target.pathname, '/devices/enrolments/' + id)
    assert.equal(target.searchParams.get('returnTo'), returnTo)
    assert.equal(target.searchParams.get('tab') ?? 'overview', tab)
    const header = html.match(/<header[\s\S]*?<\/header>/u)[0]
    assert.match(header, />MDM</u)
    assert.match(header, />Automated Device Enrolment</u)
  }
})

test('an ADE record that has not enrolled carries its beta policy for an Owner', () => {
  const render = (device, ownerAuthority) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [`/devices/automated/${device.id}`] },
        createElement(
          CapabilityProvider,
          {
            role: ownerAuthority ? 'owner' : 'reader',
            ownerAuthority,
            sessionIdentity: {},
            capabilities: ['fleet.read'],
          },
          createElement(ADEDeviceRecord, {
            page: { ...fixture, devices: [device], nextCursor: null },
            device,
            betaApi: {},
          }),
        ),
      ),
    )
  const owner = render(pendingDevice, true)
  assert.match(owner, /aria-label="Apple beta policy"/)
  assert.match(owner, /Serial number (<!-- -->)?PENDING/)
  assert.doesNotMatch(owner, /Device serial number|value="offer"/)
  assert.doesNotMatch(render(pendingDevice, false), /Apple beta policy/)
  assert.doesNotMatch(render(activeDevice, true), /Apple beta policy/)
})
