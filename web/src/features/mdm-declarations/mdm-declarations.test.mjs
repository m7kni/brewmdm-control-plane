import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/mdm-declarations/mdm-declarations-api.ts',
)
const { MDMDeclarationsView, MDMDeclarationsPage, DeclarationDetails } =
  await server.ssrLoadModule(
    '/src/features/mdm-declarations/MDMDeclarationsPage.tsx',
  )
const { ChannelSummary, ExchangeStatus } = await server.ssrLoadModule(
  '/src/features/fleet/device-declarations-tab.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
// Captured from the mounted TLS route over canonical PostgreSQL and real
// declarative status ingestion, not assembled from the parser allowlist.
const fixture = JSON.parse(
  await readFile(
    new URL('./server-response.fixture.json', import.meta.url),
    'utf8',
  ),
)
const deviceFixture = JSON.parse(
  await readFile(
    new URL('./device-evidence.fixture.json', import.meta.url),
    'utf8',
  ),
)
const readRoles = JSON.parse(
  await readFile(new URL('./read-roles.fixture.json', import.meta.url), 'utf8'),
)
const { createOwnerApiClient } = await server.ssrLoadModule('/src/admin-api.ts')
test.after(() => server.close())

test('captured evidence survives the actual device API parser and preserves channel identity/freshness', async () => {
  const assignment = fixture.items[0].assignments[0]
  const client = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
    fetch: async (url) => {
      assert.equal(url, `/api/v1/devices/${assignment.evidenceDeviceId}/mdm`)
      return new Response(JSON.stringify(deviceFixture), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    },
  })
  const evidence = await client.getDeviceMDM(assignment.evidenceDeviceId)
  assert.equal(evidence.deviceId, assignment.evidenceDeviceId)
  assert.equal(
    evidence.mdm.declarative.channels[0].enrolmentId,
    assignment.enrolmentId,
  )
  assert.equal(
    Date.parse(evidence.mdm.declarative.channels[0].lastReportAt),
    Date.parse(assignment.lastReportAt),
  )
  for (const role of ['owner', 'admin', 'operator', 'auditor']) {
    assert.ok(readRoles[role].includes('fleet.read'))
    assert.ok(readRoles[role].includes('operations.read'))
    assert.equal(readRoles[role].includes('device.approve'), role === 'owner')
  }
})
test('device declarations summarise stale answers and failed evaluations separately', async () => {
  for (const [kind, expected] of [
    ['stale-answer', /device received a stale manifest/u],
    ['evaluation-failed', /Manifest evaluation failed/u],
    [undefined, /unresolved manifest evaluation/u],
  ]) {
    const body = structuredClone(deviceFixture)
    const channel = body.mdm.declarative.channels[0]
    channel.manifestRecomputeFailedAt = channel.lastReportAt
    channel.manifestEvaluationKind = kind
    assert.equal(channel.preSyncRefusal.refused, false)
    const client = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
      fetch: async () =>
        new Response(JSON.stringify(body), {
          headers: { 'Content-Type': 'application/json' },
        }),
    })
    const evidence = await client.getDeviceMDM(body.deviceId)
    const markup = renderToStaticMarkup(
      createElement(ChannelSummary, {
        channel: evidence.mdm.declarative.channels[0],
        reload: async () => {},
      }),
    )
    assert.match(markup, expected)
  }
})

test('device declarations show only the maintenance retries for this enrolment', async () => {
  for (const [field, expected, other] of [
    ['status-subscriptions', /status subscriptions/u, /app configuration/u],
    ['app-configuration', /app configuration/u, /status subscriptions/u],
    ['push-rewake', /push reminder/u, /app configuration/u],
    [
      'enterprise-verification',
      /app installation check/u,
      /status subscriptions/u,
    ],
  ]) {
    const body = structuredClone(deviceFixture)
    body.mdm.declarative.channels[0].maintenanceRetries = [field]
    const client = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
      fetch: async () =>
        new Response(JSON.stringify(body), {
          headers: { 'Content-Type': 'application/json' },
        }),
    })
    const evidence = await client.getDeviceMDM(body.deviceId)
    const markup = renderToStaticMarkup(
      createElement(ChannelSummary, {
        channel: evidence.mdm.declarative.channels[0],
        reload: async () => {},
      }),
    )
    assert.match(markup, expected)
    assert.doesNotMatch(markup, other)
    assert.match(markup, /retry automatically/u)
  }
})

test('a parked declaration sync offers a retry labelled as transport recovery', async () => {
  const body = structuredClone(deviceFixture)
  const channel = body.mdm.declarative.channels[0]
  const receipt = (commandUuid, requestedAt, queueStage) => ({
    commandUuid,
    queueId: commandUuid,
    requestedAt,
    queueStage,
    resultStage: null,
    receivedAt: null,
    failureStage: null,
  })
  const render = async (receipts) => {
    channel.receipts = receipts
    const client = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
      fetch: async () =>
        new Response(JSON.stringify(body), {
          headers: { 'Content-Type': 'application/json' },
        }),
    })
    const evidence = await client.getDeviceMDM(body.deviceId)
    return renderToStaticMarkup(
      createElement(ChannelSummary, {
        channel: evidence.mdm.declarative.channels[0],
        reload: async () => {},
      }),
    )
  }
  const parked = await render([
    receipt(
      '11111111-1111-4111-8111-111111111111',
      '2026-10-07T15:00:00Z',
      'acknowledged',
    ),
    receipt(
      '22222222-2222-4222-8222-222222222222',
      '2026-10-07T16:00:00Z',
      'parked',
    ),
  ])
  assert.match(parked, /parked by the server/u)
  assert.match(parked, /Retry delivery \(transport recovery\)/u)
  assert.match(parked, /without editing any assignment/u)
  const failed = await render([
    receipt(
      '33333333-3333-4333-8333-333333333333',
      '2026-10-07T16:00:00Z',
      'failed',
    ),
  ])
  assert.match(failed, /refused by the device/u)
  const recovered = await render([
    receipt(
      '44444444-4444-4444-8444-444444444444',
      '2026-10-07T15:00:00Z',
      'parked',
    ),
    receipt(
      '55555555-5555-4555-8555-555555555555',
      '2026-10-07T16:00:00Z',
      'acknowledged',
    ),
  ])
  assert.doesNotMatch(recovered, /Retry delivery/u)
})

test('the device view shows reported Exchange migration states by data class', async () => {
  const body = structuredClone(deviceFixture)
  const channel = body.mdm.declarative.channels[0]
  const row = {
    path: 'account.list.exchange[fixture-account]',
    source: 'account.list.exchange',
    observedAt: '2026-11-18T10:00:00Z',
    value: {
      identifier: 'fixture-account',
      'protocol-type': 'Graph',
      'graph-migration-state': { mail: 'failed', contacts: 'migrated' },
    },
  }
  const client = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
    fetch: async () =>
      new Response(JSON.stringify(body), {
        headers: { 'Content-Type': 'application/json' },
      }),
  })
  const renderRead = async () => {
    const read = await client.getDeviceMDM(body.deviceId)
    return renderToStaticMarkup(
      createElement(ExchangeStatus, {
        facts: read.mdm.declarative.channels[0].statusFacts,
      }),
    )
  }
  channel.statusFacts = [
    {
      ...row,
      value: {
        identifier: 'fixture-account',
        'protocol-type': 'EWS',
        'graph-support': 'supported',
      },
    },
  ]
  const ews = await renderRead()
  assert.match(ews, />EWS</u)
  assert.match(ews, />supported</u)
  channel.statusFacts = [row]
  const markup = await renderRead()
  assert.doesNotMatch(markup, />supported</u)
  assert.match(markup, /fixture-account/u)
  assert.match(markup, /Graph/u)
  assert.match(markup, /Mail: failed/u)
  assert.match(markup, /Contacts: migrated/u)
  assert.doesNotMatch(markup, /Other:/u)
  channel.statusFacts = [{ ...row, value: { identifier: 'fixture-account' } }]
  assert.equal(await renderRead(), '')
})

const render = (result) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(MDMDeclarationsView, { result }),
    ),
  )
// The drawer body for one declaration: every field the old per-declaration
// panel showed.
const renderDetail = (item, extra = {}) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeclarationDetails, { item, ...extra }),
    ),
  )

test('server-shaped collection preserves configured intent, channel freshness and resolving evidence route', () => {
  const parsed = api.parseMDMDeclarations(fixture)
  assert.equal(parsed.items.length, 1)
  assert.equal(parsed.items[0].assignments[0].observationStatus, 'reported')
  const table = render(parsed)
  assert.match(table, /<table/u)
  assert.ok(table.includes(fixture.items[0].identifier))
  assert.ok(table.includes(fixture.items[0].class))
  assert.ok(table.includes(fixture.items[0].type))
  assert.ok(table.includes(fixture.items[0].origin))
  assert.match(table, /View details/u)
  // The primary identifier is the name; the raw id is not a table cell.
  assert.ok(
    !table.replace(/<[^>]*>/gu, ' ').includes(fixture.items[0].id),
    'the raw declaration id is not a visible table cell',
  )
  const markup = renderDetail(parsed.items[0])
  assert.ok(markup.includes(fixture.items[0].id))
  assert.match(markup, /Copy/u)
  assert.ok(markup.includes(fixture.items[0].revisionId))
  assert.match(markup, /configured intent/u)
  assert.match(markup, /not proof of declaration application/u)
  assert.match(markup, /MDM device-channel status report/u)
  assert.ok(
    markup.includes(
      api.declarationEvidencePath(
        parsed.items[0].assignments[0].evidenceDeviceId,
      ),
    ),
  )
  assert.match(
    api.declarationEvidencePath(
      parsed.items[0].assignments[0].evidenceDeviceId,
    ),
    /\?tab=configuration#device-declarations-title$/u,
  )
})

test('empty, unavailable observations, partial observations and bounded partial lists are distinct', () => {
  assert.match(
    render(
      api.parseMDMDeclarations({
        status: 'empty',
        readAt: fixture.readAt,
        items: [],
      }),
    ),
    /No declarations configured/u,
  )
  const partial = structuredClone(fixture)
  partial.status = 'partial'
  partial.items[0].assignmentsStatus = 'partial'
  const assignment = partial.items[0].assignments[0]
  assignment.observationStatus = 'unavailable'
  assignment.lastReportAt = null
  assignment.lastFullReportAt = null
  assignment.evidenceDeviceId = null
  let markup =
    render(api.parseMDMDeclarations(partial)) +
    renderDetail(api.parseMDMDeclarations(partial).items[0])
  assert.match(markup, /Partial collection/u)
  assert.match(markup, /Partial assignment list/u)
  assert.match(markup, /Device observations unavailable/u)
  assert.match(markup, /Device evidence unavailable/u)
  assert.ok(!markup.includes('View device declaration evidence'))
  assignment.observationStatus = 'reported'
  assignment.lastReportAt = fixture.readAt
  markup = renderDetail(api.parseMDMDeclarations(partial).items[0])
  assert.match(markup, /Partial observations/u)
})

test('assignment ownership is a required exact key and cohort rows parse', () => {
  assert.equal(fixture.items[0].assignments[0].ownership, 'direct')
  const cohort = structuredClone(fixture)
  cohort.items[0].assignments[0].ownership = 'cohort'
  assert.equal(
    api.parseMDMDeclarations(cohort).items[0].assignments[0].ownership,
    'cohort',
  )
})

test('strict contract refuses invalid identity, hidden keys and fabricated observation freshness', () => {
  for (const mutate of [
    (value) => {
      value.tenantId = 'fabricated'
    },
    (value) => {
      value.items[0].id = 'javascript:bad'
    },
    (value) => {
      value.items[0].payload = { password: 'not-exposed' }
    },
    (value) => {
      value.items[0].assignments[0].lastReportAt = null
    },
    (value) => {
      value.items[0].assignments[0].evidenceDeviceId = '//elsewhere.invalid'
    },
    (value) => {
      value.items[0].assignments[0].sentAt = value.readAt
    },
    (value) => {
      value.items[0].assignments[0].sentRevisionId = value.items[0].revisionId
    },
    (value) => {
      value.items[0].configuredAt = 'invalid-date'
    },
    (value) => {
      value.items[0].assignments[0].ownership = 'cohort-ish'
    },
    (value) => {
      delete value.items[0].assignments[0].ownership
    },
    (value) => {
      value.status = 'empty'
    },
  ]) {
    const invalid = structuredClone(fixture)
    mutate(invalid)
    assert.throws(() => api.parseMDMDeclarations(invalid))
  }
  assert.throws(() => api.declarationEvidencePath('//elsewhere.invalid'))
})

test('declaration reports carry a nullable stored revision ID, never a token', () => {
  const response = structuredClone(fixture)
  const [item] = response.items
  const [assignment] = item.assignments
  const reported = {
    state: 'matched',
    revisionId: item.revisionId,
    active: true,
    valid: 'valid',
    reasons: [],
    observedAt: assignment.lastReportAt,
  }
  assignment.reported = reported
  assert.deepEqual(
    api.parseMDMDeclarations(response).items[0].assignments[0].reported,
    reported,
  )
  reported.revisionId = null
  assert.equal(
    api.parseMDMDeclarations(response).items[0].assignments[0].reported
      .revisionId,
    null,
  )
  reported.revisionId = 'not-a-revision-id'
  assert.throws(() => api.parseMDMDeclarations(response))
  reported.revisionId = item.revisionId
  reported['server-token'] = 'not-exposed'
  assert.throws(() => api.parseMDMDeclarations(response))
})

test('real read transport double checks exact route, browser credentials, CSRF and unavailable refusal', async () => {
  const previousDocument = globalThis.document,
    previousFetch = globalThis.fetch
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-double-csrf' }
  try {
    globalThis.fetch = async (url, options) => {
      assert.equal(url, '/api/v1/mdm/declarations')
      assert.equal(options.method, 'GET')
      assert.equal(options.credentials, 'same-origin')
      assert.equal(options.redirect, 'error')
      assert.equal(options.headers['X-CSRF-Token'], 'test-double-csrf')
      assert.equal(options.headers['Content-Type'], undefined)
      return new Response(JSON.stringify(fixture), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    }
    assert.deepEqual(
      await api.listMDMDeclarations(),
      api.parseMDMDeclarations(fixture),
    )
    globalThis.fetch = async () => new Response('', { status: 503 })
    await assert.rejects(api.listMDMDeclarations())
    globalThis.document.cookie = ''
    await assert.rejects(api.listMDMDeclarations())
  } finally {
    globalThis.document = previousDocument
    globalThis.fetch = previousFetch
  }
})

const assignmentsDeclaration = '0f0f0f0f-0f0f-4f0f-8f0f-0f0f0f0f0f0f'
const assignmentId = (index) =>
  `10000000-0000-4000-8000-${String(index).padStart(12, '0')}`
function assignmentsPage(from, count, nextCursor, overrides = {}) {
  return {
    declarationId: assignmentsDeclaration,
    readAt: '2026-10-30T09:00:00Z',
    items: Array.from({ length: count }, (_, offset) => ({
      enrolmentId: assignmentId(from + offset),
      assignedAt: '2026-10-18T05:12:00Z',
      ownership: (from + offset) % 7 === 0 ? 'cohort' : 'direct',
    })),
    nextCursor,
    ...overrides,
  }
}

test('the assignments page parser takes exactly its keys and a consistent cursor', () => {
  const page = assignmentsPage(1, 3, null)
  assert.deepEqual(api.parseDeclarationAssignmentsPage(page), page)
  for (const mutate of [
    (value) => {
      value.extra = true
    },
    (value) => {
      value.items[0].extra = true
    },
    (value) => {
      value.items[0].owner = value.items[0].ownership
      delete value.items[0].ownership
    },
    (value) => {
      value.items[0].ownership = 'inherited'
    },
    (value) => {
      value.items[0].enrolmentId = '00000000-0000-0000-0000-000000000000'
    },
    (value) => {
      value.items[0].assignedAt = 'yesterday'
    },
    (value) => {
      delete value.nextCursor
    },
    (value) => {
      value.nextCursor = 'not-a-uuid'
    },
    (value) => {
      // A cursor that is not the last row of the page.
      value.nextCursor = assignmentId(1)
    },
    (value) => {
      // A cursor on an empty page can never advance the walk.
      value.items = []
      value.nextCursor = assignmentId(1)
    },
    (value) => {
      // Rows must ascend by enrolment id.
      value.items.reverse()
    },
    (value) => {
      value.items = assignmentsPage(1, 51, null).items
    },
  ]) {
    const invalid = structuredClone(page)
    mutate(invalid)
    assert.throws(() => api.parseDeclarationAssignmentsPage(invalid))
  }
  const full = assignmentsPage(1, 3, assignmentId(3))
  assert.equal(
    api.parseDeclarationAssignmentsPage(full).nextCursor,
    assignmentId(3),
  )
})

test('the assignments walk pages nextCursor to the end past 100 rows with CSRF on every GET', async () => {
  const previousDocument = globalThis.document,
    previousFetch = globalThis.fetch
  globalThis.document = { cookie: '__Host-brewmdm-csrf=walk-csrf' }
  const requested = []
  try {
    globalThis.fetch = async (url, options) => {
      requested.push(url)
      assert.equal(options.method, 'GET')
      assert.equal(options.credentials, 'same-origin')
      assert.equal(options.redirect, 'error')
      assert.equal(options.headers['X-CSRF-Token'], 'walk-csrf')
      assert.equal(options.headers['Content-Type'], undefined)
      const query = new URL(url, 'https://console.example.test').searchParams
      const from = query.has('cursor')
        ? Number(query.get('cursor').slice(-12)) + 1
        : 1
      const count = Math.min(50, 130 - from + 1)
      const last = from + count - 1
      return new Response(
        JSON.stringify(
          assignmentsPage(from, count, last < 130 ? assignmentId(last) : null),
        ),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    }
    const rows = await api.listDeclarationAssignments(assignmentsDeclaration)
    assert.equal(rows.length, 130)
    assert.equal(rows[0].enrolmentId, assignmentId(1))
    assert.equal(rows[129].enrolmentId, assignmentId(130))
    assert.equal(rows.filter((row) => row.ownership === 'direct').length, 112)
    const base = `/api/v1/mdm/declarations/${assignmentsDeclaration}/assignments`
    assert.deepEqual(requested, [
      base,
      `${base}?cursor=${assignmentId(50)}`,
      `${base}?cursor=${assignmentId(100)}`,
    ])
  } finally {
    globalThis.document = previousDocument
    globalThis.fetch = previousFetch
  }
})

test('a failed, repeated or foreign assignments page fails the whole walk, never a partial list', async () => {
  const previousDocument = globalThis.document,
    previousFetch = globalThis.fetch
  globalThis.document = { cookie: '__Host-brewmdm-csrf=walk-csrf' }
  const respond = (body, status = 200) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    })
  try {
    // The second page fails.
    let calls = 0
    globalThis.fetch = async () =>
      ++calls === 1
        ? respond(assignmentsPage(1, 50, assignmentId(50)))
        : respond({ error: 'unavailable' }, 503)
    await assert.rejects(api.listDeclarationAssignments(assignmentsDeclaration))
    assert.equal(calls, 2)
    // A page that does not advance past the previous one cannot end the walk.
    calls = 0
    globalThis.fetch = async () =>
      ++calls > 3
        ? respond(assignmentsPage(1, 50, null))
        : respond(assignmentsPage(1, 50, assignmentId(50)))
    await assert.rejects(api.listDeclarationAssignments(assignmentsDeclaration))
    assert.ok(calls <= 2)
    // A page for another declaration is refused.
    globalThis.fetch = async () =>
      respond(
        assignmentsPage(1, 2, null, {
          declarationId: '1f1f1f1f-1f1f-4f1f-8f1f-1f1f1f1f1f1f',
        }),
      )
    await assert.rejects(api.listDeclarationAssignments(assignmentsDeclaration))
    // No CSRF cookie, no request. The stub answers a valid page, so only the
    // guard can make the walk reject, and it must do so before any fetch.
    globalThis.document.cookie = ''
    calls = 0
    globalThis.fetch = async () => {
      calls++
      return respond(assignmentsPage(1, 2, null))
    }
    await assert.rejects(api.listDeclarationAssignments(assignmentsDeclaration))
    assert.equal(calls, 0)
    // A non-canonical declaration id is never put in a path.
    globalThis.document.cookie = '__Host-brewmdm-csrf=walk-csrf'
    calls = 0
    await assert.rejects(api.listDeclarationAssignments('../declarations'))
    assert.equal(calls, 0)
  } finally {
    globalThis.document = previousDocument
    globalThis.fetch = previousFetch
  }
})

test('page retains read-only presentation for all four roles and explicitly refuses missing capability', () => {
  for (const [role, ownerAuthority] of [
    ['owner', true],
    ['admin', false],
    ['operator', false],
    ['auditor', false],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          sessionIdentity: {},
          capabilities: readRoles[role],
        },
        createElement(MemoryRouter, null, createElement(MDMDeclarationsPage)),
      ),
    )
    assert.match(markup, /MDM declarations/u)
    assert.match(markup, /Refresh declarations/u)
    assert.ok(!markup.includes('Queue') && !markup.includes('Save declaration'))
  }
  const refused = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: [],
      },
      createElement(MemoryRouter, null, createElement(MDMDeclarationsPage)),
    ),
  )
  assert.match(refused, /not permitted to read declarations/u)
  assert.ok(!refused.includes('Refresh declarations'))
})

test('declaration status rows link to the device record through deviceRecordHref', async () => {
  const apiSource = await readFile(
    new URL('./mdm-declarations-api.ts', import.meta.url),
    'utf8',
  )
  assert.match(apiSource, /deviceRecordHref\(/u)
  assert.doesNotMatch(apiSource, /`\/devices\/\$\{deviceId\}/u)
  const { deviceRecordHref } = await server.ssrLoadModule(
    '/src/features/device-record/device-record-addressing.ts',
  )
  const parsed = api.parseMDMDeclarations(fixture)
  const assignment = parsed.items[0].assignments[0]
  assert.equal(
    api.declarationEvidencePath(assignment.evidenceDeviceId),
    `${deviceRecordHref('agent', assignment.evidenceDeviceId, 'configuration')}#device-declarations-title`,
  )
  // A channel with no unique endpoint still opens its enrolment record.
  const uncorrelated = structuredClone(fixture)
  uncorrelated.items[0].assignments[0].evidenceDeviceId = null
  const markup = renderDetail(api.parseMDMDeclarations(uncorrelated).items[0])
  assert.match(markup, /Device evidence unavailable/u)
  assert.ok(
    markup.includes(
      `/devices/enrolments/${assignment.enrolmentId}?tab=configuration&amp;section=declarations`,
    ),
  )
})

test('the declarations page opens with the shared page header and query boundary', async () => {
  const source = await readFile(
    new URL('./MDMDeclarationsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(source, /<PageHeader/u)
  assert.match(source, /<QueryBoundary/u)
  assert.match(source, /<FactList/u)
  // Table-first: a sortable table with a row drawer, and the builder is a
  // create drawer opened from the toolbar, not a panel above the data.
  assert.match(source, /<ListPage/u)
  assert.match(source, /<Table\b/u)
  assert.match(source, /<CreateDrawer/u)
  assert.doesNotMatch(source, /<Panel/u)
  assert.doesNotMatch(source, /<h1>/u)
})

test('the declarations parser carries the device-reported status and refuses a malformed one', () => {
  const reported = {
    state: 'invalid',
    revisionId: null,
    active: false,
    valid: 'invalid',
    reasons: [
      {
        code: 'Error.ConfigurationCannotBeApplied',
        description: 'No.',
        details: null,
      },
    ],
    observedAt: '2026-10-07T16:22:32.727788+01:00',
  }
  const withReported = (value) => ({
    ...fixture,
    items: [
      {
        ...fixture.items[0],
        assignments: [{ ...fixture.items[0].assignments[0], reported: value }],
      },
    ],
  })
  const parse = (value) => api.parseMDMDeclarations(value)
  assert.deepEqual(
    parse(withReported(reported)).items[0].assignments[0].reported,
    reported,
  )
  assert.equal(parse(fixture).items[0].assignments[0].reported, null)
  assert.throws(() => parse(withReported({ ...reported, state: 'applied' })))
  assert.throws(() => parse(withReported({ ...reported, extra: true })))
  assert.throws(() =>
    parse(withReported({ ...reported, reasons: [{ code: 'x' }] })),
  )
  assert.throws(() =>
    parse(
      withReported({
        ...reported,
        reasons: [{ code: 'x', description: '', details: 'text' }],
      }),
    ),
  )
})

test('a reason details.text reaches the console through the declarations parser', () => {
  const details = {
    text: 'Payload could not be applied',
    nested: { ClientSecret: '[masked]' },
  }
  const reported = {
    state: 'invalid',
    revisionId: null,
    active: false,
    valid: 'invalid',
    reasons: [
      { code: 'Error.A', description: '', details },
      { code: 'Error.B', description: 'No details.', details: null },
    ],
    observedAt: '2026-10-07T16:22:32.727788+01:00',
  }
  const parsed = api.parseMDMDeclarations({
    ...fixture,
    items: [
      {
        ...fixture.items[0],
        assignments: [{ ...fixture.items[0].assignments[0], reported }],
      },
    ],
  })
  assert.deepEqual(
    parsed.items[0].assignments[0].reported.reasons[0].details,
    details,
  )
  assert.equal(parsed.items[0].assignments[0].reported.reasons[1].details, null)
})

test('the declarations parser keeps every reported reason in full', () => {
  const reasons = Array.from({ length: 9 }, (_, index) => ({
    code: 'c'.repeat(200 + index),
    description: 'd'.repeat(700 + index),
    details: null,
  }))
  const reported = {
    state: 'invalid',
    revisionId: null,
    active: false,
    valid: 'invalid',
    reasons,
    observedAt: '2026-10-07T16:22:32.727788+01:00',
  }
  const parsed = api.parseMDMDeclarations({
    ...fixture,
    items: [
      {
        ...fixture.items[0],
        assignments: [{ ...fixture.items[0].assignments[0], reported }],
      },
    ],
  })
  assert.deepEqual(parsed.items[0].assignments[0].reported.reasons, reasons)
})
