import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  auditExportScope,
  createAuditExportApiClient,
  auditEventLabel,
  groupAuditEventTypes,
  auditNamesForCategory,
} = await server.ssrLoadModule('/src/features/audit-export/audit-export-api.ts')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  AuditExportPage,
  AuditExportRoute,
  AuditTimelineTable,
  auditTimelineView,
  downloadAuditExportArtifact,
  sortAuditExportHistory,
} = await server.ssrLoadModule('/src/features/audit-export/AuditExportPage.tsx')

test.after(async () => {
  await server.close()
})

function auditPage(path = '/activity/audit-export') {
  return createElement(
    MemoryRouter,
    { initialEntries: [path] },
    createElement(AuditExportPage),
  )
}

test('an exact audit event can return to its filtered timeline', () => {
  const eventId = '22222222-2222-4222-8222-222222222222'
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {
        initialEntries: [
          {
            pathname: '/activity/audit-export',
            search: `?eventId=${eventId}`,
            state: {
              auditTimelineQuery: 'search=operation&name=operation.created',
            },
          },
        ],
      },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['audit.read'],
        },
        createElement(AuditExportRoute),
      ),
    ),
  )
  assert.match(markup, /aria-label="Loading audit event"/)
  assert.match(
    markup,
    /href="\/activity\/audit-export\?search=operation&amp;name=operation\.created"[^>]*>Back to filtered events/,
  )
})

test('audit labels group categories without rewriting stored event identifiers', () => {
  assert.equal(
    auditEventLabel('device.enrollment.approved'),
    'Device enrolment approved',
  )
  assert.equal(
    auditEventLabel('mdm.enrolment.retired'),
    'MDM enrolment retired',
  )
  assert.deepEqual(
    [
      'device.enrollment.preauthorization.minted',
      'device.enrollment.preauthorization.mint-refused',
      'operation.schedule.materialized',
      'export.materialized',
      'operation.schedule.cancelled',
    ].map(auditEventLabel),
    [
      'Device enrolment preauthorisation minted',
      'Device enrolment preauthorisation mint refused',
      'Operation schedule materialised',
      'Export materialised',
      'Operation schedule cancelled',
    ],
  )
  assert.deepEqual(
    groupAuditEventTypes([
      'mdm.enrolment.retired',
      'device.enrollment.approved',
    ]),
    [
      {
        category: 'device',
        label: 'Device',
        types: ['device.enrollment.approved'],
      },
      { category: 'mdm', label: 'MDM', types: ['mdm.enrolment.retired'] },
    ],
  )
})

test('audit labels keep product names and acronyms readable', () => {
  assert.deepEqual(
    [
      'mdm.ade.onboarding.started',
      'mdm.enrolment.acme-identity-issued',
      'mdm.service-ca.issuing-retired',
      'mdm.apple-business.activity-requested',
      'mdm.apps-books.device-licences-set',
      'mdm.filevault.prk-revealed',
      'posture.macos-update-delay.set',
      'oidc.first-owner.granted',
      'api-token.preauthorization-grant.changed',
    ].map(auditEventLabel),
    [
      'MDM ADE onboarding started',
      'MDM enrolment ACME identity issued',
      'MDM service CA issuing retired',
      'MDM Apple Business activity requested',
      'MDM Apps Books device licences set',
      'MDM FileVault PRK revealed',
      'Posture macOS update delay set',
      'OIDC first owner granted',
      'API token preauthorisation grant changed',
    ],
  )
  const types = [
    'api-token.preauthorization-grant.changed',
    'fleet-config.resource.applied',
    'oidc.first-owner.granted',
  ]
  assert.deepEqual(
    groupAuditEventTypes(types).map(({ category, label }) => [category, label]),
    [
      ['api-token', 'API token'],
      ['fleet-config', 'Fleet config'],
      ['oidc', 'OIDC'],
    ],
  )
})

test('Sensitive access selects the existing sensitive event category', async () => {
  const sensitiveRead = 'sensitive.value.read'
  const unrelated = 'mdm.enrolment.retired'
  const selected = groupAuditEventTypes([sensitiveRead, unrelated]).find(
    ({ label }) => label === 'Sensitive access',
  )
  assert.deepEqual(selected, {
    category: 'sensitive',
    label: 'Sensitive access',
    types: [sensitiveRead],
  })
  const eventNames = auditNamesForCategory(
    [sensitiveRead, unrelated],
    selected.category,
  )
  assert.deepEqual(eventNames, [sensitiveRead])

  const client = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path) => {
      const query = new URL(path, 'https://console.example.test').searchParams
      assert.equal(query.get('category'), 'sensitive')
      assert.equal(query.get('eventNames'), sensitiveRead)
      assert.equal(query.get('q'), 'value read')
      assert.equal(query.get('actor'), '11111111-1111-4111-8111-111111111111')
      return Response.json({
        items: [],
        hasMore: false,
        windowTruncated: false,
        windowToken: 'signed-window',
        nextCursor: '',
      })
    },
  })
  await client.timeline({
    category: selected.category,
    actor: '11111111-1111-4111-8111-111111111111',
    search: 'value read',
    eventNames,
  })
})

test('Sensitive access admits exactly the stored cross-domain event names', () => {
  const sensitive = [
    'export.downloaded',
    'mdm.activation-lock.bypass-code-revealed',
    'mdm.declaration.revision-values-read',
    'mdm.filevault.prk-revealed',
    'mdm.filevault.reveal-burst',
    'mdm.local-admin.password-revealed',
    'mdm.location.read',
    'mdm.profile.downloaded',
    'mdm.recovery-lock.password-revealed',
    'sensitive.reveal.burst',
    'sensitive.value.read',
  ]
  const names = [
    ...sensitive,
    'mdm.enrolment.retired',
    'mdm.recovery-lock.change-requested',
    'export.materialized',
  ]
  assert.deepEqual(auditNamesForCategory(names, 'sensitive'), sensitive)
  assert.deepEqual(auditNamesForCategory(names, 'export'), [
    'export.downloaded',
    'export.materialized',
  ])
})

test('category change clears only exact names hidden by the new category', () => {
  const chosen = ['device.enrollment.approved', 'mdm.enrolment.retired']
  assert.deepEqual(auditNamesForCategory(chosen, 'mdm'), [
    'mdm.enrolment.retired',
  ])
  assert.deepEqual(auditNamesForCategory(chosen, ''), chosen)
  assert.deepEqual(auditNamesForCategory(chosen, 'api'), [])
})

test('timeline client sends exact names and opaque cursor and rejects event payloads', async () => {
  const paths = []
  const client = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path) => {
      paths.push(path)
      return Response.json({
        items: [
          {
            id: 'one',
            eventType: 'device.enrollment.approved',
            actorUserId: null,
            actorDeviceId: null,
            subjectId: null,
            occurredAt: '2026-09-27T08:00:00Z',
          },
        ],
        hasMore: false,
        windowTruncated: false,
        windowToken: 'signed-window',
        nextCursor: '',
      })
    },
  })
  const page = await client.timeline({
    category: 'device',
    actor: '',
    search: 'enrollment',
    eventNames: ['device.enrollment.approved'],
    cursor: 'signed-cursor',
  })
  assert.equal(page.items[0].eventType, 'device.enrollment.approved')
  assert.equal(page.windowToken, 'signed-window')
  assert.equal(
    paths[0],
    '/api/v1/audit-events/timeline?category=device&q=enrollment&eventNames=device.enrollment.approved&cursor=signed-cursor',
  )
  await client.timeline({ category: '', actor: '', search: '', eventNames: [] })
  assert.equal(paths[1], '/api/v1/audit-events/timeline')
  const unsafe = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [{ ...page.items[0], data: { secret: 'value' } }],
        hasMore: false,
        windowTruncated: false,
        windowToken: 'signed-window',
        nextCursor: '',
      }),
  })
  await assert.rejects(
    unsafe.timeline({ category: '', actor: '', search: '', eventNames: [] }),
  )
  const malformed = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => new Response('{invalid', { status: 200 }),
  })
  await assert.rejects(
    malformed.timeline({ category: '', actor: '', search: '', eventNames: [] }),
    { name: 'ConsoleAPIError' },
  )
})

test('audit timeline sends a dated device filter and accepts names and masked changes', async () => {
  const from = '2026-09-27T00:00:00Z'
  const until = '2026-09-28T00:00:00Z'
  const device = '11111111-1111-4111-8111-111111111111'
  const client = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path) => {
      const query = new URL(path, 'https://console.example.test').searchParams
      assert.equal(query.get('from'), from)
      assert.equal(query.get('until'), until)
      assert.equal(query.get('device'), device)
      assert.equal(query.get('actor'), 'system')
      return Response.json({
        items: [
          {
            id: 'fixture-event',
            eventType: 'device.enrollment.approved',
            actorUserId: null,
            actorDeviceId: null,
            subjectId: device,
            occurredAt: from,
            subjectName: 'Fixture Mac',
            subjectKind: 'device',
            changes: { before: { password: '[redacted]' }, after: null },
          },
        ],
        hasMore: false,
        windowTruncated: false,
        windowToken: 'signed-window',
        nextCursor: '',
      })
    },
  })
  const page = await client.timeline({
    category: '',
    actor: 'system',
    search: '',
    eventNames: [],
    from,
    until,
    device,
  })
  assert.equal(page.items[0].subjectName, 'Fixture Mac')
  assert.deepEqual(page.items[0].changes, {
    before: { password: '[redacted]' },
    after: null,
  })
})

test('audit timeline links resolved names and keeps vanished records identifiable', async () => {
  const person = '11111111-1111-4111-8111-111111111111'
  const device = '22222222-2222-4222-8222-222222222222'
  const missing = '33333333-3333-4333-8333-333333333333'
  const event = {
    id: 'fixture-event',
    eventType: 'device.enrollment.approved',
    actorUserId: person,
    actorUserName: 'Fixture Auditor',
    actorDeviceId: null,
    subjectId: device,
    subjectName: 'Fixture Mac',
    subjectKind: 'device',
    occurredAt: '2026-09-27T00:00:00Z',
  }
  const credential = '44444444-4444-4444-8444-444444444444'
  const api = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          event,
          {
            ...event,
            id: 'missing',
            actorUserName: undefined,
            subjectId: missing,
            subjectName: undefined,
            subjectKind: undefined,
          },
          {
            ...event,
            id: 'agent-use',
            actorTokenId: credential,
            actorTokenName: 'Fixture agent',
          },
        ],
        hasMore: false,
        windowTruncated: false,
        windowToken: 'fixture-window',
        nextCursor: '',
      }),
  })
  const { items } = await api.timeline({
    category: '',
    actor: '',
    search: '',
    eventNames: [],
  })
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {},
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['audit.read', 'fleet.read'],
        },
        createElement(AuditTimelineTable, {
          items,
          onSelect: () => {},
        }),
      ),
    ),
  )
  assert.match(
    markup,
    new RegExp(
      `href="/activity/audit-export\\?actor=${person}"[^>]*>Fixture Auditor</a>`,
    ),
  )
  assert.match(
    markup,
    new RegExp(`href="/devices/${device}"[^>]*>Fixture Mac</a>`),
  )
  assert.ok(markup.includes(`<code>${missing}</code>`))
  assert.ok(markup.includes(`title="${person}">Person (name unavailable)`))
  assert.ok(markup.includes(`title="${credential}">Fixture agent`))
  assert.ok(markup.includes(`title="${person}"><a`))
})

test('audit object names link to the exact records only with destination access', async () => {
  const item = '11111111-1111-4111-8111-111111111111'
  const brewfile = '22222222-2222-4222-8222-222222222222'
  const event = {
    actorUserId: null,
    actorDeviceId: null,
    occurredAt: '2026-09-27T00:00:00Z',
  }
  const client = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          {
            ...event,
            id: 'fixture-promotion',
            eventType: 'mdm.package-catalogue.revision-promoted',
            subjectId: item,
            subjectName: 'Fixture signed package',
            subjectKind: 'signed-package',
          },
          {
            ...event,
            id: 'fixture-source-revision',
            eventType: 'brewfile.source-revised',
            subjectId: brewfile,
            subjectName: 'Fixture Brewfile',
            subjectKind: 'brewfile',
          },
        ],
        hasMore: false,
        windowTruncated: false,
        windowToken: 'fixture-window',
        nextCursor: '',
      }),
  })
  const { items } = await client.timeline({
    category: '',
    actor: '',
    search: '',
    eventNames: [],
  })
  const render = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        {},
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities,
          },
          createElement(AuditTimelineTable, { items, onSelect: () => {} }),
        ),
      ),
    )
  const authorised = render(['audit.read', 'fleet.read', 'brewfiles.manage'])
  assert.match(
    authorised,
    new RegExp(
      `/library/signed-packages\\?item=${item}"[^>]*>Fixture signed package</a>`,
    ),
  )
  assert.match(
    authorised,
    new RegExp(
      `/library/brewfiles\\?search=${brewfile}"[^>]*>Fixture Brewfile</a>`,
    ),
  )
  const auditOnly = render(['audit.read'])
  assert.match(auditOnly, />Fixture signed package</)
  assert.match(auditOnly, />Fixture Brewfile</)
  assert.doesNotMatch(auditOnly, /href="\/library\//)
})

test('ordinary audit accepts a scoped export count but not device rows', async () => {
  const event = {
    id: 'event',
    eventType: 'export.materialized',
    actorUserId: null,
    actorDeviceId: null,
    subjectId: 'export-job',
    occurredAt: '2026-09-27T08:00:00Z',
  }
  const summary = {
    kind: 'compliance-posture-devices',
    scope: 'devices',
    rowCount: 2,
  }
  const client = (exportSummary) =>
    createAuditExportApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json({
          items: [{ ...event, exportSummary }],
          hasMore: false,
          windowTruncated: false,
          windowToken: 'signed-window',
          nextCursor: '',
        }),
    })
  const query = { category: '', actor: '', search: '', eventNames: [] }
  assert.deepEqual(
    (await client(summary).timeline(query)).items[0].exportSummary,
    summary,
  )
  await assert.rejects(
    client({ ...summary, rows: [{ deviceId: 'synthetic-device' }] }).timeline(
      query,
    ),
    { name: 'ConsoleAPIError' },
  )
})

test('audit-export API exposes the closed event catalogue and expired history', async () => {
  const responses = [
    Response.json({ items: ['endpoint.enrolled', 'export.downloaded'] }),
    Response.json({
      items: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          requestedByUserId: '22222222-2222-4222-8222-222222222222',
          format: 'json',
          scope: {
            eventTypes: ['endpoint.enrolled'],
            category: 'endpoint',
            actorId: '22222222-2222-4222-8222-222222222222',
            search: 'enrollment',
          },
          rowCount: 3,
          maximumRows: 10000,
          truncated: false,
          state: 'expired',
          createdAt: '2026-08-24T10:00:00Z',
          expiresAt: '2026-08-25T10:00:00Z',
        },
      ],
    }),
  ]
  const client = createAuditExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => responses.shift(),
  })
  assert.deepEqual(await client.eventTypes(), [
    'endpoint.enrolled',
    'export.downloaded',
  ])
  const history = await client.list()
  assert.equal(history[0].state, 'expired')
  assert.deepEqual(history[0].scope.eventTypes, ['endpoint.enrolled'])
  assert.equal(history[0].scope.search, 'enrollment')
})

test('loaded export history keeps API order until sorted by Created, with fixed ID ties', () => {
  const history = Object.freeze([
    { id: 'later', createdAt: '2026-08-24T10:00:00.123002Z' },
    { id: 'tie-b', createdAt: '2026-08-24T10:00:00.123001Z' },
    { id: 'tie-a', createdAt: '2026-08-24T11:00:00.123001+01:00' },
    { id: 'earliest', createdAt: '2026-08-24T10:00:00Z' },
  ])
  const ids = (sort) =>
    sortAuditExportHistory(history, sort).map((item) => item.id)
  assert.deepEqual(ids(null), ['later', 'tie-b', 'tie-a', 'earliest'])
  assert.deepEqual(ids({ key: 'createdAt', direction: 'ascending' }), [
    'earliest',
    'tie-a',
    'tie-b',
    'later',
  ])
  assert.deepEqual(ids({ key: 'createdAt', direction: 'descending' }), [
    'later',
    'tie-a',
    'tie-b',
    'earliest',
  ])
})

test('audit-export download attaches its anchor and delays Blob URL revocation', () => {
  const calls = []
  const link = {
    style: {},
    click() {
      calls.push('click')
    },
    remove() {
      calls.push('remove')
    },
  }
  const priorDocument = globalThis.document
  const priorWindow = globalThis.window
  const priorCreate = URL.createObjectURL
  const priorRevoke = URL.revokeObjectURL
  globalThis.document = {
    createElement: () => link,
    body: {
      appendChild(value) {
        assert.equal(value, link)
        calls.push('append')
      },
    },
  }
  globalThis.window = {
    setTimeout(callback, delay) {
      calls.push(['delay', delay])
      callback()
    },
  }
  URL.createObjectURL = () => 'blob:audit-export'
  URL.revokeObjectURL = (value) => calls.push(['revoke', value])
  try {
    downloadAuditExportArtifact({
      blob: new Blob(['proof']),
      filename: 'audit.json',
    })
  } finally {
    globalThis.document = priorDocument
    globalThis.window = priorWindow
    URL.createObjectURL = priorCreate
    URL.revokeObjectURL = priorRevoke
  }
  assert.deepEqual(calls, [
    'append',
    'click',
    'remove',
    ['delay', 1000],
    ['revoke', 'blob:audit-export'],
  ])
  assert.equal(link.download, 'audit.json')
  assert.equal(link.href, 'blob:audit-export')
})

test('relative audit-export presets submit their exact RFC3339 window', () => {
  const now = new Date('2026-08-24T12:00:00.000Z')
  assert.deepEqual(
    auditExportScope({
      eventTypes: ['endpoint.enrolled'],
      preset: '7d',
      customFrom: '',
      customUntil: '',
      now,
    }),
    {
      eventTypes: ['endpoint.enrolled'],
      from: '2026-08-17T12:00:00.000Z',
      until: '2026-08-24T12:00:00.000Z',
    },
  )
})

test('custom audit-export ranges retain the chosen local-input values', () => {
  assert.deepEqual(
    auditExportScope({
      eventTypes: [],
      preset: 'custom',
      customFrom: '2026-08-20T09:30',
      customUntil: '2026-08-21T18:15',
      now: new Date('2026-08-24T12:00:00.000Z'),
    }),
    {
      eventTypes: [],
      from: new Date('2026-08-20T09:30').toISOString(),
      until: new Date('2026-08-21T18:15').toISOString(),
    },
  )
})

test('audit readers see the timeline without export controls regardless of role', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['audit.read'],
      },
      auditPage(),
    ),
  )
  assert.match(markup, /Event timeline/)
  assert.doesNotMatch(
    markup,
    /<button[^>]*>Export current filters|Create and download export|Export history/i,
  )
})

test('the audit timeline and export history use the console Table without claiming history is empty before it loads', () => {
  const page = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['audit.read', 'audit.export'],
      },
      auditPage('/activity/audit-export#audit-export-history'),
    ),
  )
  const timeline = renderToStaticMarkup(
    createElement(AuditTimelineTable, {
      items: [
        {
          id: 'event-1',
          occurredAt: '2026-08-20T09:30:00Z',
          eventType: 'auth.login',
          actorUserId: 'user-1',
          actorDeviceId: null,
          subjectId: null,
        },
      ],
      onSelect: () => undefined,
    }),
  )
  const empty = renderToStaticMarkup(
    createElement(AuditTimelineTable, { items: [], onSelect: () => undefined }),
  )

  assert.match(timeline, /role="region" aria-label="Audit event timeline"/)
  assert.match(timeline, /<caption[^>]*>Audit event timeline<\/caption>/)
  assert.match(timeline, /console-table--cards/)
  assert.match(empty, /No matching events\./)
  assert.match(page, /role="region" aria-label="Audit export history"/)
  assert.match(page, /<caption[^>]*>Audit export history<\/caption>/)
  assert.match(page, /<th[^>]*><button[^>]*>Created<\/button><\/th>/)
  assert.doesNotMatch(page, /aria-sort=/)
  assert.doesNotMatch(timeline, /<th[^>]*><button[^>]*>Occurred<\/button>/)
  assert.equal(page.match(/data-slot="table-container"/g)?.length, 1)
  assert.match(page, /Loading audit export history/)
  assert.doesNotMatch(page, /No audit export jobs yet\./)
  for (const markup of [page, timeline]) {
    assert.doesNotMatch(markup, /<table class="ui-table"/)
    assert.doesNotMatch(markup, /class="[^"]*\bui-table\b(?!-)/)
  }
})

test('an audit timeline that has not loaded reads as loading, never as no events', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['audit.read'],
      },
      auditPage(),
    ),
  )
  assert.match(markup, /aria-label="Loading audit events"/)
  assert.doesNotMatch(markup, /No matching events/)
  assert.match(markup, /<h1[^>]*>Audit log<\/h1>/)
})

test('a timeline request in flight reads as loading even after a failed read', () => {
  const failure = new Error('failed')
  assert.equal(auditTimelineView(true, failure), 'loading')
  assert.equal(auditTimelineView(false, failure), 'failed')
  assert.equal(auditTimelineView(false, null), 'table')
})

test('Export current filters is a toolbar action ahead of the timeline, only for exporters', () => {
  const render = (
    capabilities,
    path = '/activity/audit-export?actor=fixture-actor&search=operation&name=operation.created',
  ) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities,
        },
        auditPage(path),
      ),
    )
  const markup = render(['audit.read', 'audit.export'])
  const toolbarOpening = markup.match(
    /<div[^>]*role="toolbar"[^>]*aria-label="Audit log toolbar"[^>]*>/,
  )
  assert.ok(toolbarOpening, 'an Audit log toolbar exists')
  const start = toolbarOpening.index + toolbarOpening[0].length
  const afterOpening = markup.slice(start)
  // Field renders a nested div. Stop at the toolbar's own closing tag.
  let depth = 1
  let toolbarEnd
  for (const tag of afterOpening.matchAll(/<\/?div\b[^>]*>/g)) {
    depth += tag[0].startsWith('</') ? -1 : 1
    if (depth === 0) {
      toolbarEnd = tag.index
      break
    }
  }
  assert.notEqual(toolbarEnd, undefined, 'the Audit log toolbar closes')
  const toolbar = afterOpening.slice(0, toolbarEnd)
  assert.match(toolbar, /Export current filters/)
  assert.match(toolbar, /aria-describedby="audit-current-export-scope"/)
  assert.match(
    markup,
    /id="audit-current-export-scope"[\s\S]*?across all pages, up to 10,000 rows/,
  )
  assert.match(
    toolbar,
    /Actor: fixture-actor.*Search: operation.*Exact names: operation\.created/,
  )
  assert.match(toolbar, /<button[^>]+disabled=""[^>]*>Export current filters/)
  assert.match(
    markup,
    /<select[^>]*id="audit-timeline-actor"[^>]*>[\s\S]*?<option value="fixture-actor" selected="">fixture-actor<\/option>/,
  )
  assert.ok(
    markup.indexOf('Audit log toolbar') <
      markup.indexOf('id="audit-timeline-heading"'),
    'the toolbar sits above the timeline table',
  )
  assert.equal(
    markup.match(/<button[^>]*>Export current filters<\/button>/g)?.length,
    1,
  )
  const reader = render(['audit.read'])
  assert.doesNotMatch(reader, /<button[^>]*>Export current filters/)
  assert.doesNotMatch(reader, /href="\/activity\/(reports|exports)"/)
  const otherSources = render(
    ['audit.read', 'audit.export', 'reports.read', 'fleet.read'],
    '/activity/audit-export?view=history',
  )
  assert.match(otherSources, /href="\/activity\/reports\?view=schedules"/)
  assert.match(otherSources, /href="\/activity\/exports"/)
})
