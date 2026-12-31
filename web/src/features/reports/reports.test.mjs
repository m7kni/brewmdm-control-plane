import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { resolve } from 'node:path'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { chromium, expect } from '@playwright/test'
import { createServer, preview } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  reportTypes,
  appendReportPage,
  createReportsApiClient,
  reportScheduleFiltersFromSearchParams,
  reportScheduleFiltersToSearchParams,
} = await server.ssrLoadModule('/src/features/reports/reports-api.ts')
const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const {
  ReportDocumentView,
  SchedulePanel,
  visibleReportCSV,
  reportDownloadCSV,
} = await server.ssrLoadModule('/src/features/reports/ReportsPage.tsx')
const {
  completeScheduleMutation,
  reportDocumentForQuery,
  reportRefreshFailureMessage,
  reportRequestIsCurrent,
  scheduleRequestIsCurrent,
  settleCurrentReportRequest,
} = await server.ssrLoadModule('/src/features/reports/ReportsPage.tsx')
const {
  csvFilename,
  factPresentation,
  mayManageReportSchedules,
  reportColumnLabel,
  reportColumns,
  reportDocumentPage,
  reportErrorMessage,
  reportRows,
  reportVisibleColumns,
  reportRunInZone,
  reportScheduleCadence,
  reportTimeZones,
  reportWindowFromSeconds,
  reportWindowOptions,
  sameReportTiming,
} = await server.ssrLoadModule('/src/features/reports/report-presentation.ts')
const { PatchComplianceSummary } = await server.ssrLoadModule(
  '/src/features/reports/ReportsPage.tsx',
)

test.after(async () => {
  await server.close()
})

test('CSV guards text after whitespace', () => {
  for (const value of [' =1', '＋2', '\u00a0\tlabel', '\ufeff@name']) {
    const csv = visibleReportCSV(['kind'], [{ kind: value }])
    assert.ok(csv.includes('"' + "'" + value + '"'), csv)
  }
})

test('visible report CSV neutralises spreadsheet formula cells', () => {
  assert.equal(
    visibleReportCSV(
      ['kind', 'value'],
      [
        { kind: '=HYPERLINK("https://example.test")', value: '+1' },
        { kind: ' -2', value: '\tcommand' },
        { kind: 'ordinary', value: 'quoted "value"' },
      ],
    ),
    [
      '"Record type","Value"',
      '"\'=HYPERLINK(""https://example.test"")","\'+1"',
      '"\' -2","\'\tcommand"',
      '"ordinary","quoted ""value"""',
    ].join('\n'),
  )
})

test('schedule save completion reloads the active filtered list after mutation', async () => {
  const calls = []
  let activeFilters = 'type=compliance-posture'
  const completion = await completeScheduleMutation(
    async () => {
      calls.push('save')
      activeFilters = 'type=software-inventory'
    },
    async () => {
      calls.push(`reload-${activeFilters}`)
    },
  )
  assert.deepEqual(calls, ['save', 'reload-type=software-inventory'])
  assert.equal(completion.reloaded, true)
  assert.equal(
    (
      await completeScheduleMutation(
        async () => 'saved',
        async () => false,
      )
    ).reloaded,
    false,
  )
})

test('only the latest URL-query schedule request may publish its completion', () => {
  assert.equal(scheduleRequestIsCurrent(2, 2), true)
  assert.equal(scheduleRequestIsCurrent(1, 2), false)
})

test('a newer report query wins when deferred requests complete in reverse order', async () => {
  const pending = []
  let generation = 1
  const oldRequest = settleCurrentReportRequest(
    new Promise((resolve) => pending.push(resolve)),
    1,
    () => generation,
  )
  generation = 2
  const newRequest = settleCurrentReportRequest(
    new Promise((resolve) => pending.push(resolve)),
    2,
    () => generation,
  )
  pending[1]('new-type')
  assert.deepEqual(await newRequest, { status: 'fulfilled', value: 'new-type' })
  pending[0]('old-type')
  assert.deepEqual(await oldRequest, { status: 'stale' })
  assert.equal(reportRequestIsCurrent(1, generation), false)
})

test('a report refresh retains rows only for its unchanged canonical query', () => {
  const document = sampleDocument()
  assert.equal(
    reportDocumentForQuery(
      document,
      'software-inventory\u0000604800',
      'software-inventory\u0000604800',
    ),
    document,
  )
  assert.equal(
    reportDocumentForQuery(
      document,
      'software-inventory\u0000604800',
      'compliance-posture\u0000604800',
    ),
    null,
  )
  assert.equal(
    reportDocumentForQuery(document, null, 'software-inventory\u0000604800'),
    null,
  )
})

test('the compliance posture report shows scoped device detail beside legacy rule totals', async () => {
  const window = sampleDocument().window
  const row = {
    kind: 'posture-rule',
    rule: 'agent-reporting',
    compliant: 4,
    nonCompliant: 1,
    stale: 0,
    unknown: 2,
    excepted: 0,
    switchedOff: 0,
  }
  const id = '11111111-1111-4111-8111-111111111111'
  const policies = [
    {
      id: '22222222-2222-4222-8222-222222222222',
      name: 'Laptops',
      revision: 3,
    },
    {
      id: '33333333-3333-4333-8333-333333333333',
      name: 'Shared devices',
      revision: 4,
    },
  ]
  const observedAt = '2026-10-03T10:00:00Z'
  const expiresAt = '2026-10-05T10:00:00Z'
  const devicePosture = {
    complete: true,
    devices: [
      {
        enrolmentId: '',
        deviceId: id,
        platform: 'linux',
        policyId: 'macos',
        policyVersion: 3,
        state: 'unknown',
        reason: 'fact-missing',
        checkPolicies: [],
        rules: [
          {
            ruleId: 'firewall',
            state: 'not-applicable',
            reason: 'not-applicable',
            evidence: [],
            sources: [],
          },
        ],
      },
      {
        enrolmentId: '44444444-4444-4444-8444-444444444444',
        deviceId: null,
        platform: 'macos',
        policyId: 'macos',
        policyVersion: 3,
        state: 'compliant',
        reason: 'excepted',
        checkPolicies: policies,
        rules: [
          {
            ruleId: 'firewall',
            state: 'excepted',
            reason: 'excepted',
            evidence: [
              {
                source: 'mdm-security-info',
                observedAt,
                ageSeconds: 3600,
                observed: false,
              },
            ],
            exceptionExpiresAt: expiresAt,
            sources: [1],
          },
        ],
      },
    ],
  }
  const client = (rows, snapshot = devicePosture) =>
    createReportsApiClient({
      fetch: async () =>
        new Response(
          JSON.stringify({
            ...sampleDocument(),
            type: 'compliance-posture',
            rows,
            devicePosture: snapshot,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        ),
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
    })
  const parsed = await client([row]).getReport('compliance-posture', window)
  assert.deepEqual(parsed.rows, [row])
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ReportDocumentView, { document: parsed }),
    ),
  )
  assert.match(markup, /agent-reporting/u)
  assert.match(markup, /Posture rule/u)
  assert.ok(markup.includes(`/compliance/devices/${id}?source=agent`))
  assert.match(markup, /Not applicable/u)
  assert.match(markup, /Laptops \(revision 3\), Shared devices \(revision 4\)/u)
  assert.match(markup, /Required by Shared devices\./u)
  assert.ok(
    markup.includes(new Date(observedAt).toISOString()),
    'reports show the observation time',
  )
  assert.ok(
    markup.includes(new Date(expiresAt).toISOString()),
    'reports show the exception expiry',
  )
  await assert.rejects(
    client([{ ...row, unknown: -1 }]).getReport('compliance-posture', window),
  )
  const dangling = structuredClone(devicePosture)
  dangling.devices[1].rules[0].sources = [2]
  await assert.rejects(
    client([row], dangling).getReport('compliance-posture', window),
  )
})

test('a failed same-query report refresh explains the retained data and recovery action', () => {
  assert.equal(
    reportRefreshFailureMessage(
      true,
      'The reports service is unavailable. Try again.',
    ),
    'Report refresh could not be completed. The reports service is unavailable. Try again. The loaded report remains available; retry when ready.',
  )
  assert.equal(
    reportRefreshFailureMessage(
      false,
      'The reports service is unavailable. Try again.',
    ),
    'Report could not be loaded. The reports service is unavailable. Try again.',
  )
})

test('schedule controls remain mounted while a delayed filtered request is loading', () => {
  const markup = renderToStaticMarkup(
    createElement(SchedulePanel, {
      metadata: sampleMetadata(),
      schedules: [sampleSchedule()],
      available: true,
      reason: null,
      state: 'loading',
      selected: null,
      mutation: 'idle',
      message: null,
      filters: { search: 'w', sort: 'createdAt', direction: 'descending' },
      nextCursor: null,
      mayManage: false,
      onFiltersChange: () => undefined,
      onSelect: () => undefined,
      onSave: async () => undefined,
      onDelete: () => undefined,
      onRetry: () => undefined,
      onLoadMore: () => undefined,
    }),
  )
  assert.match(markup, /value="w"/)
  assert.match(markup, /Scheduled digest controls/)
})

test('parseable malformed report successes fail closed as a bounded invalid response', async (context) => {
  const malformed = [
    ['metadata missing field', 'metadata', { types: sampleMetadata().types }],
    [
      'metadata extra field',
      'metadata',
      { ...sampleMetadata(), privateDetail: 'must not escape' },
    ],
    [
      'metadata invalid enum',
      'metadata',
      { ...sampleMetadata(), types: ['invented-report'] },
    ],
    [
      'metadata unsafe count',
      'metadata',
      {
        ...sampleMetadata(),
        limits: {
          ...sampleMetadata().limits,
          maximumRowsPerReport: Number.MAX_SAFE_INTEGER + 1,
        },
      },
    ],
    [
      'document extra field',
      'document',
      { ...sampleDocument(), privateDetail: 'must not escape' },
    ],
    [
      'document invalid timestamp',
      'document',
      { ...sampleDocument(), generatedAt: 'not-a-time' },
    ],
    [
      'document invalid report enum',
      'document',
      { ...sampleDocument(), type: 'invented-report' },
    ],
    [
      'document rows wrong shape',
      'document',
      { ...sampleDocument(), rows: {} },
    ],
    [
      'document row wrong shape',
      'document',
      { ...sampleDocument(), rows: [null] },
    ],
    [
      'document row missing field',
      'document',
      { ...sampleDocument(), rows: [{ kind: 'package-version' }] },
    ],
    [
      'document row extra field',
      'document',
      {
        ...sampleDocument(),
        rows: [
          { ...sampleDocument().rows[0], privateDetail: 'must not escape' },
        ],
      },
    ],
    [
      'schedule list extra field',
      'list',
      {
        available: true,
        items: [],
        nextCursor: null,
        privateDetail: 'must not escape',
      },
    ],
    [
      'schedule list wrong items shape',
      'list',
      { available: true, items: {}, nextCursor: null },
    ],
    [
      'schedule invalid type enum',
      'list',
      {
        available: true,
        items: [{ ...sampleSchedule(), types: ['invented-report'] }],
        nextCursor: null,
      },
    ],
    [
      'schedule negative count',
      'list',
      {
        available: true,
        items: [{ ...sampleSchedule(), cadenceSeconds: -1 }],
        nextCursor: null,
      },
    ],
    [
      'schedule invalid timestamp',
      'list',
      {
        available: true,
        items: [{ ...sampleSchedule(), nextDueAt: 'not-a-time' }],
        nextCursor: null,
      },
    ],
    [
      'schedule recipient wrong shape',
      'list',
      {
        available: true,
        items: [{ ...sampleSchedule(), recipients: [null] }],
        nextCursor: null,
      },
    ],
    [
      'create response missing field',
      'create',
      (() => {
        const copy = { ...sampleSchedule() }
        delete copy.updatedAt
        return copy
      })(),
    ],
    [
      'schedule missing attachCsv',
      'list',
      {
        available: true,
        items: [
          (() => {
            const copy = { ...sampleSchedule() }
            delete copy.attachCsv
            return copy
          })(),
        ],
        nextCursor: null,
      },
    ],
    [
      'schedule non-boolean attachCsv',
      'list',
      {
        available: true,
        items: [{ ...sampleSchedule(), attachCsv: 'yes' }],
        nextCursor: null,
      },
    ],
    [
      'update response extra field',
      'update',
      { ...sampleSchedule(), privateDetail: 'must not escape' },
    ],
  ]
  for (const [name, operation, body] of malformed)
    await context.test(name, async () => {
      const client = createReportsApiClient({
        cookies: () => '__Host-brewmdm-csrf=csrf-token',
        fetch: async () =>
          Response.json(body, { status: operation === 'create' ? 201 : 200 }),
      })
      const request = {
        types: ['compliance-posture'],
        windowSeconds: 604800,
        cadenceSeconds: 86400,
        recipientEmailIdentityIds: ['email-identity-1'],
      }
      const invoke =
        operation === 'metadata'
          ? () => client.getMetadata()
          : operation === 'document'
            ? () =>
                client.getReport('software-inventory', sampleDocument().window)
            : operation === 'list'
              ? () => client.listSchedules()
              : operation === 'create'
                ? () => client.createSchedule(request)
                : () =>
                    client.updateSchedule('schedule-1', {
                      ...request,
                      expectedUpdatedAt: sampleSchedule().updatedAt,
                    })
      await assert.rejects(
        invoke(),
        (error) =>
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'invalid-response' &&
          !JSON.stringify(error).includes('must not escape'),
      )
    })
})

test('a report window echoed with trimmed fractional seconds is accepted', async () => {
  for (const [fraction, echoed] of [
    ['.120', '.12'],
    ['.000', ''],
  ]) {
    const window = {
      start: `2026-08-01T00:00:00${fraction}Z`,
      end: `2026-08-02T00:00:00${fraction}Z`,
    }
    const document = {
      ...sampleDocument(),
      window: {
        start: `2026-08-01T00:00:00${echoed}Z`,
        end: `2026-08-02T00:00:00${echoed}Z`,
      },
    }
    const client = createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () => Response.json(document),
    })
    assert.deepEqual(
      await client.getReport('software-inventory', window),
      document,
    )
  }
})

test('report responses remain bound to the requested window and CSV media type', async () => {
  const window = sampleDocument().window
  const wrongWindowClient = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        ...sampleDocument(),
        window: { ...window, end: '2026-08-03T00:00:00.000Z' },
      }),
  })
  await assert.rejects(
    wrongWindowClient.getReport('software-inventory', window),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  for (const response of [
    { ...sampleDocument(), type: 'policy-violations', rows: [] },
    {
      ...sampleDocument(),
      window: { ...window, start: '2026-08-01T00:00:00.000001Z' },
    },
    {
      ...sampleDocument(),
      window: { ...window, end: '2026-08-02T00:00:00.000001Z' },
    },
  ]) {
    const client = createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () => Response.json(response),
    })
    await assert.rejects(
      client.getReport('software-inventory', window),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }

  const wrongMediaClient = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      new Response('{"not":"csv"}', {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
  })
  await assert.rejects(
    wrongMediaClient.exportCSV('software-inventory', window),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('scheduled digest controls preserve unrelated report controls and omit cursors', () => {
  const current = new URLSearchParams(
    'reportSearch=package&scheduleSearch=weekly&scheduleType=software-inventory&scheduleSort=updatedAt&scheduleDirection=descending&cursor=ignored',
  )
  const filters = reportScheduleFiltersFromSearchParams(current)
  assert.deepEqual(filters, {
    search: 'weekly',
    type: 'software-inventory',
    sort: 'createdAt',
    direction: 'descending',
  })
  const next = reportScheduleFiltersToSearchParams(filters, current)
  assert.equal(next.get('reportSearch'), 'package')
  assert.equal(next.has('cursor'), false)
})

test('a report over one page names its cursor, loads the next page and joins the rows once', async () => {
  const calls = []
  const first = {
    ...sampleDocument(),
    rows: [
      { ...sampleDocument().rows[0], package: 'one' },
      { ...sampleDocument().rows[0], package: 'two' },
    ],
    nextCursor: 'next-page',
  }
  const last = {
    ...sampleDocument(),
    rows: [first.rows[1], { ...sampleDocument().rows[0], package: 'three' }],
  }
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input) => {
      calls.push(String(input))
      return Response.json(String(input).includes('cursor=') ? last : first)
    },
  })
  const loaded = await client.getReport('software-inventory', first.window)
  assert.equal(loaded.nextCursor, 'next-page')
  const render = (document) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/activity/reports'] },
        createElement(ReportDocumentView, { document }),
      ),
    )
  assert.match(render(loaded), /The first 2 rows are loaded/u)
  assert.match(render(loaded), /Load more rows/u)

  const joined = appendReportPage(
    loaded,
    await client.getReport(
      'software-inventory',
      first.window,
      undefined,
      loaded.nextCursor,
    ),
  )
  assert.match(calls[1], /&cursor=next-page$/u)
  assert.deepEqual(
    joined.rows.map((row) => row.package),
    ['one', 'two', 'three'],
  )
  assert.equal('nextCursor' in joined, false)
  assert.doesNotMatch(render(joined), /Load more rows/u)
})

test('a limited reader without supporting capabilities receives an empty report selection', async () => {
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ ...sampleMetadata(), types: [] }),
  })
  assert.deepEqual((await client.getMetadata()).types, [])
})

test('report reads and CSV exports use the same exact type and RFC3339 window facts', async () => {
  const calls = []
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push([String(input), init])
      if (String(input) === '/api/v1/reports')
        return Response.json(sampleMetadata())
      return String(input).includes('format=csv')
        ? new Response('package,count\\nexample,1\\n', {
            headers: { 'Content-Type': 'text/csv' },
          })
        : Response.json(sampleDocument())
    },
  })
  const window = {
    start: '2026-08-01T00:00:00.000Z',
    end: '2026-08-02T00:00:00.000Z',
  }
  const metadata = await client.getMetadata()
  const document = await client.getReport('software-inventory', window)
  await client.exportCSV('software-inventory', window)

  assert.equal(calls[0][0], '/api/v1/reports')
  assert.equal(
    calls[1][0],
    '/api/v1/reports/software-inventory?start=2026-08-01T00%3A00%3A00.000Z&end=2026-08-02T00%3A00%3A00.000Z&format=json',
  )
  assert.equal(
    calls[2][0],
    '/api/v1/reports/software-inventory?start=2026-08-01T00%3A00%3A00.000Z&end=2026-08-02T00%3A00%3A00.000Z&format=csv',
  )
  assert.equal(
    new Headers(calls[0][1].headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.deepEqual(reportWindowOptions(metadata), [
    { value: 604800, label: 'Default (7 days)' },
    { value: 31536000, label: 'Maximum (365 days)' },
  ])
  assert.deepEqual(reportRows(document), [
    {
      kind: 'package-version',
      packageKind: 'formula',
      package: 'example',
      version: '1.0',
      deviceCount: '1',
      permitted: 'true',
    },
  ])
  assert.deepEqual(reportColumns(document), [
    'kind',
    'packageKind',
    'package',
    'version',
    'deviceCount',
    'permitted',
  ])
  assert.equal(
    csvFilename(document.type, document.window),
    'software-inventory-2026-08-01-to-2026-08-02.csv',
  )
})

test('endpoint update variant reports expose searchable endpoint identity and the closed variant', async () => {
  const window = sampleDocument().window
  const document = {
    type: 'endpoint-update-variants',
    window,
    generatedAt: '2026-08-02T00:00:01.000Z',
    availability: { complete: true, notice: 'Complete.' },
    rows: [
      {
        kind: 'endpoint-update-variant',
        deviceID: 'device-1',
        deviceName: 'Lab Mac',
        endpointUpdateVariant: 'test',
      },
    ],
  }
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json(document),
  })
  const parsed = await client.getReport('endpoint-update-variants', window)
  assert.deepEqual(reportColumns(parsed), [
    'kind',
    'deviceID',
    'deviceName',
    'endpointUpdateVariant',
  ])
  assert.deepEqual(reportRows(parsed), [
    {
      kind: 'endpoint-update-variant',
      deviceID: 'device-1',
      deviceName: 'Lab Mac',
      endpointUpdateVariant: 'test',
    },
  ])
  assert.equal(
    reportDocumentPage(parsed, {
      search: 'test',
      kind: '',
      sort: 'deviceName',
      direction: 'ascending',
      page: 0,
    }).total,
    1,
  )

  const invalid = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        ...document,
        rows: [{ ...document.rows[0], endpointUpdateVariant: 'future' }],
      }),
  })
  await assert.rejects(
    invalid.getReport('endpoint-update-variants', window),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('report documents use their closed column vocabulary before client search, sorting, and paging', () => {
  const document = {
    ...sampleDocument(),
    rows: [
      {
        kind: 'package-version',
        packageKind: 'formula',
        package: 'homebrew/core/zeta',
        version: '1.0',
        deviceCount: 1,
        permitted: true,
      },
      {
        kind: 'package-version',
        packageKind: 'formula',
        package: 'homebrew/core/alpha',
        version: '2.0',
        deviceCount: 2,
        permitted: false,
      },
    ],
  }
  const page = reportDocumentPage(document, {
    search: 'alpha',
    kind: 'package-version',
    sort: 'package',
    direction: 'ascending',
    page: 0,
  })
  assert.equal(page.total, 1)
  assert.equal(page.rows[0].package, 'homebrew/core/alpha')
  assert.equal(page.rows[0].deviceCount, '2')
  assert.deepEqual(reportColumns(document), [
    'kind',
    'packageKind',
    'package',
    'version',
    'deviceCount',
    'permitted',
  ])
})

test('schedule mutations preserve the frozen request shapes, CSRF, and idempotency key', async () => {
  const calls = []
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    idempotencyKey: () => 'schedule-key',
    fetch: async (input, init) => {
      calls.push([String(input), init])
      if (init.method === 'DELETE') return new Response(null, { status: 204 })
      return Response.json(sampleSchedule(), {
        status: init.method === 'POST' ? 201 : 200,
      })
    },
  })
  const request = {
    types: ['compliance-posture'],
    windowSeconds: 604800,
    cadenceSeconds: 86400,
    attachCsv: true,
    recipientEmailIdentityIds: ['email-identity-1'],
  }
  await client.createSchedule(request)
  await client.updateSchedule('schedule/id', {
    ...request,
    expectedUpdatedAt: '2026-08-01T00:00:00Z',
  })
  await client.deleteSchedule('schedule/id')

  assert.deepEqual(JSON.parse(calls[0][1].body), request)
  assert.deepEqual(JSON.parse(calls[1][1].body), {
    ...request,
    expectedUpdatedAt: '2026-08-01T00:00:00Z',
  })
  assert.equal(calls[1][0], '/api/v1/report-schedules/schedule%2Fid')
  assert.equal(calls[2][0], '/api/v1/report-schedules/schedule%2Fid')
  for (const [, init] of calls) {
    assert.equal(new Headers(init.headers).get('X-CSRF-Token'), 'csrf-token')
    assert.equal(
      new Headers(init.headers).get('Idempotency-Key'),
      'schedule-key',
    )
  }
})

test('local schedules are read, previewed and described by their own clock', async () => {
  const calls = []
  let body = { nextDueAt: '2025-03-31T08:00:00Z' }
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push([String(input), init.method ?? 'GET'])
      return Response.json(body)
    },
  })
  const timing = {
    scheduleKind: 'weekly',
    localTime: '09:00',
    localWeekday: 1,
    timeZone: 'Europe/London',
  }
  assert.equal(await client.previewNextRun(timing), '2025-03-31T08:00:00Z')
  assert.deepEqual(calls[0], [
    '/api/v1/report-schedules/next-run?scheduleKind=weekly&localTime=09%3A00&timeZone=Europe%2FLondon&localWeekday=1',
    'GET',
  ])
  body = { nextDueAt: 'soon' }
  await assert.rejects(client.previewNextRun(timing))

  const list = async (fields) => {
    body = {
      available: true,
      items: [{ ...sampleSchedule(), ...fields }],
      nextCursor: null,
    }
    return (await client.listSchedules()).items[0]
  }
  const plain = await list({})
  assert.equal(plain.scheduleKind, 'interval')
  assert.equal(reportScheduleCadence(plain), '1 day')
  const weekly = await list(timing)
  assert.equal(
    reportScheduleCadence(weekly),
    'Mondays at 09:00 (Europe/London)',
  )
  assert.equal(sameReportTiming(weekly, timing), true)
  assert.equal(
    sameReportTiming(weekly, { ...timing, localTime: '09:30' }),
    false,
  )
  assert.equal(sameReportTiming(null, timing), false)
  const daily = await list({
    scheduleKind: 'daily',
    localTime: '01:30',
    timeZone: 'Europe/London',
  })
  assert.equal(reportScheduleCadence(daily), 'Daily at 01:30 (Europe/London)')
  const monthlyTiming = {
    scheduleKind: 'monthly',
    localTime: '09:00',
    localMonthDay: 31,
    timeZone: 'Europe/London',
  }
  const monthly = await list(monthlyTiming)
  assert.equal(monthly.localMonthDay, 31)
  assert.equal(sameReportTiming(monthly, monthlyTiming), true)
  assert.equal(
    sameReportTiming(monthly, { ...monthlyTiming, localMonthDay: 30 }),
    false,
  )
  body = { nextDueAt: '2025-04-30T08:00:00Z' }
  assert.equal(
    await client.previewNextRun(monthlyTiming),
    '2025-04-30T08:00:00Z',
  )
  assert.deepEqual(calls.at(-1), [
    '/api/v1/report-schedules/next-run?scheduleKind=monthly&localTime=09%3A00&timeZone=Europe%2FLondon&localMonthDay=31',
    'GET',
  ])
  for (const malformed of [
    { ...monthlyTiming, scheduleKind: 'yearly', localMonthDay: undefined },
    { ...monthlyTiming, localMonthDay: undefined },
    { ...monthlyTiming, localMonthDay: 0 },
    { ...monthlyTiming, localMonthDay: 32 },
    { ...monthlyTiming, localWeekday: 1 },
    { ...timing, localMonthDay: 31 },
    { scheduleKind: 'interval', timeZone: 'UTC' },
    { localTime: '09:00' },
    { ...timing, localWeekday: undefined },
    { ...timing, localWeekday: 7 },
    { ...timing, localTime: '9:00' },
    { ...timing, timeZone: '' },
    { ...timing, scheduleKind: 'daily' },
  ])
    await assert.rejects(list(malformed), JSON.stringify(malformed))

  assert.equal(
    reportRunInZone('2025-03-30T01:00:00Z', 'Europe/London'),
    'Sun, 30 Mar 2025, 02:00 Europe/London',
  )
  assert.equal(reportRunInZone('2025-03-30T01:00:00Z', 'Mars/Olympus'), null)
  assert.ok(reportTimeZones('Etc/GMT+5').includes('Etc/GMT+5'))
})

test('scheduled digest lists preserve their complete query when following a bounded cursor', async () => {
  const calls = []
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input) => {
      calls.push(String(input))
      return Response.json({ available: true, items: [], nextCursor: null })
    },
  })
  await client.listSchedules({
    search: 'schedule-1',
    type: 'software-inventory',
    sort: 'createdAt',
    direction: 'descending',
    cursor: 'opaque-next',
  })
  assert.equal(
    calls[0],
    '/api/v1/report-schedules?search=schedule-1&type=software-inventory&sort=createdAt&direction=descending&cursor=opaque-next',
  )
})

test('schedule management follows the reports.manage grant, not the role name', () => {
  const holding =
    (...granted) =>
    (capability) =>
      granted.includes(capability)
  assert.equal(mayManageReportSchedules(holding('reports.manage')), true)
  assert.equal(
    mayManageReportSchedules(holding('reports.read', 'reports.manage')),
    true,
  )
  assert.equal(mayManageReportSchedules(holding('reports.read')), false)
  assert.equal(mayManageReportSchedules(holding()), false)
})

test('read-only report roles can inspect schedules without mutation controls', () => {
  const markup = renderToStaticMarkup(
    createElement(SchedulePanel, {
      metadata: sampleMetadata(),
      schedules: [sampleSchedule()],
      available: true,
      reason: null,
      state: 'ready',
      selected: null,
      mutation: 'idle',
      message: null,
      filters: { sort: 'createdAt', direction: 'ascending' },
      nextCursor: null,
      mayManage: false,
      onFiltersChange: () => undefined,
      onSelect: () => undefined,
      onSave: async () => undefined,
      onDelete: () => undefined,
      onRetry: () => undefined,
      onLoadMore: () => undefined,
    }),
  )
  assert.match(markup, /Scheduled digests/)
  assert.match(markup, /Next delivery/)
  assert.doesNotMatch(markup, />Edit</)
  assert.doesNotMatch(markup, />Delete</)
  assert.doesNotMatch(markup, /New digest schedule/)
})

test('retention facts and metadata-derived windows remain literal and readable', () => {
  assert.equal(factPresentation(null), '—')
  assert.equal(
    factPresentation({ absent: ['package'] }),
    '{"absent":["package"]}',
  )
  assert.deepEqual(
    reportWindowFromSeconds(60, new Date('2026-08-02T00:00:00.000Z')),
    { start: '2026-08-01T23:59:00.000Z', end: '2026-08-02T00:00:00.000Z' },
  )
})

test('retention-incomplete notice is presented before report facts and read errors retain role-safe wording', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ReportDocumentView, {
        document: {
          ...sampleDocument(),
          availability: {
            complete: false,
            retentionHorizon: '2026-08-01T12:00:00.000Z',
            notice: 'The earliest requested state is no longer retained.',
          },
        },
      }),
    ),
  )
  assert.ok(
    markup.indexOf('This report is incomplete.') < markup.indexOf('example'),
  )
  assert.match(markup, /Retention horizon/)
  assert.match(markup, /aria-describedby="report-visible-export-scope"/)
  assert.match(
    markup,
    /id="report-visible-export-scope"[\s\S]*?1 row on this page/,
  )
  assert.equal(
    reportErrorMessage(new OwnerApiError(403), 'read'),
    'Your current session is not permitted to read reports.',
  )
  assert.equal(
    reportErrorMessage(new OwnerApiError(403), 'schedule'),
    'Your current session is not permitted to manage report schedules.',
  )
  assert.equal(
    reportErrorMessage(new OwnerApiError(409), 'schedule'),
    'This schedule changed before your update could be applied. Refresh it and try again.',
  )
})

function sampleDocument() {
  return {
    type: 'software-inventory',
    window: {
      start: '2026-08-01T00:00:00.000Z',
      end: '2026-08-02T00:00:00.000Z',
    },
    generatedAt: '2026-08-02T00:00:01.000Z',
    availability: { complete: true, notice: 'Complete.' },
    rows: [
      {
        kind: 'package-version',
        packageKind: 'formula',
        package: 'example',
        version: '1.0',
        deviceCount: 1,
        permitted: true,
      },
    ],
  }
}

test('the recipient picker reads masked contacts through the closed route', async () => {
  const calls = []
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input) => {
      calls.push(String(input))
      return Response.json({
        items: [{ emailIdentityId: 'contact-1', label: 'a***@example.test' }],
        nextCursor: null,
      })
    },
  })
  assert.deepEqual(await client.listRecipients(), [
    { emailIdentityId: 'contact-1', label: 'a***@example.test' },
  ])
  assert.deepEqual(calls, ['/api/v1/report-recipients'])
  const leaking = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          {
            emailIdentityId: 'contact-1',
            label: 'a***@example.test',
            address: 'a@example.test',
          },
        ],
        nextCursor: null,
      }),
  })
  await assert.rejects(() => leaking.listRecipients())
})

test('the recipient picker reads every page, a page with no contact included', async () => {
  const calls = []
  const pages = {
    '/api/v1/report-recipients': {
      items: [{ emailIdentityId: 'contact-1', label: 'b***@example.test' }],
      nextCursor: 'next+1',
    },
    '/api/v1/report-recipients?cursor=next%2B1': {
      items: [],
      nextCursor: 'next2',
    },
    '/api/v1/report-recipients?cursor=next2': {
      items: [{ emailIdentityId: 'contact-2', label: 'a***@example.test' }],
      nextCursor: null,
    },
  }
  const read = (reply) =>
    createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async (input) => {
        calls.push(String(input))
        return reply(String(input))
      },
    }).listRecipients()
  assert.deepEqual(await read((path) => Response.json(pages[path])), [
    { emailIdentityId: 'contact-2', label: 'a***@example.test' },
    { emailIdentityId: 'contact-1', label: 'b***@example.test' },
  ])
  assert.deepEqual(calls, Object.keys(pages))
  // A list that does not end, or that stops part way, is never returned.
  await assert.rejects(() =>
    read(() => Response.json({ items: [], nextCursor: 'again' })),
  )
  await assert.rejects(() =>
    read((path) =>
      path.endsWith('next2')
        ? Response.json({}, { status: 503 })
        : Response.json(pages[path]),
    ),
  )
  for (const nextCursor of [undefined, '', 1])
    await assert.rejects(() =>
      read(() => Response.json({ items: [], nextCursor })),
    )
})

function managePanel(overrides) {
  return createElement(SchedulePanel, {
    metadata: sampleMetadata(),
    schedules: [],
    available: true,
    reason: null,
    state: 'ready',
    selected: null,
    mutation: 'idle',
    message: null,
    filters: { sort: 'createdAt', direction: 'descending' },
    nextCursor: null,
    mayManage: true,
    recipientOptions: [],
    onFiltersChange: () => undefined,
    onSelect: () => undefined,
    onSave: async () => undefined,
    onDelete: () => undefined,
    onRetry: () => undefined,
    onLoadMore: () => undefined,
    ...overrides,
  })
}

function previewReports() {
  const { root, build } = server.config
  const entry = resolve(root, build.outDir, 'index.html')
  assert.ok(
    existsSync(entry),
    `Missing console bundle at ${entry}. Run just build-web from the repository root before the mounted Reports tests.`,
  )
  return preview({
    preview: { host: '127.0.0.1', port: 0, strictPort: true },
  })
}

test(
  'the mounted Reports editor explains an empty recipient picker',
  { timeout: 60_000 },
  async () => {
    const consoleServer = await previewReports()
    const initialContacts = Promise.withResolvers()
    const retriedContacts = Promise.withResolvers()
    let contacts = initialContacts.promise
    let browser
    try {
      const origin = `http://127.0.0.1:${consoleServer.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      const scheduleWrites = []
      const saved = {
        ...sampleSchedule(),
        recipients: [
          { emailIdentityId: 'retired-contact', delivery: 'unavailable' },
        ],
      }
      const replacement = {
        emailIdentityId: 'contact-2',
        label: 'b***@example.test',
      }
      await context.route('**/*', async (route) => {
        const request = route.request()
        const { origin: requestOrigin, pathname } = new URL(request.url())
        if (requestOrigin !== origin) return route.abort()
        if (!pathname.startsWith('/api/')) return route.continue()
        if (request.method() !== 'GET') {
          if (pathname.startsWith('/api/v1/report-schedules'))
            scheduleWrites.push(request.method())
          return route.fulfill({ status: 405 })
        }
        switch (pathname) {
          case '/api/v1/session':
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: 'Fixture operator',
                role: 'owner',
                ownerAuthority: true,
                scope: 'general',
                capabilities: [
                  'operations.read',
                  'reports.read',
                  'reports.manage',
                ],
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          case '/api/v1/reports':
            return route.fulfill({ json: sampleMetadata() })
          case '/api/v1/report-schedules':
            return route.fulfill({
              json: { available: true, items: [saved], nextCursor: null },
            })
          case '/api/v1/report-recipients':
            return route.fulfill(await contacts)
          default:
            return route.fulfill({ status: 404 })
        }
      })

      await page.goto(`${origin}/activity`)
      await page
        .getByRole('navigation', { name: 'Activity navigation' })
        .getByRole('link', { name: 'Reports', exact: true })
        .click()
      await expect(page).toHaveURL(`${origin}/activity/reports`)

      await expect(
        page.getByRole('button', { name: 'View report' }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'New digest schedule' }),
      ).toHaveCount(0)
      await page
        .getByRole('link', { name: 'Scheduled digests', exact: true })
        .click()
      await expect(page).toHaveURL(`${origin}/activity/reports?view=schedules`)
      await expect(
        page.getByRole('button', { name: 'View report' }),
      ).toHaveCount(0)
      await page.getByRole('button', { name: 'New digest schedule' }).click()
      const editor = page.getByRole('dialog', { name: 'New digest schedule' })
      const recipients = editor.getByRole('group', { name: 'Recipients' })
      const loading = recipients.getByText('Loading contacts…', { exact: true })
      const failed = recipients.getByText('Contacts could not be loaded.')
      // Find the actual ready-empty message on both the base and the fix.
      const empty = recipients.getByText(
        /^No (?:eligible email|verified) contacts are available/u,
      )
      const create = editor.getByRole('button', { name: 'Create schedule' })
      await expect(loading).toBeVisible()
      await expect(empty).toHaveCount(0)
      initialContacts.resolve({ status: 503, json: {} })
      await expect(failed).toBeVisible()
      await expect(empty).toHaveCount(0)
      contacts = retriedContacts.promise
      await recipients
        .getByRole('button', { name: 'Load contacts again' })
        .click()
      await expect(loading).toBeVisible()
      retriedContacts.resolve({ json: { items: [], nextCursor: null } })
      await expect(loading).toHaveCount(0)
      await expect(failed).toHaveCount(0)
      await expect(recipients.getByRole('checkbox')).toHaveCount(0)
      await expect(create).toBeDisabled()
      await expect(empty).toBeVisible()
      await expect(empty).toHaveText(
        'No eligible email contacts are available. Recipients need an active console role and a valid email from your identity provider. ' +
          'Addresses marked unverified are not used. After the provider corrects the address, ask the user to sign in again.',
      )

      contacts = Promise.resolve({
        json: { items: [replacement], nextCursor: null },
      })
      await page.reload()
      await page.getByRole('button', { name: 'Edit', exact: true }).click()
      const edit = page.getByRole('dialog', { name: 'Edit digest schedule' })
      const choices = edit.getByRole('group', { name: 'Recipients' })
      const save = edit.getByRole('button', { name: 'Save schedule' })
      await expect(choices.getByRole('status')).toContainText(
        'Delivery unavailable for 1 saved recipient(s). Select a replacement.',
      )
      const maskedChoice = choices.getByRole('checkbox', {
        name: replacement.label,
        exact: true,
      })
      await expect(maskedChoice).toBeVisible()
      await expect(choices.getByRole('checkbox')).toHaveCount(1)
      await expect(maskedChoice).not.toBeChecked()
      await expect(save).toBeDisabled()
      await maskedChoice.check()
      await expect(save).toBeEnabled()
      assert.deepEqual(scheduleWrites, [])
    } finally {
      initialContacts.resolve({ status: 503, json: {} })
      retriedContacts.resolve({ status: 503, json: {} })
      try {
        await browser?.close()
      } finally {
        await consoleServer.close()
      }
    }
  },
)

test('schedule recipients are picked from verified contacts, not typed as IDs', () => {
  // The editor is a dialog that opens on a selected schedule, so open one.
  const markup = renderToStaticMarkup(
    managePanel({
      selected: sampleSchedule(),
      recipientOptions: [
        { emailIdentityId: 'contact-1', label: 'a***@example.test' },
        { emailIdentityId: 'contact-2', label: 'b***@example.test' },
      ],
    }),
  )
  assert.match(markup, /type="checkbox"/)
  assert.match(markup, /a\*\*\*@example\.test/)
  assert.doesNotMatch(markup, /email identity IDs/i)
})

test('a schedule with a retired contact shows delivery unavailable and needs reselection', () => {
  const schedule = {
    ...sampleSchedule(),
    recipients: [
      { emailIdentityId: 'retired-contact', delivery: 'unavailable' },
    ],
  }
  const summary = renderToStaticMarkup(
    managePanel({ schedules: [schedule], mayManage: false }),
  )
  assert.match(summary, /delivery unavailable for 1/i)
  const editing = renderToStaticMarkup(
    managePanel({
      schedules: [schedule],
      selected: schedule,
      recipientOptions: [
        { emailIdentityId: 'contact-2', label: 'b***@example.test' },
      ],
    }),
  )
  assert.match(editing, /Delivery unavailable for 1 saved recipient/)
  assert.doesNotMatch(editing, /checked=""/)
  assert.match(editing, /<button[^>]*disabled=""[^>]*>Save schedule/)
})

test('schedule panel and editor display and prefill the attachCsv setting', () => {
  const attached = { ...sampleSchedule(), attachCsv: true }
  const tableMarkup = renderToStaticMarkup(
    managePanel({
      schedules: [sampleSchedule(), attached],
      mayManage: false,
    }),
  )
  assert.match(tableMarkup, /CSV attachment/)
  assert.match(tableMarkup, /Headlines only/)
  assert.match(tableMarkup, /Attached/)

  const uncheckedDialog = renderToStaticMarkup(
    managePanel({
      schedules: [sampleSchedule()],
      selected: sampleSchedule(),
      recipientOptions: [
        { emailIdentityId: 'email-identity-1', label: 'a***@example.test' },
      ],
    }),
  )
  assert.match(uncheckedDialog, /id="report-schedule-attach-csv"/)
  assert.match(uncheckedDialog, /Attach CSV file/)

  const checkedDialog = renderToStaticMarkup(
    managePanel({
      schedules: [attached],
      selected: attached,
      recipientOptions: [
        { emailIdentityId: 'email-identity-1', label: 'a***@example.test' },
      ],
    }),
  )
  assert.match(
    checkedDialog,
    /id="report-schedule-attach-csv"[^>]*checked=""|checked=""[^>]*id="report-schedule-attach-csv"/,
  )
})

test(
  'the mounted Reports editor creates and updates a schedule with CSV attachment',
  { timeout: 60_000 },
  async () => {
    const consoleServer = await previewReports()
    let browser
    try {
      const origin = `http://127.0.0.1:${consoleServer.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      const contact = {
        emailIdentityId: 'contact-1',
        label: 'a***@example.test',
      }
      const writes = []
      let currentSchedule = null
      let failRefresh = false
      await context.route('**/*', async (route) => {
        const request = route.request()
        const { origin: requestOrigin, pathname } = new URL(request.url())
        if (requestOrigin !== origin) return route.abort()
        if (!pathname.startsWith('/api/')) return route.continue()
        if (
          request.method() === 'POST' &&
          pathname === '/api/v1/report-schedules'
        ) {
          const payload = JSON.parse(request.postData() ?? '{}')
          writes.push({ method: 'POST', payload })
          currentSchedule = {
            ...sampleSchedule(),
            attachCsv: Boolean(payload.attachCsv),
            recipients: [
              {
                emailIdentityId: contact.emailIdentityId,
                delivery: 'available',
              },
            ],
          }
          return route.fulfill({ status: 200, json: currentSchedule })
        }
        if (
          request.method() === 'PUT' &&
          pathname === `/api/v1/report-schedules/${sampleSchedule().id}`
        ) {
          const payload = JSON.parse(request.postData() ?? '{}')
          writes.push({ method: 'PUT', payload })
          currentSchedule = {
            ...currentSchedule,
            attachCsv: Boolean(payload.attachCsv),
            updatedAt: '2026-08-01T01:00:00Z',
          }
          return route.fulfill({ status: 200, json: currentSchedule })
        }
        if (
          request.method() === 'DELETE' &&
          pathname === `/api/v1/report-schedules/${sampleSchedule().id}`
        ) {
          currentSchedule = null
          failRefresh = true
          return route.fulfill({ status: 204 })
        }
        if (request.method() !== 'GET') return route.fulfill({ status: 405 })
        if (pathname === '/api/v1/report-schedules' && failRefresh) {
          failRefresh = false
          return route.fulfill({ status: 503 })
        }
        switch (pathname) {
          case '/api/v1/session':
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: 'Fixture operator',
                role: 'owner',
                ownerAuthority: true,
                scope: 'general',
                capabilities: [
                  'operations.read',
                  'reports.read',
                  'reports.manage',
                ],
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          case '/api/v1/reports':
            return route.fulfill({ json: sampleMetadata() })
          case '/api/v1/report-schedules':
            return route.fulfill({
              json: {
                available: true,
                items: currentSchedule === null ? [] : [currentSchedule],
                nextCursor: null,
              },
            })
          case '/api/v1/report-recipients':
            return route.fulfill({
              json: { items: [contact], nextCursor: null },
            })
          default:
            return route.fulfill({ status: 404 })
        }
      })

      await page.goto(`${origin}/activity`)
      await page
        .getByRole('navigation', { name: 'Activity navigation' })
        .getByRole('link', { name: 'Reports', exact: true })
        .click()
      await expect(page).toHaveURL(`${origin}/activity/reports`)

      await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1)
      await expect(
        page.getByRole('button', { name: 'About this page' }),
      ).toBeVisible()
      await expect(
        page.getByRole('button', { name: 'View report' }),
      ).toBeVisible()
      await expect(
        page.getByRole('heading', { name: 'Report', exact: true }),
      ).toHaveCount(0)
      await expect(
        page.getByRole('button', { name: 'New digest schedule' }),
      ).toHaveCount(0)
      await page
        .getByRole('link', { name: 'Scheduled digests', exact: true })
        .click()
      await expect(page).toHaveURL(`${origin}/activity/reports?view=schedules`)
      await expect(
        page.getByRole('button', { name: 'View report' }),
      ).toHaveCount(0)
      await page.getByRole('button', { name: 'New digest schedule' }).click()
      const createDialog = page.getByRole('dialog', {
        name: 'New digest schedule',
      })
      const createToggle = createDialog.getByRole('checkbox', {
        name: 'Attach CSV file',
      })
      await expect(createToggle).not.toBeChecked()
      await createToggle.check()
      await createDialog
        .getByRole('group', { name: 'Recipients' })
        .getByRole('checkbox', { name: contact.label, exact: true })
        .check()
      await createDialog
        .getByRole('button', { name: 'Create schedule' })
        .click()
      await expect(createDialog).toHaveCount(0)
      assert.equal(writes[0]?.method, 'POST')
      assert.equal(writes[0]?.payload.attachCsv, true)
      const digestTable = page.getByRole('table', { name: 'Scheduled digests' })
      await expect(digestTable).toContainText('Attached')
      await expect(page.getByRole('heading', { level: 1 })).toHaveCount(1)
      await expect(
        page.getByRole('heading', { name: 'Report', exact: true }),
      ).toHaveCount(0)
      const created = digestTable.getByRole('columnheader', { name: 'Created' })
      await expect(created).toHaveAttribute('aria-sort', 'descending')
      const scheduledRead = page.waitForResponse((response) => {
        const url = new URL(response.url())
        return (
          url.pathname === '/api/v1/report-schedules' &&
          url.searchParams.get('sort') === 'createdAt' &&
          url.searchParams.get('direction') === 'ascending'
        )
      })
      await created.getByRole('button').click()
      assert.equal((await scheduledRead).status(), 200)
      await expect(created).toHaveAttribute('aria-sort', 'ascending')
      assert.equal(new URL(page.url()).searchParams.get('view'), 'schedules')

      await page.getByRole('button', { name: 'Edit', exact: true }).click()
      const editDialog = page.getByRole('dialog', {
        name: 'Edit digest schedule',
      })
      const editToggle = editDialog.getByRole('checkbox', {
        name: 'Attach CSV file',
      })
      await expect(editToggle).toBeChecked()
      await editToggle.uncheck()
      await editDialog.getByRole('button', { name: 'Save schedule' }).click()
      await expect(editDialog).toHaveCount(0)
      assert.equal(writes[1]?.method, 'PUT')
      assert.equal(writes[1]?.payload.attachCsv, false)
      await expect(
        page.getByRole('table', { name: 'Scheduled digests' }),
      ).toContainText('Headlines only')

      const retry = page.getByRole('button', { name: 'Try again' })
      await page.getByRole('button', { name: 'Edit', exact: true }).click()
      await editToggle.check()
      failRefresh = true
      await editDialog.getByRole('button', { name: 'Save schedule' }).click()
      await expect(editDialog).toHaveCount(0)
      await expect(page.getByText(/Schedule updated\./u)).toBeVisible()
      await retry.click()
      await expect(
        page.getByRole('table', { name: 'Scheduled digests' }),
      ).toContainText('Attached')

      await page.getByRole('button', { name: 'Delete', exact: true }).click()
      const confirm = page.getByRole('button', {
        name: 'Delete schedule',
        exact: true,
      })
      await confirm.click()
      await expect(confirm).toHaveCount(0)
      await expect(page.getByText(/Schedule deleted\./u)).toBeVisible()
      await retry.click()
      await expect(page.getByText('No scheduled digests')).toBeVisible()
      await page.getByRole('button', { name: 'New digest schedule' }).click()
      await createDialog
        .getByRole('group', { name: 'Recipients' })
        .getByRole('checkbox', { name: contact.label, exact: true })
        .check()
      failRefresh = true
      await createDialog
        .getByRole('button', { name: 'Create schedule' })
        .click()
      await expect(page.getByText(/Schedule created\./u)).toBeVisible()
      await retry.click()
      await expect(createDialog).toHaveCount(0)
      await expect(
        page.getByRole('table', { name: 'Scheduled digests' }),
      ).toContainText('Headlines only')
      assert.deepEqual(
        writes.map((write) => write.method),
        ['POST', 'PUT', 'PUT', 'POST'],
      )
      const searchRequest = page.waitForRequest((request) => {
        const url = new URL(request.url())
        return (
          url.pathname === '/api/v1/report-schedules' &&
          url.searchParams.has('search')
        )
      })
      await page.locator('#report-schedule-search').fill('R&D + support')
      assert.equal(
        new URL((await searchRequest).url()).searchParams.get('search'),
        'R&D + support',
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await consoleServer.close()
      }
    }
  },
)

test('an eligible saved recipient that is not listed stays selected, and an ineligible one is still reported', () => {
  const schedule = {
    ...sampleSchedule(),
    recipients: [
      { emailIdentityId: 'contact-2', delivery: 'available' },
      { emailIdentityId: 'contact-60', delivery: 'available' },
      { emailIdentityId: 'retired-contact', delivery: 'unavailable' },
    ],
  }
  const listed = [
    { emailIdentityId: 'contact-2', label: 'b***@example.test' },
    // Listed, yet the server resolved the saved recipient as ineligible.
    { emailIdentityId: 'retired-contact', label: 'r***@example.test' },
  ]
  for (const recipientsState of ['loading', 'failed', 'ready']) {
    const editing = renderToStaticMarkup(
      managePanel({
        schedules: [schedule],
        selected: schedule,
        recipientOptions: listed,
        recipientsState,
      }),
    )
    assert.equal(editing.match(/checked=""/g)?.length, 2)
    assert.match(editing, /checked=""\/> b\*\*\*@example\.test/)
    assert.match(editing, /checked=""\/> [^<]*contact-60/)
    assert.match(editing, /type="checkbox"\/> r\*\*\*@example\.test/)
    assert.match(editing, /Delivery unavailable for 1 saved recipient/)
    assert.equal(
      /Contacts could not be loaded/.test(editing),
      recipientsState === 'failed',
    )
  }
})

test('a schedule shows the outcome of its latest digest, suppression included', () => {
  const summary = (lastDigest) =>
    renderToStaticMarkup(
      managePanel({
        schedules: [{ ...sampleSchedule(), lastDigest }],
        mayManage: false,
      }),
    )
  const digest = {
    dueAt: '2026-08-01T12:00:00Z',
    sent: 2,
    failed: 0,
    suppressed: 1,
    pending: 0,
  }
  assert.match(
    summary(digest),
    /Last digest[\s\S]*2 sent, 1 suppressed \(recipient no longer eligible\)/,
  )
  assert.match(
    summary({ ...digest, sent: 0, suppressed: 0, failed: 1, pending: 3 }),
    /1 failed, 3 pending/,
  )
  assert.match(summary(null), /Last digest[\s\S]*None yet/)
})

test('the schedule decoder admits only a closed digest outcome', async () => {
  const digest = {
    dueAt: '2026-08-01T12:00:00Z',
    sent: 0,
    failed: 0,
    suppressed: 1,
    pending: 0,
  }
  const list = (lastDigest) =>
    createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json({
          available: true,
          items: [{ ...sampleSchedule(), lastDigest }],
          nextCursor: null,
        }),
    }).listSchedules()
  assert.deepEqual((await list(digest)).items[0].lastDigest, digest)
  assert.equal((await list(null)).items[0].lastDigest, null)
  for (const invalid of [
    undefined,
    { ...digest, suppressed: -1 },
    { ...digest, sent: 1.5 },
    { ...digest, dueAt: 'not-a-time' },
    { ...digest, extra: 1 },
  ])
    await assert.rejects(list(invalid))
})

function sampleSchedule() {
  return {
    id: 'schedule-1',
    types: ['compliance-posture'],
    windowSeconds: 604800,
    cadenceSeconds: 86400,
    attachCsv: false,
    recipients: [
      { emailIdentityId: 'email-identity-1', delivery: 'available' },
    ],
    nextDueAt: '2026-08-02T00:00:00Z',
    lastDigest: null,
    createdAt: '2026-08-01T00:00:00Z',
    updatedAt: '2026-08-01T00:00:00Z',
  }
}

function sampleMetadata() {
  return {
    types: [
      'compliance-posture',
      'software-inventory',
      'policy-violations',
      'operation-outcomes',
      'endpoint-update-variants',
    ],
    limits: {
      maximumWindowSeconds: 31536000,
      maximumRowsPerReport: 100000,
      maximumExportBytes: 10485760,
      scheduleCadenceMinimumSeconds: 3600,
      maximumRecipientsPerSchedule: 50,
      defaultWindowSeconds: 604800,
      defaultScheduleCadenceSeconds: 86400,
    },
  }
}

function patchPopulation(overrides = {}) {
  return {
    affectedDevices: 1,
    outdatedDevices: 1,
    fixedDevices: 0,
    removedDevices: 0,
    insufficientEvidenceDevices: 1,
    overdueDevices: 2,
    criticalDevices: 2,
    highDevices: 0,
    mediumDevices: 0,
    lowDevices: 0,
    unratedDevices: 0,
    ...overrides,
  }
}

function patchFindings(overrides = {}) {
  return {
    openFindings: 2,
    overdueFindings: 2,
    fixedFindings: 2,
    removedFindings: 1,
    insufficientEvidenceFindings: 1,
    timeToPatchDenominator: 2,
    medianTimeToPatchSeconds: 86400,
    p90TimeToPatchSeconds: 518400,
    ...overrides,
  }
}

function samplePatchDocument() {
  return {
    type: 'patch-compliance',
    window: {
      start: '2026-08-01T00:00:00.000Z',
      end: '2026-08-02T00:00:00.000Z',
    },
    generatedAt: '2026-08-02T00:00:01.000Z',
    availability: { complete: true, notice: '' },
    rows: [
      {
        kind: 'coverage',
        detectionClock: 'advisory-refresh',
        availabilityClock: 'first-observed',
        advisoryRefreshCompletedAt: '2026-08-01T23:00:00Z',
        advisoryProviderState: 'available',
        devices: 3,
        devicesStoppedReporting: 1,
        stoppedReportingAfterSeconds: 604800,
      },
      { kind: 'fleet', devices: 3, ...patchFindings(), ...patchPopulation() },
      {
        kind: 'severity',
        severity: 'critical',
        deadlineDays: 15,
        ...patchFindings({
          fixedFindings: 0,
          timeToPatchDenominator: 0,
          medianTimeToPatchSeconds: null,
          p90TimeToPatchSeconds: null,
        }),
      },
      {
        kind: 'severity',
        severity: 'unrated',
        deadlineDays: null,
        ...patchFindings({
          openFindings: 0,
          overdueFindings: 0,
          timeToPatchDenominator: 0,
          medianTimeToPatchSeconds: null,
          p90TimeToPatchSeconds: null,
        }),
      },
      {
        kind: 'group',
        groupID: 'group-1',
        groupName: 'Design',
        devices: 1,
        ...patchPopulation(),
      },
      {
        kind: 'package',
        packageKind: 'formula',
        package: 'homebrew/core/curl',
        devices: 2,
        newerVersions: ['8.5'],
        newerVersionFirstObservedAt: '2026-07-27T00:00:00Z',
        daysSinceNewerVersion: 6,
        availabilityClock: 'first-observed',
        ...patchPopulation(),
      },
      {
        kind: 'overdue-finding',
        deviceID: 'device-1',
        deviceName: 'Lab Mac',
        packageKind: 'formula',
        package: 'homebrew/core/curl',
        advisoryID: 'OSV-CURL',
        severity: 'critical',
        installedVersions: ['8.0'],
        firstDetectedAt: '2026-07-13T00:00:00Z',
        deadlineAt: '2026-07-28T00:00:00Z',
        daysOverdue: 5,
        evidence: 'stopped-reporting',
      },
    ],
  }
}

test('patch-compliance documents parse every closed record type and refuse a guessed value', async (context) => {
  const document = samplePatchDocument()
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json(document),
  })
  const parsed = await client.getReport('patch-compliance', document.window)
  assert.equal(parsed.rows.length, document.rows.length)
  assert.deepEqual(
    reportVisibleColumns(parsed, 'overdue-finding').slice(0, 6),
    ['kind', 'deviceName', 'packageKind', 'package', 'advisoryID', 'severity'],
  )
  assert.deepEqual(
    reportVisibleColumns(parsed, ''),
    reportColumns(parsed),
    'with no record type chosen every column shows',
  )
  const overdue = reportRows(parsed).find(
    (row) => row.kind === 'overdue-finding',
  )
  assert.equal(overdue.installedVersions, '8.0')
  assert.equal(factPresentation([]), '—')
  assert.equal(
    reportDocumentPage(parsed, {
      search: 'stopped-reporting',
      kind: 'overdue-finding',
      sort: 'daysOverdue',
      direction: 'descending',
      page: 0,
    }).total,
    1,
  )

  const mutate = (index, change) => ({
    ...document,
    rows: document.rows.map((row, position) =>
      position === index ? { ...row, ...change } : row,
    ),
  })
  const unknownDetection = mutate(6, {
    evidence: 'first-detection-unknown',
    firstDetectedAt: null,
    deadlineAt: null,
    daysOverdue: null,
  })
  const incomplete = await createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json(unknownDetection),
  }).getReport('patch-compliance', document.window)
  const unknownOverdue = reportRows(incomplete).find(
    (row) => row.kind === 'overdue-finding',
  )
  assert.equal(unknownOverdue.evidence, 'first-detection-unknown')
  assert.equal(unknownOverdue.firstDetectedAt, '—')
  assert.equal(unknownOverdue.deadlineAt, '—')
  assert.equal(unknownOverdue.daysOverdue, '—')

  const malformed = [
    // A median without a single measured fix would be invented.
    [
      'median without a denominator',
      mutate(2, { medianTimeToPatchSeconds: 1 }),
    ],
    ['a missing percentile', mutate(1, { p90TimeToPatchSeconds: undefined })],
    ['unrated finding with a deadline', mutate(3, { deadlineDays: 30 })],
    ['graded severity without a deadline', mutate(2, { deadlineDays: null })],
    [
      'days since without a first observation',
      mutate(5, { newerVersionFirstObservedAt: null }),
    ],
    [
      'an availability clock other than first observed',
      mutate(5, { availabilityClock: 'release-date' }),
    ],
    ['an unknown evidence state', mutate(6, { evidence: 'assumed-patched' })],
    [
      'an unknown first detection with exact times',
      mutate(6, { evidence: 'first-detection-unknown' }),
    ],
    [
      'a known first detection without a timestamp',
      mutate(6, { firstDetectedAt: null }),
    ],
    ['a negative count', mutate(4, { fixedDevices: -1 })],
    ['an extra field', mutate(6, { deviceSerial: 'C02' })],
    ['an unknown record type', mutate(4, { kind: 'compliant-device' })],
  ]
  for (const [name, body] of malformed)
    await context.test(name, async () => {
      const invalid = createReportsApiClient({
        cookies: () => '__Host-brewmdm-csrf=csrf-token',
        fetch: async () => Response.json(JSON.parse(JSON.stringify(body))),
      })
      await assert.rejects(
        invalid.getReport('patch-compliance', document.window),
        (error) =>
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'invalid-response',
      )
    })
})

function sampleTitlePatchDocument() {
  const sample = samplePatchDocument()
  const title = {
    kind: 'title',
    title: 'Fixture App',
    titleId: 'fixture-title-one',
    bundleId: 'com.example.fixture',
    latestAdmittedVersion: '2.0',
    firstAdmittedAt: sample.window.start,
    upstreamVersion: null,
    upstreamFirstObservedAt: null,
    upstreamPublishedAt: null,
    assignedTargets: 2,
    eligibleMacs: 2,
    pinnedMatches: 0,
    desiredMatches: 0,
    olderThanDesired: 0,
    newerThanDesired: 0,
    requiredMissing: 2,
    incomparableToDesired: 0,
    unknownDesiredPosition: 0,
    olderThanCatalogue: 0,
    unknownInventory: 0,
    pendingDeliveries: 2,
  }
  const dispatch = '2026-08-01T08:59:01.123Z'
  const acknowledgement = '2026-08-01T08:59:04.321Z'
  const device = {
    kind: 'assigned-mac',
    title: title.title,
    titleId: title.titleId,
    enrolmentId: 'fixture-mac-one',
    assignmentPolicy: 'fixed',
    assignmentState: 'resolved',
    desiredRevisionNumber: 1,
    desiredRevisionId: 'fixture-revision',
    desiredVersion: '1.0',
    desiredPosition: 'required-missing',
    cataloguePosition: 'required-missing',
    inventoryState: 'absent',
    daysBehindCatalogue: null,
    observationSource: 'authenticated-installed-application-list',
    policyDeadlineState: 'unknown',
    deliveryPending: true,
    ineligibleReason: null,
    installedVersion: null,
    observedAt: sample.window.start,
    confirmedInstalledAt: null,
    attemptRevisionId: 'fixture-revision',
    commandState: 'answered',
    queuedAt: '2026-08-01T08:58:00Z',
    acknowledgementState: 'acknowledged',
    acknowledgedAt: acknowledgement,
    lastDispatchedAt: dispatch,
  }
  const document = {
    ...sample,
    type: 'title-patch',
    rows: [
      title,
      device,
      {
        ...device,
        enrolmentId: 'fixture-mac-queued',
        commandState: 'queued',
        acknowledgementState: 'awaiting',
        acknowledgedAt: null,
        lastDispatchedAt: null,
      },
      {
        ...device,
        title: 'Other App',
        titleId: 'fixture-title-two',
        enrolmentId: 'fixture-mac-two',
      },
    ],
  }
  return { document, title, dispatch, acknowledgement }
}

test('custom attribute inventory distinguishes stale, failed and missing observations', async () => {
  const base = sampleDocument()
  const row = {
    kind: 'custom-attribute',
    deviceName: 'Fixture Mac',
    deviceID: 'fixture-mac',
    attributeName: 'Cycle count',
    definitionId: 'fixture-definition',
    valueType: 'integer',
    source: 'unknown',
    value: 0,
    state: 'stale',
    masked: false,
    observedAt: '2026-08-01T07:00:00Z',
    lastAttemptAt: '2026-08-01T08:00:00Z',
    lastError: 'timed-out',
  }
  const failed = {
    ...row,
    deviceID: 'fixture-failed',
    source: 'script',
    value: null,
    observedAt: null,
    state: 'failed',
  }
  const missing = {
    ...failed,
    deviceID: 'fixture-missing',
    lastError: null,
    lastAttemptAt: null,
    state: 'no-value',
  }
  const hidden = {
    ...row,
    deviceID: 'fixture-hidden',
    attributeName: 'Private key',
    source: 'agent',
    value: null,
    state: 'current',
    masked: true,
    lastAttemptAt: null,
    lastError: null,
  }
  const read = (rows, availability = base.availability) =>
    createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json({
          ...base,
          type: 'custom-attributes',
          rows,
          availability,
        }),
    }).getReport('custom-attributes', base.window)
  const render = (document) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/activity/reports?type=custom-attributes'] },
        createElement(ReportDocumentView, { document }),
      ),
    )
  const document = await read([row, failed, missing, hidden], {
    complete: false,
    notice: 'Report row limit reached.',
  })
  assert.deepEqual(
    reportRows(document).map(({ value, state, source }) => [
      value,
      state,
      source,
    ]),
    [
      ['0', 'stale', 'unknown'],
      ['—', 'failed', 'script'],
      ['—', 'no-value', 'script'],
      ['Masked', 'current', 'agent'],
    ],
  )
  const html = render(document)
  assert.match(html, /This is a partial report/u)
  assert.match(html, /not which values can drive policy/u)
  assert.match(
    render(await read([])),
    /No custom attribute observations to report/u,
  )
  await assert.rejects(
    read([{ ...row, value: '0' }]),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('title patch presents the first observation alongside the upstream version', async () => {
  const { document, title } = sampleTitlePatchDocument()
  const upstreamFirstObservedAt = '2026-08-01T07:35:19.456Z'
  let row = title
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ ...document, rows: [row] }),
  })
  const getReport = () => client.getReport('title-patch', document.window)
  const render = (data) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/activity/reports?type=title-patch'] },
        createElement(ReportDocumentView, { document: data }),
      ),
    )

  const undiscovered = await getReport()
  assert.equal(undiscovered.rows[0].upstreamFirstObservedAt, null)
  const body = render(undiscovered).match(/<tbody\b[^>]*>(.*?)<\/tbody>/su)
  assert.ok(body)
  assert.equal([...body[1].matchAll(/<time\b/gu)].length, 1)
  row = { ...title, upstreamVersion: '2.1.0', upstreamFirstObservedAt }
  const html = render(await getReport())
  assert.match(html, /First observed by BrewMDM/u)
  assert.match(html, />2\.1\.0</u)
  assert.ok(html.includes(`dateTime="${upstreamFirstObservedAt}"`))
  assert.doesNotMatch(html, /Published by vendor/u)

  for (const invalid of ['not-a-time', null]) {
    row = { ...row, upstreamFirstObservedAt: invalid }
    await assert.rejects(
      getReport(),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('title report keeps unknown patcher progress separate from inventory', async () => {
  const { document } = sampleTitlePatchDocument()
  const detail = {
    ...document.rows[1],
    assignmentPolicy: 'patcher',
    desiredRevisionNumber: null,
    desiredRevisionId: null,
    desiredVersion: '1.3.0',
    desiredPosition: 'newer',
    cataloguePosition: 'newer',
    inventoryState: 'reported',
    installedVersion: '1.4.0',
    deliveryPending: false,
    attemptRevisionId: null,
    commandState: null,
    queuedAt: null,
    acknowledgementState: null,
    acknowledgedAt: null,
    lastDispatchedAt: null,
    patcherClaimState: 'active',
    patcherInstallMode: 'update',
    patcherRelease: '4.0.0',
    patcherProgress: 'unknown',
    patcherObservedAt: null,
    patcherDetail: null,
  }
  const read = (row) =>
    createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () => Response.json({ ...document, rows: [row] }),
    }).getReport('title-patch', document.window)
  const parsed = await read(detail)
  assert.deepEqual(parsed.rows, [detail])
  assert.deepEqual(
    reportRows(parsed).map((row) => [
      row.patcherProgress,
      row.installedVersion,
    ]),
    [['unknown', '1.4.0']],
  )
  assert.ok(
    reportVisibleColumns(parsed, 'assigned-mac').includes('patcherProgress'),
  )
  // A Mac that could not install what the title waits on has no claim yet.
  const failedRollout = {
    ...detail,
    patcherClaimState: 'not-started',
    patcherRelease: '4.1.0-160',
    desiredVersion: null,
    desiredPosition: 'not-applicable',
    cataloguePosition: 'not-applicable',
    daysBehindCatalogue: null,
    confirmedInstalledAt: null,
    patcherFailureReason: 'definitions-install-failed',
    patcherFailureDetail: 'NSOSStatusErrorDomain -67050',
    patcherFailedAt: document.generatedAt,
  }
  const failed = await read(failedRollout)
  assert.deepEqual(failed.rows, [failedRollout])
  assert.ok(
    reportVisibleColumns(failed, 'assigned-mac').includes(
      'patcherFailureDetail',
    ),
  )
  await assert.rejects(
    read({ ...failedRollout, patcherFailedAt: 'soon' }),
    ConsoleAPIError,
  )
  const reserved = {
    ...detail,
    patcherClaimState: 'reserved',
    patcherRelease: '4.1.0-160',
    desiredVersion: null,
    desiredPosition: 'not-applicable',
    cataloguePosition: 'not-applicable',
    daysBehindCatalogue: null,
    confirmedInstalledAt: null,
  }
  const held = await read(reserved)
  const heldHtml = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {
        initialEntries: [
          '/activity/reports?type=title-patch&reportKind=assigned-mac&reportColumns=all',
        ],
      },
      createElement(ReportDocumentView, { document: held }),
    ),
  )
  assert.match(heldHtml, />reserved</u)
  assert.match(heldHtml, />1\.4\.0</u)
  const observed = {
    ...detail,
    patcherObservedAt: document.generatedAt,
    inventoryState: 'stale',
    desiredPosition: 'unknown',
    cataloguePosition: 'unknown',
  }
  for (const stage of [
    'detected',
    'staged',
    'deferred',
    'attempted',
    'failed',
  ]) {
    const data = await read({ ...observed, patcherProgress: stage })
    const html = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        {
          initialEntries: [
            '/activity/reports?type=title-patch&reportKind=assigned-mac&reportColumns=all',
          ],
        },
        createElement(ReportDocumentView, { document: data }),
      ),
    )
    assert.ok(html.includes(`>${stage}<`))
    assert.ok(html.includes(`dateTime="${document.generatedAt}"`))
    assert.match(html, />stale</u)
    assert.match(html, />1\.4\.0</u)
  }
  const changed = {
    ...observed,
    inventoryState: 'reported',
    desiredPosition: 'older',
    cataloguePosition: 'incomparable',
    patcherProgress: 'publisher-changed',
    patcherDetail:
      'The publisher changed. The app on this Mac is signed by team AWEYX923UX, but App Auto-Patch expects team 6EPAF2X3PR.',
  }
  const changedDocument = await read(changed)
  const changedHtml = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {
        initialEntries: [
          '/activity/reports?type=title-patch&reportKind=assigned-mac&reportColumns=all',
        ],
      },
      createElement(ReportDocumentView, { document: changedDocument }),
    ),
  )
  assert.match(changedHtml, />Publisher changed</u)
  assert.ok(changedHtml.includes(changed.patcherDetail))
  assert.ok(
    reportVisibleColumns(changedDocument, 'assigned-mac').includes(
      'patcherDetail',
    ),
  )
  for (const row of [
    { ...changed, patcherDetail: null },
    { ...changed, desiredPosition: 'matches' },
    { ...changed, cataloguePosition: 'matches' },
    { ...changed, patcherClaimState: 'withdrawn' },
    { ...observed, patcherProgress: 'staged', patcherDetail: 'Text' },
    { ...detail, patcherDetail: undefined },
    {
      ...reserved,
      patcherProgress: 'staged',
      patcherObservedAt: document.generatedAt,
    },
    { ...reserved, confirmedInstalledAt: document.generatedAt },
    { ...reserved, desiredPosition: 'matches' },
    { ...reserved, deliveryPending: true },
    { ...observed, patcherProgress: 'installed' },
    { ...observed, patcherProgress: 'staged', patcherClaimState: 'withdrawn' },
    { ...observed, patcherProgress: 'staged', assignmentState: 'conflict' },
    { ...detail, patcherObservedAt: document.generatedAt },
    { ...detail, patcherProgress: 'staged' },
    { ...detail, assignmentPolicy: 'fixed' },
  ]) {
    await assert.rejects(
      read(row),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('title patch report lists Homebrew packages with counts and a package link', async () => {
  const { document } = sampleTitlePatchDocument()
  const brew = {
    kind: 'brew-package',
    packageKind: 'cask',
    package: 'homebrew/cask/fixture-tool',
    devicesInstalled: 3,
    upToDateDevices: 2,
    outdatedDevices: 1,
    installedVersions: '1.0; 1.1',
    latestKnownVersion: '1.1',
  }
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ ...document, rows: [...document.rows, brew] }),
  })
  const parsed = await client.getReport('title-patch', document.window)
  const render = (deviceGroupScoped, capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        {
          initialEntries: [
            '/activity/reports?type=title-patch&reportKind=brew-package&reportColumns=all',
          ],
        },
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            deviceGroupScoped,
            capabilities,
          },
          createElement(ReportDocumentView, { document: parsed }),
        ),
      ),
    )
  const grants = ['reports.read', 'fleet.read']
  const html = render(false, grants)
  for (const restricted of [
    render(true, grants),
    render(false, ['reports.read']),
  ]) {
    assert.match(restricted, /homebrew\/cask\/fixture-tool/u)
    assert.match(restricted, /1\.0; 1\.1/u)
    assert.doesNotMatch(
      restricted,
      /href="\/software\/packages\//u,
      'do not offer a fleet-wide package record outside its read scope',
    )
  }
  assert.match(
    html,
    /href="\/software\/packages\/cask~homebrew%2Fcask%2Ffixture-tool"/u,
  )
  assert.match(html, /Devices installed/u)
  assert.match(html, /1\.0; 1\.1/u)
  const inconsistent = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ ...document, rows: [{ ...brew, upToDateDevices: 3 }] }),
  })
  await assert.rejects(inconsistent.getReport('title-patch', document.window))
})

test('title patch report lists managed iPhone and iPad apps and opens the device with a return link', async () => {
  const { document } = sampleTitlePatchDocument()
  const app = {
    kind: 'ios-app',
    bundleId: 'com.example.managed',
    app: 'Managed',
    devicesInstalled: 3,
    upToDateDevices: 1,
    outdatedDevices: 1,
    updateUnknownDevices: 1,
    installedVersions: '1.0; 1.1',
  }
  const device = {
    kind: 'ios-app-device',
    bundleId: 'com.example.managed',
    app: 'Managed',
    enrolmentId: '11111111-1111-4111-8111-111111111111',
    installedVersion: '1.0',
    updateState: 'outdated',
    observedAt: '2026-01-20T09:00:00Z',
  }
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ ...document, rows: [...document.rows, app, device] }),
  })
  const parsed = await client.getReport('title-patch', document.window)
  const render = (kind) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        {
          initialEntries: [
            `/activity/reports?type=title-patch&reportKind=${kind}`,
          ],
        },
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['reports.read', 'fleet.read'],
          },
          createElement(ReportDocumentView, { document: parsed }),
        ),
      ),
    )
  const apps = render('ios-app')
  assert.match(apps, /com\.example\.managed/u)
  assert.match(apps, /Update status unknown/u)
  const devices = render('ios-app-device')
  assert.match(
    devices,
    /href="\/devices\/[^"]*11111111-1111-4111-8111-111111111111[^"]*returnTo=/u,
  )
  const inconsistent = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        ...document,
        rows: [{ ...app, updateUnknownDevices: 0 }],
      }),
  })
  await assert.rejects(inconsistent.getReport('title-patch', document.window))
})

test('fleet software rows offer Block app only to a session that can draft one, and never for a shared bundle ID', async () => {
  const { document } = sampleTitlePatchDocument()
  const app = (bundleId) => ({
    kind: 'ios-app',
    bundleId,
    app: 'Managed',
    devicesInstalled: 1,
    upToDateDevices: 1,
    outdatedDevices: 0,
    updateUnknownDevices: 0,
    installedVersions: '1.0',
  })
  const device = {
    kind: 'ios-app-device',
    bundleId: 'com.example.managed',
    app: 'Managed',
    enrolmentId: '11111111-1111-4111-8111-111111111111',
    installedVersion: '1.0',
    updateState: 'outdated',
    observedAt: '2026-01-20T09:00:00Z',
  }
  const parse = (rows) =>
    createReportsApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () => Response.json({ ...document, rows }),
    }).getReport('title-patch', document.window)
  const render = (parsed, kind, capabilities, deviceGroupScoped = false) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        {
          initialEntries: [
            `/activity/reports?type=title-patch&reportKind=${kind}`,
          ],
        },
        createElement(
          CapabilityProvider,
          {
            role: 'admin',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
            deviceGroupScoped,
          },
          createElement(ReportDocumentView, { document: parsed }),
        ),
      ),
    )
  const can = ['operations.create', 'fleet.read']
  const apps = render(
    await parse([app('com.example.managed'), app('com.apple.webapp')]),
    'ios-app',
    can,
  )
  assert.match(
    apps,
    /href="[^"]*blockApp=com\.example\.managed"[^>]*>Block app</u,
  )
  assert.equal(apps.match(/Block app/gu)?.length, 1)
  assert.doesNotMatch(apps, /blockApp=com\.apple\.webapp/u)
  assert.doesNotMatch(
    render(await parse([app('com.example.managed')]), 'ios-app', [
      'fleet.read',
    ]),
    /Block app/u,
  )
  const scoped = render(await parse([device]), 'ios-app-device', can, true)
  assert.doesNotMatch(scoped, /Block app/u)
  assert.match(scoped, /href="\/devices\//u)
  const devices = render(await parse([device]), 'ios-app-device', can)
  assert.match(
    devices,
    /blockApp=com\.example\.managed&amp;enrolment=11111111-1111-4111-8111-111111111111/u,
  )
})

test('report discovery opens the title patch snapshot and drills into only that title', async () => {
  const { document, title, dispatch, acknowledgement } =
    sampleTitlePatchDocument()
  const requests = []
  let scopedRows = document.rows.slice(0, 3)
  const client = createReportsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path) => {
      const url = new URL(String(path), 'https://console.example.test')
      if (url.pathname === '/api/v1/reports')
        return Response.json({ ...sampleMetadata(), types: ['title-patch'] })
      requests.push(url.searchParams)
      if (url.searchParams.get('format') === 'csv')
        return new Response('titleId\nfixture-title-one\n', {
          headers: { 'Content-Type': 'text/csv' },
        })
      return Response.json(
        url.searchParams.has('titleId')
          ? { ...document, rows: scopedRows }
          : document,
      )
    },
  })
  const metadata = await client.getMetadata()
  const parsed = await client.getReport(metadata.types[0], document.window)
  const view = (entry, data = parsed) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [entry] },
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['reports.read', 'fleet.read'],
          },
          createElement(ReportDocumentView, { document: data }),
        ),
      ),
    )
  const summary = view('/activity/reports?type=title-patch')
  const link = summary.match(
    /href="([^"]*titleId=fixture-title-one[^"]*)"/u,
  )?.[1]
  assert.ok(link, 'assigned count links to the exact title')
  assert.doesNotMatch(summary, /Last command dispatch recorded by server/u)
  const scoped = await client.getReport(
    metadata.types[0],
    document.window,
    title.titleId,
  )
  const drillDown = view(
    `${link.replaceAll('&amp;', '&')}&reportColumns=all`,
    scoped,
  )
  const csvBlob = await client.exportCSV(
    metadata.types[0],
    scoped.window,
    title.titleId,
  )
  assert.equal(await csvBlob.text(), 'titleId\nfixture-title-one\n')
  assert.deepEqual(
    requests.slice(1).map((query) => Object.fromEntries(query)),
    [
      { ...document.window, format: 'json', titleId: title.titleId },
      { ...document.window, format: 'csv', titleId: title.titleId },
    ],
  )
  scopedRows = document.rows
  await assert.rejects(
    client.getReport(metadata.types[0], document.window, title.titleId),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  assert.match(drillDown, /Last command dispatch recorded by server/u)
  assert.doesNotMatch(drillDown, /fixture-mac-two/u)
  // Each Mac opens its enrolment record and Back returns to this scoped report.
  const macLink = drillDown
    .match(/href="([^"]*)"[^>]*>fixture-mac-queued</u)?.[1]
    ?.replaceAll('&amp;', '&')
  assert.ok(macLink, 'the Mac enrolment id links to its record')
  const macUrl = new URL(macLink, 'https://console.example.test')
  assert.equal(macUrl.pathname, '/devices/enrolments/fixture-mac-queued')
  const back = new URL(
    macUrl.searchParams.get('returnTo'),
    'https://console.example.test',
  )
  assert.equal(back.pathname, '/activity/reports')
  assert.equal(back.searchParams.get('type'), 'title-patch')
  assert.equal(back.searchParams.get('titleId'), 'fixture-title-one')
  const macRow = (id) =>
    [...drillDown.matchAll(/<tr\b[^>]*>[\s\S]*?<\/tr>/gu)].find(([row]) =>
      row.includes(id),
    )?.[0] ?? ''
  const times = (row) =>
    [...row.matchAll(/<time\b[^>]*dateTime="([^"]+)"/gu)].map(
      (match) => match[1],
    )
  const queuedRow = macRow('fixture-mac-queued')
  const queuedTimes = [document.window.start, '2026-08-01T08:58:00.000Z']
  assert.match(queuedRow, />queued</u)
  assert.deepEqual(times(queuedRow), queuedTimes)
  assert.deepEqual(times(macRow('fixture-mac-one')), [
    ...queuedTimes,
    dispatch,
    acknowledgement,
  ])

  // These are the unfiltered parsed rows used by the console downloads.
  const exported = JSON.parse(JSON.stringify(parsed))
  assert.equal(exported.rows[0].requiredMissing, 2)
  assert.equal(exported.rows[0].pendingDeliveries, 2)
  assert.equal(exported.rows[1].lastDispatchedAt, dispatch)
  assert.equal(exported.rows[1].deliveryPending, true)
  assert.equal(exported.rows[1].confirmedInstalledAt, null)
  assert.equal(exported.rows[2].lastDispatchedAt, null)
  const columns = reportColumns(parsed)
  const csv = visibleReportCSV(
    columns,
    parsed.rows.map((row) =>
      Object.fromEntries(
        columns.map((key) => [
          key,
          row[key] == null ? '' : factPresentation(row[key]),
        ]),
      ),
    ),
  ).split('\n')
  assert.ok(csv[0].endsWith(',"Last command dispatch recorded by server"'))
  assert.ok(csv[2].endsWith(',"2026-08-01 08:59:01.123"'))
  assert.ok(csv[3].endsWith(',""'))
  assert.ok(csv[4].includes('fixture-mac-two'))
  assert.equal(
    reportScheduleFiltersFromSearchParams(
      new URLSearchParams('type=title-patch'),
    ).type,
    undefined,
  )
})

test(
  'browser Back restores the exact title report on the mounted Reports page',
  { timeout: 60_000 },
  async () => {
    const consoleServer = await previewReports()
    let browser
    try {
      const origin = `http://127.0.0.1:${consoleServer.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      const { document, title } = sampleTitlePatchDocument()
      const window = {
        start: '2026-08-01T00:00:00.000Z',
        end: '2026-08-08T00:00:00.000Z',
      }
      const metadata = {
        ...sampleMetadata(),
        types: ['software-inventory', 'title-patch'],
      }
      let metadataReads = 0
      const reportReads = []
      await page.clock.setFixedTime(new Date(window.end))
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort()
        if (!url.pathname.startsWith('/api/')) return route.continue()
        if (request.method() !== 'GET') return route.fulfill({ status: 405 })
        switch (url.pathname) {
          case '/api/v1/session':
            return route.fulfill({
              headers: {
                'Set-Cookie':
                  '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
              },
              json: {
                authenticated: true,
                userId: '11111111-1111-4111-8111-111111111111',
                displayName: 'Fixture operator',
                role: 'owner',
                ownerAuthority: true,
                scope: 'general',
                capabilities: ['operations.read', 'reports.read'],
                idleExpiresAt: '2099-01-01T01:00:00Z',
                absoluteExpiresAt: '2099-01-01T02:00:00Z',
              },
            })
          case '/api/v1/reports':
            metadataReads++
            return route.fulfill({ json: metadata })
          case '/api/v1/report-schedules':
            return route.fulfill({
              json: { available: true, items: [], nextCursor: null },
            })
          case '/api/v1/reports/title-patch':
          case '/api/v1/reports/software-inventory': {
            const type = url.pathname.split('/').at(-1)
            const query = Object.fromEntries(url.searchParams)
            reportReads.push({ type, query })
            if (query.format === 'csv')
              return route.fulfill({
                contentType: 'text/csv',
                body: 'kind,packageKind,package,version,deviceCount,permitted\n"package-version","formula","example","1.0","1","true"\n',
              })
            const data = type === 'title-patch' ? document : sampleDocument()
            return route.fulfill({
              json: {
                ...data,
                window,
                generatedAt: window.end,
                rows:
                  query.titleId === undefined
                    ? data.rows
                    : data.rows.filter((row) => row.titleId === query.titleId),
              },
            })
          }
          default:
            return route.fulfill({ status: 404 })
        }
      })

      await page.goto(`${origin}/activity/reports?type=title-patch`)
      const selection = page.locator('#report-type')
      const view = page.getByRole('button', { name: 'View report' })
      const titleScope = page.getByText(`Title: ${title.title}`, {
        exact: true,
      })
      const inventory = page.getByRole('table', {
        name: 'Software inventory report',
      })
      await expect(selection).toHaveValue('title-patch')
      await view.click()
      await page.getByRole('link', { name: 'View 2 assigned' }).click()
      await expect(titleScope).toBeVisible()
      const drillURL = page.url()
      assert.equal(new URL(drillURL).searchParams.get('titleId'), title.titleId)
      const kinds = page.getByLabel('Record type', { exact: true })
      await expect(kinds).toHaveValue('assigned-mac')
      assert.deepEqual(await kinds.locator('option').allTextContents(), [
        'title',
        'assigned-mac',
      ])
      await expect(
        page.getByRole('button', { name: /^Record type: /u }),
      ).toHaveCount(0)

      await selection.selectOption('software-inventory')
      await expect(page).toHaveURL(/\btype=software-inventory\b/u)
      for (const name of [
        'titleId',
        'reportKind',
        'reportSort',
        'reportPage',
        'reportDirection',
      ]) {
        assert.equal(new URL(page.url()).searchParams.has(name), false, name)
      }
      await expect(titleScope).toHaveCount(0)
      await view.click()
      await expect(inventory).toBeVisible()

      await page.clock.setFixedTime(new Date('2026-08-08T00:03:00.000Z'))
      for (const name of ['Export full report CSV', 'Download visible CSV']) {
        const download = page.waitForEvent('download')
        await page.getByRole('button', { name }).click()
        const file = await (await download).path()
        assert.equal(
          readFileSync(file, 'utf8').trimEnd(),
          name === 'Export full report CSV'
            ? '"Record type","Package type","Package","Version","Devices","Permitted"\n"package-version","formula","example","1.0","1","true"'
            : '"Package","Package type","Version","Devices","Permitted"\n"example","formula","1.0","1","true"',
        )
      }
      await page.clock.setFixedTime(new Date(window.end))
      await page.goBack()
      await expect(page).toHaveURL(drillURL)
      await expect(selection).toHaveValue('title-patch')
      await expect(titleScope).toBeVisible()
      await expect(
        page.getByText('fixture-mac-one', { exact: true }),
      ).toBeVisible()
      await expect(
        page.getByText('fixture-mac-two', { exact: true }),
      ).toHaveCount(0)
      await expect(inventory).toHaveCount(0)
      assert.equal(metadataReads, 1, 'history did not remount the report page')
      const query = { ...window, format: 'json' }
      const scoped = {
        type: 'title-patch',
        query: { ...query, titleId: title.titleId },
      }
      assert.deepEqual(reportReads, [
        { type: 'title-patch', query },
        scoped,
        { type: 'software-inventory', query },
        { type: 'software-inventory', query: { ...window, format: 'csv' } },
        scoped,
      ])
      const exportReport = page.getByRole('button', {
        name: 'Export full report CSV',
      })
      await page.route('**/api/v1/reports/title-patch?*', (route) => {
        const params = new URL(route.request().url()).searchParams
        assert.equal(params.get('titleId'), title.titleId)
        return route.fulfill({ status: 503 })
      })
      await view.click()
      const warning = page.getByText(/The loaded report remains available/)
      await expect(warning).toBeVisible()
      await Promise.all([
        page.waitForResponse(
          (response) =>
            new URL(response.url()).searchParams.get('format') === 'csv' &&
            response.status() === 503,
        ),
        exportReport.click(),
      ])
      await expect(exportReport).toBeEnabled()
      await expect(warning).toBeVisible()
      await expect(page.getByText(/CSV export failed/)).toBeVisible()
      await page.route('**/api/v1/reports/title-patch?*', (route) => {
        const params = new URL(route.request().url()).searchParams
        assert.equal(params.get('format'), 'csv')
        assert.equal(params.get('titleId'), title.titleId)
        return route.fulfill({
          contentType: 'text/csv',
          body: 'device\nfixture-mac-one\n',
        })
      })
      await Promise.all([page.waitForEvent('download'), exportReport.click()])
      await expect(page.getByText(/CSV export failed/)).toHaveCount(0)
      await expect(warning).toBeVisible()
    } finally {
      try {
        await browser?.close()
      } finally {
        await consoleServer.close()
      }
    }
  },
)

test('the patch compliance summary states overdue findings, time to patch and what the evidence does not cover', () => {
  const markup = renderToStaticMarkup(
    createElement(PatchComplianceSummary, { document: samplePatchDocument() }),
  )
  assert.match(markup, /Overdue findings/u)
  assert.match(markup, /2 of 2 open, on 2 devices/u)
  assert.match(markup, /Median time to patch<\/dt><dd>1 day/u)
  assert.match(markup, /90th percentile time to patch<\/dt><dd>6 days/u)
  assert.match(
    markup,
    /2 confirmed fixes; 1 removed and 1 closed without evidence of a fix are not counted/u,
  )
  assert.match(markup, /critical 15 days/u)
  assert.doesNotMatch(markup, /unrated/u)
  assert.match(
    markup,
    /1 of 3 devices stopped reporting; their open findings count as insufficient evidence, never as patched/u,
  )
  const none = samplePatchDocument()
  none.rows[1] = {
    ...none.rows[1],
    timeToPatchDenominator: 0,
    medianTimeToPatchSeconds: null,
    p90TimeToPatchSeconds: null,
  }
  assert.match(
    renderToStaticMarkup(
      createElement(PatchComplianceSummary, { document: none }),
    ),
    /No confirmed fixes in this window/u,
  )
})

test('report exports follow the table and API columns for every type', async () => {
  const columns = JSON.parse(
    readFileSync(
      new URL('../../../../internal/report/csv_columns.json', import.meta.url),
      'utf8',
    ),
  )
  assert.deepEqual(Object.keys(columns), reportTypes)
  for (const type of reportTypes) {
    const keys = reportColumns({
      type,
      rows: [{ assignmentPolicy: 'patcher' }],
    })
    assert.deepEqual(keys, columns[type], type)
    assert.equal(new Set(keys).size, keys.length)
    const labels = keys
      .map((key) => '"' + reportColumnLabel(key) + '"')
      .join(',')
    assert.equal(visibleReportCSV(keys, []), labels)
    for (const header of [
      keys.join(','),
      keys.map((key) => '"' + key + '"').join(','),
    ]) {
      const csv = await reportDownloadCSV(
        type,
        new Blob([header + '\n"row, with\nline break"\n']),
      )
      assert.equal(await csv.text(), labels + '\n"row, with\nline break"\n')
    }
  }
})

test('report exports preserve typed values in filtered, sorted display order', () => {
  const records = [
    {
      kind: 'custom-attribute',
      deviceName: 'Lab 3',
      valueType: 'string',
      value: '—',
    },
    {
      kind: 'custom-attribute',
      deviceName: 'Lab 1',
      valueType: 'integer',
      value: -42,
    },
    {
      kind: 'custom-attribute',
      deviceName: 'Lab 2',
      valueType: 'date-time',
      value: '2026-04-05T00:01:02.123456+01:00',
    },
    {
      kind: 'custom-attribute',
      deviceName: 'Lab 4',
      valueType: 'string',
      value: null,
      masked: true,
    },
    {
      kind: 'custom-attribute',
      deviceName: 'Other',
      valueType: 'string',
      value: '-42',
    },
  ]
  const page = reportDocumentPage(
    { type: 'custom-attributes', rows: records },
    {
      search: 'Lab',
      kind: '',
      sort: 'deviceName',
      direction: 'ascending',
      page: 0,
    },
  )
  assert.deepEqual(page.rawRows, [
    records[1],
    records[2],
    records[0],
    records[3],
  ])
  assert.deepEqual(
    visibleReportCSV(
      ['deviceName', 'value', 'lastAttemptAt'],
      page.rawRows,
    ).split('\n'),
    [
      '"Device","Value","Last attempt"',
      '"Lab 1","-42",""',
      '"Lab 2","2026-04-04 23:01:02.123456",""',
      '"Lab 3","—",""',
      '"Lab 4","",""',
    ],
  )
  assert.equal(visibleReportCSV(['value'], [records[4]]), '"Value"\n"\'-42"')
})

test('report exports keep API order until a sort is chosen', () => {
  const rows = [{ kind: 'summary' }, { kind: 'non-compliant-reason' }]
  const page = reportDocumentPage(
    { type: 'compliance-posture', rows },
    { search: '', kind: '', sort: '', direction: 'ascending', page: 0 },
  )
  assert.deepEqual(
    page.rows.map((row) => row.kind),
    rows.map((row) => row.kind),
  )
})

test(
  'eight mounted report previews open compact row evidence and keep the full patch CSV independent',
  { timeout: 60_000 },
  async () => {
    const consoleServer = await previewReports()
    let browser
    try {
      const origin = `http://127.0.0.1:${consoleServer.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        acceptDownloads: true,
        colorScheme: 'dark',
        timezoneId: 'Pacific/Auckland',
        viewport: { width: 1440, height: 900 },
        serviceWorkers: 'block',
      })
      const page = await context.newPage()
      page.setDefaultTimeout(7_500)
      const sample = sampleDocument()
      const patch = samplePatchDocument()
      const late = patch.rows.find((row) => row.kind === 'overdue-finding')
      const later = {
        ...late,
        deviceID: 'later-device',
        deviceName: 'Later Mac',
        package: 'homebrew/core/curl C++ & R&D',
        daysOverdue: 9,
      }
      const current = {
        ...late,
        deviceID: 'current-device',
        deviceName: 'Current Mac',
        package: 'homebrew/core/curl C',
        evidence: 'reporting',
      }
      const results = {
        'compliance-posture': {
          ...sample,
          rows: [
            {
              kind: 'posture-rule',
              rule: 'filevault',
              compliant: 12,
              nonCompliant: 2,
              unknown: 1,
              stale: 0,
              excepted: 0,
              switchedOff: 0,
            },
          ],
        },
        'software-inventory': sample,
        'policy-violations': {
          ...sample,
          rows: [
            {
              kind: 'required-absent',
              deviceID: 'fixture-device',
              packageKind: 'formula',
              package: 'fixture-tool',
            },
          ],
        },
        'operation-outcomes': {
          ...sample,
          rows: [
            {
              kind: 'target-outcome',
              targetID: 'fixture-target',
              outcome: 'succeeded',
              operationCount: 3,
              totalOperationCount: 4,
              rate: 0.75,
            },
          ],
        },
        'endpoint-update-variants': {
          ...sample,
          rows: [
            {
              kind: 'endpoint-update-variant',
              deviceID: 'fixture-device',
              deviceName: 'Fixture Mac',
              endpointUpdateVariant: 'test',
            },
          ],
        },
        'patch-compliance': {
          ...patch,
          availability: {
            complete: false,
            notice: 'Earlier evidence expired.',
            retentionHorizon: patch.window.end,
          },
          rows: [...patch.rows, later, current],
          nextCursor: 'fixture-cursor',
        },
        'title-patch': sampleTitlePatchDocument().document,
        'custom-attributes': {
          ...sample,
          rows: [
            {
              kind: 'custom-attribute',
              deviceName: 'Fixture Mac',
              deviceID: 'fixture-device',
              attributeName: 'Battery count',
              definitionId: 'fixture-definition',
              valueType: 'integer',
              value: 12,
              source: 'agent',
              state: 'current',
              masked: false,
              observedAt: sample.window.end,
              lastAttemptAt: null,
              lastError: null,
            },
          ],
        },
      }
      const captions = {
        'compliance-posture': [
          /Which posture checks/u,
          'Compliance posture report',
          'Switched off',
        ],
        'software-inventory': [
          /Which package versions/u,
          'Software inventory report',
          'Record type',
        ],
        'policy-violations': [
          /Where does reported software/u,
          'Policy violations report',
          'Device ID',
        ],
        'operation-outcomes': [
          /Which operations/u,
          'Operation outcomes report',
          'Total operations',
        ],
        'endpoint-update-variants': [
          /Which agent update variants/u,
          'Agent update variants report',
          'Record type',
        ],
        'patch-compliance': [
          /Which patch findings/u,
          'Patch compliance report',
          'Detection clock',
        ],
        'title-patch': [
          /Which apps and Macs/u,
          'Mac app patch report',
          'Bundle ID',
        ],
        'custom-attributes': [
          /What did devices last report/u,
          'Custom attributes report',
          'Definition ID',
        ],
      }
      const schema = JSON.parse(
        readFileSync(
          new URL(
            '../../../../internal/report/csv_columns.json',
            import.meta.url,
          ),
          'utf8',
        ),
      )['patch-compliance']
      const csvQueries = []
      const cursorQueries = []
      let scheduleReads = 0
      await page.clock.setFixedTime(new Date(sample.window.end))
      await context.route('**/*', async (route) => {
        const {
          origin: requestOrigin,
          pathname,
          searchParams,
        } = new URL(route.request().url())
        if (requestOrigin !== origin) return route.abort()
        if (!pathname.startsWith('/api/')) return route.continue()
        if (route.request().method() !== 'GET')
          return route.fulfill({ status: 405 })
        if (pathname === '/api/v1/session')
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: 'Fixture operator',
              role: 'owner',
              ownerAuthority: true,
              scope: 'general',
              capabilities: [
                'reports.read',
                'reports.manage',
                'fleet.read',
                'operations.read',
              ],
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        if (pathname === '/api/v1/reports')
          return route.fulfill({
            json: { ...sampleMetadata(), types: Object.keys(results) },
          })
        if (
          pathname === '/api/v1/report-recipients' ||
          pathname === '/api/v1/report-schedules'
        ) {
          scheduleReads++
          return route.fulfill({ status: 503 })
        }
        const type = pathname.split('/').at(-1)
        if (!Object.hasOwn(results, type)) return route.fulfill({ status: 404 })
        const window = {
          start: searchParams.get('start'),
          end: searchParams.get('end'),
        }
        if (searchParams.get('format') === 'csv') {
          csvQueries.push(Object.fromEntries(searchParams))
          if (csvQueries.length === 1) return route.fulfill({ status: 503 })
          const csv = [
            schema.join(','),
            ...['Later Mac', 'Unloaded Mac', 'Current Mac'].map((name) =>
              schema.map((key) => (key === 'deviceName' ? name : '')).join(','),
            ),
          ].join('\n')
          return route.fulfill({ contentType: 'text/csv', body: csv })
        }
        if (searchParams.has('cursor')) {
          cursorQueries.push(Object.fromEntries(searchParams))
          const { nextCursor: _cursor, ...snapshot } = results[type]
          return route.fulfill({
            json: {
              ...snapshot,
              type,
              window,
              rows: [
                {
                  ...later,
                  deviceID: 'unloaded-device',
                  deviceName: 'Unloaded Mac',
                  daysOverdue: 7,
                },
              ],
            },
          })
        }
        return route.fulfill({ json: { ...results[type], type, window } })
      })

      await page.goto(
        `${origin}/activity/reports?type=compliance-posture&reportKind=overdue-finding`,
      )
      await expect(page.locator('#report-type')).toHaveValue(
        'compliance-posture',
      )
      await page
        .getByRole('button', { name: 'View report', exact: true })
        .click()
      await expect(page.locator('#report-kind')).toHaveValue('')
      await expect(
        page.getByRole('button', { name: /^Record type: /u }),
      ).toHaveCount(0)
      for (const [type, [question, caption, detailField]] of Object.entries(
        captions,
      )) {
        await page.locator('#report-type').selectOption(type)
        await page
          .getByRole('button', { name: 'View report', exact: true })
          .click()
        await expect(
          page.getByRole('heading', { name: question }),
        ).toBeVisible()
        const table = page.getByRole('table', { name: caption, exact: true })
        if (type !== 'policy-violations')
          await expect(
            table.getByRole('columnheader', { name: detailField, exact: true }),
          ).toHaveCount(0)
        assert.ok(
          (await table.getByRole('columnheader').count()) <= 9,
          `${type} opens with compact columns`,
        )
        await table.getByRole('button', { name: 'Row details' }).first().click()
        const dialog = page.getByRole('dialog', { name: 'Report row details' })
        await expect(
          dialog.getByText(detailField, { exact: true }),
        ).toBeVisible()
        await dialog
          .getByRole('button', {
            name: 'Close Report row details',
            exact: true,
          })
          .click()
        await expect(dialog).toHaveCount(0)
      }
      assert.equal(
        scheduleReads,
        0,
        'investigation does not fetch delivery settings',
      )

      await page.locator('#report-type').selectOption('patch-compliance')
      await page
        .getByRole('button', { name: 'View report', exact: true })
        .click()
      const table = page.getByRole('table', {
        name: 'Patch compliance report',
        exact: true,
      })
      const previewRows = table.locator('tbody tr')
      await expect(table.getByRole('columnheader')).toHaveCount(7)
      await expect(
        page.getByRole('region', { name: 'Report retention notice' }),
      ).toContainText('Earlier evidence expired.')
      await expect(
        page.getByText(/Preview timestamps use Pacific\/Auckland/u),
      ).toBeVisible()
      await expect(
        page.getByRole('region', { name: 'More report rows' }),
      ).toContainText('The first 9 rows are loaded')
      await page.getByRole('button', { name: 'Show all columns' }).click()
      await expect(table.getByRole('columnheader')).toHaveCount(
        schema.length + 1,
      )
      await page.getByRole('button', { name: 'Show all columns' }).click()
      await expect(table.getByRole('columnheader')).toHaveCount(7)

      await page.getByLabel('Record type').selectOption('overdue-finding')
      const search = page.locator('#report-search')
      await search.fill('homebrew/core/curl C++ & R&D')
      await expect(previewRows).toHaveCount(1)
      await expect(previewRows.first()).toContainText('Later Mac')
      const [literalExport] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'Download visible CSV' }).click(),
      ])
      const literalRows = readFileSync(await literalExport.path(), 'utf8')
        .trimEnd()
        .split('\n')
      assert.equal(literalRows.length, 2)
      assert.ok(literalRows[1].includes('homebrew/core/curl C++ & R&D'))
      await page
        .getByRole('searchbox', { name: 'Search', exact: true })
        .fill('stopped-reporting')
      await table.getByRole('button', { name: 'Days overdue' }).click()
      const daysHeader = table.getByRole('columnheader', {
        name: 'Days overdue',
      })
      if ((await daysHeader.getAttribute('aria-sort')) !== 'descending')
        await daysHeader.getByRole('button').click()
      await expect(previewRows).toHaveCount(2)
      await expect(previewRows.first()).toContainText('Later Mac')
      await expect(previewRows.last()).toContainText('Lab Mac')
      await expect(page.locator('#report-visible-export-scope')).toContainText(
        '2 rows on this page',
      )
      await expect(page.locator('#report-visible-export-scope')).toContainText(
        'Sorted by Days overdue (descending)',
      )
      const [visible] = await Promise.all([
        page.waitForEvent('download'),
        page.getByRole('button', { name: 'Download visible CSV' }).click(),
      ])
      const visibleLines = readFileSync(await visible.path(), 'utf8')
        .trimEnd()
        .split('\n')
      assert.equal(visibleLines.length, 3)
      assert.match(visibleLines[0], /^"Device","Package","Advisory/)
      assert.ok(visibleLines[0].endsWith(',"Days overdue"'))
      assert.match(visibleLines[1], /^"Later Mac".*,"9"$/u)
      assert.match(visibleLines[2], /^"Lab Mac".*,"5"$/u)

      const fresh = page.getByRole('button', { name: 'Export full report CSV' })
      await expect(page.locator('#report-full-export-scope')).toContainText(
        'without preview filters or paging',
      )
      const failedDownloads = []
      const trackDownload = (download) => failedDownloads.push(download)
      page.on('download', trackDownload)
      await fresh.click()
      await expect(page.getByRole('alert')).toContainText('CSV export failed')
      await expect(previewRows).toHaveCount(2)
      assert.deepEqual(failedDownloads, [])
      page.off('download', trackDownload)
      const [full] = await Promise.all([
        page.waitForEvent('download'),
        fresh.click(),
      ])
      const fullLines = readFileSync(await full.path(), 'utf8')
        .trimEnd()
        .split('\n')
      assert.equal(
        fullLines[0],
        schema.map((key) => `"${reportColumnLabel(key)}"`).join(','),
      )
      assert.equal(fullLines.length, 4)
      for (const [row, name] of [
        [1, 'Later Mac'],
        [2, 'Unloaded Mac'],
        [3, 'Current Mac'],
      ])
        assert.match(fullLines[row], new RegExp(name, 'u'))
      const fullQuery = {
        start: '2026-07-26T00:00:00.000Z',
        end: sample.window.end,
        format: 'csv',
      }
      assert.deepEqual(csvQueries, [fullQuery, fullQuery])

      await page.getByRole('button', { name: 'Load more rows' }).click()
      await expect(previewRows).toHaveCount(3)
      await expect(previewRows.nth(1)).toContainText('Unloaded Mac')
      assert.deepEqual(cursorQueries, [
        { ...fullQuery, format: 'json', cursor: 'fixture-cursor' },
      ])
      await page.setViewportSize({ width: 390, height: 844 })
      await expect(
        previewRows.first().getByRole('button', { name: 'Row details' }),
      ).toBeVisible()
      await previewRows
        .first()
        .getByRole('button', { name: 'Row details' })
        .click()
      await expect(
        page
          .getByRole('dialog', { name: 'Report row details' })
          .getByText('Later Mac'),
      ).toBeVisible()
      assert.equal(
        await page.evaluate(() => document.documentElement.scrollWidth),
        390,
      )
    } finally {
      try {
        await browser?.close()
      } finally {
        await consoleServer.close()
      }
    }
  },
)
