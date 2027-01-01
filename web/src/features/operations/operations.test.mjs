import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  MemoryRouter,
  Route,
  Routes,
  UNSAFE_LocationContext,
  UNSAFE_NavigationContext,
} from 'react-router'
import { createServer } from 'vite'

const laneGSurfaces = {
  operations: [
    './OperationsPage.tsx',
    './operation-view.tsx',
    './operation-schedules-panel.tsx',
  ],
  'operation detail': ['./OperationDetailPage.tsx', './operation-view.tsx'],
  releases: ['../releases/ReleasesPage.tsx', '../releases/release-view.tsx'],
  'release detail': [
    '../releases/ReleaseDetailPage.tsx',
    '../releases/release-view.tsx',
  ],
  commands: ['../commands/CommandsPage.tsx'],
  'command analytics': ['../command-analytics/CommandAnalyticsPage.tsx'],
  'vetted commands': ['../vetted-commands/VettedCommandsPage.tsx'],
}

async function laneGSource(paths) {
  return (
    await Promise.all(
      paths.map((path) => readFile(new URL(path, import.meta.url), 'utf8')),
    )
  ).join('\n')
}

test('every Lane G route uses the frozen surface vocabulary', async () => {
  for (const [route, paths] of Object.entries(laneGSurfaces)) {
    const contents = await laneGSource(paths)
    assert.match(contents, /Timestamp/, `${route}: shared Timestamp`)
    assert.match(contents, /<IdentifierCopy\b/, `${route}: copy affordance`)
    assert.match(contents, /Download visible CSV/, `${route}: visible CSV`)
    assert.doesNotMatch(contents, /<button(?:\s|>)/, `${route}: Button only`)
  }
})

test('Lane G controls and fleet-changing actions use the frozen shared seams', async () => {
  for (const route of [
    'operations',
    'releases',
    'commands',
    'command analytics',
    'vetted commands',
  ]) {
    const contents = await laneGSource(laneGSurfaces[route])
    assert.match(contents, /FilterBar/, `${route}: compact controls`)
    assert.match(contents, /Table/, `${route}: shared sortable table`)
  }
  for (const route of [
    'operations',
    'operation detail',
    'release detail',
    'commands',
    'command analytics',
    'vetted commands',
  ]) {
    const contents = await laneGSource(laneGSurfaces[route])
    assert.match(contents, /ConfirmWithBlastRadius/, `${route}: confirmation`)
  }
})

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const {
  OperationRetryError,
  buildOperationCreationRequest,
  buildRetryOperationRequest,
  campaignPresentation,
  canCancelOperation,
  canCancelOperationSummary,
  canRetryOperation,
  canRetryOperationTarget,
  collectRetryableOperationTargets,
  newTapRefusal,
  operationErrorMessage,
  operationKindsForPackage,
  operationRetryErrorMessage,
  outputCategoryPresentation,
  outputManifestPresentation,
  outputSummaryPresentation,
  retryOperationActionLabel,
  singleOperationDeviceLimit,
  terminalDispositionPresentation,
} = await server.ssrLoadModule(
  '/src/features/operations/operation-presentation.ts',
)
const {
  createOperationsApiClient,
  operationListFiltersFromSearchParams,
  operationListFiltersToSearchParams,
  operationTargetFiltersFromSearchParams,
  operationTargetFiltersToSearchParams,
} = await server.ssrLoadModule('/src/features/operations/operations-api.ts')
const {
  OperationDetailPage,
  operationDetailResponseIdentity,
  operationRefreshFailureMessage,
  operationsReturnHref,
  operationTargetPagingDisabled,
  retainOperationForRoute,
  shouldApplyOperationCancellation,
} = await server.ssrLoadModule(
  '/src/features/operations/OperationDetailPage.tsx',
)
const {
  OperationsPage,
  endpointListQuery,
  operationListQueryKey,
  operationListRequestIsCurrent,
  operationListResponseMatchesQuery,
  operationPrefillTargetEndpointIDs,
  operationVisibleCSVValue,
} = await server.ssrLoadModule('/src/features/operations/OperationsPage.tsx')
const {
  completeOperationListMutation,
  OperationCreatePanel,
  ClosedTaps,
  operationColumnsFromSearchParams,
  operationColumnsToSearchParams,
  OperationDetailActions,
  OperationDetailPanels,
  OperationFacts,
  OperationFilters,
  OperationTargetFilters,
  absoluteUTC,
  OperationsTable,
  renderedOperationColumnKeys,
  toggleOperationColumn,
} = await server.ssrLoadModule('/src/features/operations/operation-view.tsx')
const { listFailure, listQueryState } = await server.ssrLoadModule(
  '/src/features/operations/list-query-state.ts',
)
const { loadTargetGroups } = await server.ssrLoadModule(
  '/src/components/target-picker.tsx',
)
const {
  createOperationSchedulesAPI,
  operationScheduleFiltersFromSearchParams,
} = await server.ssrLoadModule(
  '/src/features/operations/operation-schedules-api.ts',
)
const { OperationSchedulesPanel } = await server.ssrLoadModule(
  '/src/features/operations/operation-schedules-panel.tsx',
)
const { SectionTabs } = await server.ssrLoadModule('/src/app/Navigation.tsx')
const { CapabilityContext, CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { consoleRedirectForPath, consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)

const csrfCookie = '__Host-brewmdm-csrf=csrf-token'

test.after(async () => {
  await server.close()
})

test('an unchanged draft keeps its idempotency key across a failed submit', async () => {
  const { createIntentKeyHolder, submitWithIntentKey } =
    await server.ssrLoadModule('/src/lib/intent-idempotency-key.ts')
  let next = 0
  const holder = createIntentKeyHolder(() => `key-${++next}`)
  const keys = []
  await assert.rejects(
    submitWithIntentKey(holder, 'draft', async (key) => {
      keys.push(key)
      throw new Error('lost response')
    }),
  )
  await submitWithIntentKey(holder, 'draft', async (key) => {
    keys.push(key)
  })
  assert.deepEqual(keys, ['key-1', 'key-1'])
})

test('a changed draft or a successful submit starts a new key', async () => {
  const { createIntentKeyHolder, submitWithIntentKey } =
    await server.ssrLoadModule('/src/lib/intent-idempotency-key.ts')
  let next = 0
  const holder = createIntentKeyHolder(() => `key-${++next}`)
  await assert.rejects(
    submitWithIntentKey(holder, 'first', async () => {
      throw new Error('lost')
    }),
  )
  const changed = await submitWithIntentKey(
    holder,
    'second',
    async (key) => key,
  )
  const afterSuccess = await submitWithIntentKey(
    holder,
    'second',
    async (key) => key,
  )
  assert.equal(changed, 'key-2')
  assert.equal(afterSuccess, 'key-3')
})

test('create forms submit through the intent key helper without persisting keys', async () => {
  const forms = [
    [
      'src/features/operations/operation-view.tsx',
      'export function OperationCreatePanel(',
      'export async function completeOperationListMutation',
    ],
    [
      'src/features/requests/RequestsPage.tsx',
      '  async function createRequest(',
      '\n  async function approve(',
    ],
  ]
  const forbidden =
    /localStorage|sessionStorage|URLSearchParams|location\.|history\.|setParameters\(|navigate\(/
  for (const [file, start, end] of forms) {
    const source = await readFile(file, 'utf8')
    const first = source.indexOf(start)
    const last = source.indexOf(end, first)
    assert.ok(first >= 0 && last > first, `missing create boundary in ${file}`)
    const wiring = source.slice(first, last)
    assert.match(wiring, /submitWithIntentKey\(/)
    assert.doesNotMatch(wiring, forbidden)
    const keyLines = source.split('\n').filter((line) => /intentKey/.test(line))
    assert.equal(keyLines.length, 2)
    assert.match(
      keyLines[0],
      /const intentKey = useRef\(createIntentKeyHolder\(\)\)/,
    )
    assert.match(keyLines[1], /intentKey\.current,/)
    assert.doesNotMatch(keyLines.join('\n'), forbidden)
  }
  const helper = await readFile('src/lib/intent-idempotency-key.ts', 'utf8')
  assert.doesNotMatch(helper, forbidden)
})

test('create and cancel completion reload the active operation query after mutation', async () => {
  const calls = []
  for (const mutation of ['create', 'cancel']) {
    let activeQuery = 'state=active'
    await completeOperationListMutation(
      async () => {
        calls.push(mutation)
        activeQuery = `state=${mutation === 'create' ? 'terminal' : 'cancelled'}`
      },
      async () => {
        calls.push(`reload-${activeQuery}`)
      },
    )
  }
  assert.deepEqual(calls, [
    'create',
    'reload-state=terminal',
    'cancel',
    'reload-state=cancelled',
  ])
})

test('a polled first page keeps rows loaded beyond it', async () => {
  const { mergePolledFirstPage } = await server.ssrLoadModule(
    '/src/lib/poll-refresh.ts',
  )
  const result = mergePolledFirstPage(
    [{ id: 'a', value: 'old' }, { id: 'b' }, { id: 'c' }],
    [{ id: 'a', value: 'fresh' }, { id: 'new' }],
    (item) => item.id,
    true,
  )
  assert.deepEqual(result, {
    items: [
      { id: 'a', value: 'fresh' },
      { id: 'new' },
      { id: 'b' },
      { id: 'c' },
    ],
    keepCursor: true,
  })
})

test('a settled poll replaces retained later-page rows with the first page', async () => {
  const { mergePolledFirstPage } = await server.ssrLoadModule(
    '/src/lib/poll-refresh.ts',
  )
  const result = mergePolledFirstPage(
    [
      { id: 'a', state: 'running' },
      { id: 'b', state: 'queued' },
    ],
    [{ id: 'a', state: 'succeeded' }],
    (item) => item.id,
    true,
    true,
  )
  assert.deepEqual(result, {
    items: [{ id: 'a', state: 'succeeded' }],
    keepCursor: false,
  })
})

test('the operation detail poll passes the settled state to the merge', async () => {
  const source = await readFile(
    new URL('./OperationDetailPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    source,
    /const settled = next\.state === 'terminal' \|\| next\.state === 'cancelled'/,
  )
  assert.match(source, /targetsExtended\.current,\s*settled,/)
})

test('a poll of a single loaded page takes the new cursor', async () => {
  const { mergePolledFirstPage } = await server.ssrLoadModule(
    '/src/lib/poll-refresh.ts',
  )
  const result = mergePolledFirstPage(
    [{ id: 'a' }],
    [{ id: 'a' }, { id: 'b' }],
    (item) => item.id,
    true,
  )
  assert.equal(result.keepCursor, false)
  assert.deepEqual(result.items, [{ id: 'a' }, { id: 'b' }])
})

test('a poll of a never-extended list drops rows that left the query', async () => {
  const { mergePolledFirstPage } = await server.ssrLoadModule(
    '/src/lib/poll-refresh.ts',
  )
  const finished = mergePolledFirstPage(
    [{ id: 'a' }, { id: 'b' }],
    [{ id: 'b' }],
    (item) => item.id,
    false,
  )
  assert.deepEqual(finished, { items: [{ id: 'b' }], keepCursor: false })
  const emptied = mergePolledFirstPage(
    [{ id: 'a' }],
    [],
    (item) => item.id,
    false,
  )
  assert.deepEqual(emptied, { items: [], keepCursor: false })
})

test('list polls skip incremental loads and detail stops polling at terminal state', async () => {
  const scheduler = await readFile(
    new URL('../../lib/use-console-poll.ts', import.meta.url),
    'utf8',
  )
  assert.match(
    scheduler,
    /if \(!document\.hidden\) read\(\{ background: true \}, returning\)/,
  )
  for (const [file, loading] of [
    ['./OperationsPage.tsx', 'incrementalLoading'],
    ['./OperationDetailPage.tsx', 'targetLoading'],
    ['../releases/ReleasesPage.tsx', 'incrementalLoading'],
  ]) {
    const source = await readFile(new URL(file, import.meta.url), 'utf8')
    assert.match(
      source,
      new RegExp(
        `useConsolePoll\\(\\s*\\(options\\) => load\\([^\\n]*'poll'[^\\n]*options\\),\\s*!${loading}`,
      ),
    )
    if (loading === 'targetLoading')
      assert.match(
        source,
        /!targetLoading\s*&&\s*operation\?\.state !== 'terminal' &&\s*operation\?\.state !== 'cancelled'/,
      )
  }
})

test('stale operation list completions cannot publish over the active URL query', () => {
  assert.equal(operationListRequestIsCurrent(2, 2), true)
  assert.equal(operationListRequestIsCurrent(1, 2), false)
})

test('operation refresh retains rows only when their response belongs to the active URL query', () => {
  assert.equal(
    operationListResponseMatchesQuery('state=active', 'state=active'),
    true,
  )
  assert.equal(
    operationListResponseMatchesQuery('state=active', 'state=terminal'),
    false,
  )
  assert.equal(operationListResponseMatchesQuery(null, 'state=terminal'), false)
})

test('a list read maps onto the shared query state without blanking or inventing rows', () => {
  const failure = ConsoleAPIError.fromHTTPStatus(503)
  const rows = [sampleOperation()]
  assert.deepEqual(
    listQueryState({
      state: 'loading',
      items: [],
      failure: null,
      refreshing: false,
      missing: 'The latest operations',
    }),
    { status: 'loading' },
  )
  // A refresh keeps the rows that are already on screen.
  assert.deepEqual(
    listQueryState({
      state: 'loading',
      items: rows,
      failure: null,
      refreshing: false,
      missing: 'The latest operations',
    }),
    { status: 'ready', data: rows, refreshing: true },
  )
  const partial = listQueryState({
    state: 'partial-failed',
    items: rows,
    failure,
    refreshing: false,
    missing: 'The latest operations',
  })
  assert.equal(partial.status, 'partial')
  assert.equal(partial.retainedCount, 1)
  assert.equal(partial.failure, failure)
  // A failed first read is an error, never an empty list.
  const failed = listQueryState({
    state: 'failed',
    items: [],
    failure,
    refreshing: false,
    missing: 'The latest operations',
  })
  assert.equal(failed.status, 'error')
  assert.equal(failed.failure, failure)
  // A failed read the page could not classify still words as a failure.
  assert.equal(
    listQueryState({
      state: 'failed',
      items: [],
      failure: null,
      refreshing: false,
      missing: 'The latest operations',
    }).status,
    'error',
  )
  assert.equal(listFailure(new Error('boom')).cause.kind, 'invalid-response')
  assert.equal(
    listFailure(new TypeError('network')).cause.kind,
    'transport-failure',
  )
})

test('operation search keeps literal punctuation and cannot add a different sort', () => {
  const search = 'C++ & R&D &sort=createdAt'
  const key = operationListQueryKey(
    new URLSearchParams({ search, sort: 'packageIdentity', direction: 'asc' }),
  )
  assert.deepEqual(
    operationListFiltersFromSearchParams(new URLSearchParams(key)),
    {
      search,
      sort: 'packageIdentity',
      direction: 'asc',
    },
  )
})

test('endpoint search is independent of the operation list request key', () => {
  const before = new URLSearchParams(
    'state=active&search=tree&endpointSearch=Lab',
  )
  const after = new URLSearchParams(
    'state=active&search=tree&endpointSearch=Build',
  )
  assert.equal(operationListQueryKey(before), operationListQueryKey(after))
})

test('operation route transitions retain detail only for the selected operation', () => {
  const operation = sampleOperation()
  assert.equal(
    retainOperationForRoute(operation, operation.operationId),
    operation,
  )
  assert.equal(retainOperationForRoute(operation, 'different-operation'), null)
  assert.equal(retainOperationForRoute(null, operation.operationId), null)
})

test('operation detail response identity includes active target controls', () => {
  assert.notEqual(
    operationDetailResponseIdentity('operation-1', 'state=queued'),
    operationDetailResponseIdentity('operation-1', 'state=failed'),
  )
  assert.notEqual(
    operationDetailResponseIdentity('operation-1', ''),
    operationDetailResponseIdentity('operation-2', ''),
  )
})

test('operation refresh failure retains loaded detail and target outcomes with a bounded retryable alert', () => {
  assert.equal(
    operationRefreshFailureMessage(true, 'Server returned HTTP 503.'),
    'Operation refresh could not be completed. Server returned HTTP 503. The operation and target outcomes already shown remain available; retry when ready.',
  )
})

test('a deferred cancellation for operation A cannot overwrite operation B after navigation', () => {
  assert.equal(
    shouldApplyOperationCancellation(1, 2, 4, 5, 'operation-a', 'operation-b'),
    false,
  )
  assert.equal(
    shouldApplyOperationCancellation(1, 1, 4, 4, 'operation-a', 'operation-a'),
    true,
  )
})

test('a created operation names the Macs left out because their key was lost', async () => {
  const { allLeftOutText, leftOutText } = await server.ssrLoadModule(
    '/src/lib/left-out-macs.ts',
  )
  const { ConsoleAPIError: Failure } = await server.ssrLoadModule(
    '/src/lib/console-api-error.ts',
  )
  const answer = (leftOut) =>
    createOperationsApiClient({
      cookies: () => csrfCookie,
      idempotencyKey: () => 'operation-key',
      fetch: async () =>
        Response.json(
          { operation: { ...sampleOperation(), leftOut } },
          { status: 201 },
        ),
    }).createOperation(
      buildOperationCreationRequest({
        packageKind: 'cask',
        operationKind: 'homebrew-uninstall',
        packageIdentity: 'homebrew/cask/example',
        targetEndpointIds: ['endpoint-a', 'endpoint-b'],
      }),
    )
  const created = await answer([
    { endpointId: 'endpoint-b', reason: 'policy-key-lost' },
  ])
  assert.match(
    leftOutText(created.leftOut),
    /1 Mac was left out, because the server lost the policy signing key.*endpoint-b/u,
  )
  assert.equal(leftOutText(undefined), null)
  await assert.rejects(answer([{ endpointId: 'endpoint-b', reason: 'other' }]))
  const refused = await Failure.fromHTTPResponse(
    Response.json({ error: 'policy-key-lost' }, { status: 409 }),
  )
  assert.match(allLeftOutText(refused), /Nothing was started/u)
  assert.equal(allLeftOutText(new Error('other')), null)
})

test('operation creation sends the frozen envelope and an explicit endpoint selection', async () => {
  const calls = []
  const request = buildOperationCreationRequest({
    packageKind: 'cask',
    operationKind: 'homebrew-install',
    packageIdentity: 'homebrew/cask/example',
    targetEndpointIds: ['endpoint-a', 'endpoint-b'],
  })
  const client = createOperationsApiClient({
    cookies: () => csrfCookie,
    idempotencyKey: () => 'operation-key',
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json({ operation: sampleOperation() }, { status: 201 })
    },
  })

  await client.createOperation(request)

  assert.equal(calls[0]?.[0], '/api/v1/operations')
  assert.equal(calls[0]?.[1]?.method, 'POST')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('Idempotency-Key'),
    'operation-key',
  )
  assert.deepEqual(JSON.parse(String(calls[0]?.[1]?.body)), {
    schemaVersion: 1,
    operation: {
      kind: 'homebrew-uninstall',
      target: { kind: 'cask', identity: 'homebrew/cask/example' },
    },
    targetEndpointIds: ['endpoint-a', 'endpoint-b'],
  })
})

test('operation reads encode every frozen filter with the cursor and cancellation posts the exact empty object', async () => {
  const calls = []
  const client = createOperationsApiClient({
    cookies: () => csrfCookie,
    idempotencyKey: () => 'cancel-key',
    fetch: async (input, init) => {
      calls.push([input, init])
      if (String(input).includes('/cancel'))
        return Response.json({
          operation: { ...sampleOperation(), operationId: 'operation/id' },
        })
      if (String(input).includes('/api/v1/operations/'))
        return Response.json({
          operation: { ...sampleOperation(), operationId: 'operation/id' },
        })
      return Response.json({ schemaVersion: 1, items: [], nextCursor: null })
    },
  })

  await client.listOperations({
    state: 'active',
    endpointId: '11111111-1111-4111-8111-111111111111',
    from: '2026-08-07T09:00:00Z',
    to: '2026-08-08T09:00:00Z',
    search: 'homebrew/core/sl',
    sort: 'packageIdentity',
    direction: 'asc',
    cursor: 'cursor/with punctuation',
  })
  await client.getOperation('operation/id', {
    search: '11111111',
    state: 'failed',
    terminalDisposition: 'failed',
    sort: 'endpointId',
    direction: 'desc',
    cursor: 'target cursor',
  })
  await client.cancelOperation('operation/id')

  assert.equal(
    calls[0]?.[0],
    '/api/v1/operations?state=active&endpointId=11111111-1111-4111-8111-111111111111&from=2026-08-07T09%3A00%3A00Z&to=2026-08-08T09%3A00%3A00Z&search=homebrew%2Fcore%2Fsl&sort=packageIdentity&direction=asc&cursor=cursor%2Fwith%20punctuation',
  )
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(
    calls[1]?.[0],
    '/api/v1/operations/operation%2Fid?state=failed&search=11111111&sort=endpointId&direction=desc&terminalDisposition=failed&cursor=target%20cursor',
  )
  assert.equal(calls[2]?.[0], '/api/v1/operations/operation%2Fid/cancel')
  assert.deepEqual(JSON.parse(String(calls[2]?.[1]?.body)), {})
  assert.equal(
    new Headers(calls[2]?.[1]?.headers).get('Idempotency-Key'),
    'cancel-key',
  )
})

test('operation reads ignore metadata outside the background flag', async () => {
  let metadataReads = 0
  const options = {
    background: true,
    get expectedStatus() {
      metadataReads++
      return undefined
    },
  }
  const operation = sampleOperation()
  const fixtures = new Map([
    ['/api/v1/operations', { schemaVersion: 1, items: [], nextCursor: null }],
    [`/api/v1/operations/${operation.operationId}`, { operation }],
  ])
  const client = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      const fixture = fixtures.get(String(input))
      assert.ok(fixture)
      assert.equal(init?.method, 'GET')
      assert.equal(init?.body, undefined)
      assert.equal(new Headers(init?.headers).get('X-BrewMDM-Background'), '1')
      return Response.json(fixture)
    },
  })

  assert.deepEqual((await client.listOperations(undefined, options)).items, [])
  assert.equal(
    (await client.getOperation(operation.operationId, undefined, options))
      .operationId,
    operation.operationId,
  )
  assert.equal(metadataReads, 0)
})

test('operation list controls round-trip through a shareable query without a paging cursor', () => {
  const filters = operationListFiltersFromSearchParams(
    new URLSearchParams(
      'state=terminal&endpointId=device-id&from=2026-08-07T09%3A00%3A00Z&to=2026-08-08T09%3A00%3A00Z&search=homebrew%2Fcore%2Fsl&sort=packageIdentity&direction=asc',
    ),
  )
  assert.deepEqual(filters, {
    state: 'terminal',
    endpointId: 'device-id',
    from: '2026-08-07T09:00:00Z',
    to: '2026-08-08T09:00:00Z',
    search: 'homebrew/core/sl',
    sort: 'packageIdentity',
    direction: 'asc',
  })
  assert.equal(
    operationListFiltersToSearchParams({
      ...filters,
      cursor: 'not-shareable',
    }).toString(),
    'state=terminal&endpointId=device-id&from=2026-08-07T09%3A00%3A00Z&to=2026-08-08T09%3A00%3A00Z&search=homebrew%2Fcore%2Fsl&sort=packageIdentity&direction=asc',
  )
})

test('operation columns use an ordered shareable URL contract', () => {
  const columns = operationColumnsFromSearchParams(
    new URLSearchParams('columns=state,createdAt,state,invalid'),
  )
  assert.deepEqual(columns, ['state', 'createdAt'])
  assert.equal(
    operationColumnsToSearchParams(columns).get('columns'),
    'state,createdAt',
  )
  assert.deepEqual(toggleOperationColumn(['state'], 'state'), ['state'])
})

test('a view that omits the Operation column still renders and exports it', () => {
  const columns = operationColumnsFromSearchParams(
    new URLSearchParams('columns=state'),
  )
  assert.deepEqual(columns, ['state'])
  assert.deepEqual(renderedOperationColumnKeys(columns), [
    'operationId',
    'state',
  ])
  assert.deepEqual(renderedOperationColumnKeys(['createdAt', 'operationId']), [
    'createdAt',
    'operationId',
  ])
})

test('more targets cannot load while a replacement read is in flight', () => {
  assert.equal(operationTargetPagingDisabled('loading', false), true)
  assert.equal(operationTargetPagingDisabled('ready', true), true)
  assert.equal(operationTargetPagingDisabled('ready', false), false)
})

test('operation CSV action projection matches the visible Actions column', () => {
  const operation = sampleOperation()

  assert.equal(operationVisibleCSVValue(operation, 'creator', true), 'Cancel')
  assert.equal(operationVisibleCSVValue(operation, 'creator', false), '—')
  assert.equal(
    operationVisibleCSVValue(
      { ...operation, state: 'succeeded' },
      'creator',
      true,
    ),
    '—',
  )
})

test('operation creation consumes only canonical unique URL prefill targets', () => {
  assert.deepEqual(
    operationPrefillTargetEndpointIDs(
      new URLSearchParams(
        'create=1&targetEndpointId=bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb&targetEndpointId=invalid&targetEndpointId=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa&targetEndpointId=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      ),
    ),
    [
      'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    ],
  )
  assert.deepEqual(
    operationPrefillTargetEndpointIDs(
      new URLSearchParams(
        'targetEndpointId=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
      ),
    ),
    [],
  )
})

test('operation filters use the shared compact controls without separate sort or apply fields', () => {
  const markup = renderToStaticMarkup(
    createElement(OperationFilters, {
      filters: { sort: 'createdAt', direction: 'desc' },
      busy: false,
      onApply: () => {},
    }),
  )
  assert.match(markup, /aria-label="Operation list controls"/)
  assert.doesNotMatch(markup, /Apply filters|Sort by|Direction/)
})

test('operation target controls round-trip a bounded endpoint-ID search without a paging cursor', () => {
  const filters = operationTargetFiltersFromSearchParams(
    new URLSearchParams(
      'search=%20%2011111111%20&state=failed&terminalDisposition=failed&sort=endpointId&direction=desc&cursor=not-shareable',
    ),
  )
  assert.deepEqual(filters, {
    search: '11111111',
    state: 'failed',
    terminalDisposition: 'failed',
    sort: 'endpointId',
    direction: 'desc',
  })
  assert.equal(
    operationTargetFiltersToSearchParams({
      ...filters,
      cursor: 'not-shareable',
    }).toString(),
    'search=11111111&state=failed&terminalDisposition=failed&sort=endpointId&direction=desc',
  )
})

test('operation target outcomes use themed selectors and keep applied values while busy', () => {
  const markup = renderToStaticMarkup(
    createElement(OperationTargetFilters, {
      filters: {
        state: 'running',
        terminalDisposition: 'attempts-exhausted',
        sort: 'endpointId',
        direction: 'asc',
      },
      busy: true,
      onApply: () => {},
    }),
  )
  for (const [name, label, value] of [
    ['state', 'Target state', 'running'],
    ['disposition', 'Terminal disposition', 'attempts-exhausted'],
  ]) {
    const id = `operation-target-filter-${name}`
    assert.match(markup, new RegExp(`for="${id}">${label}</label>`, 'u'))
    const control = [...markup.matchAll(/<select\b[^>]*>[\s\S]*?<\/select>/gu)]
      .map(([element]) => element)
      .find((element) => element.includes(`id="${id}"`))
    assert.ok(control, `${label} has a native control`)
    assert.match(control, /<select\b[^>]*\bdisabled=""/u)
    assert.match(
      control,
      new RegExp(`<option[^>]*value="${value}" selected=""`, 'u'),
    )
    assert.match(control, /<select\b[^>]*data-slot="native-select"/u)
  }
})

test('operation API failures retain only a bounded cause', async () => {
  const unavailable = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () => new Response(null, { status: 503 }),
  })
  await assert.rejects(
    unavailable.listOperations(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 503,
  )
  const invalid = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () => new Response('not JSON', { status: 200 }),
  })
  await assert.rejects(
    invalid.listOperations(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const malformedList = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        schemaVersion: 1,
        items: [{ operationId: 'missing-fields' }],
        nextCursor: null,
      }),
  })
  await assert.rejects(
    malformedList.listOperations(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const malformedDetail = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        operation: {
          ...sampleOperation(),
          targets: [{ endpointId: 'endpoint-a', state: 'invented' }],
        },
      }),
  })
  await assert.rejects(
    malformedDetail.getOperation('operation-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('operation reads reject responses that do not bind exactly to the requested detail route or closed response shape', async () => {
  const mismatchedIdentity = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        operation: { ...sampleOperation(), operationId: 'other-operation' },
      }),
  })
  await assert.rejects(
    mismatchedIdentity.getOperation('operation-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const extraListField = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        schemaVersion: 1,
        items: [],
        nextCursor: null,
        unexpected: true,
      }),
  })
  await assert.rejects(
    extraListField.listOperations(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const extraDetailField = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({ operation: { ...sampleOperation(), unexpected: true } }),
  })
  await assert.rejects(
    extraDetailField.getOperation('operation-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('operation detail preserves attributable target times and does not fill missing evidence', async () => {
  const operation = sampleOperation()
  const first = operation.targets[0]
  const initialQueueEvidence = { at: 100, source: 'queue-record' }
  const acceptanceEvidence = { at: 200, source: 'agent-acknowledgement' }
  const terminalEvidence = { at: 400, source: 'terminal-record' }
  const read = (targets) =>
    createOperationsApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({ operation: { ...operation, targets } }),
    }).getOperation('operation-id')

  const partial = { ...first, initialQueueEvidence }
  const complete = {
    ...first,
    endpointId: 'endpoint-b',
    state: 'succeeded',
    terminalDisposition: 'succeeded',
    initialQueueEvidence,
    acceptanceEvidence,
    terminalEvidence,
  }
  assert.deepEqual((await read([partial, complete])).targets, [
    partial,
    complete,
  ])
  assert.deepEqual((await read([first])).targets, [first])
  assert.deepEqual((await read([])).targets, [])

  for (const invalid of [
    null,
    { at: -1, source: 'agent-acknowledgement' },
    { at: 200.5, source: 'agent-acknowledgement' },
    { at: 200, source: 'terminal-record' },
    { at: 200, source: 'agent-acknowledgement', extra: true },
  ]) {
    await assert.rejects(
      read([{ ...complete, acceptanceEvidence: invalid }]),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('operation reads accept only a closed positive campaign provenance shape', async () => {
  const campaign = {
    campaignId: '77777777-7777-4777-8777-777777777777',
    stageNumber: 1,
    batchNumber: 2,
  }
  const {
    targets: _targets,
    nextCursor: _nextCursor,
    ...summary
  } = sampleOperation()
  const client = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        schemaVersion: 1,
        items: [{ ...summary, campaign }],
        nextCursor: null,
      }),
  })
  const page = await client.listOperations()
  assert.deepEqual(page.items[0].campaign, campaign)
  assert.equal(
    campaignPresentation(page.items[0].campaign),
    'Campaign-managed — stage 1 · batch 2',
  )

  const detailClient = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({ operation: { ...sampleOperation(), campaign } }),
  })
  assert.deepEqual(
    (await detailClient.getOperation('operation-id')).campaign,
    campaign,
  )

  for (const malformedCampaign of [
    null,
    {},
    { campaignId: '', stageNumber: 1, batchNumber: 2 },
    { campaignId: 'not-a-uuid', stageNumber: 1, batchNumber: 2 },
    {
      campaignId: 'ABCDEFAB-CDEF-4ABC-8ABC-ABCDEFABCDEF',
      stageNumber: 1,
      batchNumber: 2,
    },
    { campaignId: campaign.campaignId, stageNumber: 1 },
    { campaignId: campaign.campaignId, stageNumber: 0, batchNumber: 2 },
    { campaignId: campaign.campaignId, stageNumber: -1, batchNumber: 2 },
    { campaignId: campaign.campaignId, stageNumber: 1.5, batchNumber: 2 },
    { campaignId: campaign.campaignId, stageNumber: 1, batchNumber: 0 },
    { campaignId: campaign.campaignId, stageNumber: 1, batchNumber: -1 },
    {
      campaignId: campaign.campaignId,
      stageNumber: Number.MAX_SAFE_INTEGER + 1,
      batchNumber: 2,
    },
    {
      campaignId: campaign.campaignId,
      stageNumber: 1,
      batchNumber: 2,
      extra: true,
    },
  ]) {
    const malformed = createOperationsApiClient({
      cookies: () => csrfCookie,
      fetch: async () =>
        Response.json({
          schemaVersion: 1,
          items: [{ ...summary, campaign: malformedCampaign }],
          nextCursor: null,
        }),
    })
    await assert.rejects(
      malformed.listOperations(),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('schedule selection requests active Macs with a bounded server search and cursor', () => {
  assert.deepEqual(endpointListQuery('Build Mac', 'next/page'), {
    search: 'Build Mac',
    sort: 'name',
    direction: 'asc',
    cursor: 'next/page',
    filters: { status: 'active', platform: 'macos' },
  })
  assert.deepEqual(endpointListQuery(''), {
    sort: 'name',
    direction: 'asc',
    filters: { status: 'active', platform: 'macos' },
  })
})

test('operation schedules bind list controls, exact resources, and closed mutation bodies', async () => {
  const calls = []
  const summary = {
    id: 'schedule-id',
    creatorUserId: 'creator-id',
    operation: 'install',
    packageKind: 'formula',
    packageIdentity: 'homebrew/core/tree',
    targetCount: 1,
    notBefore: '2026-08-09T01:00:00Z',
    notAfter: '2026-08-09T02:00:00Z',
    state: 'pending',
    operationId: null,
    campaignId: null,
    terminalReason: null,
    createdAt: '2026-08-08T18:00:00Z',
    terminalAt: null,
  }
  const client = createOperationSchedulesAPI({
    cookies: () => csrfCookie,
    fetch: async (input, init) => {
      calls.push({ input: String(input), init })
      const { targetCount: _targetCount, ...schedule } = summary
      if (String(input).includes('/different-id'))
        return Response.json({
          schedule: {
            ...schedule,
            endpointIds: ['endpoint-id'],
            replayed: false,
          },
        })
      if (init?.method === 'POST')
        return Response.json(
          {
            schedule: {
              ...schedule,
              endpointIds: ['endpoint-id'],
              replayed: false,
            },
          },
          {
            status: String(input).endsWith('/operation-schedules') ? 201 : 200,
          },
        )
      return Response.json({ items: [summary], nextCursor: 'next' })
    },
  })
  const page = await client.list({
    search: 'tree',
    state: 'pending',
    sort: 'notBefore',
    direction: 'asc',
    cursor: 'next/page',
  })
  assert.equal(page.items[0].id, 'schedule-id')
  assert.match(
    calls[0].input,
    /search=tree&state=pending&sort=notBefore&direction=asc&cursor=next%2Fpage/,
  )
  await client.create(
    {
      operation: {
        kind: 'homebrew-install',
        target: { kind: 'formula', identity: 'homebrew/core/tree' },
      },
      targetEndpointIds: ['endpoint-id'],
      notBefore: summary.notBefore,
      notAfter: summary.notAfter,
    },
    'schedule-create-key',
  )
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    schemaVersion: 1,
    operation: {
      kind: 'homebrew-install',
      target: { kind: 'formula', identity: 'homebrew/core/tree' },
    },
    targetEndpointIds: ['endpoint-id'],
    notBefore: summary.notBefore,
    notAfter: summary.notAfter,
  })
  assert.equal(
    new Headers(calls[1].init.headers).get('Idempotency-Key'),
    'schedule-create-key',
  )
  await assert.rejects(
    client.read('different-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  assert.deepEqual(
    operationScheduleFiltersFromSearchParams(
      new URLSearchParams(
        'scheduleSearch=tree&scheduleState=failed&scheduleSort=state&scheduleDirection=desc',
      ),
    ),
    { search: 'tree', state: 'failed', sort: 'state', direction: 'desc' },
  )

  const dishonestSelector = createOperationSchedulesAPI({
    cookies: () => csrfCookie,
    fetch: async () => {
      const { targetCount: _targetCount, ...schedule } = summary
      return Response.json(
        {
          schedule: {
            ...schedule,
            group: {
              groupId: 'group-id',
              revision: 1,
              name: 'Lab',
              membershipDigest: 'digest',
            },
            endpointIds: ['endpoint-id'],
            replayed: false,
          },
        },
        { status: 201 },
      )
    },
  })
  await assert.rejects(
    dishonestSelector.create(
      {
        operation: {
          kind: 'homebrew-install',
          target: { kind: 'formula', identity: 'homebrew/core/tree' },
        },
        targetEndpointIds: ['endpoint-id'],
        notBefore: summary.notBefore,
        notAfter: summary.notAfter,
      },
      'dishonest-selector-key',
    ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('terminal schedule replays expose only surviving targets', async () => {
  const input = {
    operation: {
      kind: 'homebrew-install',
      target: { kind: 'formula', identity: 'homebrew/core/tree' },
    },
    targetEndpointIds: ['first', 'second'],
    notBefore: '2026-08-09T01:00:00Z',
    notAfter: '2026-08-09T02:00:00Z',
  }
  const schedule = {
    id: 'schedule-id',
    creatorUserId: 'creator-id',
    operation: 'install',
    packageKind: 'formula',
    packageIdentity: 'homebrew/core/tree',
    notBefore: input.notBefore,
    notAfter: input.notAfter,
    state: 'cancelled',
    operationId: null,
    campaignId: null,
    terminalReason: 'cancelled',
    createdAt: '2026-08-08T18:00:00Z',
    terminalAt: '2026-08-08T19:00:00Z',
    endpointIds: ['second'],
    replayed: true,
  }
  const client = createOperationSchedulesAPI({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ schedule }, { status: 201 }),
  })
  const replay = () => client.create(input, 'schedule-create-key')
  assert.deepEqual((await replay()).endpointIds, ['second'])
  schedule.endpointIds = []
  assert.deepEqual((await replay()).endpointIds, [])
  schedule.endpointIds = ['unrelated']
  await assert.rejects(replay(), ConsoleAPIError)
  schedule.endpointIds = []
  Object.assign(schedule, {
    state: 'pending',
    terminalReason: null,
    terminalAt: null,
  })
  await assert.rejects(replay(), ConsoleAPIError)
})

test('a schedule that ran names one operation or one campaign', async () => {
  const schedule = {
    id: 'schedule-id',
    creatorUserId: 'creator-id',
    operation: 'install',
    packageKind: 'formula',
    packageIdentity: 'homebrew/core/tree',
    notBefore: '2026-08-09T01:00:00Z',
    notAfter: '2026-08-09T02:00:00Z',
    state: 'materialized',
    operationId: null,
    campaignId: 'campaign-id',
    terminalReason: null,
    createdAt: '2026-08-08T18:00:00Z',
    terminalAt: '2026-08-09T01:00:00Z',
    endpointIds: ['first'],
    replayed: false,
  }
  const client = createOperationSchedulesAPI({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ schedule }),
  })
  assert.equal((await client.read('schedule-id')).campaignId, 'campaign-id')
  schedule.operationId = 'operation-id'
  await assert.rejects(client.read('schedule-id'), ConsoleAPIError)
  Object.assign(schedule, { operationId: null, campaignId: null })
  await assert.rejects(client.read('schedule-id'), ConsoleAPIError)
})

test('operation schedule console exposes creation, filter, and initial loading states', async () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationSchedulesPanel, {
        devices: [
          {
            id: 'endpoint-id',
            name: 'Build Mac',
            placement: 'lab',
            authorityStatus: 'active',
            createdAt: '2026-08-08T10:00:00Z',
            revokedAt: null,
            approvingOwnerUserId: 'owner',
            sourceVersions: null,
          },
        ],
        mayCreate: true,
        mayCancel: true,
        endpointSearch: '',
        endpointState: 'ready',
        endpointLoadingMore: false,
        endpointMessage: null,
        hasMoreEndpoints: false,
        onEndpointSearch: () => undefined,
        onRetryEndpoints: () => undefined,
        onLoadMoreEndpoints: () => undefined,
        api: {
          list: async () => ({ items: [], nextCursor: null }),
          read: async () => {
            throw new Error('unused')
          },
          create: async () => {
            throw new Error('unused')
          },
          cancel: async () => {
            throw new Error('unused')
          },
        },
      }),
    ),
  )
  assert.match(markup, /New scheduled operation/)
  assert.match(markup, /Frozen device selection/)
  assert.match(markup, /Search schedules/)
  assert.match(markup, /Loading operation schedules/)
  assert.match(
    await laneGSource(['./operation-schedules-panel.tsx']),
    /schedule-cask-upgrade-policy/,
  )
  assert.match(
    await laneGSource(['./operation-schedules-panel.tsx']),
    /skip-self-updating/,
  )
  assert.match(
    await laneGSource(['./operation-schedules-panel.tsx']),
    /include-self-updating/,
  )
})

test('the New operation form selects targets through the shared target picker and keeps every create field', () => {
  const markup = renderToStaticMarkup(
    createElement(OperationCreatePanel, {
      api: {},
      enabled: true,
      busy: false,
      open: true,
      onCreate: () => undefined,
      initialTargetEndpointIDs: ['11111111-1111-4111-8111-111111111111'],
    }),
  )
  // The shared picker owns loading, search, empty and failure states.
  assert.match(markup, /aria-live="polite">Loading devices…<\/p>/)
  assert.match(markup, /For Linux, open the device’s Software tab/u)
  assert.match(markup, /<legend>Operation devices<\/legend>/)
  assert.match(markup, /Search devices/)
  assert.match(
    markup,
    /Unknown device \(11111111-1111-4111-8111-111111111111\)/,
  )
  assert.doesNotMatch(markup, /Search endpoints|Load more endpoints/)
  // The create pickers never offered an identifier paste box; they still must not.
  assert.doesNotMatch(markup, /Paste identifiers|Paste devices/)
  for (const field of [
    'Package kind',
    'Operation',
    'Package identity',
    'Target selection',
  ])
    assert.match(markup, new RegExp(`>${field}<`), field)
  assert.match(markup, /Select devices/)
  assert.match(markup, /Saved group revision/)
  assert.match(markup, /Create operation/)
  // The dialog carries the title; the form does not repeat it as a panel.
  assert.doesNotMatch(markup, /ui-panel__title/)
})

test('the shared picker reads only summary pages and stops issuing once halted', async () => {
  const calls = []
  const groups = Array.from({ length: 25 }, (_, index) => ({
    id: `group-${index}`,
    name: `Group ${index}`,
    currentRevision: index + 1,
    endpointCount: 1,
  }))
  const client = {
    list: async (query) => {
      calls.push(query)
      return query?.cursor === 'next'
        ? { items: groups.slice(10), nextCursor: null }
        : { items: groups.slice(0, 10), nextCursor: 'next' }
    },
    read: () => assert.fail('picker must not request an individual group'),
  }
  assert.deepEqual(await loadTargetGroups(client, () => false), groups)
  assert.deepEqual(calls, [undefined, { cursor: 'next' }])
  calls.length = 0
  assert.deepEqual(
    await loadTargetGroups(client, () => calls.length > 0),
    groups.slice(0, 10),
  )
  assert.deepEqual(calls, [undefined])
})

test('the shared picker refuses a repeated group list cursor', async () => {
  let calls = 0
  await assert.rejects(
    () =>
      loadTargetGroups(
        {
          list: async () => {
            if (++calls > 2)
              assert.fail('picker kept reading a repeated cursor')
            return { items: [], nextCursor: 'repeat' }
          },
        },
        () => false,
      ),
    /repeated a page cursor/u,
  )
  assert.equal(calls, 2)
})

test('cask choices include upgrade and require an explicit policy in the creation request', () => {
  assert.deepEqual(operationKindsForPackage('cask'), [
    'homebrew-upgrade',
    'homebrew-uninstall',
  ])
  assert.deepEqual(
    buildOperationCreationRequest({
      packageKind: 'cask',
      operationKind: 'homebrew-upgrade',
      caskUpgradePolicy: 'include-self-updating',
      packageIdentity: 'homebrew/cask/example',
      targetEndpointIds: ['endpoint-a'],
    }),
    {
      schemaVersion: 1,
      operation: {
        kind: 'homebrew-upgrade',
        target: { kind: 'cask', identity: 'homebrew/cask/example' },
        caskUpgradePolicy: 'include-self-updating',
      },
      targetEndpointIds: ['endpoint-a'],
    },
  )
  assert.deepEqual(operationKindsForPackage('formula'), [
    'homebrew-install',
    'homebrew-upgrade',
    'homebrew-uninstall',
  ])
})

test('a user who cannot add a tap is told so before and after an install names a new one', () => {
  const form = (mayAddTap) =>
    renderToStaticMarkup(
      createElement(OperationCreatePanel, {
        api: {},
        enabled: true,
        mayAddTap,
        busy: false,
        open: true,
        onCreate: () => undefined,
        initialTargetEndpointIDs: [],
      }),
    )
  assert.match(form(false), /only from a tap that is already set up/)
  assert.doesNotMatch(form(true), /only from a tap that is already set up/)

  const refused = ConsoleAPIError.fromHTTPStatus(403)
  const message = 'This tap is not set up. Only an Owner or Admin can add it.'
  assert.equal(
    newTapRefusal(refused, 'homebrew-install', 'owner/tap/jq'),
    message,
  )
  for (const [error, kind, identity] of [
    [ConsoleAPIError.fromHTTPStatus(409), 'homebrew-install', 'owner/tap/jq'],
    [refused, 'homebrew-upgrade', 'owner/tap/jq'],
    [refused, 'homebrew-install', 'jq'],
  ])
    assert.equal(newTapRefusal(error, kind, identity), null)
})

test('fixed error vocabulary does not expose a server error body and explains the confirmation', () => {
  assert.equal(
    operationErrorMessage(ConsoleAPIError.fromHTTPStatus(403), 'create'),
    'A recent sign-in confirmed with your identity provider is required before this action.',
  )
  assert.equal(
    operationErrorMessage(ConsoleAPIError.fromHTTPStatus(409), 'cancel'),
    'This operation can no longer be cancelled because its state changed.',
  )
  assert.equal(
    operationErrorMessage(ConsoleAPIError.fromHTTPStatus(404), 'read'),
    'The requested operation is not available.',
  )
})

test('cancel visibility stops before a target is running and zero-chunk not-captured output is valid', () => {
  const operation = sampleOperation()
  assert.equal(canCancelOperation(operation), true)
  assert.equal(
    outputManifestPresentation(operation.targets[0].outputManifest),
    'No output was captured for this target.',
  )
  assert.equal(
    outputSummaryPresentation(operation.targets[0].outputSummary),
    'No diagnostic summary was recorded.',
  )

  const running = {
    ...operation,
    targetCounts: { ...operation.targetCounts, running: Number('1') },
  }
  assert.equal(canCancelOperation(running), false)
  assert.equal(canCancelOperationSummary(operation), true)
})

test('a missing bottle has its own name and says what to do', () => {
  const text = outputSummaryPresentation({
    termination: 'exited-nonzero',
    stdoutCategories: [],
    stderrCategories: ['failure-missing-bottle'],
  })
  assert.match(text, /Formula has no bottle/)
  assert.match(text, /Choose a formula/)
  assert.doesNotMatch(text, /unclassified failure/i)
})

test('an unclassified install failure names the missing bottle as a cause', () => {
  const summary = {
    termination: 'exited-nonzero',
    stdoutCategories: [],
    stderrCategories: ['failure-generic'],
  }
  assert.match(outputSummaryPresentation(summary), /no bottle for this Mac/)
  assert.doesNotMatch(
    outputSummaryPresentation({
      ...summary,
      stderrCategories: ['failure-network'],
    }),
    /bottle/,
  )
})

test('campaign-managed operations expose provenance without generic cancellation', () => {
  const operation = {
    ...sampleOperation(),
    campaign: {
      campaignId: '77777777-7777-4777-8777-777777777777',
      stageNumber: 1,
      batchNumber: 2,
    },
  }
  assert.equal(canCancelOperation(operation), false)
  assert.equal(canCancelOperationSummary(operation), false)

  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationFacts, { operation }),
      createElement(OperationDetailActions, {
        operation,
        canCancel: true,
        busy: false,
        onCancel: () => undefined,
        onRefresh: () => undefined,
      }),
    ),
  )
  assert.match(markup, /Campaign-managed/)
  assert.match(markup, /stage[\s\S]*1[\s\S]*· batch[\s\S]*2/)
  assert.doesNotMatch(markup, /Cancel operation/)

  const listMarkup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [operation],
        mayCancel: true,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(listMarkup, /Campaign-managed/)
  assert.ok(
    listMarkup.includes(
      `href="/activity/campaigns/${operation.campaign.campaignId}"`,
    ),
  )
  assert.match(listMarkup, /stage[\s\S]*1[\s\S]*· batch[\s\S]*2/)
  assert.match(listMarkup, /Copy operation ID[\s\S]*Campaign-managed/)
  assert.doesNotMatch(listMarkup, />Cancel</)
})

test('terminal outcomes and diagnostic categories use the closed presentation vocabulary without inferring a cause', () => {
  assert.equal(terminalDispositionPresentation(null), 'In progress')
  assert.equal(
    terminalDispositionPresentation('requester-ended'),
    'Closed because the requester no longer has access',
  )
  assert.equal(
    terminalDispositionPresentation(
      'authority-revoked-postcondition-unavailable',
    ),
    'Authority was revoked; the postcondition could not be verified',
  )
  assert.equal(
    terminalDispositionPresentation('policy-unavailable'),
    'Policy was unavailable',
  )
  // A version ceiling ends a target with the same stored disposition.
  assert.equal(
    terminalDispositionPresentation('policy-changed'),
    'Policy changed, or a version ceiling holds the package back',
  )
  assert.equal(
    outputCategoryPresentation('failure-package-unavailable'),
    'Package unavailable',
  )
  assert.equal(
    outputCategoryPresentation('progress-upgrade'),
    'Upgrade progress',
  )
  assert.equal(
    outputCategoryPresentation('unrecognised'),
    'Unrecognised diagnostic category',
  )
})

test('operation list makes target outcomes legible without collapsing them into a flat count', () => {
  const operation = sampleOperation()
  operation.targetCounts.queued = 2
  operation.targetCounts.succeeded = 3
  operation.targetCounts.failed = 1
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [operation],
        mayCancel: false,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, /aria-valuetext="Succeeded: 3, Failed: 1, Queued: 2"/u)
  assert.match(markup, /Partial failure/u)
})

test('operation lists use the server-sort table contract and locale timestamps', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [sampleOperation()],
        mayCancel: false,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, /aria-sort="descending"/)
  assert.match(markup, /dateTime=/)
})

test('target evidence distinguishes agent acceptance, completion and refusal from observed state', () => {
  const seed = sampleOperation()
  const initialQueueEvidence = { at: 100, source: 'queue-record' }
  const acceptanceEvidence = { at: 200, source: 'agent-acknowledgement' }
  const terminalEvidence = { at: 400, source: 'terminal-record' }
  const fixture = (state, properties = {}) => ({
    ...seed.targets[0],
    endpointId: `fixture-${state}`,
    state,
    ...properties,
  })
  const operation = {
    ...seed,
    state: 'active',
    targetCounts: {
      ...seed.targetCounts,
      queued: 2,
      offered: 1,
      acknowledged: 1,
      running: 1,
      succeeded: 1,
      failed: 1,
    },
    targets: [
      fixture('queued', { initialQueueEvidence }),
      fixture('queued', {
        endpointId: 'fixture-retry',
        attemptCount: 1,
        initialQueueEvidence,
      }),
      fixture('offered', { attemptCount: 1, initialQueueEvidence }),
      fixture('acknowledged', { attemptCount: 1, acceptanceEvidence }),
      fixture('running', { attemptCount: 1, acceptanceEvidence }),
      fixture('succeeded', {
        terminalDisposition: 'succeeded',
        terminalEvidence,
      }),
      fixture('failed', { terminalDisposition: 'policy-changed' }),
    ],
  }
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationDetailPanels, {
        operation,
        mayReadFleet: true,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => undefined,
      }),
    ),
  )
  const row = (state) => {
    const result = markup
      .match(/<tr\b[^>]*>[\s\S]*?<\/tr>/g)
      ?.find((html) => html.includes(`>fixture-${state}</code></a>`))
    assert.ok(result, `expected the target row for ${state}`)
    return result
  }
  assert.match(row('queued'), /Queued[\s\S]*Initial queue entry.*00:01:40 UTC/)
  assert.doesNotMatch(row('queued'), /Transition time not available/)
  assert.match(
    row('retry'),
    /Queued[\s\S]*Transition time not available[\s\S]*Initial queue entry.*00:01:40 UTC/,
  )
  assert.match(
    row('offered'),
    /Offered, not accepted[\s\S]*Transition time not available[\s\S]*Initial queue entry/,
  )
  assert.match(
    row('acknowledged'),
    /Accepted[\s\S]*Device agent acknowledgement received by the server.*00:03:20 UTC/,
  )
  assert.doesNotMatch(row('acknowledged'), /Transition time not available/)
  assert.match(
    row('running'),
    /Running[\s\S]*Transition time not available[\s\S]*Device agent acknowledgement received by the server.*00:03:20 UTC/,
  )
  assert.match(
    row('succeeded'),
    /Completed[\s\S]*Target outcome recorded by the operation service.*00:06:40 UTC/,
  )
  assert.doesNotMatch(row('succeeded'), /Transition time not available/)
  assert.match(
    row('succeeded'),
    /href="\/devices\/fixture-succeeded\?tab=software&amp;inventorySearch=homebrew%2Fcask%2Fexample&amp;inventoryKind=cask"/,
  )
  assert.match(
    row('failed'),
    /Refused[\s\S]*Transition time not available[\s\S]*version ceiling/,
  )
  assert.doesNotMatch(row('failed'), /<time\b/)
  assert.match(markup, /Partial failure/)
})

test('device record targets link to observed software state with the operation wording', async () => {
  const { OperationTargets } = await server.ssrLoadModule(
    '/src/features/fleet/device-detail-activity-panels.tsx',
  )
  const operation = sampleOperation()
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationTargets, {
        operationId: operation.operationId,
        packageRef: operation.operation.target,
        targets: operation.targets,
      }),
    ),
  )
  assert.match(markup, /Check observed state in device software/)
  assert.match(
    markup,
    /href="\/devices\/endpoint-a\?tab=software&amp;inventorySearch=homebrew%2Fcask%2Fexample&amp;inventoryKind=cask"/,
  )
})

test('operation target dispositions stay visible without access to the narrowed device links', () => {
  const operation = sampleOperation()
  operation.targets[0] = {
    ...operation.targets[0],
    state: 'failed',
    terminalDisposition: 'failed',
  }
  const render = (mayReadFleet) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(OperationDetailPanels, {
          operation,
          mayReadFleet,
          targetSort: { key: 'endpointId', direction: 'ascending' },
          targetBusy: false,
          onTargetSortChange: () => undefined,
        }),
      ),
    )
  const markup = render(true)
  assert.match(
    markup,
    /href="\/devices\/endpoint-a\?tab=activity&amp;deviceOperationsSearch=operation-id"/,
  )
  const withoutFleet = render(false)
  assert.doesNotMatch(withoutFleet, /href="\/devices\//)
  assert.match(withoutFleet, /<\/span>Failed<\/span>/)
  assert.doesNotMatch(withoutFleet, /Disposition: Failed/)
  assert.match(withoutFleet, /ui-machine-value[^>]*>endpoint-a<\/code>/)
  assert.match(
    markup,
    /<a[^>]*><code[^>]*ui-machine-value[^>]*>endpoint-a<\/code><\/a>/,
  )
  assert.match(markup, /<\/span>Failed<\/span>/)
  assert.doesNotMatch(markup, /Disposition: Failed/)
  assert.match(
    markup,
    /class="ui-badge ui-badge--danger"><span[^>]+><\/span>Failed<\/span>/,
  )
})

test('failed operation status and process exit stay distinct; attempts use the right plural', () => {
  const seed = sampleOperation()
  const target = {
    ...seed.targets[0],
    state: 'failed',
    attemptCount: 1,
    terminalDisposition: 'failed',
    outputSummary: {
      termination: 'succeeded',
      stdoutCategories: [],
      stderrCategories: [],
    },
  }
  const operation = {
    ...seed,
    state: 'terminal',
    targetCounts: { ...seed.targetCounts, failed: 1 },
    targets: [target],
  }
  const list = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [operation],
        mayCancel: false,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(
    list,
    /ui-badge--danger"><span[^>]+><\/span>Completed with failures<\/span>/,
  )
  assert.doesNotMatch(list, /Operation: Completed with failures/)
  const detail = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationFacts, { operation }),
      createElement(OperationDetailPanels, {
        operation,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => undefined,
      }),
    ),
  )
  assert.match(
    detail,
    /ui-badge--danger"><span[^>]+><\/span>Completed with failures<\/span>/,
  )
  assert.doesNotMatch(detail, /Operation: Completed with failures/)
  assert.match(detail, /Process exit: status 0; target outcome: Failed/)
  assert.doesNotMatch(detail, /Termination: Completed successfully/)
})

test('Activity groups report pages, moves agent releases to Settings and keeps old paths redirecting', async () => {
  const { visibleTasks } = await server.ssrLoadModule(
    '/src/app/operator-navigation.ts',
  )
  const releases = visibleTasks(
    'Settings',
    (key) => key === 'endpoint.update.read',
    false,
  ).find((group) => group.first.id === 'releases')
  assert.equal(releases?.title, 'Agent releases')
  assert.equal(releases?.first.path, '/activity/releases')
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/activity'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [
            'operations.read',
            'commands.read',
            'endpoint.update.read',
            'audit.read',
            'reports.read',
            'fleet.read',
          ],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.doesNotMatch(markup, />More</u)
  assert.deepEqual(
    [...markup.matchAll(/<a [^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/gu)].map(
      ([, href, label]) => [label, href],
    ),
    [
      ['Operations', '/activity'],
      ['Homebrew commands', '/activity/commands'],
      ['Audit log', '/activity/audit-export'],
      ['Reports', '/activity/reports'],
      ['Command analytics', '/activity/command-analytics'],
      ['Exports', '/activity/exports'],
      ['Failed operations', '/activity?state=completed-with-failures'],
    ],
  )
  for (const [from, to] of [
    ['/operations', '/activity'],
    ['/operations/abc', '/activity/operations/abc'],
    ['/commands', '/activity/commands'],
    ['/command-analytics', '/activity/command-analytics'],
    ['/releases', '/activity/releases'],
    ['/releases/abc', '/activity/releases/abc'],
    ['/audit-export', '/activity/audit-export'],
    ['/reports', '/activity/reports'],
    ['/exports', '/activity/exports'],
  ])
    assert.equal(consoleRedirectForPath(from), to, from)
  assert.equal(
    consoleRoutes.filter(
      (route) => route.section === 'Activity' && route.navigation,
    ).length,
    7,
  )
})

test('the operation list shows a segmented progress meter beside the failure-naming status rollup', () => {
  const seed = sampleOperation()
  const operation = {
    ...seed,
    state: 'terminal',
    targetCounts: {
      ...seed.targetCounts,
      succeeded: 3,
      failed: 1,
      running: 1,
      queued: 1,
      cancelled: 2,
    },
  }
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [operation],
        mayCancel: false,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, /class="console-meter"/)
  assert.match(markup, /role="progressbar"/)
  assert.match(markup, /aria-valuemax="6"/)
  assert.match(markup, /aria-valuenow="4"/)
  assert.match(
    markup,
    /aria-valuetext="Succeeded: 3, Failed: 1, Running: 1, Queued: 1"/,
  )
  assert.match(markup, /4\/6 · 66%/)
  assert.match(
    markup,
    /ui-badge--danger"><span[^>]+><\/span>Completed with failures<\/span>/,
  )
  assert.doesNotMatch(markup, /Operation: Completed with failures/)
  // Targets outside the meter stay visible rather than being folded into it.
  assert.match(markup, /2<\/strong> cancelled/)
})

test('the operation list opens records at their Activity path, never a legacy alias', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [sampleOperation()],
        mayCancel: false,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, /href="\/activity\/operations\/operation-id"/)
  assert.doesNotMatch(markup, /href="\/operations/)
})

test('an operation record offers a return to the filtered list while it loads', () => {
  const query = 'state=active&search=fixture&columns=operationId%2Cstate'
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {
        initialEntries: [
          {
            pathname: '/activity/operations/operation-id',
            state: { operationListQuery: query },
          },
        ],
      },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['operations.read'],
        },
        createElement(
          Routes,
          null,
          createElement(Route, {
            path: '/activity/operations/:operationId',
            element: createElement(OperationDetailPage),
          }),
        ),
      ),
    ),
  )
  assert.match(
    markup,
    /<a aria-label="Back to Operations"[^>]*href="\/activity\?state=active&amp;search=fixture&amp;columns=operationId%2Cstate"/,
  )
})

test('the return path from an operation keeps every list filter and ignores foreign state', () => {
  const query =
    'state=failed&endpointId=endpoint-1&from=2026-08-01&search=fix+ture&sort=state&direction=asc&columns=operationId%2Cstate'
  assert.equal(
    operationsReturnHref({ operationListQuery: query }),
    `/activity?${new URLSearchParams(query).toString()}`,
  )
  assert.equal(operationsReturnHref({ operationListQuery: '' }), '/activity')
  assert.equal(operationsReturnHref({ operationListQuery: 7 }), '/activity')
  assert.equal(operationsReturnHref(null), '/activity')
  assert.equal(operationsReturnHref(undefined), '/activity')
})

test('a device round trip restores only the matching operation’s permitted Activity filters', async () => {
  const { activityOriginAfterDevice, operationDeviceReturn } =
    await server.ssrLoadModule('/src/features/operations/activity-links.ts')
  const address = '/activity/operations/fixture?state=failed'
  const origin = {
    auditTimelineQuery:
      'name=operation.created&name=operation.cancelled&category=operation&eventId=discard&unrelated=discard',
    operationListQuery:
      'state=active&endpointSearch=fixture&sort=createdAt&columns=state%2CoperationId&create=1&unrelated=discard',
    unrelated: { discard: true },
  }

  const audit = operationDeviceReturn(address, origin, true)
  assert.deepEqual(audit, {
    returnTo: address,
    auditTimelineQuery:
      'name=operation.created&name=operation.cancelled&category=operation',
  })
  assert.deepEqual(activityOriginAfterDevice(address, audit), {
    operationListQuery: undefined,
    auditTimelineQuery: audit.auditTimelineQuery,
  })
  assert.equal(
    activityOriginAfterDevice('/activity/operations/other', audit),
    undefined,
  )
  assert.equal(
    activityOriginAfterDevice('/devices', { ...audit, returnTo: '/devices' }),
    undefined,
  )

  const list = operationDeviceReturn(address, origin, false)
  assert.deepEqual(list, {
    returnTo: address,
    operationListQuery:
      'state=active&endpointSearch=fixture&sort=createdAt&columns=state%2CoperationId',
  })
})

function operationDetailFrom(state, capabilities) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      {
        initialEntries: [
          { pathname: '/activity/operations/operation-id', state },
        ],
      },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities,
        },
        createElement(
          Routes,
          null,
          createElement(Route, {
            path: '/activity/operations/:operationId',
            element: createElement(OperationDetailPage),
          }),
        ),
      ),
    ),
  )
}

test('an operation opened from the audit timeline returns to the filtered audit log', () => {
  const markup = operationDetailFrom(
    {
      auditTimelineQuery: 'search=operation&name=operation.created',
      operationListQuery: 'state=active',
    },
    ['operations.read', 'audit.read'],
  )
  assert.match(
    markup,
    /<a aria-label="Back to Audit log"[^>]*href="\/activity\/audit-export\?search=operation&amp;name=operation\.created"/,
  )
  assert.doesNotMatch(markup, /Back to Operations/)
})

test('an operation opened from the audit timeline falls back to Operations without audit access', () => {
  const markup = operationDetailFrom(
    { auditTimelineQuery: 'search=operation' },
    ['operations.read'],
  )
  assert.match(
    markup,
    /<a aria-label="Back to Operations"[^>]*href="\/activity"/,
  )
  assert.doesNotMatch(markup, /Back to Audit log/)
})

test('operation detail shows target-count progress, local time with UTC on hover and permitted actions', () => {
  const operation = {
    ...sampleOperation(),
    createdAt: 1786064400,
    targetCounts: {
      ...sampleOperation().targetCounts,
      queued: 2,
      succeeded: 3,
      failed: 1,
    },
  }
  assert.equal(absoluteUTC(1786064400), '7 Aug 2026, 01:00:00 UTC')
  assert.equal(
    absoluteUTC(Number('1710000000000')),
    'Recorded time unavailable',
  )
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationFacts, { operation }),
      createElement(OperationDetailPanels, {
        operation,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => undefined,
      }),
    ),
  )
  const createdAt = '2026-08-07T01:00:00.000Z'
  const localTime = new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  }).format(new Date(createdAt))
  assert.ok(
    markup.includes(
      `dateTime="${createdAt}" title="7 Aug 2026, 01:00:00 UTC">${localTime}</time>`,
    ),
  )
  assert.match(markup, /aria-valuemax="6"/)
  assert.match(markup, /aria-valuenow="4"/)
  assert.match(markup, /aria-valuetext="Succeeded: 3, Failed: 1, Queued: 2"/)
  assert.match(markup, /Target progress/)
  const actions = (overrides, canCancel = true) =>
    renderToStaticMarkup(
      createElement(OperationDetailActions, {
        operation: { ...operation, ...overrides },
        canCancel,
        busy: false,
        onCancel: () => undefined,
        onRefresh: () => undefined,
      }),
    )
  assert.match(actions({}), /Cancel operation/)
  assert.doesNotMatch(
    actions({ targetCounts: { ...operation.targetCounts, running: 1 } }),
    /Cancel operation/,
  )
  assert.doesNotMatch(actions({ state: 'terminal' }), /Cancel operation/)
  assert.doesNotMatch(actions({ state: 'cancelled' }), /Cancel operation/)
  assert.match(actions({}, false), /disabled=""[^>]*>Cancel operation/)
  assert.match(actions({ state: 'terminal' }), /Refresh/)
})

test('operation detail names aggregate outcome counts without inventing a fraction for unrun targets', () => {
  const seed = sampleOperation()
  const renderProgress = (overrides) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(OperationDetailPanels, {
          operation: { ...seed, targets: [], ...overrides },
          targetSort: { key: 'endpointId', direction: 'ascending' },
          targetBusy: false,
          onTargetSortChange: () => undefined,
        }),
      ),
    )
  const unrunCounts = { cancelled: 7, expired: 8, targetAuthorityRevoked: 9 }
  const mixed = renderProgress({
    targetCounts: {
      ...unrunCounts,
      queued: 1,
      offered: 2,
      acknowledged: 3,
      running: 4,
      succeeded: 5,
      failed: 6,
    },
  })
  assert.match(mixed, /aria-valuemax="21"/)
  assert.match(mixed, /aria-valuenow="11"/)
  assert.match(
    mixed,
    /aria-valuetext="Succeeded: 5, Failed: 6, Running: 7, Queued: 3"/,
  )
  const unrun = renderProgress({
    state: 'terminal',
    targetCounts: { ...seed.targetCounts, ...unrunCounts },
  })
  for (const markup of [mixed, unrun]) {
    assert.match(markup, />7<\/strong> cancelled/)
    assert.match(markup, />8<\/strong> expired/)
    assert.match(markup, />9<\/strong> authority revoked/)
    assert.doesNotMatch(markup, /Attempts exhausted:/)
  }
  assert.doesNotMatch(unrun, /role="progressbar"|\d+%/)
})

test('the operation list keeps its identity column when the URL hides every other column', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationsTable, {
        items: [sampleOperation()],
        mayCancel: false,
        busy: false,
        onCancel: () => undefined,
        sort: { key: 'createdAt', direction: 'descending' },
        onSortChange: () => undefined,
        visibleColumnKeys: ['state'],
      }),
    ),
  )
  assert.match(markup, />Operation</)
  assert.match(markup, />State</)
  assert.doesNotMatch(markup, />Targets</)
  assert.doesNotMatch(markup, />Created</)
  assert.match(markup, /console-table--cards/)
  assert.match(markup, /console-table--sticky/)
})

function sampleOperation() {
  const none = 0
  return {
    schemaVersion: 1,
    operationId: 'operation-id',
    operation: {
      kind: 'homebrew-uninstall',
      target: { kind: 'cask', identity: 'homebrew/cask/example' },
    },
    createdAt: 1710000000,
    creator: { kind: 'console-user', userId: 'owner-id' },
    targetSnapshotDigest: 'snapshot-digest',
    state: 'active',
    targetCounts: {
      queued: none,
      offered: none,
      acknowledged: none,
      running: none,
      succeeded: none,
      failed: none,
      cancelled: none,
      expired: none,
      targetAuthorityRevoked: none,
    },
    targets: [
      {
        endpointId: 'endpoint-a',
        state: 'queued',
        attemptCount: none,
        terminalDisposition: null,
        outputManifest: {
          disposition: 'not-captured',
          chunkCount: none,
          redactedBytes: none,
          truncated: false,
          digest: 'manifest-digest',
        },
        outputSummary: null,
      },
    ],
    nextCursor: null,
  }
}

test('a missing Linux bottle is a wait, with no terminal result', async () => {
  const operation = sampleOperation()
  operation.operation = {
    kind: 'homebrew-upgrade',
    target: { kind: 'formula', identity: 'homebrew/core/curl' },
  }
  const target = operation.targets[0]
  target.outputManifest = null
  target.offerBlockReason = 'missing-bottle'
  const client = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ operation }),
  })
  const detail = await client.getOperation(operation.operationId)
  assert.equal(detail.targets[0].terminalDisposition, null)
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationDetailPanels, {
        operation: detail,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, /Waiting for a Linux bottle/)
  target.offerBlockReason = 'unknown'
  await assert.rejects(client.getOperation(operation.operationId))
  target.offerBlockReason = 'missing-bottle'
  target.state = 'running'
  await assert.rejects(client.getOperation(operation.operationId))
})

test('the operations page explains a closed tap even with no package operations', async () => {
  const closed = {
    operationId: 'a246eeb2-36f3-441f-8f00-e3d8fc45c560',
    endpointId: '6224a67e-fb1c-44a7-9d65-48b9588e96fe',
    tapName: 'owner/tools',
    reason: 'requester-ended',
  }
  const client = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () =>
      Response.json({
        schemaVersion: 1,
        items: [],
        nextCursor: null,
        closedTaps: [closed],
      }),
  })
  const page = await client.listOperations()
  assert.deepEqual(page.closedTaps, [closed])
  const html = renderToStaticMarkup(
    createElement(ClosedTaps, { items: page.closedTaps }),
  )
  assert.match(html, /owner\/tools/)
  assert.match(html, /Closed because the requester no longer has access/)
  assert.match(html, new RegExp(closed.endpointId))
})

test('operation retry helpers preserve command, package and cask policy and gate on finished failures', () => {
  const seed = sampleOperation()
  const counts = {
    ...seed.targetCounts,
    succeeded: 1,
    failed: 2,
    expired: 1,
    cancelled: 1,
    targetAuthorityRevoked: 1,
  }
  assert.equal(
    canRetryOperation({ state: 'active', targetCounts: counts }),
    false,
  )
  assert.equal(
    canRetryOperation({
      state: 'terminal',
      targetCounts: {
        ...seed.targetCounts,
        succeeded: 2,
        cancelled: 1,
        targetAuthorityRevoked: 1,
      },
    }),
    false,
  )
  assert.equal(
    canRetryOperation({ state: 'terminal', targetCounts: counts }),
    true,
  )
  assert.equal(
    retryOperationActionLabel({ failed: 2, expired: 1 }),
    'Retry failed and expired targets',
  )
  assert.equal(
    retryOperationActionLabel({ failed: 2, expired: 0 }),
    'Retry failed targets',
  )
  assert.equal(
    retryOperationActionLabel({ failed: 0, expired: 1 }),
    'Retry expired targets',
  )

  for (const state of ['failed', 'expired']) {
    assert.equal(
      canRetryOperationTarget({ state: 'terminal' }, { state }),
      true,
    )
    assert.equal(canRetryOperationTarget({ state: 'active' }, { state }), false)
  }
  for (const state of ['succeeded', 'cancelled', 'target-authority-revoked']) {
    assert.equal(
      canRetryOperationTarget({ state: 'terminal' }, { state }),
      false,
    )
  }

  assert.deepEqual(
    buildRetryOperationRequest(
      {
        kind: 'homebrew-upgrade',
        target: { kind: 'cask', identity: 'homebrew/cask/example' },
        caskUpgradePolicy: 'include-self-updating',
      },
      ['endpoint-a', 'endpoint-b'],
    ),
    {
      schemaVersion: 1,
      operation: {
        kind: 'homebrew-upgrade',
        target: { kind: 'cask', identity: 'homebrew/cask/example' },
        caskUpgradePolicy: 'include-self-updating',
      },
      targetEndpointIds: ['endpoint-a', 'endpoint-b'],
    },
  )

  assert.deepEqual(
    buildRetryOperationRequest(
      {
        kind: 'homebrew-install',
        target: { kind: 'formula', identity: 'homebrew/core/jq' },
      },
      ['endpoint-c'],
    ),
    {
      schemaVersion: 1,
      operation: {
        kind: 'homebrew-install',
        target: { kind: 'formula', identity: 'homebrew/core/jq' },
      },
      targetEndpointIds: ['endpoint-c'],
    },
  )
})

test('collectRetryableOperationTargets follows failed and expired cursors, omits revoked and cancelled targets, and enforces the target bound', async () => {
  const seed = sampleOperation()
  const makeTarget = (endpointId, state, terminalDisposition = state) => ({
    ...seed.targets[0],
    endpointId,
    state,
    terminalDisposition,
  })
  const calls = []
  const operation = {
    ...seed,
    state: 'terminal',
    targetCounts: {
      ...seed.targetCounts,
      succeeded: 1,
      failed: 3,
      expired: 2,
      cancelled: 1,
      targetAuthorityRevoked: 1,
    },
  }
  const collected = await collectRetryableOperationTargets(
    {
      getOperation: async (operationId, filters) => {
        calls.push({ operationId, filters })
        if (filters?.state === 'failed' && filters.cursor === undefined) {
          return {
            ...operation,
            targets: [
              makeTarget('dev-failed-1', 'failed'),
              makeTarget('dev-failed-2', 'failed'),
            ],
            nextCursor: 'cursor-failed-2',
          }
        }
        if (
          filters?.state === 'failed' &&
          filters.cursor === 'cursor-failed-2'
        ) {
          return {
            ...operation,
            targets: [makeTarget('dev-failed-3', 'failed')],
            nextCursor: null,
          }
        }
        if (filters?.state === 'expired' && filters.cursor === undefined) {
          return {
            ...operation,
            targets: [makeTarget('dev-expired-1', 'expired')],
            nextCursor: 'cursor-expired-2',
          }
        }
        if (
          filters?.state === 'expired' &&
          filters.cursor === 'cursor-expired-2'
        ) {
          return {
            ...operation,
            targets: [
              makeTarget('dev-expired-2', 'expired'),
              makeTarget('dev-cancelled', 'cancelled'),
              makeTarget(
                'dev-revoked',
                'target-authority-revoked',
                'authority-revoked',
              ),
            ],
            nextCursor: null,
          }
        }
        throw new Error(`unexpected filter: ${JSON.stringify(filters)}`)
      },
    },
    operation,
  )
  assert.deepEqual(collected, [
    'dev-failed-1',
    'dev-failed-2',
    'dev-failed-3',
    'dev-expired-1',
    'dev-expired-2',
  ])
  assert.equal(calls.length, 4)
  assert.deepEqual(
    calls.map((entry) => [entry.filters?.state, entry.filters?.cursor ?? null]),
    [
      ['failed', null],
      ['failed', 'cursor-failed-2'],
      ['expired', null],
      ['expired', 'cursor-expired-2'],
    ],
  )

  await assert.rejects(
    collectRetryableOperationTargets(
      {
        getOperation: async () => ({
          ...operation,
          targets: Array.from(
            { length: singleOperationDeviceLimit + 1 },
            (_, index) => makeTarget(`dev-${index}`, 'failed'),
          ),
          nextCursor: null,
        }),
      },
      {
        ...operation,
        targetCounts: { ...seed.targetCounts, failed: 300 },
      },
    ),
    OperationRetryError,
  )

  await assert.rejects(
    collectRetryableOperationTargets(
      {
        getOperation: async () => ({
          ...operation,
          targets: [makeTarget('dev-loop', 'failed')],
          nextCursor: 'cursor-loop',
        }),
      },
      { ...operation, targetCounts: { ...seed.targetCounts, failed: 2 } },
    ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const ceilingError = ConsoleAPIError.fromHTTPStatus(409, {
    code: 'version-ceiling',
  })
  assert.match(
    operationRetryErrorMessage(ceilingError, operation.operation),
    /version ceiling/i,
  )
})

test('operation detail actions and target rows gate retry controls on permission and finished failure state', () => {
  const seed = sampleOperation()
  const finished = {
    ...seed,
    state: 'terminal',
    targetCounts: {
      ...seed.targetCounts,
      succeeded: 1,
      failed: 1,
      expired: 1,
      cancelled: 1,
      targetAuthorityRevoked: 1,
    },
    targets: [
      {
        ...seed.targets[0],
        endpointId: 'dev-ok',
        state: 'succeeded',
        terminalDisposition: 'succeeded',
      },
      {
        ...seed.targets[0],
        endpointId: 'dev-fail',
        state: 'failed',
        terminalDisposition: 'failed',
      },
      {
        ...seed.targets[0],
        endpointId: 'dev-exp',
        state: 'expired',
        terminalDisposition: 'expired',
      },
      {
        ...seed.targets[0],
        endpointId: 'dev-cancel',
        state: 'cancelled',
        terminalDisposition: 'cancelled',
      },
      {
        ...seed.targets[0],
        endpointId: 'dev-revoked',
        state: 'target-authority-revoked',
        terminalDisposition: 'authority-revoked',
      },
    ],
  }

  const permittedActions = renderToStaticMarkup(
    createElement(OperationDetailActions, {
      operation: finished,
      canCancel: false,
      canRetry: true,
      busy: false,
      onCancel: () => undefined,
      onRefresh: () => undefined,
      onRetryFailed: () => undefined,
    }),
  )
  assert.match(permittedActions, /Retry failed and expired targets/)

  const forbiddenActions = renderToStaticMarkup(
    createElement(OperationDetailActions, {
      operation: finished,
      canCancel: false,
      canRetry: false,
      busy: false,
      onCancel: () => undefined,
      onRefresh: () => undefined,
      onRetryFailed: () => undefined,
    }),
  )
  assert.doesNotMatch(forbiddenActions, /Retry/)

  const permittedPanels = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationDetailPanels, {
        operation: finished,
        mayReadFleet: false,
        canRetry: true,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => undefined,
        onRetryTarget: () => undefined,
      }),
    ),
  )
  const row = (id) =>
    permittedPanels
      .match(/<tr\b[^>]*>[\s\S]*?<\/tr>/g)
      ?.find((html) => html.includes(`>${id}</code>`))
  assert.doesNotMatch(row('dev-ok'), />Retry</)
  assert.match(row('dev-fail'), />Retry</)
  assert.match(row('dev-exp'), />Retry</)
  assert.doesNotMatch(row('dev-cancel'), />Retry</)
  assert.doesNotMatch(row('dev-revoked'), />Retry</)

  const forbiddenPanels = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationDetailPanels, {
        operation: finished,
        mayReadFleet: false,
        canRetry: false,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => undefined,
        onRetryTarget: () => undefined,
      }),
    ),
  )
  assert.doesNotMatch(forbiddenPanels, />Retry</)
})

function mountOperationsComponent(t, Component, props, { capabilities }) {
  const slots = []
  const effects = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const authority = {
    role: 'custom',
    ownerAuthority: false,
    administrativeAuthority: false,
    deviceGroupScoped: false,
    capabilities,
    hasCapability: (capability) => capabilities.includes(capability),
    hasFleetCapability: (capability, ...rest) =>
      capabilities.includes(capability) &&
      rest.every((item) => capabilities.includes(item)),
    hasOperation: (capability, ...rest) =>
      capabilities.includes(capability) &&
      rest.every((item) => capabilities.includes(item)),
    sessionIdentity: {},
  }
  const locationContext = {
    location: {
      pathname: '/activity',
      search: '',
      hash: '',
      key: 'operations-test',
      state: null,
    },
    navigationType: 'POP',
  }
  const navigationContext = {
    basename: '/',
    navigator: {
      createHref: ({ pathname = '/activity', search = '' }) =>
        `${pathname}${search}`,
      push() {},
      replace() {},
      go() {},
    },
  }
  const sameDeps = (a, b) =>
    a !== undefined &&
    b !== undefined &&
    a.length === b.length &&
    a.every((value, index) => Object.is(value, b[index]))
  const render = () => {
    let hookIndex = 0
    const pendingEffects = []
    const previous = internals.H
    internals.H = {
      useState(initial) {
        const index = hookIndex++
        if (!(index in slots))
          slots[index] = typeof initial === 'function' ? initial() : initial
        return [
          slots[index],
          (next) => {
            slots[index] =
              typeof next === 'function' ? next(slots[index]) : next
          },
        ]
      },
      useRef(initial) {
        const index = hookIndex++
        if (!(index in slots)) slots[index] = { current: initial }
        return slots[index]
      },
      useMemo(factory, dependencies) {
        const index = hookIndex++
        const prev = slots[index]
        if (prev && sameDeps(prev.dependencies, dependencies)) return prev.value
        const value = factory()
        slots[index] = { value, dependencies }
        return value
      },
      useCallback(callback, dependencies) {
        const index = hookIndex++
        const prev = slots[index]
        if (prev && sameDeps(prev.dependencies, dependencies))
          return prev.callback
        slots[index] = { callback, dependencies }
        return callback
      },
      useContext(context) {
        if (context === CapabilityContext) return authority
        if (context === UNSAFE_LocationContext) return locationContext
        if (context === UNSAFE_NavigationContext) return navigationContext
        return context._currentValue
      },
      useId() {
        return 'test-operations'
      },
      useLayoutEffect(effect, dependencies) {
        this.useEffect(effect, dependencies)
      },
      useEffect(effect, dependencies) {
        const index = hookIndex++
        const prev = effects[index]
        effects[index] = { dependencies, cleanup: prev?.cleanup }
        if (!prev || !sameDeps(prev.dependencies, dependencies))
          pendingEffects.push({ effect, index, prev })
      },
    }
    let output
    try {
      output = Component(props)
    } finally {
      internals.H = previous
    }
    for (const pending of pendingEffects) {
      pending.prev?.cleanup?.()
      const cleanup = pending.effect()
      effects[pending.index].cleanup =
        typeof cleanup === 'function' ? cleanup : undefined
    }
    return output
  }
  t.after(() => {
    for (const entry of effects) entry?.cleanup?.()
  })
  return render
}

test('OperationsPage empty state omits the devices link without fleet.read', async (t) => {
  const previousDocument = globalThis.document
  const previousWindow = globalThis.window
  globalThis.document = Object.assign(new EventTarget(), {
    cookie: csrfCookie,
  })
  globalThis.window = { setInterval: () => 1, clearInterval() {} }
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ schemaVersion: 1, items: [], nextCursor: null }),
  )

  const renderFor = async (capabilities) => {
    const outer = mountOperationsComponent(
      t,
      OperationsPage,
      {},
      { capabilities },
    )()
    const render = mountOperationsComponent(t, outer.type, outer.props, {
      capabilities,
    })
    render()
    await setImmediate()
    await setImmediate()
    await setImmediate()
    const tree = render()
    return renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          tree,
        ),
      ),
    )
  }

  try {
    const limited = await renderFor(['operations.read'])
    assert.match(limited, /No operations yet/)
    assert.doesNotMatch(limited, /href="\/devices"|Review devices/)

    const authorised = await renderFor(['operations.read', 'fleet.read'])
    assert.match(authorised, /No operations yet/)
    assert.match(authorised, /href="\/devices"[^>]*>Review devices<\/a>/)
  } finally {
    t.after(() => {
      if (previousWindow === undefined) delete globalThis.window
      else globalThis.window = previousWindow
      if (previousDocument === undefined) delete globalThis.document
      else globalThis.document = previousDocument
    })
  }
})

test('completed failures survive the Overview handoff and list request', async () => {
  const query = new URLSearchParams(
    'state=completed-with-failures&completedBy=2026-08-08T09:00:00Z',
  )
  const filters = operationListFiltersFromSearchParams(
    new URLSearchParams(operationListQueryKey(query)),
  )
  const html = renderToStaticMarkup(
    createElement(OperationFilters, {
      filters,
      busy: false,
      onApply: () => {},
    }),
  )
  assert.match(html, /Completed with failures/)
  let url
  const api = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async (input) => {
      url = new URL(input, 'https://example.test')
      return Response.json({ schemaVersion: 1, items: [], nextCursor: null })
    },
  })
  await api.listOperations(filters)
  for (const [name, value] of query) {
    assert.equal(url.searchParams.get(name), value)
    assert.equal(operationListFiltersToSearchParams(filters).get(name), value)
  }
})

test('completed failures show a count without a full progress bar', () => {
  const operation = sampleOperation()
  operation.state = 'terminal'
  operation.targetCounts.failed = 1
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationDetailPanels, {
        operation,
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => {},
      }),
    ),
  )
  assert.match(markup, /1 failed/)
  assert.doesNotMatch(markup, /role="progressbar"|100%/)
})

test('completed failures group the device cause across pages and explain unchanged retries', async () => {
  const operation = sampleOperation()
  operation.state = 'terminal'
  operation.targetCounts.failed = 3
  operation.nextCursor = 'next-page'
  const cause = {
    outcome: 'prediction-unavailable-or-ambiguous',
    platform: 'macos',
    policyUnchanged: true,
  }
  operation.failureGroups = [
    { ...cause, count: 2 },
    { ...cause, outcome: 'target-denied', policyUnchanged: false, count: 1 },
  ]
  Object.assign(operation.targets[0], {
    state: 'failed',
    terminalDisposition: 'failed',
    failureCause: cause,
  })
  const api = createOperationsApiClient({
    cookies: () => csrfCookie,
    fetch: async () => Response.json({ operation }),
  })
  const detail = await api.getOperation(operation.operationId)
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(OperationDetailPanels, {
        operation: detail,
        canRetry: true,
        onRetryTarget: () => {},
        targetSort: { key: 'endpointId', direction: 'ascending' },
        targetBusy: false,
        onTargetSortChange: () => {},
      }),
    ),
  )
  assert.match(
    markup,
    /2 devices.*Homebrew could not preview the change.*installed app/s,
  )
  assert.match(markup, /1 device.*Target denied by policy/s)
  assert.match(markup, /policy.*unchanged.*Retry/s)
  assert.doesNotMatch(markup, /No diagnostic summary/)
  cause.outcome = 'untrusted'
  await assert.rejects(api.getOperation(operation.operationId))
})

test('operation outcomes distinguish success, partial completion, failure and activity', () => {
  const seed = sampleOperation()
  for (const [state, count, tone, label] of [
    ['terminal', 'succeeded', 'success', 'Complete'],
    ['terminal', 'failed', 'danger', 'Completed with failures'],
    ['terminal', 'expired', 'warn', 'Settled with targets not completed'],
    ['active', 'running', 'info', 'Active'],
    ['cancelled', 'cancelled', 'neutral', 'Cancelled'],
  ]) {
    const operation = {
      ...seed,
      state,
      targetCounts: { ...seed.targetCounts, [count]: 1 },
    }
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(OperationsTable, {
          items: [operation],
          mayCancel: false,
          busy: false,
          onCancel: () => undefined,
          sort: { key: 'createdAt', direction: 'descending' },
          onSortChange: () => undefined,
        }),
      ),
    )
    assert.match(
      markup,
      new RegExp(`ui-badge--${tone}"><span[^>]+></span>${label}</span>`),
    )
    assert.doesNotMatch(markup, /Operation: /)
  }
})
