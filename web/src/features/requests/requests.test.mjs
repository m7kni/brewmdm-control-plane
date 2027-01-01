import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  MemoryRouter,
  UNSAFE_LocationContext,
  UNSAFE_NavigationContext,
} from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  createCatalogueRequestsApiClient,
  requestQueriesFromSearchParams,
  requestQueriesToSearchParams,
} = await server.ssrLoadModule('/src/features/requests/requests-api.ts')
const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { DeviceManagedAppRequests } = await server.ssrLoadModule(
  '/src/features/requests/DeviceManagedAppRequests.tsx',
)
const { StoreAppRequests } = await server.ssrLoadModule(
  '/src/features/requests/StoreAppRequests.tsx',
)
const {
  RequestsPage,
  RequestTable,
  createRequestsListRequestGuard,
  reloadCurrentRequestQuery,
  requestsVisibleCSV,
} = await server.ssrLoadModule('/src/features/requests/RequestsPage.tsx')
const { PolicyPage } = await server.ssrLoadModule(
  '/src/features/policy/PolicyPage.tsx',
)
const { CapabilityContext, CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  catalogueSearch,
  mayManageRequests,
  pendingRequestsFirst,
  requestOrderIsDefault,
  requestAgePresentation,
  requestErrorMessage,
  requesterPresentation,
  requestStateLabel,
  requestStateTone,
} = await server.ssrLoadModule(
  '/src/features/requests/requests-presentation.ts',
)

test.after(async () => {
  await server.close()
})

test('CSV guards text after whitespace', () => {
  for (const value of [' =1', '＋2', '\u00a0\tlabel', '\ufeff@name']) {
    const csv = requestsVisibleCSV([
      { ...sampleRequest(), justification: value },
    ])
    assert.ok(csv.includes('"' + "'" + value + '"'), csv)
  }
})

test('catalogue and request controls round-trip as shareable query state without cursors', () => {
  const queries = requestQueriesFromSearchParams(
    new URLSearchParams(
      'catalogueSearch=terminal&catalogueRequired=true&catalogueSort=identity&requestState=pending&requestCreatorKind=console-user&requestDirection=asc&cursor=ignored',
    ),
  )
  assert.deepEqual(queries.catalogue, {
    search: 'terminal',
    required: true,
    sort: 'identity',
    direction: 'asc',
  })
  assert.deepEqual(queries.requests, {
    state: 'pending',
    creatorKind: 'console-user',
    sort: 'createdAt',
    direction: 'asc',
  })
  assert.equal(requestQueriesToSearchParams(queries).has('cursor'), false)
})

test('request CSV preserves visible projections and keeps request ID as provenance', () => {
  const csv = requestsVisibleCSV(
    [
      sampleRequest(),
      {
        ...sampleRequest(),
        requestId: 'request-id-2',
        identity: 'homebrew/core/second',
        state: 'approved',
      },
    ],
    true,
  )
  assert.match(
    csv,
    /^"Package identity","Justification","State","Requester","Requested","Actions","Request ID"\r\n/u,
  )
  assert.ok(
    csv.indexOf('homebrew/core/example') < csv.indexOf('homebrew/core/second'),
  )
  assert.match(csv, /"Pending"/u)
  assert.match(csv, /"Approved"/u)
  assert.match(csv, /"Needed for development\."/u)
  assert.match(csv, /"Approve \/ Reject"/u)
  assert.match(csv, /"request-id"/u)
})

test('catalogue and request lists ignore a response that started before a newer list request', () => {
  const guard = createRequestsListRequestGuard()
  const older = guard.begin()
  const current = guard.begin()

  assert.equal(guard.isCurrent(older), false)
  assert.equal(guard.isCurrent(current), true)
})

test('request mutations reload the current query while preserving their busy state and reload result', async () => {
  let query = 'Q1'
  const calls = []
  let latestLoad = async (preserveBusy) => {
    calls.push([query, preserveBusy])
    return true
  }
  query = 'Q2'
  latestLoad = async (preserveBusy) => {
    calls.push([query, preserveBusy])
    return true
  }

  assert.equal(await reloadCurrentRequestQuery(latestLoad), true)
  assert.equal(await reloadCurrentRequestQuery(async () => false), false)
  assert.deepEqual(calls, [['Q2', true]])
})

test('catalogue and lifecycle API paths preserve exact methods, payloads, CSRF, and idempotency', async () => {
  const calls = []
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    idempotencyKey: () => 'request-key',
    fetch: async (input, init) => {
      calls.push([String(input), init])
      if (init.method === 'GET' && String(input) === '/api/v1/catalogue')
        return Response.json({ items: [sampleEntry()], nextCursor: null })
      if (init.method === 'GET')
        return Response.json({
          items: [sampleRequest()],
          nextCursor: null,
          limits: {
            justificationUtf8BytesMaximum: 4096,
            rejectionReasonUtf8BytesMaximum: 4096,
          },
        })
      if (String(input).endsWith('/withdraw'))
        return new Response(null, { status: 204 })
      return Response.json(sampleRequest(), {
        status:
          init.method === 'POST' &&
          String(input) === '/api/v1/catalogue/requests'
            ? 201
            : 200,
      })
    },
  })
  await client.listCatalogue()
  await client.listRequests()
  await client.createRequest({
    kind: 'formula',
    identity: 'homebrew/core/example',
    justification: 'Needed for development.',
  })
  await client.approveRequest('request/id')
  await client.rebaseRequest('request/id')
  await client.rejectRequest(
    'request/id',
    'Not compatible with the active policy.',
  )
  await client.withdrawRequest('request/id')

  assert.deepEqual(
    calls.map(([path, init]) => [path, init.method]),
    [
      ['/api/v1/catalogue', 'GET'],
      ['/api/v1/catalogue/requests', 'GET'],
      ['/api/v1/catalogue/requests', 'POST'],
      ['/api/v1/catalogue/requests/request%2Fid/approve', 'POST'],
      ['/api/v1/catalogue/requests/request%2Fid/rebase', 'POST'],
      ['/api/v1/catalogue/requests/request%2Fid/reject', 'POST'],
      ['/api/v1/catalogue/requests/request%2Fid/withdraw', 'POST'],
    ],
  )
  assert.deepEqual(JSON.parse(calls[2][1].body), {
    kind: 'formula',
    identity: 'homebrew/core/example',
    justification: 'Needed for development.',
  })
  assert.deepEqual(JSON.parse(calls[3][1].body), {})
  assert.deepEqual(JSON.parse(calls[4][1].body), {})
  assert.deepEqual(JSON.parse(calls[5][1].body), {
    rejectionReason: 'Not compatible with the active policy.',
  })
  for (const [, init] of calls) {
    assert.equal(new Headers(init.headers).get('X-CSRF-Token'), 'csrf-token')
    if (init.method === 'POST')
      assert.equal(
        new Headers(init.headers).get('Idempotency-Key'),
        'request-key',
      )
  }
})

test('list queries are encoded for server-side filtering, sorting, and cursor pagination', async () => {
  const paths = []
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input) => {
      paths.push(String(input))
      return String(input).startsWith('/api/v1/catalogue?')
        ? Response.json({ items: [], nextCursor: null })
        : Response.json({
            items: [],
            nextCursor: null,
            limits: {
              justificationUtf8BytesMaximum: 4096,
              rejectionReasonUtf8BytesMaximum: 4096,
            },
          })
    },
  })
  await client.listCatalogue({
    search: 'terminal',
    kind: 'formula',
    required: true,
    selfInstallable: false,
    sort: 'identity',
    direction: 'desc',
    cursor: 'catalogue-cursor',
  })
  await client.listRequests({
    search: 'requester-id',
    state: 'pending',
    kind: 'formula',
    creatorKind: 'console-user',
    sort: 'identity',
    direction: 'asc',
    cursor: 'request-cursor',
  })
  assert.deepEqual(paths, [
    '/api/v1/catalogue?search=terminal&kind=formula&required=true&selfInstallable=false&sort=identity&direction=desc&cursor=catalogue-cursor',
    '/api/v1/catalogue/requests?search=requester-id&state=pending&kind=formula&creatorKind=console-user&sort=identity&direction=asc&cursor=request-cursor',
  ])
})

test('catalogue request management follows the session grant, not the role name', () => {
  const holding =
    (...granted) =>
    (capability) =>
      granted.includes(capability)
  assert.equal(mayManageRequests(holding('catalogue.requests.manage')), true)
  assert.equal(
    mayManageRequests(
      holding('catalogue.requests.read', 'catalogue.requests.manage'),
    ),
    true,
  )
  assert.equal(mayManageRequests(holding('catalogue.requests.read')), false)
  assert.equal(mayManageRequests(holding()), false)
})

test('closed response parsing rejects a catalogue response with an undeclared field', async () => {
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ items: [], nextCursor: null, unexpected: true }),
  })
  await assert.rejects(
    client.listCatalogue(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('catalogue accepts the closed global popularity signal and rejects unknown metrics', async () => {
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ items: [sampleEntry()], nextCursor: null }),
  })
  const page = await client.listCatalogue()
  assert.deepEqual(page.items[0].globalPopularity, {
    metric: 'formula-install-on-request',
    windowDays: 30,
    installs30Days: 321,
  })

  const invalid = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          {
            ...sampleEntry(),
            globalPopularity: {
              metric: 'invented',
              windowDays: 30,
              installs30Days: 321,
            },
          },
        ],
        nextCursor: null,
      }),
  })
  await assert.rejects(invalid.listCatalogue(), ConsoleAPIError)
})

test('request review accepts the closed global popularity signal', async () => {
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [sampleRequest()],
        nextCursor: null,
        limits: {
          justificationUtf8BytesMaximum: 4096,
          rejectionReasonUtf8BytesMaximum: 4096,
        },
      }),
  })

  const page = await client.listRequests()
  assert.deepEqual(page.items[0].globalPopularity, {
    metric: 'formula-install-on-request',
    windowDays: 30,
    installs30Days: 321,
  })
})

test('catalogue presentation keeps casks unavailable and lifecycle facts explicit', () => {
  const cask = {
    ...sampleEntry(),
    kind: 'cask',
    selfInstallable: false,
    selfInstallUnavailableReason: 'Casks are unavailable for self-install.',
  }
  assert.deepEqual(catalogueSearch([sampleEntry(), cask], 'terminal'), [
    sampleEntry(),
    cask,
  ])
  assert.equal(requestStateLabel('rejected'), 'Rejected')
  assert.equal(requestStateTone('approved'), 'success')
  assert.equal(
    requesterPresentation(sampleRequest().creator),
    'Device device-id, local user 501',
  )
  assert.equal(requestAgePresentation(100, new Date(101000)), 'just now')
  assert.equal(requestAgePresentation(100, new Date(3700000)), '1 hour ago')
  assert.equal(
    requestErrorMessage(new OwnerApiError(403), 'read'),
    'Your current session is not permitted to read requests.',
  )
  assert.equal(
    requestErrorMessage(new OwnerApiError(409), 'approve'),
    'This request has already changed state. Refresh the queue and try again.',
  )
})

test('pending requests sort first and every group keeps the server order', () => {
  const rows = [
    { ...sampleRequest(), requestId: 'a', state: 'approved' },
    { ...sampleRequest(), requestId: 'b', state: 'pending' },
    { ...sampleRequest(), requestId: 'c', state: 'rejected' },
    { ...sampleRequest(), requestId: 'd', state: 'pending' },
  ]
  const before = rows.map((row) => row.requestId)
  assert.deepEqual(
    pendingRequestsFirst(rows).map((row) => row.requestId),
    ['b', 'd', 'a', 'c'],
  )
  assert.deepEqual(
    rows.map((row) => row.requestId),
    before,
  )
})

function renderRequests(
  capabilities,
  { role = 'owner', ownerAuthority = false } = {},
) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          sessionIdentity: {},
          capabilities,
        },
        createElement(RequestsPage),
      ),
    ),
  )
}

function mountRequestsPage(
  t,
  { role, ownerAuthority, capabilities, search = '' },
) {
  const slots = []
  const effects = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const authority = {
    role,
    ownerAuthority,
    administrativeAuthority: ownerAuthority || role === 'admin',
    deviceGroupScoped: false,
    capabilities,
    hasCapability: (capability) => capabilities.includes(capability),
    sessionIdentity: {},
  }
  const locationContext = {
    location: {
      pathname: '/software/requests',
      search,
      hash: '',
      key: 'requests-test',
      state: null,
    },
    navigationType: 'POP',
  }
  const navigationContext = {
    basename: '/',
    navigator: {
      createHref: ({ pathname = '/software/requests', search = '' }) =>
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
        return 'test-requests'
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
      output = RequestsPage()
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

test('RequestsPage gates combined policy activation on server ownerAuthority rather than role name', async (t) => {
  const previousDocument = globalThis.document
  const previousWindow = globalThis.window
  globalThis.document = Object.assign(new EventTarget(), {
    cookie: '__Host-brewmdm-csrf=test-csrf',
  })
  globalThis.window = { setInterval: () => 1, clearInterval() {} }
  t.mock.method(globalThis, 'fetch', async (path) => {
    if (path.startsWith('/api/v1/catalogue/requests'))
      return Response.json({
        items: [sampleRequest()],
        nextCursor: null,
        limits: {
          justificationUtf8BytesMaximum: 1024,
          rejectionReasonUtf8BytesMaximum: 1024,
        },
      })
    if (path.startsWith('/api/v1/catalogue'))
      return Response.json({ items: [sampleEntry()], nextCursor: null })
    return new Response(null, { status: 404 })
  })
  const capabilities = [
    'catalogue.requests.read',
    'catalogue.requests.manage',
    'policy.read',
    'policy.activate',
  ]
  const renderFor = async (role, ownerAuthority) => {
    const render = mountRequestsPage(t, { role, ownerAuthority, capabilities })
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
          { role, ownerAuthority, sessionIdentity: {}, capabilities },
          tree,
        ),
      ),
    )
  }

  try {
    const nonAuthorityOwner = await renderFor('owner', false)
    assert.match(nonAuthorityOwner, />Approve<\/button>/u)
    assert.doesNotMatch(nonAuthorityOwner, />Approve and activate<\/button>/u)

    assert.match(
      await renderFor('admin', false),
      />Approve and activate<\/button>/u,
    )
    const customOwner = await renderFor('custom', true)
    assert.match(customOwner, />Approve and activate<\/button>/u)
  } finally {
    t.after(() => {
      if (previousWindow === undefined) delete globalThis.window
      else globalThis.window = previousWindow
      if (previousDocument === undefined) delete globalThis.document
      else globalThis.document = previousDocument
    })
  }
})

test('only a pending request with both authorities offers the combined confirmation', () => {
  const render = (mayManage, mayActivatePolicy, request = sampleRequest()) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(RequestTable, {
          requests: [request],
          mayManage,
          mayActivatePolicy,
          mayReadPolicy: true,
          busy: false,
          sort: 'createdAt',
          direction: 'desc',
        }),
      ),
    )
  assert.match(render(true, true), />Approve and activate</u)
  assert.doesNotMatch(render(true, false), />Approve and activate</u)
  assert.doesNotMatch(render(false, true), />Approve and activate</u)
  assert.doesNotMatch(
    render(true, true, {
      ...sampleRequest(),
      state: 'approved',
      activatedPolicyRevision: 2,
    }),
    /awaiting activation|>Approve and activate</u,
  )
})

test('a session without the read capability gets a named denial, not an empty or zero list', () => {
  const markup = renderRequests([])
  assert.match(markup, /Requests unavailable/)
  assert.match(markup, /not permitted to read requests/)
  assert.doesNotMatch(markup, /No requests yet|No catalogue entries/)
})

test('the first read shows the page title and a busy state, never an empty list', () => {
  const markup = renderRequests(['catalogue.requests.read'])
  assert.match(markup, /<h1[^>]*>Software requests<\/h1>/)
  assert.match(markup, /aria-label="Loading requests"/)
  assert.match(markup, /aria-busy="true"/)
  assert.doesNotMatch(markup, /No requests yet|No catalogue entries/)
})

function renderApprovedRequest({ mayReadPolicy, mayManage, requestURL }) {
  const request = {
    ...sampleRequest(),
    state: 'approved',
    stateChangedByUserId: 'approver-fixture',
    proposedPolicyRevisionId: 'proposal-fixture',
  }
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      requestURL ? { initialEntries: [requestURL] } : null,
      createElement(RequestTable, {
        requests: [request],
        mayReadPolicy,
        mayManage,
        busy: false,
        sort: 'createdAt',
        direction: 'desc',
      }),
    ),
  )
}

test('an approved request links to the exact proposed revision on Admission', () => {
  const markup = renderApprovedRequest({
    mayReadPolicy: true,
    mayManage: false,
  })
  assert.match(markup, /Approval did not apply policy or queue an install/)
  assert.match(markup, /proposal-fixture/)
  const href = markup.match(
    /href="(\/software\/admission\?proposal=proposal-fixture)"/u,
  )?.[1]
  assert.ok(href, 'expected the exact draft URL, not the current policy link')
  assert.match(markup, /Approved, awaiting activation/u)
  assert.doesNotMatch(markup, />Approve<|>Activate/)

  const destination = renderProposal(href)
  assert.match(destination, /<h1[^>]*>Proposed policy revision<\/h1>/u)
  assert.match(destination, /Loading policy proposal/u)
})

function renderProposal(href, { role = 'owner', ownerAuthority = false } = {}) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [href] },
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          sessionIdentity: {},
          capabilities: ['catalogue.requests.read', 'policy.read'],
        },
        createElement(PolicyPage),
      ),
    ),
  )
}

test('returning from an approved proposal keeps the Requests filters and sort', () => {
  const filters =
    'requestState=approved&requestSort=identity&requestDirection=asc'
  const requestURL = `/software/requests?${filters}`
  const markup = renderApprovedRequest({
    mayReadPolicy: true,
    mayManage: false,
    requestURL,
  })
  const draftURL = markup.match(/href="(\/software\/admission\?[^"]+)"/u)?.[1]
  assert.ok(
    draftURL,
    'expected a proposal link from the filtered Requests view',
  )
  const href = draftURL.replaceAll('&amp;', '&')
  const parameters = new URL(href, 'https://console.example.test').searchParams
  assert.equal(parameters.get('proposal'), 'proposal-fixture')
  assert.equal(parameters.get('requestView'), filters)
  assert.ok(
    renderProposal(href).includes(
      `href="${requestURL.replaceAll('&', '&amp;')}"`,
    ),
    'expected Back to Requests to restore the original view',
  )
})

test('combined approval binds the observed policy revision to the confirmation request', async () => {
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, init) => {
      assert.equal(path, '/api/v1/catalogue/requests/request-id/approve')
      assert.deepEqual(JSON.parse(init.body), { activateAgainstRevision: 7 })
      assert.equal(init.headers.get('Idempotency-Key'), 'fixture-confirmation')
      return Response.json({
        ...sampleRequest(),
        state: 'approved',
        stateChangedByUserId: 'approver-fixture',
        proposedPolicyRevisionId: 'proposal-fixture',
        activatedPolicyRevision: 8,
      })
    },
  })
  const result = await client.approveRequest(
    'request-id',
    'fixture-confirmation',
    7,
  )
  assert.equal(result.activatedPolicyRevision, 8)
})

test('awaiting activation is a shareable request filter sent before pagination', async () => {
  const queries = requestQueriesFromSearchParams(
    new URLSearchParams(
      'requestState=approved-awaiting-activation&requestSort=identity',
    ),
  )
  assert.equal(
    requestQueriesToSearchParams(queries).get('requestState'),
    'approved-awaiting-activation',
  )
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path) => {
      const params = new URL(path, 'https://console.example.test').searchParams
      assert.equal(params.get('state'), 'approved-awaiting-activation')
      assert.equal(params.get('cursor'), 'next-page')
      return Response.json({
        items: [],
        nextCursor: null,
        limits: {
          justificationUtf8BytesMaximum: 1024,
          rejectionReasonUtf8BytesMaximum: 1024,
        },
      })
    },
  })
  assert.deepEqual(
    (await client.listRequests({ ...queries.requests, cursor: 'next-page' }))
      .items,
    [],
  )
})

test('an approved request without policy access explains the gap without offering a policy action', () => {
  const markup = renderApprovedRequest({
    mayReadPolicy: false,
    mayManage: true,
  })
  assert.match(markup, /Approval did not apply policy or queue an install/)
  assert.match(markup, /proposal-fixture/)
  assert.doesNotMatch(markup, /href="\/software\/admission|>Approve<|>Activate/)
})

function sampleEntry() {
  return {
    identity: 'homebrew/core/terminal',
    kind: 'formula',
    displayName: 'Terminal',
    description: 'A terminal application',
    homepage: null,
    availableVersion: '1.0',
    globalPopularity: {
      metric: 'formula-install-on-request',
      windowDays: 30,
      installs30Days: 321,
    },
    required: false,
    selfInstallable: true,
    selfInstallUnavailableReason: null,
  }
}

function sampleRequest() {
  return {
    requestId: 'request-id',
    kind: 'formula',
    identity: 'homebrew/core/example',
    creator: {
      kind: 'device-self-service',
      deviceId: 'device-id',
      localUser: { kind: 'local-macos-user', uid: 501, auditSessionId: 1 },
    },
    justification: 'Needed for development.',
    globalPopularity: {
      metric: 'formula-install-on-request',
      windowDays: 30,
      installs30Days: 321,
    },
    state: 'pending',
    createdAt: 100,
    stateChangedAt: 100,
    stateChangedByUserId: null,
    rejectionReason: null,
    proposedPolicyRevisionId: null,
    activatedPolicyRevision: null,
  }
}

test('request rows show catalogue metadata only for the exact kind and full identity', async () => {
  const request = { ...sampleRequest(), identity: 'fixture/tools/diagram' }
  const matchingTitle = {
    ...sampleEntry(),
    identity: request.identity,
    displayName: 'Diagram editor',
    description: 'Draws diagrams & notes.',
    globalPopularity: null,
  }
  const otherTitles = [
    {
      ...matchingTitle,
      kind: 'cask',
      displayName: 'Cask viewer',
      description: 'Description from the cask',
      selfInstallable: false,
      selfInstallUnavailableReason: 'cask-not-supported',
    },
    {
      ...matchingTitle,
      identity: 'fixture/other/diagram',
      displayName: 'Other tap viewer',
      description: 'Description from the other tap',
    },
  ]
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [matchingTitle, ...otherTitles],
        nextCursor: null,
      }),
  })
  const { items } = await client.listCatalogue()
  const render = (catalogue) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(RequestTable, {
          requests: [request],
          catalogue,
          mayReadPolicy: false,
          mayManage: false,
          busy: false,
          sort: 'createdAt',
          direction: 'desc',
        }),
      ),
    )

  const exactMatch = render(items)
  assert.match(exactMatch, /Diagram editor/u)
  assert.match(exactMatch, /Draws diagrams &amp; notes\./u)
  const fallbacks = [render(items.slice(1)), render([]), render()]
  for (const markup of [exactMatch, ...fallbacks]) {
    assert.match(markup, /fixture\/tools\/diagram/u)
    assert.match(markup, /Needed for development\./u)
    assert.doesNotMatch(
      markup,
      /Cask viewer|Other tap viewer|Description from/u,
    )
  }
  for (const markup of fallbacks) {
    assert.doesNotMatch(markup, /Diagram editor|Draws diagrams/u)
  }
})

test('a filtered request list still has the default order, an explicit sort does not', () => {
  const filtered = requestQueriesFromSearchParams(
    requestQueriesToSearchParams(
      requestQueriesFromSearchParams(new URLSearchParams('requestKind=cask')),
    ),
  )
  assert.equal(requestOrderIsDefault(filtered.requests), true)
  assert.equal(
    requestOrderIsDefault(
      requestQueriesFromSearchParams(
        new URLSearchParams('requestSort=identity'),
      ).requests,
    ),
    false,
  )
  assert.equal(
    requestOrderIsDefault(
      requestQueriesFromSearchParams(
        new URLSearchParams('requestDirection=asc'),
      ).requests,
    ),
    false,
  )
})

test('self-service presentation survives catalogue reads, request display and replacement', async () => {
  const presentation = {
    description: 'Draw & share',
    category: 'Design',
    iconPNG: 'iVBORw0KGgo=',
  }
  const entry = { ...sampleEntry(), presentation }
  const calls = []
  const client = createCatalogueRequestsApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (url, init) => {
      if (init.method === 'GET')
        return Response.json({ items: [entry], nextCursor: null })
      calls.push([
        url,
        init.method,
        JSON.parse(init.body),
        init.headers.get('X-CSRF-Token'),
      ])
      return Response.json({})
    },
  })
  const { items } = await client.listCatalogue()
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(RequestTable, {
        requests: [
          { ...sampleRequest(), identity: entry.identity, kind: entry.kind },
        ],
        catalogue: items,
        mayReadPolicy: false,
        mayManage: false,
        busy: false,
        sort: 'createdAt',
        direction: 'desc',
      }),
    ),
  )
  assert.match(markup, /Draw &amp; share/u)
  assert.match(markup, /Design/u)
  assert.match(markup, /data:image\/png;base64,iVBORw0KGgo=/u)
  assert.doesNotMatch(markup, /A terminal application/u)
  await client.setPresentation(entry, {})
  assert.deepEqual(calls, [
    [
      '/api/v1/catalogue/presentation',
      'POST',
      { kind: entry.kind, identity: entry.identity },
      'csrf-token',
    ],
  ])
})

test('device-scoped self-service panels keep local user view without fleet-wide filter bars', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityContext.Provider,
      {
        value: {
          loaded: true,
          authenticated: true,
          userId: '11111111-1111-4111-8111-111111111111',
          displayName: 'Fixture',
          role: 'operator',
          ownerAuthority: false,
          administrativeAuthority: false,
          deviceGroupScoped: false,
          capabilities: new Set(['fleet.read']),
          hasCapability: (capability) => capability === 'fleet.read',
        },
      },
      createElement(
        MemoryRouter,
        null,
        createElement(DeviceManagedAppRequests, {
          mac: { deviceId: '10000000-0000-4000-8000-000000000005' },
        }),
        createElement(StoreAppRequests, {
          mac: { enrolmentId: '10000000-0000-4000-8000-000000000006' },
        }),
      ),
    ),
  )
  assert.match(markup, /Self-service requests/u)
  assert.match(markup, /App Store requests/u)
  assert.doesNotMatch(markup, /App Store request filters/u)
})

test('RequestsPage empty states guard fleet and policy links independently', async (t) => {
  const previousDocument = globalThis.document
  const previousWindow = globalThis.window
  globalThis.document = Object.assign(new EventTarget(), {
    cookie: '__Host-brewmdm-csrf=test-csrf',
  })
  globalThis.window = { setInterval: () => 1, clearInterval() {} }
  t.mock.method(globalThis, 'fetch', async (path) => {
    if (path.startsWith('/api/v1/catalogue/requests'))
      return Response.json({
        items: [],
        nextCursor: null,
        limits: {
          justificationUtf8BytesMaximum: 1024,
          rejectionReasonUtf8BytesMaximum: 1024,
        },
      })
    if (path.startsWith('/api/v1/catalogue'))
      return Response.json({ items: [], nextCursor: null })
    return new Response(null, { status: 404 })
  })

  const renderFor = async (capabilities) => {
    const render = mountRequestsPage(t, {
      role: 'custom',
      ownerAuthority: false,
      capabilities,
      search: '?view=tools',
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
    const limited = await renderFor(['catalogue.requests.read'])
    assert.match(limited, /No requests yet/)
    assert.match(limited, /No catalogue entries/)
    assert.doesNotMatch(
      limited,
      /href="\/devices"|View Macs for software requests/,
    )
    assert.doesNotMatch(
      limited,
      /href="\/software\/admission"|Review active policy/,
    )

    const withFleet = await renderFor(['catalogue.requests.read', 'fleet.read'])
    assert.match(
      withFleet,
      /href="\/devices"[^>]*>View Macs for software requests<\/a>/,
    )
    assert.doesNotMatch(
      withFleet,
      /href="\/software\/admission"|Review active policy/,
    )

    const withPolicy = await renderFor([
      'catalogue.requests.read',
      'policy.read',
    ])
    assert.doesNotMatch(
      withPolicy,
      /href="\/devices"|View Macs for software requests/,
    )
    assert.match(
      withPolicy,
      /href="\/software\/admission"[^>]*>Review active policy<\/a>/,
    )

    const withBoth = await renderFor([
      'catalogue.requests.read',
      'fleet.read',
      'policy.read',
    ])
    assert.match(
      withBoth,
      /href="\/devices"[^>]*>View Macs for software requests<\/a>/,
    )
    assert.match(
      withBoth,
      /href="\/software\/admission"[^>]*>Review active policy<\/a>/,
    )
  } finally {
    t.after(() => {
      if (previousWindow === undefined) delete globalThis.window
      else globalThis.window = previousWindow
      if (previousDocument === undefined) delete globalThis.document
      else globalThis.document = previousDocument
    })
  }
})
