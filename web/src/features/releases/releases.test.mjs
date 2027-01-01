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
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const {
  createReleasesApiClient,
  releaseFiltersFromSearchParams,
  releaseFiltersToSearchParams,
} = await server.ssrLoadModule('/src/features/releases/releases-api.ts')
const {
  aggregateFailureRatio,
  failureRatioPresentation,
  releaseStatePresentation,
} = await server.ssrLoadModule('/src/features/releases/release-presentation.ts')
const { mergeReleasePageItems, performReleaseTransition } =
  await server.ssrLoadModule('/src/features/releases/release-page-state.ts')
const {
  ReleasesPage,
  createReleaseListRequestGuard,
  releaseListHasFilters,
  releaseListResponseMatchesQuery,
} = await server.ssrLoadModule('/src/features/releases/ReleasesPage.tsx')
const { CapabilityContext, CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  createReleaseDetailRequestCoordinator,
  releaseRefreshFailureMessage,
  releaseTransitionConfirmation,
  retainReleaseForRoute,
} = await server.ssrLoadModule('/src/features/releases/ReleaseDetailPage.tsx')
const { releaseRollup } = await server.ssrLoadModule(
  '/src/features/releases/release-presentation.ts',
)
const { ConfirmWithBlastRadius } = await server.ssrLoadModule(
  '/src/components/confirm-with-blast-radius.tsx',
)
const { ReleaseActions, ReleaseRingBreakdown, ReleasesTable } =
  await server.ssrLoadModule('/src/features/releases/release-view.tsx')

test.after(async () => {
  await server.close()
})

test('a release poll merges into the loaded pages', async () => {
  const { mergePolledFirstPage } = await server.ssrLoadModule(
    '/src/lib/poll-refresh.ts',
  )
  const first = { id: 'first', version: 'old' }
  const later = { id: 'later', version: '1' }
  const fresh = { id: 'first', version: 'new' }
  assert.deepEqual(
    mergePolledFirstPage([first, later], [fresh], (item) => item.id, true),
    { items: [fresh, later], keepCursor: true },
  )
})

test('release route transitions retain detail only for the selected release', () => {
  const release = sampleRelease()
  assert.equal(retainReleaseForRoute(release, release.id), release)
  assert.equal(retainReleaseForRoute(release, 'different-release'), null)
  assert.equal(retainReleaseForRoute(null, release.id), null)
})

test('release detail refresh and transition interleavings keep the latest result and both controls completable', () => {
  const requests = createReleaseDetailRequestCoordinator()
  const transition = requests.beginTransition()
  const refresh = requests.beginLoad()

  assert.equal(requests.isCurrentRelease(transition.release), false)
  assert.equal(requests.isCurrentRelease(refresh.release), true)
  assert.equal(requests.isCurrentTransition(transition.control), true)
  assert.equal(requests.isCurrentLoad(refresh.control), true)
})

test('release detail refresh failure retains an already displayed release with a bounded retryable message', () => {
  assert.equal(
    releaseRefreshFailureMessage(true, 'Server returned HTTP 503.'),
    'Release refresh could not be completed. Server returned HTTP 503. The release already shown remains available; retry when ready.',
  )
  assert.equal(
    releaseRefreshFailureMessage(false, 'Server returned HTTP 503.'),
    'Release could not be loaded. Server returned HTTP 503. Check the shared URL or try again.',
  )
})

test('release reads bind every list control to the URL and mutations send only the required empty object', async () => {
  const calls = []
  const client = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push([input, init])
      if (
        String(input).endsWith('/promote') ||
        String(input).endsWith('/halt')
      ) {
        return Response.json({ release: sampleReleaseMutation() })
      }
      if (String(input).includes('/releases/release-id')) {
        return Response.json({ release: sampleRelease() })
      }
      return Response.json({
        items: [sampleReleaseSummary()],
        nextCursor: null,
      })
    },
  })

  await client.listReleases({
    search: '1.2',
    state: 'active',
    sort: 'version',
    direction: 'desc',
    cursor: 'next',
  })
  await client.getRelease('release-id')
  await client.promoteRelease('release-id')
  await client.haltRelease('release-id')

  assert.equal(
    calls[0]?.[0],
    '/api/v1/endpoint-update/releases?search=1.2&state=active&sort=version&direction=desc&cursor=next',
  )
  assert.equal(calls[1]?.[0], '/api/v1/endpoint-update/releases/release-id')
  assert.deepEqual(
    calls.slice(2).map(([url]) => url),
    [
      '/api/v1/endpoint-update/releases/release-id/promote',
      '/api/v1/endpoint-update/releases/release-id/halt',
    ],
  )
  for (const call of calls.slice(2)) {
    assert.equal(call[1]?.method, 'POST')
    assert.equal(
      new Headers(call[1]?.headers).get('X-CSRF-Token'),
      'csrf-token',
    )
    assert.equal(new Headers(call[1]?.headers).get('Idempotency-Key'), null)
    assert.equal(call[1]?.body, '{}')
  }
})

test('release list controls round-trip through a shareable query without the paging cursor', () => {
  const filters = releaseFiltersFromSearchParams(
    new URLSearchParams('search=1.2&state=halted&sort=version&direction=asc'),
  )
  assert.deepEqual(filters, {
    search: '1.2',
    state: 'halted',
    sort: 'version',
    direction: 'asc',
  })
  assert.equal(
    releaseFiltersToSearchParams({
      ...filters,
      cursor: 'not-shareable',
    }).toString(),
    'search=1.2&state=halted&sort=version&direction=asc',
  )
})

test('release list ignores a response that started before a newer list request', () => {
  const guard = createReleaseListRequestGuard()
  const older = guard.begin()
  const current = guard.begin()

  assert.equal(guard.isCurrent(older), false)
  assert.equal(guard.isCurrent(current), true)
})

test('release refresh retains rows only when their response belongs to the active URL query', () => {
  assert.equal(
    releaseListResponseMatchesQuery('state=active', 'state=active'),
    true,
  )
  assert.equal(
    releaseListResponseMatchesQuery('state=active', 'state=halted'),
    false,
  )
  assert.equal(releaseListResponseMatchesQuery(null, 'state=halted'), false)
})

test('release empty-state recovery is shown only for an active filter', () => {
  assert.equal(
    releaseListHasFilters({ sort: 'createdAt', direction: 'desc' }),
    false,
  )
  assert.equal(
    releaseListHasFilters({
      state: 'halted',
      sort: 'createdAt',
      direction: 'desc',
    }),
    true,
  )
})

test('release API failures retain only their bounded cause', async () => {
  const unavailable = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => new Response(null, { status: 503 }),
  })
  await assert.rejects(
    unavailable.listReleases(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 503,
  )
  const invalid = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ items: 'not-a-list', nextCursor: null }),
  })
  await assert.rejects(
    invalid.listReleases(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('release reads reject responses that do not bind exactly to the requested detail route or closed response shape', async () => {
  const mismatchedIdentity = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ release: { ...sampleRelease(), id: 'other-release' } }),
  })
  await assert.rejects(
    mismatchedIdentity.getRelease('release-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const extraListField = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ items: [], nextCursor: null, unexpected: true }),
  })
  await assert.rejects(
    extraListField.listReleases(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const extraDetailField = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({ release: { ...sampleRelease(), unexpected: true } }),
  })
  await assert.rejects(
    extraDetailField.getRelease('release-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const unknownVariant = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [{ ...sampleReleaseSummary(), endpointUpdateVariant: 'future' }],
        nextCursor: null,
      }),
  })
  await assert.rejects(
    unknownVariant.listReleases(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const incompleteCauses = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          {
            ...sampleReleaseSummary(),
            rings: {
              ...sampleReleaseSummary().rings,
              canary: {
                ...sampleReleaseSummary().rings.canary,
                terminalFailureCauses: [],
              },
            },
          },
        ],
        nextCursor: null,
      }),
  })
  await assert.rejects(
    incompleteCauses.listReleases(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )

  const unattributedFailure = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        assignment: {
          releaseId: 'release-id',
          version: '1.2.3',
          ring: 'canary',
          state: 'failed',
          failureStage: null,
          failureCause: null,
          lastRefusalStage: null,
          lastRefusalCause: null,
          refusalCount: 0,
        },
      }),
  })
  await assert.rejects(
    unattributedFailure.getDeviceUpdateAssignment('device-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('release transitions reject a response that does not bind to the requested release', async () => {
  const client = createReleasesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        release: { ...sampleReleaseMutation(), id: 'other-release' },
      }),
  })
  await assert.rejects(
    client.promoteRelease('release-id'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('an incremental release page remains appended to the loaded first page', () => {
  const first = { ...sampleRelease(), id: 'first' }
  const second = { ...sampleRelease(), id: 'second' }
  assert.deepEqual(
    mergeReleasePageItems([first], [second], true).map((release) => release.id),
    ['first', 'second'],
  )
  assert.deepEqual(
    mergeReleasePageItems([first], [second], false).map(
      (release) => release.id,
    ),
    ['second'],
  )
})

test('failure ratios retain the server threshold and zero-terminal meaning', () => {
  assert.equal(
    failureRatioPresentation({
      basisPoints: 2500,
      limitBasisPoints: 1000,
      denominator: 10000,
    }),
    '25% (limit 10%)',
  )
  assert.equal(
    failureRatioPresentation({
      basisPoints: 0,
      limitBasisPoints: 1000,
      denominator: 10000,
    }),
    '0% (limit 10%)',
  )
  assert.equal(releaseStatePresentation('halted'), 'Halted')
})

test('aggregate release ratios retain exact arithmetic across safe per-ring counts', () => {
  const release = sampleRelease()
  const counts = {
    assigned: 0,
    staged: 0,
    applied: Number.MAX_SAFE_INTEGER,
    failed: Number.MAX_SAFE_INTEGER - 1,
  }
  const ring = { ...release.rings.canary, counts }
  const ratio = aggregateFailureRatio({
    ...release,
    rings: { canary: ring, early: ring, broad: ring },
  })
  assert.equal(ratio.basisPoints, 4999)
})

test('a release transition reloads the requested release without confirming desired state when its mutation response is invalid', async () => {
  const calls = []
  const api = {
    promoteRelease: async (releaseId) => {
      calls.push(`promote:${releaseId}`)
      throw ConsoleAPIError.invalidResponse()
    },
    haltRelease: async (releaseId) => {
      calls.push(`halt:${releaseId}`)
      return sampleReleaseMutation()
    },
    getRelease: async (releaseId) => {
      calls.push(`get:${releaseId}`)
      return sampleRelease()
    },
  }
  const result = await performReleaseTransition(api, sampleRelease(), 'promote')
  assert.equal(result.desiredStateConfirmed, false)
  assert.equal(result.release.id, 'release-id')
  assert.ok(result.cause instanceof ConsoleAPIError)
  assert.deepEqual(calls, ['promote:release-id', 'get:release-id'])
})

test('a release transition confirms desired state only when the mutation and refreshed state both show the requested transition', async () => {
  const before = sampleRelease({
    state: 'active',
    rings: sampleRingStates('active', 'pending', 'pending'),
  })
  const promoted = sampleRelease({
    state: 'active',
    rings: sampleRingStates('complete', 'active', 'pending'),
    transitionHistory: [
      {
        ring: 'canary',
        fromState: 'active',
        toState: 'complete',
        reason: 'manual-promotion',
        actorUserId: 'actor-id',
        occurredAt: '2026-08-08T10:01:00.123Z',
      },
      {
        ring: 'early',
        fromState: 'pending',
        toState: 'active',
        reason: 'manual-promotion',
        actorUserId: 'actor-id',
        occurredAt: '2026-08-08T10:01:00.123Z',
      },
    ],
  })
  const api = {
    promoteRelease: async () => releaseMutationFrom(promoted),
    haltRelease: async () => releaseMutationFrom(promoted),
    getRelease: async () => promoted,
  }
  const result = await performReleaseTransition(api, before, 'promote')
  assert.equal(result.desiredStateConfirmed, true)
  assert.equal(result.release, promoted)
  assert.equal(result.cause, null)
})

test('a release transition reloads but does not confirm desired state when the refreshed state does not reconcile', async () => {
  const before = sampleRelease({
    state: 'active',
    rings: sampleRingStates('active', 'pending', 'pending'),
  })
  const acknowledged = sampleRelease({
    state: 'active',
    rings: sampleRingStates('complete', 'active', 'pending'),
  })
  const refreshed = sampleRelease({
    state: 'halted',
    rings: sampleRingStates('halted', 'halted', 'halted'),
  })
  const api = {
    promoteRelease: async () => releaseMutationFrom(acknowledged),
    haltRelease: async () => releaseMutationFrom(acknowledged),
    getRelease: async () => refreshed,
  }
  const result = await performReleaseTransition(api, before, 'promote')
  assert.equal(result.desiredStateConfirmed, false)
  assert.equal(result.release, refreshed)
  assert.equal(result.cause, null)
})

test('a release transition does not confirm when the endpoint variant changes', async () => {
  const before = sampleRelease({
    state: 'active',
    rings: sampleRingStates('active', 'pending', 'pending'),
  })
  const promoted = sampleRelease({
    state: 'active',
    rings: sampleRingStates('complete', 'active', 'pending'),
  })
  const changedVariant = { ...promoted, endpointUpdateVariant: 'production' }
  const api = {
    promoteRelease: async () => releaseMutationFrom(changedVariant),
    haltRelease: async () => releaseMutationFrom(changedVariant),
    getRelease: async () => changedVariant,
  }
  const result = await performReleaseTransition(api, before, 'promote')
  assert.equal(result.desiredStateConfirmed, false)
})

test('release views expose a fixed three-ring breakdown and capability-gated controls', () => {
  const release = sampleRelease()
  const rings = renderToStaticMarkup(
    createElement(ReleaseRingBreakdown, { release }),
  )
  assert.match(rings, /Canary/)
  assert.match(rings, /Installer Failed \(1\)/)
  assert.match(rings, /Signature Mismatch \(1\)/)
  assert.match(rings, /Early/)
  assert.match(rings, /Broad/)
  assert.match(rings, /1 assigned/)
  assert.match(rings, /2 staged/)
  assert.match(rings, /3 applied/)
  assert.match(rings, /1 failed/)

  const readOnly = renderToStaticMarkup(
    createElement(ReleaseActions, {
      release,
      mayManage: false,
      busy: false,
      onPromote: () => undefined,
      onHalt: () => undefined,
    }),
  )
  assert.doesNotMatch(readOnly, /Promote release/)
  assert.doesNotMatch(readOnly, /Halt release/)
  const active = { ...release, state: 'active' }
  const managed = renderToStaticMarkup(
    createElement(ReleaseActions, {
      release: active,
      mayManage: true,
      busy: false,
      onPromote: () => undefined,
      onHalt: () => undefined,
    }),
  )
  assert.match(managed, /Promote release/)
  assert.match(managed, /Halt release/)
})

test('release list renders direct links, locale timestamps, and server-sort controls', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ReleasesTable, {
        items: [sampleRelease()],
        sort: { key: 'createdAt', direction: 'descending' },
        busy: false,
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, /href="\/activity\/releases\/release-id"/)
  assert.match(markup, /console-table__row-link/)
  assert.match(markup, /dateTime="2026-08-08T10:00:00.123Z"/)
  assert.match(markup, /aria-sort="descending"/)
  assert.match(markup, /Test/)
})

test('a release row rolls its worst ring state into one status and keeps per-ring detail off the row', () => {
  const rollup = (canary, early, broad) =>
    releaseRollup(
      sampleRelease({ rings: sampleRingStates(canary, early, broad) }),
    )
  assert.deepEqual(rollup('complete', 'active', 'pending'), {
    state: 'active',
    ring: 'early',
    label: 'Active at Early',
  })
  // A halted ring outranks an active one, wherever it sits.
  assert.deepEqual(rollup('complete', 'active', 'halted'), {
    state: 'halted',
    ring: 'broad',
    label: 'Halted at Broad',
  })
  assert.deepEqual(rollup('complete', 'pending', 'pending'), {
    state: 'pending',
    ring: 'early',
    label: 'Pending',
  })
  assert.deepEqual(rollup('complete', 'complete', 'complete'), {
    state: 'complete',
    ring: null,
    label: 'Complete',
  })

  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ReleasesTable, {
        items: [
          sampleRelease({
            state: 'active',
            rings: sampleRingStates('complete', 'active', 'pending'),
          }),
        ],
        sort: { key: 'createdAt', direction: 'descending' },
        busy: false,
        onSortChange: () => undefined,
      }),
    ),
  )
  assert.match(markup, />Status</)
  assert.match(
    markup,
    /ui-badge--info"><span[^>]+><\/span>Active at Early<\/span>/,
  )
  assert.doesNotMatch(markup, /Release: Active at Early/)
  assert.doesNotMatch(markup, /Ring progress/)
  assert.doesNotMatch(markup, /Canary complete/)
})

test('halting a release is a reversible rollout control and asks for no typed confirmation', () => {
  const release = sampleRelease()
  for (const action of ['halt', 'promote']) {
    const confirmation = releaseTransitionConfirmation(action, release)
    assert.equal(confirmation.impact.kind, 'fleet-change')
    assert.equal('typedConfirmation' in confirmation, false)
  }
  const halt = renderToStaticMarkup(
    createElement(ConfirmWithBlastRadius, {
      open: true,
      onCancel: () => undefined,
      onConfirm: () => undefined,
      busy: false,
      ...releaseTransitionConfirmation('halt', release),
    }),
  )
  assert.match(halt, /Halt release/)
  assert.match(halt, /No new agent update assignments will be admitted/)
  assert.doesNotMatch(halt, /to confirm/)
})

function sampleRelease(overrides = {}) {
  const rings =
    overrides.rings ?? sampleRingStates('halted', 'halted', 'halted')
  return {
    id: 'release-id',
    version: '1.2.3',
    endpointUpdateVariant: 'test',
    state: 'halted',
    createdAt: '2026-08-08T10:00:00.123Z',
    rings,
    transitionHistory: [],
    ...overrides,
  }
}

function sampleRingStates(canary, early, broad) {
  const ring = (state) => ({
    state,
    counts: { assigned: 1, staged: 2, applied: 3, failed: 1 },
    failureRatio: {
      basisPoints: 2500,
      limitBasisPoints: 1000,
      denominator: 10000,
    },
    terminalFailureCauses: [{ cause: 'installer-failed', count: 1 }],
    lastRefusalCauses: [{ cause: 'signature-mismatch', count: 1 }],
    stuckCount: 1,
  })
  return { canary: ring(canary), early: ring(early), broad: ring(broad) }
}

function sampleReleaseMutation() {
  return releaseMutationFrom(sampleRelease())
}

function releaseMutationFrom(release) {
  return {
    id: release.id,
    version: release.version,
    endpointUpdateVariant: release.endpointUpdateVariant,
    rings: Object.fromEntries(
      Object.entries(release.rings).map(([name, ring]) => [name, ring.state]),
    ),
  }
}

function sampleReleaseSummary() {
  const { transitionHistory: _transitionHistory, ...release } = sampleRelease()
  return release
}

function mountReleasesPage(t, api, { capabilities }) {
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
    sessionIdentity: {},
  }
  const locationContext = {
    location: {
      pathname: '/activity/releases',
      search: '',
      hash: '',
      key: 'releases-test',
      state: null,
    },
    navigationType: 'POP',
  }
  const navigationContext = {
    basename: '/',
    navigator: {
      createHref: ({ pathname = '/activity/releases', search = '' }) =>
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
        return 'test-releases'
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
      output = ReleasesPage({ api })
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

test('ReleasesPage empty state omits the devices link without fleet.read', async (t) => {
  const previousDocument = globalThis.document
  const previousWindow = globalThis.window
  globalThis.document = Object.assign(new EventTarget(), {
    cookie: '__Host-brewmdm-csrf=csrf-token',
  })
  globalThis.window = { setInterval: () => 1, clearInterval() {} }

  const api = {
    listReleases: async () => ({ items: [], nextCursor: null }),
  }
  const renderFor = async (capabilities) => {
    const render = mountReleasesPage(t, api, { capabilities })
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
    const limited = await renderFor(['endpoint.update.read'])
    assert.match(limited, /No releases yet/)
    assert.doesNotMatch(limited, /href="\/devices"|View Macs for agent rollout/)

    const authorised = await renderFor(['endpoint.update.read', 'fleet.read'])
    assert.match(authorised, /No releases yet/)
    assert.match(
      authorised,
      /href="\/devices"[^>]*>View Macs for agent rollout<\/a>/,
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
