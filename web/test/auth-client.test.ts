import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import ownerFixture from '../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import presetCapabilities from '../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import {
  AuthClientError,
  capabilityKeys,
  createAuthClient,
} from '../src/auth-client.ts'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../src/lib/console-api-error.ts'

const reproofServer = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: { port: 24_679 } },
})
const { AuthClientError: ReproofAuthClientError } =
  await reproofServer.ssrLoadModule('/src/auth-client.ts')
const { recheckSession } = await reproofServer.ssrLoadModule(
  '/src/primary-auth-flows.tsx',
)
const { discardRetiredSignInFragment, isConsolePath, startOrganisationSignIn } =
  await reproofServer.ssrLoadModule('/src/organisation-sign-in.ts')
const { takeSignInReturn } = await reproofServer.ssrLoadModule(
  '/src/lib/sign-in-return.ts',
)
const { ConsoleAPIError: HealthConsoleAPIError } =
  await reproofServer.ssrLoadModule('/src/lib/console-api-error.ts')
const { reportUnauthenticated, subscribeUnauthenticated } =
  await reproofServer.ssrLoadModule('/src/lib/session-signal.ts')
const { getAdvisoryProviderHealth, getCredentialAlarms } =
  await reproofServer.ssrLoadModule('/src/app/platform-health-api.ts')

test.after(async () => {
  await reproofServer.close()
})

test('ConsoleAPIError preserves only a bounded HTTP status cause', () => {
  const error = ConsoleAPIError.fromHTTPStatus(503)

  assert.deepEqual(error.cause, {
    kind: 'http-status',
    status: 503,
    code: null,
    detail: null,
    retryable: true,
    requestId: null,
    parameter: null,
    payloadType: null,
    replacement: null,
    parameterText: null,
  })
  assert.equal(
    consoleAPIErrorMessage(error),
    'The server is temporarily unavailable.',
  )
  assert.deepEqual(ConsoleAPIError.fromHTTPStatus(99).cause, {
    kind: 'invalid-response',
    retryable: true,
    requestId: null,
    parameter: null,
  })
  assert.deepEqual(ConsoleAPIError.fromHTTPStatus(600).cause, {
    kind: 'invalid-response',
    retryable: true,
    requestId: null,
    parameter: null,
  })
})

test('ConsoleAPIError discards transport exception material and ignores aborts', () => {
  const raw = new Error('secret URL and storage detail')
  const error = ConsoleAPIError.fromTransportFailure(raw)

  assert.ok(error instanceof ConsoleAPIError)
  assert.deepEqual(error.cause, {
    kind: 'transport-failure',
    retryable: true,
    requestId: null,
    parameter: null,
  })
  assert.equal(consoleAPIErrorMessage(error), 'Browser could not reach server.')
  assert.equal(JSON.stringify(error).includes(raw.message), false)
  assert.equal(
    ConsoleAPIError.fromTransportFailure(
      new DOMException('superseded', 'AbortError'),
    ),
    null,
  )
})

test('ConsoleAPIError identifies an invalid closed response without retaining response material', () => {
  const error = ConsoleAPIError.invalidResponse()

  assert.deepEqual(error.cause, {
    kind: 'invalid-response',
    retryable: true,
    requestId: null,
    parameter: null,
  })
  assert.equal(
    consoleAPIErrorMessage(error),
    'Server returned invalid response.',
  )
})

test('ConsoleAPIError preserves the closed server failure contract', async () => {
  const response = Response.json(
    {
      error: 'forbidden',
      cause: 'This session is not permitted to perform this action.',
      retryable: false,
      requestId: 'req-2026-08-24',
      parameter: 'placement',
    },
    { status: 403, headers: { 'X-Request-ID': 'header-value' } },
  )
  const error = await ConsoleAPIError.fromHTTPResponse(response)

  assert.equal(error.cause.kind, 'http-status')
  if (error.cause.kind !== 'http-status') return
  assert.equal(error.cause.code, 'forbidden')
  assert.equal(
    error.cause.detail,
    'This session is not permitted to perform this action.',
  )
  assert.equal(error.cause.retryable, false)
  assert.equal(error.cause.requestId, 'req-2026-08-24')
  assert.equal(error.cause.parameter, 'placement')
  assert.equal(
    consoleAPIErrorMessage(error),
    'This session is not permitted to perform this action.',
  )
})

const validSession = {
  authenticated: true,
  userId: '00000000-0000-4000-8000-000000000001',
  displayName: null,
  role: 'owner',
  ownerAuthority: true,
  capabilities: [
    'fleet.read',
    'fleet.metadata.read',
    'fleet.metadata.manage',
    'fleet.metadata.redact',
    'device-groups.read',
    'device-groups.manage',
    'fleet.ring.read',
    'fleet.ring.manage',
    'endpoint.update.read',
    'endpoint.update.manage',
    'device.approve',
    'device.revoke',
    'operations.read',
    'operations.create',
    'operations.cancel',
    'policy.read',
    'policy.activate',
    'access.read',
    'access.mutate',
    'governance.read',
    'governance.mutate',
    'catalogue.requests.read',
    'catalogue.requests.manage',
    'reports.read',
    'reports.manage',
  ],
  scope: 'general',
  idleExpiresAt: '2026-08-05T18:00:00Z',
  absoluteExpiresAt: '2026-08-06T18:00:00Z',
} as const

test('folded session parser vocabulary exactly covers the four server presets', async () => {
  // The Go role fixture test checks these against actual authz projection.
  const projected = [
    ...new Set(Object.values(presetCapabilities).flat()),
  ].sort()
  assert.deepEqual([...capabilityKeys].sort(), projected)
  for (const [role, capabilities] of Object.entries(presetCapabilities)) {
    const client = createAuthClient({
      fetch: async () => Response.json({ ...validSession, role, capabilities }),
    })
    assert.deepEqual((await client.getSession()).capabilities, capabilities)
  }
  for (const capability of [
    'view_inventory',
    'manage_users',
    'manage_authenticators',
    'activate_policy',
    'manage_policy',
    'policy.terms.manage',
    'view_audit',
    'approve_device_enrollment',
  ]) {
    const client = createAuthClient({
      fetch: async () =>
        Response.json({ ...validSession, capabilities: [capability] }),
    })
    await assert.rejects(client.getSession(), AuthClientError)
  }
})

test('authenticated Owner session ingress preserves every server capability', async () => {
  // Generated from server role authority, independently of capabilityKeys;
  // the persisted-auth HTTP test checks this against the real session route.
  const ownerSession = ownerFixture.authResponses.getSession
  const client = createAuthClient({
    fetch: async () => Response.json(ownerSession),
  })

  const session = await client.getSession()

  assert.deepEqual(session.capabilities, ownerSession.capabilities)
  assert.ok(session.capabilities.includes('fleet-config:export'))
  assert.ok(session.capabilities.includes('fleet-config:plan'))
  // Owner holds apply only to mint an apply token; no browser route applies.
  assert.ok(session.capabilities.includes('fleet-config:apply'))
  assert.ok(capabilityKeys.includes('fleet-config:apply'))
})

test('retired recovery fragments are discarded without exposing the bearer', () => {
  for (const hash of [
    '#recovery-token=AQ',
    '#recovery-token=not+canonical',
    '#recovery-token-with-suffix=AQ',
    '#unrelated=AQ',
  ]) {
    const replacements: unknown[] = []
    const history = {
      state: { source: 'test' },
      replaceState(...args: unknown[]) {
        replacements.push(args)
      },
    }
    assert.equal(
      discardRetiredSignInFragment(
        { hash, pathname: '/devices', search: '?q=1' },
        history,
      ),
      undefined,
    )
    assert.deepEqual(
      replacements,
      hash.startsWith('#recovery-token')
        ? [[history.state, '', '/devices?q=1']]
        : [],
    )
  }
})

test('enrollment decision carries its caller-owned idempotency key', async () => {
  const claimId = '00000000-0000-4000-8000-000000000002'
  let path = ''
  let captured: RequestInit | undefined
  const client = createAuthClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-value',
    fetch: async (input, init) => {
      path = String(input)
      captured = init
      return Response.json({ claimId, status: 'approved' })
    },
  })

  await client.decideEnrollmentClaim(claimId, 'approve', 'decision-key')

  assert.equal(path, `/api/v1/device-enrollment/claims/${claimId}/approve`)
  assert.equal(
    new Headers(captured?.headers).get('Idempotency-Key'),
    'decision-key',
  )
})

test('device update-ring assignment uses the typed PUT contract without an idempotency header', async () => {
  const deviceId = '00000000-0000-4000-8000-000000000016'
  let path = ''
  let captured: RequestInit | undefined
  const client = createAuthClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-value',
    fetch: async (input, init) => {
      path = String(input)
      captured = init
      return new Response(null, { status: 204 })
    },
  })

  await client.assignDeviceUpdateRing(deviceId, 'early')

  assert.equal(path, `/api/v1/devices/${deviceId}/update-ring`)
  assert.equal(captured?.method, 'PUT')
  assert.deepEqual(JSON.parse(String(captured?.body)), { ring: 'early' })
  const headers = new Headers(captured?.headers)
  assert.equal(headers.get('Content-Type'), 'application/json')
  assert.equal(headers.get('X-CSRF-Token'), 'csrf-value')
  assert.equal(headers.has('Idempotency-Key'), false)
})

// Response's constructor disallows a body for 204. Override only the status
// so the client still sees a real byte stream and real body-consumption methods.
function streamingNoContent(body: BodyInit): Response {
  return Object.defineProperty(new Response(body), 'status', { value: 204 })
}

test('device update-ring assignment accepts an empty 204 stream', async () => {
  const client = createAuthClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-value',
    fetch: async () =>
      streamingNoContent(
        new ReadableStream({
          start(controller) {
            controller.close()
          },
        }),
      ),
  })

  await assert.doesNotReject(
    client.assignDeviceUpdateRing(
      '00000000-0000-4000-8000-000000000016',
      'early',
    ),
    'A zero-byte 204 stream was refused',
  )
})

test('device update-ring assignment refuses invalid responses and transport failure', async (t) => {
  const cases = [
    ['non-empty bytes', 204, () => streamingNoContent(Uint8Array.of(0x61))],
    [
      'a UTF-8 BOM that decodes to empty text',
      204,
      () => streamingNoContent(Uint8Array.of(0xef, 0xbb, 0xbf)),
    ],
    [
      'an unreadable stream',
      204,
      () =>
        streamingNoContent(
          new ReadableStream({
            start(controller) {
              controller.error(new Error('fixture stream failure'))
            },
          }),
        ),
    ],
    ['a non-204 success', 200, () => new Response(null, { status: 200 })],
    [
      'Content-Type on an empty 204',
      204,
      () =>
        new Response(null, {
          status: 204,
          headers: { 'Content-Type': 'application/json' },
        }),
    ],
    [
      'transport failure',
      null,
      () => {
        throw new Error('fixture transport failure')
      },
    ],
  ] as const
  for (const [name, status, response] of cases) {
    await t.test(name, async () => {
      const client = createAuthClient({
        cookies: () => '__Host-brewmdm-csrf=csrf-value',
        fetch: async () => response(),
      })
      await assert.rejects(
        client.assignDeviceUpdateRing(
          '00000000-0000-4000-8000-000000000016',
          'early',
        ),
        (error) =>
          error instanceof AuthClientError &&
          error.kind === 'unavailable' &&
          error.status === status,
      )
    })
  }
})

test('resource mutations reject valid-shaped receipts for a different target', async () => {
  const claimId = '00000000-0000-4000-8000-000000000007'
  const deviceId = '00000000-0000-4000-8000-000000000008'
  let responseKind: 'claim' | 'device' = 'claim'
  const client = createAuthClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-value',
    fetch: async () =>
      responseKind === 'claim'
        ? Response.json({
            claimId: '00000000-0000-4000-8000-000000000009',
            status: 'approved',
          })
        : Response.json({
            messageType: 'device-revocation-result',
            protocolVersion: 1,
            receipt: {
              schemaVersion: 1,
              deviceId: '00000000-0000-4000-8000-000000000010',
              oldKeyId: '00000000-0000-4000-8000-000000000011',
              generation: 1,
              authorityVersion: 1,
              committedAt: 1,
              publicState: 'revoked',
            },
          }),
  })

  await assert.rejects(
    client.decideEnrollmentClaim(claimId, 'approve', 'claim-key'),
    AuthClientError,
  )
  responseKind = 'device'
  await assert.rejects(
    client.revokeDevice(deviceId, 'device-key'),
    AuthClientError,
  )
})

test('API requests forbid redirects and preserve the browser CORS fetch mode', async () => {
  let captured: RequestInit | undefined
  const client = createAuthClient({
    fetch: async (_input, init) => {
      captured = init
      return Response.json(validSession)
    },
  })

  await client.getSession()

  assert.equal(captured?.redirect, 'error')
  assert.equal(captured?.mode, undefined)
})

test('#1669: a browser that cannot keep the return address still starts the identity provider sign-in', () => {
  const refuse = () => {
    throw new DOMException('refused', 'QuotaExceededError')
  }
  const stores: Record<string, PropertyDescriptor> = {
    full: {
      value: { getItem: () => null, setItem: refuse, removeItem: () => {} },
    },
    refusing: {
      value: { getItem: refuse, setItem: refuse, removeItem: refuse },
    },
    unavailable: { get: refuse },
  }
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window')
  try {
    for (const [name, sessionStorage] of Object.entries(stores))
      for (const pathname of ['/devices', '/']) {
        Object.defineProperty(globalThis, 'window', {
          configurable: true,
          value: Object.defineProperty(
            { location: { pathname, search: '' } },
            'sessionStorage',
            sessionStorage,
          ),
        })
        let starts = 0
        startOrganisationSignIn({ startOIDC: () => starts++ })
        assert.equal(starts, 1, `${name} ${pathname}`)
      }
  } finally {
    if (previous === undefined) Reflect.deleteProperty(globalThis, 'window')
    else Object.defineProperty(globalThis, 'window', previous)
  }
})

test('OIDC sign-in keeps a saved Authentication link for one return', () => {
  const previous = Object.getOwnPropertyDescriptor(globalThis, 'window')
  const entries = new Map<string, string>()
  const storage = {
    getItem: (key: string) => entries.get(key) ?? null,
    setItem: (key: string, value: string) => entries.set(key, value),
    removeItem: (key: string) => entries.delete(key),
  }
  Object.defineProperty(globalThis, 'window', {
    configurable: true,
    value: {
      location: new URL(
        'https://console.example.test/access?tab=authentication#old',
      ),
      sessionStorage: storage,
    },
  })
  try {
    const navigations: string[] = []
    startOrganisationSignIn(
      createAuthClient({ navigate: (path) => navigations.push(path) }),
    )
    assert.deepEqual(navigations, ['/api/v1/auth/oidc/start'])
    assert.equal(
      takeSignInReturn(storage, isConsolePath),
      '/access?tab=authentication',
    )
    assert.equal(takeSignInReturn(storage, isConsolePath), null)
  } finally {
    if (previous === undefined) Reflect.deleteProperty(globalThis, 'window')
    else Object.defineProperty(globalThis, 'window', previous)
  }
})

test('#1669: the OIDC-only session projection is exact and refuses retired local fields', async () => {
  const read = (body: unknown) =>
    createAuthClient({ fetch: async () => Response.json(body) }).getSession()
  const session = await read(validSession)
  assert.equal(session.authenticated, true)
  assert.equal(Object.hasOwn(session, 'freshNative'), false)
  assert.equal(Object.hasOwn(session, 'recoveryAddress'), false)
  assert.equal(Object.hasOwn(session, 'identityProviderOnly'), false)
  const anonymous = {
    authenticated: false,
    userId: null,
    displayName: null,
    role: null,
    ownerAuthority: false,
    scope: null,
    capabilities: [],
    idleExpiresAt: null,
    absoluteExpiresAt: null,
  }
  assert.equal((await read(anonymous)).authenticated, false)
  // Session expiry (#1567 AC2): preserve both reasons in the OIDC-only view.
  for (const endReason of ['idle-timeout', 'absolute-lifetime'] as const) {
    const ended = await read({ ...anonymous, endReason })
    assert.equal(ended.endReason, endReason)
  }
  for (const body of [
    { ...validSession, freshNative: true },
    { ...validSession, recoveryAddress: 'owner@example.test' },
    { ...validSession, freshNative: true, recoveryAddress: null },
    { ...validSession, identityProviderOnly: true },
    { ...anonymous, freshNative: false, recoveryAddress: null },
    { ...anonymous, extra: null },
    { ...anonymous, userId: validSession.userId },
  ])
    await assert.rejects(
      read(body),
      (error: unknown) =>
        error instanceof AuthClientError && error.kind === 'unavailable',
    )
})

test('OIDC custom sessions use the server-projected capabilities on read and refresh', async () => {
  const view = { ...validSession, role: 'custom', capabilities: ['fleet.read'] }
  const client = createAuthClient({
    fetch: async (_path, init) =>
      Response.json(
        init?.method === 'POST'
          ? { session: { ...view, capabilities: [] } }
          : view,
      ),
  })
  const session = await client.getSession()
  assert.equal(session.role, 'custom')
  assert.deepEqual(session.capabilities, ['fleet.read'])
  assert.deepEqual((await client.refreshSession()).capabilities, [])

  const legacy = createAuthClient({
    fetch: async () =>
      Response.json({
        ...view,
        freshNative: true,
        recoveryAddress: 'owner@example.test',
      }),
  })
  await assert.rejects(legacy.getSession(), AuthClientError)
})

test('the session client accepts only server-issued relay eligibility and device erasure signals', async () => {
  const csrf = 'synthetic-csrf'
  const read = (body: unknown) =>
    createAuthClient({
      cookies: () => `__Host-brewmdm-csrf=${csrf}`,
      fetch: async (_input, init) => {
        assert.equal(new Headers(init?.headers).get('X-CSRF-Token'), csrf)
        return Response.json(body)
      },
    }).getSession()

  assert.equal(
    (await read({ ...validSession, protectedRelayWriteEligible: true }))
      .protectedRelayWriteEligible,
    true,
  )
  assert.equal(
    (await read(validSession)).protectedRelayWriteEligible,
    undefined,
  )
  for (const value of [false, 'true', null]) {
    await assert.rejects(
      read({ ...validSession, protectedRelayWriteEligible: value }),
      AuthClientError,
    )
  }
  await assert.rejects(
    read({
      authenticated: false,
      userId: null,
      displayName: null,
      role: null,
      ownerAuthority: false,
      capabilities: [],
      scope: null,
      idleExpiresAt: null,
      absoluteExpiresAt: null,
      protectedRelayWriteEligible: true,
    }),
    AuthClientError,
  )

  for (const view of [
    validSession,
    { ...validSession, protectedRelayWriteEligible: true },
  ]) {
    assert.equal(
      (await read({ ...view, deviceDataErasureAuthority: true }))
        .deviceDataErasureAuthority,
      true,
    )
    assert.equal((await read(view)).deviceDataErasureAuthority, undefined)
  }
  for (const value of [false, 'true', null]) {
    await assert.rejects(
      read({ ...validSession, deviceDataErasureAuthority: value }),
      AuthClientError,
    )
  }
  await assert.rejects(
    read({
      authenticated: false,
      userId: null,
      displayName: null,
      role: null,
      ownerAuthority: false,
      capabilities: [],
      scope: null,
      idleExpiresAt: null,
      absoluteExpiresAt: null,
      deviceDataErasureAuthority: true,
    }),
    AuthClientError,
  )
})

test('#1567 AC2: an anonymous session view may say why its session ended, and only that', async () => {
  const anonymousSessionView = {
    authenticated: false,
    userId: null,
    displayName: null,
    role: null,
    ownerAuthority: false,
    scope: null,
    capabilities: [],
    idleExpiresAt: null,
    absoluteExpiresAt: null,
  }
  for (const endReason of ['idle-timeout', 'absolute-lifetime'] as const) {
    const client = createAuthClient({
      fetch: async () => Response.json({ ...anonymousSessionView, endReason }),
    })
    const session = await client.getSession()
    assert.equal(session.authenticated, false)
    assert.equal(session.endReason, endReason)
  }
  const plain = await createAuthClient({
    fetch: async () => Response.json(anonymousSessionView),
  }).getSession()
  assert.equal(Object.hasOwn(plain, 'endReason'), false)
  for (const body of [
    { ...anonymousSessionView, endReason: 'revoked' },
    { ...anonymousSessionView, endReason: null },
    { ...validSession, endReason: 'idle-timeout' },
  ]) {
    const client = createAuthClient({ fetch: async () => Response.json(body) })
    await assert.rejects(
      client.getSession(),
      (error: unknown) =>
        error instanceof AuthClientError && error.kind === 'unavailable',
    )
  }
})

test('session ingress rejects unknown fields and inconsistent anonymous authority', async () => {
  for (const body of [
    { ...validSession, attackerControlled: true },
    { ...validSession, authenticated: false },
    { ...validSession, capabilities: ['fleet.read', 'unknown.capability'] },
    { ...validSession, capabilities: ['fleet.read', 'fleet.read'] },
  ]) {
    const client = createAuthClient({ fetch: async () => Response.json(body) })
    await assert.rejects(
      client.getSession(),
      (error: unknown) =>
        error instanceof AuthClientError && error.kind === 'unavailable',
    )
  }
})

const anonymousSession = {
  authenticated: false,
  userId: null,
  displayName: null,
  role: null,
  ownerAuthority: false,
  scope: null,
  capabilities: [],
  idleExpiresAt: null,
  absoluteExpiresAt: null,
}

test('a session recheck separates ended, live and unknown', async () => {
  const clientFor = (getSession: () => Promise<unknown>) =>
    ({ getSession }) as never

  const live = await recheckSession(clientFor(async () => validSession))
  assert.equal(live.kind, 'authenticated')
  assert.equal(live.session.userId, validSession.userId)

  assert.deepEqual(
    await recheckSession(clientFor(async () => anonymousSession)),
    { kind: 'anonymous' },
  )
  assert.deepEqual(
    await recheckSession(
      clientFor(async () => ({
        ...anonymousSession,
        endReason: 'idle-timeout',
      })),
    ),
    { kind: 'anonymous', endReason: 'idle-timeout' },
  )
  assert.deepEqual(
    await recheckSession(
      clientFor(async () => {
        throw new ReproofAuthClientError('unauthenticated', 401)
      }),
    ),
    { kind: 'anonymous' },
  )
  for (const kind of ['unavailable', 'forbidden', 'limited'] as const) {
    assert.deepEqual(
      await recheckSession(
        clientFor(async () => {
          throw new ReproofAuthClientError(kind)
        }),
      ),
      { kind: 'unknown' },
    )
  }
  assert.deepEqual(
    await recheckSession(
      clientFor(async () => {
        throw new Error('network down')
      }),
    ),
    { kind: 'unknown' },
  )
  // The server answers 503 when it cannot check the session.
  assert.deepEqual(
    await recheckSession(
      createAuthClient({
        fetch: async () =>
          Response.json({ error: 'unavailable' }, { status: 503 }),
      }),
    ),
    { kind: 'unknown' },
  )
})

test('the session signal reaches every subscriber until it unsubscribes', () => {
  let first = 0
  let second = 0
  const stopFirst = subscribeUnauthenticated(() => {
    first += 1
  })
  const stopSecond = subscribeUnauthenticated(() => {
    second += 1
  })
  reportUnauthenticated()
  stopFirst()
  reportUnauthenticated()
  stopSecond()
  reportUnauthenticated()
  assert.deepEqual([first, second], [1, 2])
})

test('a 401 or a missing CSRF cookie on either shell health read reports the session signal', async () => {
  const documentDescriptor = Object.getOwnPropertyDescriptor(
    globalThis,
    'document',
  )
  const fetchDescriptor = Object.getOwnPropertyDescriptor(globalThis, 'fetch')
  let reports = 0
  const stop = subscribeUnauthenticated(() => {
    reports += 1
  })
  try {
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: { cookie: '__Host-brewmdm-csrf=health-csrf' },
    })
    Object.defineProperty(globalThis, 'fetch', {
      configurable: true,
      value: async () =>
        Response.json({ error: 'unauthenticated' }, { status: 401 }),
    })
    await assert.rejects(getAdvisoryProviderHealth(), HealthConsoleAPIError)
    assert.equal(reports, 1)
    await assert.rejects(getCredentialAlarms(), HealthConsoleAPIError)
    assert.equal(reports, 2)

    Object.defineProperty(globalThis, 'fetch', {
      configurable: true,
      value: async () => Response.json({ error: 'forbidden' }, { status: 403 }),
    })
    await assert.rejects(getAdvisoryProviderHealth(), HealthConsoleAPIError)
    await assert.rejects(getCredentialAlarms(), HealthConsoleAPIError)
    assert.equal(reports, 2, 'a 403 never reports the session signal')

    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: { cookie: '' },
    })
    Object.defineProperty(globalThis, 'fetch', {
      configurable: true,
      value: async () => {
        throw new Error('no request without a CSRF cookie')
      },
    })
    await assert.rejects(getAdvisoryProviderHealth(), HealthConsoleAPIError)
    assert.equal(reports, 3)
    await assert.rejects(getCredentialAlarms(), HealthConsoleAPIError)
    assert.equal(reports, 4)
  } finally {
    stop()
    restoreGlobal('document', documentDescriptor)
    restoreGlobal('fetch', fetchDescriptor)
  }
})

function restoreGlobal(
  name: string,
  descriptor: PropertyDescriptor | undefined,
) {
  if (descriptor === undefined) {
    Reflect.deleteProperty(globalThis, name)
  } else {
    Object.defineProperty(globalThis, name, descriptor)
  }
}

const anonymousServerView = {
  authenticated: false,
  userId: null,
  displayName: null,
  role: null,
  ownerAuthority: false,
  scope: null,
  capabilities: [],
  idleExpiresAt: null,
  absoluteExpiresAt: null,
}

test('the session view carries the server ownerAuthority and refuses a contradiction', async () => {
  const read = (body: unknown) =>
    createAuthClient({ fetch: async () => Response.json(body) }).getSession()
  // A custom role is judged by capability: the server says it is not an Owner.
  const custom = { ...validSession, role: 'custom', ownerAuthority: false }
  assert.equal((await read(custom)).ownerAuthority, false)
  assert.equal(
    (await read({ ...validSession, ownerAuthority: true })).ownerAuthority,
    true,
  )
  // The member, not the role name, decides when it is present.
  assert.equal(
    (await read({ ...validSession, ownerAuthority: false })).ownerAuthority,
    false,
  )
  assert.equal((await read(validSession)).ownerAuthority, true)
  const { ownerAuthority: _owner, ...withoutMember } = validSession
  const { ownerAuthority: _anonOwner, ...anonymousWithoutMember } =
    anonymousServerView
  for (const body of [
    withoutMember,
    anonymousWithoutMember,
    { ...validSession, ownerAuthority: 'yes' },
    { ...validSession, ownerAuthority: null },
    { ...anonymousServerView, ownerAuthority: true },
  ])
    await assert.rejects(
      read(body),
      (error: unknown) =>
        error instanceof AuthClientError && error.kind === 'unavailable',
    )
  const anonymous = await read({
    ...anonymousServerView,
    ownerAuthority: false,
  })
  assert.equal(anonymous.ownerAuthority, false)
})

test('a session keeps operation grants separate and rejects contradictory role or scope projections', async () => {
  const read = (body: unknown) =>
    createAuthClient({ fetch: async () => Response.json(body) }).getSession()
  const assignment = {
    id: '55555555-5555-4555-8555-555555555555',
    role: 'operator',
    limited: true,
    capabilities: ['fleet.read', 'operations.create'],
  }
  const session = {
    ...validSession,
    role: 'operator',
    ownerAuthority: false,
    deviceGroupScoped: true,
    assignments: [assignment],
    capabilities: assignment.capabilities,
  }
  assert.deepEqual((await read(session)).assignments, [assignment])
  const auditor = {
    id: '66666666-6666-4666-8666-666666666666',
    role: 'auditor',
    limited: false,
    capabilities: ['fleet.read', 'audit.read'],
  }
  const mixed = {
    ...session,
    assignments: [auditor, assignment],
    capabilities: ['fleet.read', 'audit.read', 'operations.create'],
  }
  assert.deepEqual((await read(mixed)).assignments, [auditor, assignment])
  assert.equal((await read(mixed)).deviceGroupScoped, true)
  await assert.rejects(
    read({ ...mixed, deviceGroupScoped: undefined }),
    AuthClientError,
  )
  const owner = {
    ...mixed,
    role: 'owner',
    ownerAuthority: true,
    deviceGroupScoped: undefined,
    assignments: [assignment, { ...auditor, role: 'owner' }],
  }
  assert.equal((await read(owner)).ownerAuthority, true)
  await assert.rejects(
    read({ ...owner, deviceGroupScoped: true }),
    AuthClientError,
  )
  await assert.rejects(
    read({
      ...mixed,
      capabilities: [...mixed.capabilities, 'operations.cancel'],
    }),
    AuthClientError,
  )
  await assert.rejects(
    read({
      ...mixed,
      assignments: [auditor, { ...assignment, id: auditor.id }],
    }),
    AuthClientError,
  )
  await assert.rejects(
    read({
      ...mixed,
      assignments: [auditor, { ...assignment, capabilities: undefined }],
    }),
    AuthClientError,
  )
  for (const assignments of [
    [],
    [assignment, assignment],
    [{ ...assignment, limited: false }],
    [{ ...assignment, role: 'auditor' }],
    [{ ...assignment, role: 'admin' }],
  ])
    await assert.rejects(read({ ...session, assignments }), AuthClientError)
  await assert.rejects(
    read({ ...anonymousServerView, assignments: [assignment] }),
    AuthClientError,
  )
})

test('the session view carries deviceGroupScoped and refuses contradictions (#2927)', async () => {
  const read = (body: unknown) =>
    createAuthClient({ fetch: async () => Response.json(body) }).getSession()
  const scopedOperator = {
    ...validSession,
    role: 'operator',
    ownerAuthority: false,
    deviceGroupScoped: true,
  }
  assert.equal((await read(scopedOperator)).deviceGroupScoped, true)
  assert.equal(
    (await read({ ...validSession, ownerAuthority: false })).deviceGroupScoped,
    undefined,
  )
  for (const body of [
    { ...scopedOperator, deviceGroupScoped: false },
    { ...scopedOperator, deviceGroupScoped: 'yes' },
    { ...validSession, ownerAuthority: true, deviceGroupScoped: true },
    { ...anonymousServerView, deviceGroupScoped: true },
  ]) {
    await assert.rejects(
      read(body),
      (error: unknown) =>
        error instanceof AuthClientError && error.kind === 'unavailable',
    )
  }
})

// #1669: the server offers no passkey registration, recovery, invitation
// acceptance, magic link, bootstrap, sign-in discovery or development sign-in,
// so the client has no method that could reach one.
test('#1669: the auth client has no method for a retired sign-in route', () => {
  const client = createAuthClient({ cookies: () => '' })
  for (const retired of [
    'getSignInOptions',
    'bootstrap',
    'signInWithDevelopmentCredential',
    'requestMagicLink',
    'requestAuthenticatorLossRecovery',
    'consumeAuthenticatorLossRecovery',
    'registerRecoveredOwnerCredential',
    'acceptInvitation',
    'clearInvitationAcceptance',
    'listCredentials',
    'addCredential',
    'revokeCredential',
    'login',
    'stepUp',
  ]) {
    assert.equal(retired in client, false, retired)
  }
})
