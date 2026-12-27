import limits from '../../../../internal/mdm/enrolmentlife/link-limits.v1.json' with { type: 'json' }
import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const {
  createEnrolmentLink,
  enrolmentExpiryPresets,
  enrolmentInvitation,
  enrolmentLinkState,
  listEnrolmentLinks,
  parseEnrolmentLinkPage,
  prepareEnrolmentLinkMutation,
  resolveEnrolmentExpiry,
  revokeEnrolmentLink,
} = await server.ssrLoadModule('/src/features/add-device/enrolment-links.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const observedAt = '2026-01-01T15:00:00Z'
const current = {
  id: '11111111-1111-4111-8111-111111111111',
  platform: 'iOS',
  expiresAt: '2026-01-02T00:00:00Z',
  maxUses: 2,
  requireSignIn: true,
  uses: 1,
  revokedAt: null,
}

test('management status respects the observed service clock, revocation and exhausted downloads', () => {
  assert.equal(enrolmentLinkState(current, observedAt), 'Active')
  assert.equal(
    enrolmentLinkState({ ...current, expiresAt: observedAt }, observedAt),
    'Expired',
  )
  assert.equal(
    enrolmentLinkState({ ...current, uses: 2 }, observedAt),
    'Used up',
  )
  assert.equal(
    enrolmentLinkState({ ...current, maxUses: null, uses: 10 }, observedAt),
    'Active',
  )
  assert.equal(
    enrolmentLinkState(
      { ...current, revokedAt: observedAt, expiresAt: observedAt },
      observedAt,
    ),
    'Revoked',
  )
})

test('management metadata can be empty or paginated and does not carry a share URL', () => {
  assert.deepEqual(
    parseEnrolmentLinkPage({ items: [], next: null, observedAt }),
    { items: [], next: null, observedAt },
  )
  const input = {
    items: [{ ...current, shareUrl: 'not-management-metadata' }],
    next: current.id,
    observedAt,
  }
  assert.deepEqual(parseEnrolmentLinkPage(input), {
    items: [current],
    next: current.id,
    observedAt,
  })
  assert.throws(
    () =>
      parseEnrolmentLinkPage({ ...input, items: [{ ...current, uses: -1 }] }),
    /invalid enrolment link/i,
  )
  assert.throws(
    () => parseEnrolmentLinkPage({ ...input, observedAt: null }),
    /invalid enrolment link/i,
  )
})

test('invitation text names the device, link, expiry and sign-in, and builds a mailto', () => {
  const url = 'https://mdm.example.test/enrol#link=abc_DEF-1'
  const plain = enrolmentInvitation({ ...current, requireSignIn: false }, url)
  assert.match(
    plain.body,
    /Open this link in Safari on your iPhone or iPad:\nhttps:\/\/mdm\.example\.test\/enrol#link=abc_DEF-1\n/,
  )
  assert.doesNotMatch(plain.body, /work account/)
  const mac = enrolmentInvitation({ ...current, platform: 'macOS' }, url)
  assert.match(mac.subject, /Mac/)
  assert.match(mac.body, /work account/)
  assert.ok(mac.mailto.startsWith('mailto:?subject='))
  assert.ok(mac.mailto.includes(encodeURIComponent(url)))
})

test('expiry presets stay within the 30-day limit and custom expiry requires a future timestamp', () => {
  const now = Date.parse('2026-01-01T15:00:00Z')
  assert.ok(enrolmentExpiryPresets.length >= 3)
  for (const preset of enrolmentExpiryPresets) {
    assert.ok(preset.seconds > 0)
    assert.ok(preset.seconds <= limits.maximumLifetimeSeconds)
    const resolved = resolveEnrolmentExpiry(preset.id, '', now)
    assert.ok(resolved instanceof Date)
    assert.equal(resolved.getTime(), now + preset.seconds * 1000)
  }
  const customFuture = '2026-01-02T15:00:00Z'
  assert.equal(
    resolveEnrolmentExpiry('custom', customFuture, now)?.toISOString(),
    '2026-01-02T15:00:00.000Z',
  )
  assert.equal(
    resolveEnrolmentExpiry('custom', '2026-01-01T15:00:00Z', now),
    null,
  )
  assert.equal(resolveEnrolmentExpiry('custom', '', now), null)
  assert.equal(resolveEnrolmentExpiry('unknown-preset', '', now), null)
})

test('unchanged preset retry reuses the pinned expiresAt and idempotency key, and changing any input clears them', () => {
  const draft = {
    platform: 'iOS',
    expiryChoice: '24h',
    customExpiry: '',
    maxUses: '',
    requireSignIn: false,
  }
  let keys = 0
  const nextKey = () => `key-${++keys}`
  const firstNow = Date.parse('2026-01-01T15:00:00Z')
  const first = prepareEnrolmentLinkMutation(null, draft, firstNow, nextKey)
  assert.ok(first !== null)
  assert.equal(first.key, 'key-1')
  assert.equal(JSON.parse(first.body).expiresAt, '2026-01-02T15:00:00.000Z')

  // Retrying unchanged preset 5 seconds later must keep the exact expiresAt and key.
  const retry = prepareEnrolmentLinkMutation(
    first,
    draft,
    firstNow + 5000,
    nextKey,
  )
  assert.equal(retry, first)
  assert.equal(keys, 1)

  // Changing a form input must compute a fresh expiresAt and idempotency key.
  const changed = prepareEnrolmentLinkMutation(
    first,
    { ...draft, platform: 'macOS' },
    firstNow + 5000,
    nextKey,
  )
  assert.ok(changed !== null)
  assert.equal(changed.key, 'key-2')
  assert.equal(JSON.parse(changed.body).expiresAt, '2026-01-02T15:00:05.000Z')

  // Clearing pending after success or input change also issues a fresh key.
  const fresh = prepareEnrolmentLinkMutation(
    null,
    draft,
    firstNow + 10000,
    nextKey,
  )
  assert.ok(fresh !== null)
  assert.equal(fresh.key, 'key-3')
  assert.equal(JSON.parse(fresh.body).expiresAt, '2026-01-02T15:00:10.000Z')
})

async function withRequestStubs(handler, fn) {
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  const hadWindow = 'window' in globalThis
  const realWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.window = { location: { origin: 'https://mdm.example.test' } }
  globalThis.fetch = handler
  try {
    return await fn()
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
    if (hadWindow) globalThis.window = realWindow
    else delete globalThis.window
  }
}

test('enrolment link requests keep method, headers, credentials and cache settings', async () => {
  const calls = []
  await withRequestStubs(
    async (path, init) => {
      calls.push({ path, init })
      if (path.startsWith('/api/v1/mdm/enrolment-links?'))
        return new Response(
          JSON.stringify({ items: [current], next: null, observedAt }),
          { status: 200 },
        )
      if (path.endsWith('/revoke')) return new Response(null, { status: 204 })
      return new Response(
        JSON.stringify({
          link: current,
          shareUrl: 'https://mdm.example.test/enrol#link=abc_DEF-1',
        }),
        { status: 201 },
      )
    },
    async () => {
      await listEnrolmentLinks(current.id)
      await createEnrolmentLink('{"platform":"iOS"}', 'idem-create')
      await revokeEnrolmentLink(current)
    },
  )

  assert.equal(calls.length, 3)
  assert.equal(
    calls[0].path,
    `/api/v1/mdm/enrolment-links?after=${encodeURIComponent(current.id)}`,
  )
  assert.equal(calls[0].init.method, undefined)
  assert.equal(calls[0].init.credentials, 'same-origin')
  assert.equal(calls[0].init.cache, 'no-store')
  assert.deepEqual(
    new Headers(calls[0].init.headers).get('X-CSRF-Token'),
    'fixture',
  )
  assert.equal(new Headers(calls[0].init.headers).has('Accept'), false)

  assert.equal(calls[1].path, '/api/v1/mdm/enrolment-links')
  assert.equal(calls[1].init.method, 'POST')
  assert.equal(calls[1].init.credentials, 'same-origin')
  assert.equal(calls[1].init.cache, 'no-store')
  assert.equal(calls[1].init.body, '{"platform":"iOS"}')
  assert.equal(
    new Headers(calls[1].init.headers).get('Content-Type'),
    'application/json',
  )
  assert.equal(
    new Headers(calls[1].init.headers).get('Idempotency-Key'),
    'idem-create',
  )
  assert.equal(new Headers(calls[1].init.headers).has('Accept'), false)

  assert.equal(
    calls[2].path,
    `/api/v1/mdm/enrolment-links/${current.id}/revoke`,
  )
  assert.equal(calls[2].init.method, 'POST')
  assert.equal(calls[2].init.credentials, 'same-origin')
  assert.equal(calls[2].init.cache, 'no-store')
  assert.equal(calls[2].init.body, '{}')
  assert.ok(new Headers(calls[2].init.headers).get('Idempotency-Key'))
})

test('failed enrolment link calls report the server structured error', async () => {
  for (const call of [
    () => listEnrolmentLinks(null),
    () => createEnrolmentLink('{"platform":"iOS"}', 'idem-fail'),
    () => revokeEnrolmentLink(current),
  ]) {
    await assert.rejects(
      () =>
        withRequestStubs(
          async () =>
            new Response(
              JSON.stringify({
                error: 'idempotency-conflict',
                cause: 'Different request details were sent with this key.',
                retryable: false,
                parameter: 'idempotencyKey',
              }),
              {
                status: 409,
                headers: {
                  'Content-Type': 'application/json',
                  'X-Request-ID': 'req-enrol-1',
                },
              },
            ),
          call,
        ),
      (error) => {
        assert.ok(error instanceof ConsoleAPIError)
        assert.equal(error.cause.kind, 'http-status')
        assert.equal(error.cause.status, 409)
        assert.equal(error.cause.code, 'idempotency-conflict')
        assert.equal(
          error.cause.detail,
          'Different request details were sent with this key.',
        )
        assert.equal(error.cause.retryable, false)
        assert.equal(error.cause.requestId, 'req-enrol-1')
        assert.equal(error.cause.parameter, 'idempotencyKey')
        assert.equal(
          error.message,
          'Different request details were sent with this key.',
        )
        return true
      },
    )
  }
})
