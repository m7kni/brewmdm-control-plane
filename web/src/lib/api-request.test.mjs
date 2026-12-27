import assert from 'node:assert/strict'
import test from 'node:test'
import { apiRequest } from './api-request.ts'
import { ConsoleAPIError } from './console-api-error.ts'

async function withStubs(cookie, handler, fn) {
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  if (cookie === undefined) delete globalThis.document
  else globalThis.document = { cookie }
  globalThis.fetch = handler
  try {
    return await fn()
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
}

test('apiRequest rejects with 401 ConsoleAPIError without calling fetch when CSRF cookie is missing', async () => {
  for (const cookie of [
    undefined,
    '',
    '__Host-brewmdm-csrf=',
    '__Host-brewmdm-csrf=a; __Host-brewmdm-csrf=b',
  ]) {
    let called = false
    await assert.rejects(
      () =>
        withStubs(
          cookie,
          async () => {
            called = true
            return new Response(null, { status: 204 })
          },
          () => apiRequest('/api/v1/test'),
        ),
      (error) => {
        assert.ok(error instanceof ConsoleAPIError)
        assert.deepEqual(error.cause.kind, 'http-status')
        assert.equal(error.cause.status, 401)
        return true
      },
    )
    assert.equal(called, false)
  }
})

test('apiRequest attaches CSRF header, defaults credentials to same-origin, and preserves init options and headers', async () => {
  const calls = []
  await withStubs(
    'other=1; __Host-brewmdm-csrf=csrf-token-value',
    async (path, init) => {
      calls.push({ path, init })
      return new Response(JSON.stringify({ ok: true }), { status: 200 })
    },
    async () => {
      const controller = new AbortController()
      const response = await apiRequest('/api/v1/example', {
        method: 'POST',
        cache: 'no-store',
        signal: controller.signal,
        body: '{"a":1}',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          'x-csrf-token': 'caller-should-not-override',
        },
      })
      assert.equal(response.status, 200)
      assert.deepEqual(await response.json(), { ok: true })

      await apiRequest('/api/v1/from-headers', {
        headers: new Headers({
          'Idempotency-Key': 'idem-1',
          'X-CSRF-Token': 'stale',
        }),
      })
    },
  )

  assert.equal(calls.length, 2)
  assert.equal(calls[0].path, '/api/v1/example')
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].init.credentials, 'same-origin')
  assert.equal(calls[0].init.cache, 'no-store')
  assert.equal(calls[0].init.body, '{"a":1}')
  assert.deepEqual(calls[0].init.headers, {
    'X-CSRF-Token': 'csrf-token-value',
    Accept: 'application/json',
    'Content-Type': 'application/json',
  })

  assert.equal(calls[1].path, '/api/v1/from-headers')
  assert.equal(calls[1].init.credentials, 'same-origin')
  assert.deepEqual(calls[1].init.headers, {
    'X-CSRF-Token': 'csrf-token-value',
    'idempotency-key': 'idem-1',
  })
})

test('apiRequest converts non-OK responses into structured ConsoleAPIError', async () => {
  await assert.rejects(
    () =>
      withStubs(
        '__Host-brewmdm-csrf=csrf-token-value',
        async () =>
          new Response(
            JSON.stringify({
              error: 'invalid-state',
              cause: 'Configuration revision has changed.',
              retryable: false,
              parameter: 'expectedRevision',
            }),
            {
              status: 409,
              headers: {
                'Content-Type': 'application/json',
                'X-Request-ID': 'req-99',
              },
            },
          ),
        () => apiRequest('/api/v1/example', { method: 'POST' }),
      ),
    (error) => {
      assert.ok(error instanceof ConsoleAPIError)
      assert.equal(error.cause.kind, 'http-status')
      assert.equal(error.cause.status, 409)
      assert.equal(error.cause.code, 'invalid-state')
      assert.equal(error.cause.detail, 'Configuration revision has changed.')
      assert.equal(error.cause.retryable, false)
      assert.equal(error.cause.requestId, 'req-99')
      assert.equal(error.cause.parameter, 'expectedRevision')
      assert.equal(error.message, 'Configuration revision has changed.')
      return true
    },
  )
})
