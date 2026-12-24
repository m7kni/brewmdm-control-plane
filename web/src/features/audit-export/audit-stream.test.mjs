import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const api = await server.ssrLoadModule(
  '/src/features/audit-export/audit-stream-api.ts',
)
const admin = await server.ssrLoadModule('/src/admin-api.ts')
const stepUp = await server.ssrLoadModule(
  '/src/features/audit-export/audit-stream-step-up.ts',
)

const view = {
  kind: 'https',
  host: 'logs.example.test',
  hasPath: true,
  hasSecret: true,
  state: 'active',
  lastDeliveredEventId: '11111111-1111-4111-8111-111111111111',
  lastDeliveredAt: '2026-11-29T03:00:01Z',
  lastFailureAt: null,
  lastFailureCode: null,
  consecutiveFailures: 0,
  nextAttemptAt: '2026-11-29T03:00:06Z',
  pendingEvents: 0,
  lagSeconds: 0,
  gap: null,
  updatedAt: '2026-11-29T03:00:00Z',
}
const cookies = () => '__Host-brewmdm-csrf=token'
const reply = (status, body) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })
const ownerClient = (fetch) =>
  admin.createOwnerApiClient({
    fetch,
    cookies,
    idempotencyKey: () => 'must-not-be-sent',
    onUnauthenticated() {},
  })

test('the stream goes through the shared owner client: CSRF header, 404 as not configured', async () => {
  const calls = []
  const client = ownerClient(async (url, init) => {
    calls.push({ url, init })
    return calls.length === 1
      ? reply(404, { error: 'not-found' })
      : reply(200, view)
  }).auditStream
  assert.equal(await client.read(), null)
  assert.deepEqual(await client.read(), view)
  assert.equal(calls[0].url, '/api/v1/audit-events/stream')
  assert.equal(calls[0].init.headers.get('X-CSRF-Token'), 'token')
  assert.equal(calls[0].init.redirect, 'error')
})

test('saving sends the secret once, and no call carries an idempotency key', async () => {
  const calls = []
  const client = ownerClient(async (url, init) => {
    calls.push({ url, init })
    return init.method === 'DELETE' ? reply(204) : reply(200, view)
  }).auditStream
  const saved = await client.save({
    kind: 'https',
    endpoint: ' https://logs.example.test/ingest ',
    secret: 'SYNTHETIC-SECRET',
  })
  assert.equal(calls[0].init.method, 'PUT')
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    kind: 'https',
    endpoint: 'https://logs.example.test/ingest',
    secret: 'SYNTHETIC-SECRET',
  })
  assert.equal(JSON.stringify(saved).includes('SYNTHETIC-SECRET'), false)
  await client.pause()
  await client.resume()
  await client.remove()
  assert.deepEqual(
    calls.slice(1).map((call) => [call.init.method, call.url, call.init.body]),
    [
      ['POST', '/api/v1/audit-events/stream/pause', undefined],
      ['POST', '/api/v1/audit-events/stream/resume', undefined],
      ['DELETE', '/api/v1/audit-events/stream', undefined],
    ],
  )
  for (const call of calls)
    assert.equal(call.init.headers.has('Idempotency-Key'), false)
})

test('a global fetch wrapper that prompts and replays a step-up refusal covers the save', async () => {
  // The in-place passkey prompt is a fetch wrapper around the owner client's
  // fetch: on 403 step-up-required it confirms and replays the same request.
  let attempts = 0
  let prompts = 0
  const underlying = async () => {
    attempts += 1
    return attempts === 1
      ? reply(403, {
          error: 'step-up-required',
          cause: 'x',
          retryable: false,
          requestId: 'r1',
        })
      : reply(200, view)
  }
  const withStepUp = async (url, init) => {
    const first = await underlying(url, init)
    if (first.status !== 403) return first
    prompts += 1
    return underlying(url, init)
  }
  const saved = await ownerClient(withStepUp).auditStream.save({
    kind: 'https',
    endpoint: 'https://logs.example.test/ingest',
    secret: 's',
  })
  assert.deepEqual(saved, view)
  assert.equal(prompts, 1)
  assert.equal(attempts, 2)
})

test('an unresolved step-up refusal rejects, so the panel keeps the draft', async () => {
  const client = ownerClient(async () =>
    reply(403, {
      error: 'step-up-required',
      cause: 'x',
      retryable: false,
      requestId: 'r1',
    }),
  ).auditStream
  const failure = await client
    .save({
      kind: 'https',
      endpoint: 'https://logs.example.test/',
      secret: 's',
    })
    .catch((error) => error)
  assert.ok(failure instanceof admin.OwnerApiError)
  assert.equal(failure.status, 403)
})

test('the client refuses a missing CSRF cookie and malformed responses', async () => {
  const noCookie = admin.createOwnerApiClient({
    fetch: async () => reply(200, view),
    cookies: () => '',
    onUnauthenticated() {},
  }).auditStream
  await assert.rejects(noCookie.read())
  const malformed = ownerClient(async () =>
    reply(200, { ...view, secret: 'leak' }),
  ).auditStream
  await assert.rejects(malformed.read())
  assert.throws(() =>
    api.parseAuditStream({ ...view, lastFailureCode: 'boom' }),
  )
  assert.throws(() => api.parseAuditStream({ ...view, pendingEvents: -1 }))
  assert.throws(() => api.parseAuditStream({ ...view, gap: { from: 'x' } }))
})

test('lag, failures and gaps read as words', () => {
  assert.equal(api.auditStreamLagText(0, 0), 'Caught up')
  assert.equal(
    api.auditStreamLagText(7200, 12),
    '12 events behind, oldest 2 h old',
  )
  assert.equal(
    api.auditStreamLagText(90, 10000),
    '10,000+ events behind, oldest 1 min old',
  )
  for (const code of api.auditStreamFailureCodes)
    assert.ok(api.auditStreamFailureText(code).length > 10, code)
})

test('the panel renders its loading state and never a secret', async () => {
  const { AuditStreamPanel } = await server.ssrLoadModule(
    '/src/features/audit-export/AuditStreamPanel.tsx',
  )
  const html = renderToStaticMarkup(
    createElement(AuditStreamPanel, {
      client: {
        read: async () => view,
        save: async () => view,
        pause: async () => view,
        resume: async () => view,
        remove: async () => undefined,
      },
    }),
  )
  assert.match(html, /Log stream destination/u)
  assert.match(html, /Loading the log destination/u)
  assert.doesNotMatch(html, /SYNTHETIC/u)
})

test('the status shows lag, last delivered event, last failure and the gap', async () => {
  const { AuditStreamStatus } = await server.ssrLoadModule(
    '/src/features/audit-export/AuditStreamPanel.tsx',
  )
  const html = renderToStaticMarkup(
    createElement(AuditStreamStatus, {
      stream: api.parseAuditStream({
        ...view,
        state: 'paused',
        pendingEvents: 12,
        lagSeconds: 7200,
        lastFailureAt: '2026-11-29T03:05:00Z',
        lastFailureCode: 'tls',
        consecutiveFailures: 3,
        gap: {
          from: '2026-11-01T00:00:00Z',
          to: '2026-11-02T00:00:00Z',
          detectedAt: '2026-11-29T03:00:00Z',
          reported: false,
          skippedEvents: ['22222222-2222-4222-8222-222222222222'],
        },
      }),
    }),
  )
  assert.match(html, /Paused/u)
  assert.match(html, /12 events behind, oldest 2 h old/u)
  assert.match(html, /11111111-1111-4111-8111-111111111111/u)
  assert.match(html, /certificate was not trusted/u)
  assert.match(html, /3 in a row/u)
  assert.match(html, /could not be delivered/u)
  assert.match(html, /gap marker will be sent/u)
  assert.match(html, /1 event\(s\) the destination kept refusing were skipped/u)
  assert.match(html, /logs\.example\.test<\/code> \(path set\)/u)
  assert.doesNotMatch(html, /\/ingest/u)
  assert.doesNotMatch(html, /secret/iu)
})

const refusedStepUp = () =>
  reply(403, {
    error: 'step-up-required',
    cause: 'x',
    retryable: false,
    requestId: 'r1',
  })

test('a step-up refusal is reported as an unconfirmed sign-in and keeps the draft', async () => {
  const refusing = ownerClient(async () => refusedStepUp()).auditStream
  const failure = await refusing
    .save({
      kind: 'https',
      endpoint: 'https://x.test/',
      secret: 'long-enough-secret!',
    })
    .catch((error) => error)
  assert.equal(stepUp.isStepUpRequired(failure), true)
  const text = stepUp.stepUpFailureText(failure)
  assert.match(text, /sign-in was not confirmed/u)
  assert.match(text, /Your changes are kept/u)
  assert.doesNotMatch(text, /passkey/iu)
})

test('another failure is not a step-up refusal', async () => {
  const server500 = ownerClient(async () =>
    reply(500, { error: 'unavailable' }),
  ).auditStream
  const failure = await server500
    .save({
      kind: 'https',
      endpoint: 'https://x.test/',
      secret: 'long-enough-secret!',
    })
    .catch((error) => error)
  assert.equal(stepUp.isStepUpRequired(failure), false)
  assert.equal(stepUp.stepUpFailureText(failure), null)
  assert.equal(stepUp.stepUpFailureText(new Error('x')), null)
})
