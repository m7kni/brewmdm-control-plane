import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  consoleAPIErrorRequestId,
  consoleHTTPStatusMessage,
  toConsoleAPIError,
} = await server.ssrLoadModule('/src/lib/console-api-error.ts')

test.after(async () => {
  await server.close()
})

const everyStatus = Array.from({ length: 500 }, (_, index) => index + 100)
const rawTransportText = /HTTP\s*[1-5]|Console API request failed/i

test('no status renders raw transport text for a read, a write or an unknown operation', () => {
  for (const status of everyStatus) {
    const failure = ConsoleAPIError.fromHTTPStatus(status)
    for (const operation of ['read', 'write', undefined]) {
      const message = consoleAPIErrorMessage(failure, operation)
      assert.doesNotMatch(message, rawTransportText, String(status))
      assert.ok(message.length > 0)
    }
    assert.doesNotMatch(failure.message, rawTransportText, String(status))
  }
})

test('transport and invalid-response failures use operator wording', () => {
  for (const failure of [
    ConsoleAPIError.fromTransportFailure(new TypeError('failed')),
    ConsoleAPIError.invalidResponse('request-1'),
  ]) {
    assert.doesNotMatch(consoleAPIErrorMessage(failure), rawTransportText)
    assert.doesNotMatch(failure.message, rawTransportText)
  }
})

test('a 404 on a read says the data is not available and keeps the request id', async () => {
  const failure = await ConsoleAPIError.fromHTTPResponse(
    new Response('{}', {
      status: 404,
      headers: { 'X-Request-ID': 'request-404' },
    }),
  )
  assert.equal(
    consoleAPIErrorMessage(failure, 'read'),
    'This data is not available on this server yet.',
  )
  assert.equal(consoleAPIErrorRequestId(failure), 'request-404')
})

test('a 404 outside a read never claims the data is merely not available yet', () => {
  const failure = ConsoleAPIError.fromHTTPStatus(404)
  for (const operation of ['write', undefined]) {
    assert.doesNotMatch(
      consoleAPIErrorMessage(failure, operation),
      /not available on this server yet/,
    )
  }
})

test('a curated server detail is kept, but one carrying raw transport text is replaced', () => {
  assert.equal(
    consoleAPIErrorMessage(
      ConsoleAPIError.fromHTTPStatus(409, { detail: 'The name is taken.' }),
    ),
    'The name is taken.',
  )
  for (const detail of [
    'Server returned HTTP 502',
    'upstream http/1.1 503',
    'Console API request failed',
  ]) {
    const message = consoleAPIErrorMessage(
      ConsoleAPIError.fromHTTPStatus(503, { detail }),
    )
    assert.doesNotMatch(message, rawTransportText, detail)
  }
})

test('status wording distinguishes the failures an operator acts on differently', () => {
  const wording = new Set(
    [400, 404, 409, 413, 429, 500, 503].map((status) =>
      consoleHTTPStatusMessage(status, 'read'),
    ),
  )
  assert.equal(wording.size, 7)
})

test('toConsoleAPIError keeps aborts silent and classifies other failures', () => {
  const existing = ConsoleAPIError.fromHTTPStatus(500)
  assert.equal(toConsoleAPIError(existing), existing)
  assert.equal(
    toConsoleAPIError(new DOMException('stopped', 'AbortError')),
    null,
  )
  assert.equal(
    toConsoleAPIError(new TypeError('network')).cause.kind,
    'transport-failure',
  )
  assert.equal(
    toConsoleAPIError(new Error('bad shape')).cause.kind,
    'invalid-response',
  )
  const owner = toConsoleAPIError(
    Object.assign(new Error('owner'), { status: 404, requestId: 'request-9' }),
  )
  assert.equal(owner.cause.status, 404)
  assert.equal(owner.cause.requestId, 'request-9')
  assert.equal(
    toConsoleAPIError(Object.assign(new Error('owner'), { status: null })).cause
      .kind,
    'transport-failure',
  )
  const wrapped = ConsoleAPIError.fromHTTPStatus(409, {
    requestId: 'request-w',
  })
  assert.equal(
    toConsoleAPIError(
      Object.assign(new Error('owner'), { status: 409, failure: wrapped }),
    ),
    wrapped,
  )
})
