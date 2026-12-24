import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { QueryBoundary } = await server.ssrLoadModule(
  '/src/components/query-boundary.tsx',
)
const { NotApplicableState } = await server.ssrLoadModule(
  '/src/components/not-applicable-state.tsx',
)
const { DataErrorState, PartialFailureState } = await server.ssrLoadModule(
  '/src/components/data-states.tsx',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { createQueryController } = await server.ssrLoadModule(
  '/src/lib/use-console-query.ts',
)

test.after(async () => {
  await server.close()
})

const rawTransportText = /HTTP\s*[1-5]|Console API request failed/i
const emptyView = createElement('p', null, 'No widgets yet')
const empty = { when: (rows) => rows.length === 0, view: emptyView }
const rowsView = (rows) => createElement('p', null, `rows:${rows.join(',')}`)

function render(state, props = {}) {
  return renderToStaticMarkup(
    createElement(
      QueryBoundary,
      { state, subject: 'widgets', empty, onRetry: () => undefined, ...props },
      rowsView,
    ),
  )
}

const failures = () => [
  ConsoleAPIError.fromHTTPStatus(400),
  ConsoleAPIError.fromHTTPStatus(401),
  ConsoleAPIError.fromHTTPStatus(403),
  ConsoleAPIError.fromHTTPStatus(404),
  ConsoleAPIError.fromHTTPStatus(409),
  ConsoleAPIError.fromHTTPStatus(429),
  ConsoleAPIError.fromHTTPStatus(500),
  ConsoleAPIError.fromHTTPStatus(503),
  ConsoleAPIError.fromTransportFailure(new TypeError('network')),
  ConsoleAPIError.invalidResponse('request-1'),
]

test('loading fixture renders the busy state and neither rows nor empty copy', () => {
  const markup = render({ status: 'loading' })
  assert.match(markup, /aria-busy="true"/)
  assert.match(markup, /aria-label="Loading widgets"/)
  assert.doesNotMatch(markup, /rows:|No widgets yet/)
})

test('empty fixture renders the empty view only for loaded empty data', () => {
  const markup = render({ status: 'ready', data: [], refreshing: false })
  assert.match(markup, /No widgets yet/)
  assert.doesNotMatch(markup, /rows:/)
})

test('ready fixture renders children with the data', () => {
  const markup = render({ status: 'ready', data: ['a'], refreshing: false })
  assert.match(markup, /rows:a/)
  assert.doesNotMatch(markup, /No widgets yet/)
})

test('error fixture offers retry, keeps the request id and shows no zero or empty copy', () => {
  const failure = ConsoleAPIError.fromHTTPStatus(503, {
    requestId: 'request-503',
  })
  const markup = render({ status: 'error', failure })
  assert.match(markup, /The widgets could not be loaded/)
  assert.match(markup, /request-503/)
  assert.match(markup, />Try again</)
  assert.doesNotMatch(markup, /No widgets yet|rows:/)
  assert.doesNotMatch(markup, />0</)
})

test('a read 404 renders the not-available wording with its request id', () => {
  const failure = ConsoleAPIError.fromHTTPStatus(404, {
    requestId: 'request-404',
  })
  const markup = render({ status: 'error', failure })
  assert.match(markup, /This data is not available on this server yet\./)
  assert.match(markup, /request-404/)
})

test('permission fixture names the capability and offers no retry', () => {
  const failure = ConsoleAPIError.fromHTTPStatus(403)
  const markup = render(
    { status: 'error', failure },
    { capability: 'fleet.read' },
  )
  assert.match(markup, /not permitted to read this data/)
  assert.match(markup, /fleet\.read/)
  assert.doesNotMatch(markup, />Try again</)
})

test('partial fixture keeps retained rows beside the failure', () => {
  const failure = ConsoleAPIError.fromHTTPStatus(503, {
    requestId: 'request-partial',
  })
  const markup = render({
    status: 'partial',
    data: ['a', 'b'],
    failure,
    missing: 'More widgets',
    retainedCount: 2,
    totalCount: 9,
    refreshing: false,
  })
  assert.match(markup, /More widgets could not be loaded/)
  assert.match(markup, /rows:a,b/)
  assert.match(markup, /Showing 2 of 9/)
  assert.match(markup, /request-partial/)
  assert.match(markup, />Try again</)
})

test('a failed refresh with nothing retained is an error, never an empty state', () => {
  const markup = render({
    status: 'partial',
    data: [],
    failure: ConsoleAPIError.fromHTTPStatus(503),
    missing: 'Widgets',
    retainedCount: 0,
    refreshing: false,
  })
  assert.match(markup, /The widgets could not be loaded/)
  assert.doesNotMatch(markup, /No widgets yet|Showing 0/)
})

test('no boundary state renders raw transport text for any failure kind', () => {
  for (const failure of failures()) {
    for (const state of [
      { status: 'error', failure },
      {
        status: 'partial',
        data: ['a'],
        failure,
        missing: 'More widgets',
        retainedCount: 1,
        refreshing: false,
      },
    ]) {
      assert.doesNotMatch(render(state), rawTransportText)
    }
  }
})

test('status-code fallbacks render operator wording', () => {
  for (const statusCode of [400, 404, 500, 503]) {
    const error = renderToStaticMarkup(
      createElement(DataErrorState, {
        subject: 'fleet',
        statusCode,
        unchanged: 'No rows were replaced.',
      }),
    )
    const partial = renderToStaticMarkup(
      createElement(
        PartialFailureState,
        { missing: 'More', statusCode, retainedCount: 1 },
        createElement('p', null, 'kept'),
      ),
    )
    assert.doesNotMatch(error, rawTransportText)
    assert.doesNotMatch(partial, rawTransportText)
  }
})

test('NotApplicableState names the tab, the device and the missing agent', () => {
  const markup = renderToStaticMarkup(
    createElement(NotApplicableState, {
      subject: 'Software',
      device: 'iPad',
      missing: 'the BrewMDM macOS agent',
    }),
  )
  assert.match(markup, /Software does not apply to this iPad/)
  assert.match(markup, /the BrewMDM macOS agent/)
  assert.doesNotMatch(markup, />0</)
})

function deferred() {
  let resolve
  let reject
  const promise = new Promise((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

test('controller moves from loading to ready', async () => {
  const states = []
  const controller = createQueryController({
    load: async () => ['a'],
    onState: (state) => states.push(state),
  })
  await controller.reload()
  assert.deepEqual(
    states.map((state) => state.status),
    ['loading', 'ready'],
  )
})

test('a failed refresh retains data as partial and a failed first load is an error', async () => {
  let fail = false
  const states = []
  const controller = createQueryController({
    load: async () => {
      if (fail) throw ConsoleAPIError.fromHTTPStatus(503)
      return ['a', 'b']
    },
    missing: 'Widgets',
    onState: (state) => states.push(state),
  })
  await controller.reload()
  fail = true
  await controller.reload()
  const last = states.at(-1)
  assert.equal(last.status, 'partial')
  assert.deepEqual(last.data, ['a', 'b'])
  assert.equal(last.retainedCount, 2)

  const firstStates = []
  const first = createQueryController({
    load: async () => {
      throw ConsoleAPIError.fromHTTPStatus(503)
    },
    onState: (state) => firstStates.push(state),
  })
  await first.reload()
  assert.equal(firstStates.at(-1).status, 'error')
})

test('a superseded response cannot overwrite a newer one and its signal is aborted', async () => {
  const calls = []
  const states = []
  const controller = createQueryController({
    load: (signal) => {
      const call = deferred()
      calls.push({ ...call, signal })
      return call.promise
    },
    onState: (state) => states.push(state),
  })
  const first = controller.reload()
  const second = controller.reload()
  assert.equal(calls[0].signal.aborted, true)
  calls[1].resolve(['new'])
  await second
  calls[0].resolve(['old'])
  await first
  assert.deepEqual(states.at(-1).data, ['new'])
})

test('stop aborts the request and publishes nothing further', async () => {
  const call = deferred()
  let signal
  const states = []
  const controller = createQueryController({
    load: (received) => {
      signal = received
      return call.promise
    },
    onState: (state) => states.push(state),
  })
  const pending = controller.reload()
  const published = states.length
  controller.stop()
  assert.equal(signal.aborted, true)
  call.reject(new DOMException('stopped', 'AbortError'))
  await pending
  assert.equal(states.length, published)
})
