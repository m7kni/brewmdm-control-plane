import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  actionsLocked,
  createSinkAndSubscription,
  groupEventsByCategory,
  SinkActions,
  sinkIsDegraded,
  sinkStatus,
} = await server.ssrLoadModule(
  '/src/features/notifications/NotificationsPage.tsx',
)
const { listNotificationSinks } = await server.ssrLoadModule(
  '/src/features/notifications/notifications-api.ts',
)

test.after(async () => {
  await server.close()
})

const sink = {
  id: '11111111-1111-4111-8111-111111111111',
  kind: 'webhook',
  destinationSource: 'sealed',
  destination: 'hooks.example.test',
  host: 'hooks.example.test',
  createdAt: '2026-08-25T08:00:00Z',
  lastSuccessAt: null,
  lastFailureAt: null,
  pausedAt: null,
  consecutiveFailures: 0,
  droppedWhilePaused: 0,
}

test('sink listing accepts the complete public sink shape', async () => {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  globalThis.document = {
    cookie: '__Host-brewmdm-csrf=test-csrf',
  }
  globalThis.fetch = async () =>
    new Response(JSON.stringify({ items: [sink] }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })

  try {
    assert.deepEqual(await listNotificationSinks(), [sink])
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
})

test('sink health is degraded only while the latest outcome is a failure', () => {
  assert.equal(sinkIsDegraded(sink), false)
  assert.equal(
    sinkIsDegraded({ ...sink, lastFailureAt: '2026-08-25T08:01:00Z' }),
    true,
  )
  assert.equal(
    sinkIsDegraded({
      ...sink,
      lastFailureAt: '2026-08-25T08:01:00Z',
      lastSuccessAt: '2026-08-25T08:02:00Z',
    }),
    false,
  )
})

test('delivery timestamps with different precision order by instant', () => {
  const earlier = '2026-08-25T08:01:00.1Z'
  const later = '2026-08-25T08:01:00.12Z'
  assert.equal(
    sinkStatus({ ...sink, lastFailureAt: later, lastSuccessAt: earlier })
      .status,
    'fail',
  )
  assert.equal(
    sinkStatus({ ...sink, lastFailureAt: earlier, lastSuccessAt: later })
      .status,
    'ok',
  )
})

test('delivery timestamps within a millisecond agree across health views', async () => {
  const { notificationHealthConditions } = await server.ssrLoadModule(
    '/src/app/HealthBanner.tsx',
  )
  const { notificationSinkFailing } = await server.ssrLoadModule(
    '/src/features/settings-setup/connector-status.ts',
  )
  const failed = {
    ...sink,
    lastSuccessAt: '2026-08-25T08:01:00.1234Z',
    lastFailureAt: '2026-08-25T08:01:00.123456Z',
  }
  assert.deepEqual(
    notificationHealthConditions([failed]).map((item) => item.id),
    [`notification:${sink.id}`],
  )
  assert.equal(notificationSinkFailing(failed), true)
  assert.equal(sinkStatus(failed).status, 'fail')
})

test('failed subscription creation deletes the just-created sink', async () => {
  const calls = []
  const failure = new Error('subscription refused')
  await assert.rejects(
    createSinkAndSubscription(sink, ['operation.failed'], {
      createSink: async () => {
        calls.push('create-sink')
        return sink
      },
      createSubscription: async () => {
        calls.push('create-subscription')
        throw failure
      },
      deleteSink: async (sinkId) => {
        calls.push(`delete-${sinkId}`)
      },
    }),
    failure,
  )
  assert.deepEqual(calls, [
    'create-sink',
    'create-subscription',
    `delete-${sink.id}`,
  ])
})

test('one action creates a subscription per selected event, and a failure removes the sink', async () => {
  const subscribed = []
  await createSinkAndSubscription(sink, ['a.one', 'b.two', 'a.three'], {
    createSink: async () => sink,
    createSubscription: async (value) => {
      subscribed.push(value)
      return {}
    },
    deleteSink: async () => assert.fail('no rollback expected'),
  })
  assert.deepEqual(
    subscribed.flatMap((value) => value.eventTypes),
    ['a.one', 'b.two', 'a.three'],
  )
  const deleted = []
  await assert.rejects(
    createSinkAndSubscription(sink, ['a.one', 'b.two'], {
      createSink: async () => sink,
      createSubscription: async (value) => {
        if (value.eventTypes.includes('b.two')) throw new Error('refused')
        return {}
      },
      deleteSink: async (id) => deleted.push(id),
    }),
  )
  assert.deepEqual(deleted, [sink.id])
})

test('events group by category with plain names kept', () => {
  const groups = groupEventsByCategory([
    { eventType: 'mdm.push.token-dead', displayName: 'Push token dead' },
    { eventType: 'operation.failed', displayName: 'Operation failed' },
    { eventType: 'mdm.command.failed', displayName: 'Command failed' },
  ])
  assert.deepEqual(
    groups.map((group) => [group.category, group.events.length]),
    [
      ['Device management', 2],
      ['Operations', 1],
    ],
  )
})

test('a failure newer than the last success is the FAIL state, anything else is OK', () => {
  assert.deepEqual(sinkStatus(sink), { status: 'ok', note: 'Ready' })
  assert.deepEqual(
    sinkStatus({ ...sink, lastFailureAt: '2026-08-25T08:01:00Z' }),
    { status: 'fail', note: 'Delivery failing' },
  )
  assert.deepEqual(
    sinkStatus({
      ...sink,
      lastFailureAt: '2026-08-25T08:01:00Z',
      lastSuccessAt: '2026-08-25T08:02:00Z',
    }),
    { status: 'ok', note: 'Ready' },
  )
})

test('row actions stay locked while a write runs or its refresh is pending', () => {
  const data = { sinks: [sink] }
  const ready = (refreshing) => ({ status: 'ready', data, refreshing })
  assert.equal(actionsLocked(false, ready(false)), false)
  assert.equal(actionsLocked(true, ready(false)), true)
  // The write finished (busy cleared) but the list is still the old snapshot.
  assert.equal(actionsLocked(false, ready(true)), true)
  assert.equal(
    actionsLocked(false, {
      status: 'partial',
      data,
      failure: new Error('stale'),
      missing: 'The notification configuration',
      retainedCount: 1,
      refreshing: true,
    }),
    true,
  )
  assert.equal(actionsLocked(false, { status: 'loading' }), false)
})

test('a locked sink row disables every action', () => {
  const render = (locked) =>
    renderToStaticMarkup(
      createElement(SinkActions, {
        sink,
        locked,
        testResult: undefined,
        onEdit() {},
        onTest() {},
        onDelete() {},
      }),
    )
  assert.equal(render(true).match(/\sdisabled=""/g)?.length, 3)
  assert.equal(render(false).match(/\sdisabled=""/g), null)
})

test('a test delivery result names its sink and renders only on that row', () => {
  const other = {
    ...sink,
    id: '22222222-2222-4222-8222-222222222222',
    kind: 'email',
    destination: 'ops@example.test',
  }
  const row = (target, testResult) =>
    renderToStaticMarkup(
      createElement(SinkActions, {
        sink: target,
        locked: false,
        testResult,
        onEdit() {},
        onTest() {},
        onDelete() {},
      }),
    )
  const tested = row(sink, 'delivered at 2026-08-25T08:03:00Z')
  assert.match(tested, /role="status"/)
  assert.match(tested, /webhook/)
  assert.match(tested, /hooks\.example\.test/)
  assert.match(tested, /delivered at 2026-08-25T08:03:00Z/)
  // A sink without a result, or one removed from the list, shows no line.
  assert.doesNotMatch(row(other, undefined), /role="status"/)
})
test('a paused sink reports its pause and offers a resume action', () => {
  const paused = {
    ...sink,
    kind: 'teams',
    pausedAt: '2026-08-25T08:10:00Z',
    consecutiveFailures: 10,
    droppedWhilePaused: 3,
  }
  const status = sinkStatus(paused)
  assert.equal(status.status, 'fail')
  assert.match(
    status.note,
    /Paused after 10 failed deliveries; 3 events skipped since/,
  )
  assert.deepEqual(sinkStatus(sink), { status: 'ok', note: 'Ready' })
  const render = (target, locked) =>
    renderToStaticMarkup(
      createElement(SinkActions, {
        sink: target,
        locked,
        testResult: undefined,
        onEdit() {},
        onTest() {},
        onResume() {},
        onDelete() {},
      }),
    )
  assert.match(render(paused, false), /Resume deliveries/)
  assert.doesNotMatch(render(sink, false), /Resume deliveries/)
  assert.equal(render(paused, true).match(/\sdisabled=""/g)?.length, 4)
})

test('sink listing accepts a Teams sink and refuses an unknown kind', async () => {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  const serve = (items) => {
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ items }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
  }
  try {
    const teams = { ...sink, kind: 'teams' }
    serve([teams])
    assert.deepEqual(await listNotificationSinks(), [teams])
    serve([{ ...sink, kind: 'carrier-pigeon' }])
    await assert.rejects(listNotificationSinks())
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
})

test('a scoped destination sends all events and groups together and reads back scope', async () => {
  const { listNotificationSubscriptions } = await server.ssrLoadModule(
    '/src/features/notifications/notifications-api.ts',
  )
  const groupIds = [
    '22222222-2222-4222-8222-222222222222',
    '33333333-3333-4333-8333-333333333333',
  ]
  const eventTypes = ['catalogue.delivery-failed', 'catalogue.retry-exhausted']
  const calls = []
  await createSinkAndSubscription(
    sink,
    eventTypes,
    {
      createSink: async () => sink,
      createSubscription: async (input) => calls.push(input),
      deleteSink: async () => assert.fail('no rollback expected'),
    },
    groupIds,
  )
  assert.deepEqual(calls, [{ sinkId: sink.id, eventTypes, groupIds }])
  const items = eventTypes.map((eventType, index) => ({
    id: String(index),
    sinkId: sink.id,
    eventType,
    groupIds,
    groupScoped: true,
    createdAt: sink.createdAt,
  }))
  const { document, fetch } = globalThis
  try {
    globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
    globalThis.fetch = async () => Response.json({ items })
    assert.deepEqual(await listNotificationSubscriptions(), items)
  } finally {
    globalThis.document = document
    globalThis.fetch = fetch
  }
})
