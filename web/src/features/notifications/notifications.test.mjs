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
const { NotificationLinkPanel } = await server.ssrLoadModule(
  '/src/features/notifications/NotificationLinkPanel.tsx',
)
const { CapabilityContext, CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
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

function findElementByProp(node, predicate) {
  if (node === null || node === undefined || typeof node !== 'object')
    return undefined
  if (Array.isArray(node)) {
    for (const child of node) {
      const found = findElementByProp(child, predicate)
      if (found !== undefined) return found
    }
    return undefined
  }
  if (predicate(node)) return node
  return findElementByProp(node.props?.children, predicate)
}

function mountHookComponent(
  t,
  Component,
  props,
  { capabilities, deviceGroupScoped = false, search = '' },
) {
  const slots = []
  const effects = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const authority = {
    role: 'custom',
    ownerAuthority: false,
    administrativeAuthority: false,
    deviceGroupScoped,
    capabilities,
    hasCapability: (capability, scope) =>
      (scope !== 'fleet' || !deviceGroupScoped) &&
      capabilities.includes(capability),
    sessionIdentity: {},
  }
  const locationContext = {
    location: {
      pathname: '/settings/notifications',
      search,
      hash: '',
      key: 'notifications-test',
      state: null,
    },
    navigationType: 'POP',
  }
  const navigationContext = {
    basename: '/',
    navigator: {
      createHref: ({
        pathname = '/settings/notifications',
        search: next = '',
      }) => `${pathname}${next}`,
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
        return 'test-notifications'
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

test('NotificationLinkPanel guards cross-domain links by capability and device-group scope', async (t) => {
  const previousDocument = globalThis.document
  const previousWindow = globalThis.window
  const recordId = '77777777-7777-4777-8777-777777777777'
  const deviceId = '11111111-1111-4111-8111-111111111111'
  const enrolmentId = '22222222-2222-4222-8222-222222222222'
  const operationId = '33333333-3333-4333-8333-333333333333'
  const groupId = '44444444-4444-4444-8444-444444444444'
  globalThis.document = Object.assign(new EventTarget(), {
    cookie: '__Host-brewmdm-csrf=test-csrf',
  })
  globalThis.window = { setInterval: () => 1, clearInterval() {} }
  t.after(() => {
    if (previousWindow === undefined) delete globalThis.window
    else globalThis.window = previousWindow
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })

  const renderRecord = async ({
    capabilities,
    deviceGroupScoped = false,
    eventType = 'operation.failed',
    subject,
    related,
  }) => {
    t.mock.method(globalThis, 'fetch', async () =>
      Response.json({
        id: recordId,
        eventType,
        occurredAt: '2026-08-25T08:00:00Z',
        consoleUrl: `/settings/notifications?recordId=${recordId}`,
        subject,
        related,
      }),
    )
    const props = {
      eventNames: new Map([[eventType, 'Notification event']]),
      onFilter() {},
    }
    const renderOuter = mountHookComponent(t, NotificationLinkPanel, props, {
      capabilities,
      deviceGroupScoped,
      search: `?recordId=${recordId}`,
    })
    const linked = findElementByProp(
      renderOuter(),
      (element) => element.props?.id === recordId,
    )
    assert.ok(linked, 'expected LinkedEvent element for recordId')
    const renderLinked = mountHookComponent(t, linked.type, linked.props, {
      capabilities,
      deviceGroupScoped,
      search: `?recordId=${recordId}`,
    })
    renderLinked()
    await setImmediate()
    await setImmediate()
    await setImmediate()
    const tree = renderLinked()
    return renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            deviceGroupScoped,
            sessionIdentity: {},
            capabilities,
          },
          tree,
        ),
      ),
    )
  }

  const cases = [
    {
      kind: 'device',
      id: deviceId,
      href: `/devices/${deviceId}`,
      label: 'Device',
      copy: 'Copy device ID',
      capability: 'fleet.read',
      scopedAllowed: true,
    },
    {
      kind: 'enrolment',
      id: enrolmentId,
      href: `/devices/enrolments/${enrolmentId}`,
      label: 'Enrolment',
      copy: 'Copy enrolment ID',
      capability: 'fleet.read',
      scopedAllowed: true,
    },
    {
      kind: 'operation',
      id: operationId,
      href: `/activity/operations/${operationId}`,
      label: 'Operation',
      copy: 'Copy operation ID',
      capability: 'operations.read',
      scopedAllowed: true,
    },
    {
      kind: 'group',
      id: groupId,
      href: `/devices/groups/${groupId}`,
      label: 'Group',
      copy: 'Copy group ID',
      capability: 'device-groups.read',
      scopedAllowed: false,
    },
  ]

  for (const item of cases) {
    const limited = await renderRecord({
      capabilities: ['notifications.manage'],
      subject: { kind: item.kind, id: item.id },
      related: null,
    })
    assert.doesNotMatch(limited, new RegExp(`href="${item.href}"`), item.kind)
    assert.match(limited, new RegExp(`${item.label}\\s`), item.kind)
    assert.match(limited, new RegExp(item.id), item.kind)
    assert.match(limited, new RegExp(item.copy), item.kind)

    const authorised = await renderRecord({
      capabilities: ['notifications.manage', item.capability],
      subject: { kind: item.kind, id: item.id },
      related: null,
    })
    assert.match(authorised, new RegExp(`href="${item.href}"`), item.kind)

    const scoped = await renderRecord({
      capabilities: ['notifications.manage', item.capability],
      deviceGroupScoped: true,
      subject: { kind: item.kind, id: item.id },
      related: null,
    })
    if (item.scopedAllowed)
      assert.match(scoped, new RegExp(`href="${item.href}"`), item.kind)
    else {
      assert.doesNotMatch(scoped, new RegExp(`href="${item.href}"`), item.kind)
      assert.match(scoped, new RegExp(item.copy), item.kind)
    }
  }

  const commandOutcome = await renderRecord({
    capabilities: ['notifications.manage', 'operations.read', 'fleet.read'],
    eventType: 'mdm.command.failed',
    subject: { kind: 'operation', id: operationId },
    related: { kind: 'enrolment', id: enrolmentId },
  })
  assert.doesNotMatch(commandOutcome, /href="\/activity\/operations\//)
  assert.match(commandOutcome, /Copy MDM command UUID/)
  assert.match(
    commandOutcome,
    new RegExp(`href="/devices/enrolments/${enrolmentId}"`),
  )
})
