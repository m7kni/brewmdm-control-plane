import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  DeviceActionsMenu,
  deleteUserDescription,
  noMDMActionsMessage,
  queueRemoteOperation,
  remoteActionsView,
  remoteOperationFailure,
  verifiedInventoryEnrolmentId,
} = await server.ssrLoadModule('/src/features/fleet/device-actions-menu.tsx')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
test.after(() => server.close())

for (const [role, ownerAuthority] of [
  ['owner', true],
  ['admin', false],
  ['operator', false],
  ['auditor', false],
]) {
  test(`${role}: actions start collapsed without making a request`, () => {
    const unexpected = () => {
      throw new Error('Opening the page must not mutate a device')
    }
    const markup = renderToStaticMarkup(
      createElement(DeviceActionsMenu, {
        deviceId: 'device-id',
        deviceName: 'Lab Mac',
        platform: 'macos',
        role,
        administrativeAuthority: ownerAuthority || role === 'admin',
        hasCapability: () => true,
        refreshing: false,
        onRefresh: unexpected,
        onRevoked: unexpected,
        client: { revokeDevice: unexpected },
        api: { getDeviceMDM: unexpected },
      }),
    )
    assert.match(markup, /aria-expanded="false"/)
    assert.match(markup, />Actions<\/button>/)
    assert.doesNotMatch(markup, /Revoke device|role="dialog"/)
  })
}

function findPortal(node) {
  if (node === null || typeof node !== 'object') return null
  if (node.$$typeof === Symbol.for('react.portal')) return node
  if (Array.isArray(node)) {
    for (const child of node) {
      const found = findPortal(child)
      if (found) return found
    }
    return null
  }
  return findPortal(node.props?.children ?? null)
}

function renderOpenedMenu({
  role,
  ownerAuthority,
  platform = 'macos',
  hasCapability = () => false,
}) {
  const slots = []
  const effects = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const sameDeps = (a, b) =>
    a !== undefined &&
    b !== undefined &&
    a.length === b.length &&
    a.every((value, index) => Object.is(value, b[index]))
  const renderOnce = () => {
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
        return context._currentValue
      },
      useSyncExternalStore(_subscribe, getSnapshot) {
        hookIndex++
        return getSnapshot()
      },
      useId() {
        return 'test-device-actions'
      },
      useEffect(effect, dependencies) {
        const index = hookIndex++
        const prev = effects[index]
        effects[index] = { dependencies, cleanup: prev?.cleanup }
        if (!prev || !sameDeps(prev.dependencies, dependencies))
          pendingEffects.push({ effect, index, prev })
      },
    }
    let tree
    try {
      tree = DeviceActionsMenu({
        deviceId: 'device-id',
        deviceName: 'Lab Mac',
        platform,
        role,
        administrativeAuthority: ownerAuthority || role === 'admin',
        hasCapability,
        refreshing: false,
        onRefresh: () => {},
        onRevoked: () => {},
        client: { revokeDevice: async () => {} },
        api: {
          getDeviceMDM: async () => ({
            mdm: {
              status: 'unavailable',
              correlation: null,
              declarative: { status: 'unavailable', channels: [] },
              channels: [],
              supportFlags: [],
            },
          }),
        },
      })
    } finally {
      internals.H = previous
    }
    for (const pending of pendingEffects) {
      pending.prev?.cleanup?.()
      const cleanup = pending.effect()
      effects[pending.index].cleanup =
        typeof cleanup === 'function' ? cleanup : undefined
    }
    return tree
  }
  const previousDocument = globalThis.document
  globalThis.document = { createElement: () => ({ nodeType: 1 }) }
  try {
    const initial = renderOnce()
    initial.props.onOpenChange(true)
    const opened = renderOnce()
    const portal = findPortal(opened)
    assert.ok(portal, 'expected opened DeviceActionsMenu portal')
    return renderToStaticMarkup(
      createElement(MemoryRouter, null, portal.children),
    )
  } finally {
    for (const entry of effects) entry?.cleanup?.()
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  }
}

test('device revocation follows ownerAuthority rather than the role name', async () => {
  const customOwner = renderOpenedMenu({ role: 'custom', ownerAuthority: true })
  assert.match(customOwner, />Revoke device<\/button>/)
  assert.doesNotMatch(
    customOwner,
    /Only an Owner or Admin can revoke device authority/,
  )
  assert.match(
    renderOpenedMenu({ role: 'admin', ownerAuthority: false }),
    />Revoke device<\/button>/,
  )

  const nonAuthorityOwner = renderOpenedMenu({
    role: 'owner',
    ownerAuthority: false,
  })
  assert.match(
    nonAuthorityOwner,
    /disabled[^>]*>Revoke device authority<\/button>|Revoke device authority<\/button>/,
  )
  assert.doesNotMatch(nonAuthorityOwner, />Revoke device<\/button>/)
  assert.match(
    nonAuthorityOwner,
    /Only an Owner or Admin can revoke device authority/,
  )

  const customNonOwner = renderOpenedMenu({
    role: 'custom',
    ownerAuthority: false,
  })
  assert.doesNotMatch(customNonOwner, /Destructive actions|Revoke device/)
  await setImmediate()
})

test('inventory discovery requires a verified binding and exactly one device channel', () => {
  const device = { enrolmentId: 'device-enrolment', channel: 'device' }
  const user = { enrolmentId: 'user-enrolment', channel: 'user' }
  const mdm = {
    status: 'observed',
    correlation: { status: 'verified' },
    declarative: { status: 'observed', channels: [user, device] },
  }
  assert.equal(verifiedInventoryEnrolmentId(mdm), device.enrolmentId)
  for (const status of ['conflict', 'high', 'uncorrelated']) {
    assert.equal(
      verifiedInventoryEnrolmentId({ ...mdm, correlation: { status } }),
      null,
      status,
    )
  }
  assert.equal(
    verifiedInventoryEnrolmentId({
      status: 'unavailable',
      correlation: null,
      declarative: { status: 'unavailable', channels: [] },
    }),
    null,
  )
  for (const channels of [
    [user],
    [device, { ...device, enrolmentId: 'second-device-enrolment' }],
  ]) {
    assert.equal(
      verifiedInventoryEnrolmentId({
        ...mdm,
        declarative: { ...mdm.declarative, channels },
      }),
      null,
    )
  }
})

test('an MDM read with nothing to send says which link is missing', () => {
  assert.match(noMDMActionsMessage(0), /^No MDM device channel is linked/)
  assert.match(noMDMActionsMessage(2), /^More than one MDM device channel/)
  assert.match(noMDMActionsMessage(1), /accepts no command/)
})

const ownerAuthority = {
  administrativeAuthority: true,
  hasCapability: (capability) =>
    ['mdm.remote-operations', 'device.destructive'].includes(capability),
}

test('remote commands follow capabilities and Setup Assistant release requires Owner or Admin', () => {
  const target = {
    enrolmentId: 'synthetic-enrolment',
    channel: 'device',
    supervisionKnown: true,
    supervised: true,
  }
  const mdm = {
    status: 'observed',
    supportFlags: [],
    setupAssistantRelease: {
      enrolmentId: target.enrolmentId,
      available: true,
      ade: true,
      awaitingConfiguration: true,
    },
  }
  const advanced = [
    'ShutDownDevice',
    'EnableRemoteDesktop',
    'DisableRemoteDesktop',
    'UnlockUserAccount',
    'DeleteUser',
  ]
  for (const [role, administrativeAuthority, capabilities, expected] of [
    [
      'owner',
      true,
      ['mdm.remote-operations', 'device.destructive'],
      ['RestartDevice', ...advanced, 'DeviceConfigured'],
    ],
    [
      'admin',
      true,
      ['mdm.remote-operations', 'device.destructive'],
      ['RestartDevice', ...advanced, 'DeviceConfigured'],
    ],
    ['operator', false, ['mdm.remote-operations'], ['RestartDevice']],
    ['auditor', false, ['fleet.read'], []],
    ['custom', false, ['operations.create', 'device.destructive'], []],
  ]) {
    const authority = {
      administrativeAuthority,
      hasCapability: (capability) => capabilities.includes(capability),
    }
    const view = remoteActionsView(mdm, target, false, 'read', null, authority)
    assert.deepEqual(
      view.actions.map(([command]) => command),
      expected,
      role,
    )
  }
  const selected = {
    action: ['ShutDownDevice', 'Shut down device'],
    enrolmentId: target.enrolmentId,
  }
  assert.equal(
    remoteActionsView(mdm, target, false, 'read', selected, {
      administrativeAuthority: false,
      hasCapability: (capability) => capability === 'mdm.remote-operations',
    }).confirmation,
    'withdrawn',
  )
})

test('loss of supervision withdraws Remote Desktop and account deletion confirmation for the same enrolment', () => {
  const mdm = { status: 'observed', supportFlags: [] }
  const supervisedChannel = {
    enrolmentId: 'synthetic-enrolment',
    channel: 'device',
    supervisionKnown: true,
    supervised: true,
  }
  for (const action of [
    ['EnableRemoteDesktop', 'Enable Remote Desktop'],
    ['DisableRemoteDesktop', 'Disable Remote Desktop'],
    ['DeleteUser', 'Delete user account'],
  ]) {
    const selected = { action, enrolmentId: supervisedChannel.enrolmentId }
    assert.equal(
      remoteActionsView(
        mdm,
        supervisedChannel,
        false,
        null,
        selected,
        ownerAuthority,
      ).confirmation,
      'paused',
    )
    for (const supervised of [false, null]) {
      const view = remoteActionsView(
        mdm,
        {
          ...supervisedChannel,
          supervisionKnown: supervised !== null,
          supervised,
        },
        false,
        'read',
        selected,
        ownerAuthority,
      )
      assert.deepEqual(
        {
          confirmation: view.confirmation,
          offered: view.actions.some(([command]) => command === action[0]),
        },
        { confirmation: 'withdrawn', offered: false },
        `${action[0]}: supervision ${supervised ?? 'unknown'}`,
      )
    }
  }
})

const remoteEnrolmentId = '22222222-2222-4222-8222-222222222222'
const remoteIdempotencyKey = 'exact-idempotency-key'

function stubRemoteFetch(t, fetch) {
  const originalDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (originalDocument === undefined) delete globalThis.document
    else globalThis.document = originalDocument
  })
  t.mock.method(globalThis, 'fetch', fetch)
}

test('remote operation failures separate refusal, reproof and unknown outcome', async (t) => {
  const cases = [
    ...[
      [400, 'refused'],
      [403, 'refused'],
      [409, 'refused'],
      [500, 'unknown'],
    ].map(([status, outcome]) => [
      `HTTP ${status}`,
      () => new Response(null, { status }),
      'http-status',
      outcome,
    ]),
    [
      'transport failure',
      () => {
        throw new TypeError('fetch failed')
      },
      'transport-failure',
      'unknown',
    ],
    [
      'invalid receipt',
      () => Response.json({}, { status: 202 }),
      'invalid-response',
      'unknown',
    ],
  ]
  for (const [label, reply, causeKind, outcome] of cases) {
    await t.test(label, async (subtest) => {
      stubRemoteFetch(subtest, async () => reply())
      await assert.rejects(
        queueRemoteOperation(
          remoteEnrolmentId,
          'RestartDevice',
          '',
          remoteIdempotencyKey,
        ),
        (error) => {
          assert.equal(remoteOperationFailure(error).kind, outcome)
          assert.equal(error.cause.kind, causeKind)
          return true
        },
      )
    })
  }
})

test('a refused remote operation carries the server status', async (t) => {
  stubRemoteFetch(t, async () => new Response(null, { status: 403 }))
  await assert.rejects(
    queueRemoteOperation(
      remoteEnrolmentId,
      'RestartDevice',
      '',
      remoteIdempotencyKey,
    ),
    (error) => {
      assert.ok(error instanceof ConsoleAPIError)
      assert.equal(error.cause.kind, 'http-status')
      assert.equal(error.cause.status, 403)
      return true
    },
  )
})

test('a remote operation conflict shows the public cause from the response', async (t) => {
  stubRemoteFetch(t, async () =>
    Response.json(
      {
        error: 'invalid-state',
        cause: 'The request conflicts with current state.',
        retryable: false,
        requestId: 'request-test-409',
      },
      { status: 409 },
    ),
  )
  await assert.rejects(
    queueRemoteOperation(
      remoteEnrolmentId,
      'RestartDevice',
      '',
      remoteIdempotencyKey,
    ),
    (error) => {
      assert.ok(error instanceof ConsoleAPIError)
      assert.deepEqual(remoteOperationFailure(error), {
        kind: 'refused',
        message: 'The request conflicts with current state.',
      })
      return true
    },
  )
})

test('unlocking a user account sends the trimmed account name', async (t) => {
  let body
  stubRemoteFetch(t, async (_path, options) => {
    body = JSON.parse(options.body)
    return Response.json(
      {
        enrolmentId: remoteEnrolmentId,
        command: 'UnlockUserAccount',
        state: 'queued',
        commandUuid: '33333333-3333-4333-8333-333333333333',
        requestedAt: '2026-08-08T10:00:00Z',
      },
      { status: 202 },
    )
  })
  await queueRemoteOperation(
    remoteEnrolmentId,
    'UnlockUserAccount',
    '  synthetic-user  ',
    remoteIdempotencyKey,
  )
  assert.deepEqual(body, {
    command: 'UnlockUserAccount',
    userName: 'synthetic-user',
  })
})

test('deleting a user account sends only the trimmed account name', async (t) => {
  let body
  stubRemoteFetch(t, async (_path, options) => {
    body = JSON.parse(options.body)
    return Response.json(
      {
        enrolmentId: remoteEnrolmentId,
        command: 'DeleteUser',
        state: 'queued',
        commandUuid: '33333333-3333-4333-8333-333333333333',
        requestedAt: '2026-08-08T10:00:00Z',
      },
      { status: 202 },
    )
  })
  await queueRemoteOperation(
    remoteEnrolmentId,
    'DeleteUser',
    '  synthetic-leaver  ',
    remoteIdempotencyKey,
  )
  assert.deepEqual(body, {
    command: 'DeleteUser',
    userName: 'synthetic-leaver',
  })
})

test('the deletion confirmation names the account and the Mac', () => {
  const named = deleteUserDescription('  synthetic-leaver ', 'Synthetic Mac')
  assert.match(named, /"synthetic-leaver"/)
  assert.match(named, /from Synthetic Mac/)
  assert.match(named, /no forced deletion/)
  assert.doesNotMatch(deleteUserDescription('', 'Synthetic Mac'), /""/)
})

test('remote operation uses the existing owner route and validates its receipt', async () => {
  const originalFetch = globalThis.fetch
  const originalDocument = globalThis.document
  const enrolmentId = '22222222-2222-4222-8222-222222222222'
  const requests = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  globalThis.fetch = async (path, options) => {
    requests.push({ path, options })
    return new Response(
      JSON.stringify({
        enrolmentId,
        command: 'RestartDevice',
        state: 'queued',
        commandUuid: '33333333-3333-4333-8333-333333333333',
        requestedAt: '2026-08-08T10:00:00Z',
      }),
      { status: 202 },
    )
  }
  try {
    await queueRemoteOperation(
      enrolmentId,
      'RestartDevice',
      'not sent',
      'exact-idempotency-key',
    )
    assert.equal(requests.length, 1)
    assert.equal(
      requests[0].path,
      `/api/v1/mdm/enrolments/${enrolmentId}/remote-operations`,
    )
    assert.deepEqual(JSON.parse(requests[0].options.body), {
      command: 'RestartDevice',
    })
    assert.equal(requests[0].options.headers['X-CSRF-Token'], 'test-csrf')
    assert.equal(
      requests[0].options.headers['Idempotency-Key'],
      'exact-idempotency-key',
    )
    assert.equal(requests[0].options.redirect, 'error')
    globalThis.fetch = async () => new Response('{}', { status: 202 })
    await assert.rejects(
      queueRemoteOperation(
        enrolmentId,
        'RestartDevice',
        '',
        'exact-idempotency-key',
      ),
      (error) => {
        assert.equal(error.name, 'ConsoleAPIError')
        assert.equal(error.cause.kind, 'invalid-response')
        assert.equal(error.message, 'Server returned invalid response.')
        return true
      },
    )
    globalThis.document.cookie = ''
    await assert.rejects(
      queueRemoteOperation(
        enrolmentId,
        'RestartDevice',
        '',
        'exact-idempotency-key',
      ),
      (error) => {
        assert.equal(error.name, 'ConsoleAPIError')
        assert.equal(error.cause.kind, 'http-status')
        assert.equal(error.cause.status, 401)
        return true
      },
    )
    assert.equal(requests.length, 1)
  } finally {
    globalThis.fetch = originalFetch
    if (originalDocument === undefined) delete globalThis.document
    else globalThis.document = originalDocument
  }
})

test('a Linux device links to formulae while the general operation and MDM actions stay on Mac', () => {
  const options = {
    role: 'owner',
    ownerAuthority: true,
    hasCapability: (capability) => capability !== 'scripts.run',
  }
  const linux = renderOpenedMenu({ ...options, platform: 'linux' })
  assert.match(linux, /Refresh device/)
  assert.match(linux, /Manage formulae/)
  assert.match(linux, />Revoke device<\/button>/)
  assert.doesNotMatch(linux, /Run operation|MDM|Fleet change|Run script/)
  const mac = renderOpenedMenu(options)
  assert.match(mac, /Run operation/)
  assert.match(mac, /Review MDM declarations/)
  assert.match(mac, /Fleet change/)
})
