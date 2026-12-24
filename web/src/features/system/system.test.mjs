import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const {
  ControlPlaneNodesView,
  MaintenanceSignals,
  SystemPage,
  availabilityBaselineReading,
  healthyReading,
  livenessReading,
  loadSystemSnapshot,
  maintenanceReading,
  nodeStateReading,
  nodeWarningSentence,
  readinessReading,
  summarizeMaintenanceHealth,
} = await server.ssrLoadModule('/src/features/system/SystemPage.tsx')
const { controlPlaneNodeWarnings, createControlPlaneNodesAPI } =
  await server.ssrLoadModule('/src/features/system/nodes-api.ts')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

test.after(async () => {
  await server.close()
})

test('a not-ready control plane is reported as not-ready, not as a failed page', async () => {
  const original = globalThis.fetch
  globalThis.fetch = async (path) => {
    const responses = {
      '/api/v1/system/info': [200, { service: 'control-plane', version: 'v1' }],
      '/healthz': [200, { status: 'ok' }],
      '/readyz': [503, { status: 'not-ready' }],
    }
    const [status, body] = responses[path]
    return new Response(JSON.stringify(body), { status })
  }
  try {
    const snapshot = await loadSystemSnapshot()
    assert.equal(snapshot.version, 'v1')
    assert.equal(snapshot.health, 'ok')
    assert.equal(snapshot.readiness, 'not-ready')
    // The unauthenticated route says nothing about how many nodes serve.
    assert.deepEqual(Object.keys(snapshot).sort(), [
      'health',
      'readiness',
      'service',
      'version',
    ])
  } finally {
    globalThis.fetch = original
  }
})

test('HTTP 503 with a ready body makes System readiness unavailable without hiding other readings', async () => {
  const original = globalThis.fetch
  globalThis.fetch = async (path) => {
    const responses = {
      '/api/v1/system/info': [200, { service: 'control-plane', version: 'v1' }],
      '/healthz': [200, { status: 'ok' }],
      '/readyz': [503, { status: 'ready' }],
    }
    const [status, body] = responses[path]
    return new Response(JSON.stringify(body), { status })
  }
  try {
    const snapshot = await loadSystemSnapshot()
    assert.equal(snapshot.service, 'control-plane')
    assert.equal(snapshot.version, 'v1')
    assert.equal(livenessReading(snapshot.health).status, 'ok')
    assert.deepEqual(readinessReading(snapshot.readiness), {
      status: 'info',
      note: 'Readiness: unavailable',
    })
  } finally {
    globalThis.fetch = original
  }
})

test('independent health failures preserve info and hard info failures reject', async () => {
  const original = globalThis.fetch
  let failedPath = '/healthz'
  globalThis.fetch = async (path) => {
    if (path === failedPath) throw new Error('private network detail')
    const bodies = {
      '/api/v1/system/info': {
        service: 'control-plane',
        version: 'v1',
      },
      '/healthz': { status: 'ok' },
      '/readyz': { status: 'ready' },
    }
    return new Response(JSON.stringify(bodies[path]), { status: 200 })
  }
  try {
    let snapshot = await loadSystemSnapshot()
    assert.equal(snapshot.version, 'v1')
    assert.equal(snapshot.health, 'unavailable')
    assert.equal(snapshot.readiness, 'ready')
    failedPath = '/readyz'
    snapshot = await loadSystemSnapshot()
    assert.equal(snapshot.version, 'v1')
    assert.equal(snapshot.health, 'ok')
    assert.equal(snapshot.readiness, 'unavailable')
    failedPath = '/api/v1/system/info'
    await assert.rejects(loadSystemSnapshot())
  } finally {
    globalThis.fetch = original
  }
})

const healthyDomain = {
  domain: 'transient',
  receiptState: 'recorded',
  lastCompletedAt: '2026-09-25T00:00:00Z',
  cursorState: 'scheduled',
  leaseState: 'none',
  dueState: 'scheduled',
  lastErrorClass: 'none',
  lastErrorAt: null,
  backlogState: 'not-indicated',
}

test('maintenance summary exposes overdue and storage-unavailable signals together', () => {
  const summary = summarizeMaintenanceHealth([
    healthyDomain,
    {
      ...healthyDomain,
      domain: 'retention',
      dueState: 'overdue',
      lastErrorClass: 'storage-unavailable',
      lastErrorAt: '2026-09-25T01:00:00Z',
      backlogState: 'possible',
    },
  ])

  assert.equal(summary.state, 'attention')
  assert.deepEqual(summary.details, [
    'retention: overdue; storage unavailable; possible backlog',
  ])
})

test('maintenance summary only clears failures superseded by a settled receipt', () => {
  const recovered = {
    ...healthyDomain,
    lastCompletedAt: '2026-09-25T00:00:00.000002Z',
    lastErrorClass: 'run-interrupted',
    lastErrorAt: '2026-09-25T00:00:00.000001Z',
  }
  assert.deepEqual(summarizeMaintenanceHealth([recovered]), {
    state: 'clear',
    details: [],
  })

  for (const domain of [
    { ...recovered, lastErrorAt: '2026-09-25T00:00:01Z' },
    { ...recovered, lastErrorAt: '2026-09-25T00:00:00.0000020Z' },
    {
      ...recovered,
      receiptState: 'absent',
      lastCompletedAt: null,
      backlogState: 'unknown',
    },
    { ...recovered, cursorState: 'run-attached', leaseState: 'active' },
    { ...recovered, cursorState: 'run-attached', dueState: 'due' },
    { ...recovered, cursorState: 'uninitialized', dueState: 'unknown' },
  ]) {
    assert.deepEqual(summarizeMaintenanceHealth([domain]), {
      state: 'attention',
      details: ['transient: run interrupted'],
    })
  }

  assert.deepEqual(
    summarizeMaintenanceHealth([
      { ...recovered, dueState: 'overdue', backlogState: 'possible' },
    ]),
    { state: 'attention', details: ['transient: overdue; possible backlog'] },
  )
})

test('maintenance summary distinguishes unknown state from clear state', () => {
  assert.deepEqual(summarizeMaintenanceHealth([healthyDomain]), {
    state: 'clear',
    details: [],
  })
  assert.deepEqual(
    summarizeMaintenanceHealth([
      {
        ...healthyDomain,
        receiptState: 'absent',
        lastCompletedAt: null,
        cursorState: 'uninitialized',
        dueState: 'unknown',
        backlogState: 'unknown',
      },
    ]),
    { state: 'incomplete', details: ['transient: schedule unknown'] },
  )
})

test('the console reads a source nobody set up', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const domains = [
    'external_device_metadata',
    'quota',
    'retention',
    'transient',
  ].map((domain) => ({
    domain,
    receiptState: 'absent',
    lastCompletedAt: null,
    cursorState: 'uninitialized',
    leaseState: 'none',
    dueState:
      domain === 'external_device_metadata' ? 'not-configured' : 'unknown',
    lastErrorClass: 'none',
    lastErrorAt: null,
    backlogState: 'unknown',
  }))
  const client = createOwnerApiClient({
    fetch: async () =>
      new Response(JSON.stringify({ domains }), {
        headers: { 'Content-Type': 'application/json' },
      }),
    cookies: () => '__Host-brewmdm-csrf=token',
    idempotencyKey: () => 'unused',
    onUnauthenticated() {},
  })
  assert.deepEqual(await client.getMaintenanceHealth(), { domains })
})

test('a source nobody set up is named without a warning', () => {
  const unset = {
    ...healthyDomain,
    domain: 'external_device_metadata',
    receiptState: 'absent',
    lastCompletedAt: null,
    cursorState: 'uninitialized',
    dueState: 'not-configured',
    backlogState: 'unknown',
  }
  assert.deepEqual(summarizeMaintenanceHealth([healthyDomain, unset]), {
    state: 'clear',
    details: [],
  })
  assert.equal(
    renderToStaticMarkup(
      createElement(MaintenanceSignals, { domains: [unset, healthyDomain] }),
    ),
    '<p>external device metadata: not set up</p>',
  )
})

test('liveness and readiness read as a status word, and an unread readiness is never a pass', () => {
  assert.deepEqual(livenessReading('ok'), {
    status: 'ok',
    note: 'Liveness: ok',
  })
  assert.equal(livenessReading('degraded').status, 'fail')
  assert.deepEqual(readinessReading('ready'), {
    status: 'ok',
    note: 'Readiness: ready',
  })
  assert.deepEqual(readinessReading('unavailable'), {
    status: 'info',
    note: 'Readiness: unavailable',
  })
  assert.deepEqual(readinessReading('not-ready'), {
    status: 'warn',
    note: 'Readiness: not-ready',
  })
})

test('maintenance health reads attention as FAIL, incomplete as WARN and clear as OK', () => {
  assert.deepEqual(maintenanceReading({ state: 'attention', details: ['x'] }), {
    status: 'fail',
    note: 'Attention needed',
  })
  assert.deepEqual(
    maintenanceReading({ state: 'incomplete', details: ['x'] }),
    { status: 'warn', note: 'Status incomplete' },
  )
  assert.deepEqual(maintenanceReading({ state: 'clear', details: [] }), {
    status: 'ok',
    note: 'No attention signals',
  })
})

test('a passing check reads as Healthy and other verdicts keep their own word', () => {
  assert.deepEqual(healthyReading(livenessReading('ok')), {
    status: 'ok',
    note: 'Liveness: ok',
    label: 'Healthy',
  })
  assert.deepEqual(
    healthyReading(livenessReading('degraded')),
    livenessReading('degraded'),
  )
})

test('System renders the shared page header and holds no raw HTTP text while loading', () => {
  const html = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        capabilities: ['governance.read'],
      },
      createElement(SystemPage),
    ),
  )
  assert.match(html, /<h1[^>]*>System<\/h1>/)
  assert.match(html, /Settings/)
  // The notices links stand whatever the status reads are doing.
  assert.match(html, /href="[^"]*go-notices[^"]*\.txt[^"]*"/)
  assert.match(html, /href="[^"]*npm-notices[^"]*\.txt[^"]*"/)
  assert.doesNotMatch(html, /HTTP [45]/)
  assert.doesNotMatch(html, /Server returned|Console API request failed/)
})

const embeddedBaseline = {
  id: '11111111-1111-4111-8111-111111111111',
  generatorFormat: 'brewmdm-availability-index/1',
  generatedAt: '2026-11-01T00:00:00Z',
  sourceAsOf: '2026-11-01T00:00:00Z',
  payloadDigest: 'a'.repeat(64),
  freshnessState: 'fresh',
  complete: true,
  activatedAt: '2026-11-02T00:00:00Z',
  embedded: true,
  ageSeconds: 10 * 86400,
}

test('an embedded availability baseline says it is not checked upstream and shows its age', () => {
  const fresh = availabilityBaselineReading(embeddedBaseline)
  assert.equal(fresh.status, 'ok')
  assert.match(fresh.note, /Embedded in this release, not checked upstream/)
  assert.match(fresh.note, /10 days old/)
  const stale = availabilityBaselineReading({
    ...embeddedBaseline,
    freshnessState: 'stale',
    ageSeconds: 45 * 86400,
  })
  assert.equal(stale.status, 'warn')
  const expired = availabilityBaselineReading({
    ...embeddedBaseline,
    freshnessState: 'expired',
    ageSeconds: 100 * 86400,
  })
  assert.equal(expired.status, 'fail')
  assert.match(expired.note, /unknown/)
  assert.doesNotMatch(fresh.note, /refresh failed|failed/i)
})

const servingNode = {
  nodeId: '33333333-3333-4333-8333-333333333333',
  hostLabel: 'node-a',
  releaseVersion: '1.2.3',
  state: 'serving',
  live: true,
  startedAt: '2026-12-21T09:00:00Z',
  lastSeenAt: '2026-12-21T10:00:00.5Z',
  schemaCurrent: true,
  configurationMatches: true,
  holdsMaintenanceLease: false,
}
const singleNodeView = {
  committedSchemaDigest: 'a'.repeat(64),
  maintenanceLease: { holderNodeId: null, expiresAt: null },
  nodes: [servingNode],
  warnings: [],
}

function readNodes(body) {
  return createControlPlaneNodesAPI(async (path) => {
    assert.equal(path, '/api/v1/system/nodes')
    return body
  }).read()
}

test('the nodes client reads the closed registry view and refuses anything else', async () => {
  assert.deepEqual(await readNodes(singleNodeView), singleNodeView)
  const held = {
    ...singleNodeView,
    maintenanceLease: {
      holderNodeId: servingNode.nodeId,
      expiresAt: '2026-12-21T10:00:30Z',
    },
    nodes: [{ ...servingNode, holdsMaintenanceLease: true }],
    warnings: [...controlPlaneNodeWarnings],
  }
  assert.deepEqual(await readNodes(held), held)
  for (const [name, body] of [
    ['a stored fingerprint', { ...singleNodeView, configFingerprint: 'ab' }],
    [
      'a node with key versions',
      { ...singleNodeView, nodes: [{ ...servingNode, dekKeyVersions: [1] }] },
    ],
    [
      'an unknown state',
      { ...singleNodeView, nodes: [{ ...servingNode, state: 'retired' }] },
    ],
    ['an unknown warning', { ...singleNodeView, warnings: ['split-brain'] }],
    [
      'a repeated warning',
      { ...singleNodeView, warnings: ['mixed-release', 'mixed-release'] },
    ],
    [
      'a holder without an expiry',
      {
        ...singleNodeView,
        maintenanceLease: { holderNodeId: servingNode.nodeId, expiresAt: null },
      },
    ],
    [
      'an expiry without a holder',
      {
        ...singleNodeView,
        maintenanceLease: {
          holderNodeId: null,
          expiresAt: '2026-12-21T10:00:30Z',
        },
      },
    ],
    ['a missing node list', { ...singleNodeView, nodes: undefined }],
    ['a malformed digest', { ...singleNodeView, committedSchemaDigest: 'A' }],
    ['no body', null],
  ])
    await assert.rejects(readNodes(body), name)
})

test('the System page explains sign-in checks and what needs a host monitor', async () => {
  const view = await readNodes({
    ...singleNodeView,
    warnings: ['sign-in-discovery-unavailable'],
  })
  const html = renderToStaticMarkup(
    createElement(ControlPlaneNodesView, { view }),
  )
  assert.match(html, /sign-in provider/i)
  assert.match(html, /DNS and TLS/)
  assert.match(html, /backup/i)
  assert.match(html, /free space/i)
})

test('one node shows one row and no warning', () => {
  const html = renderToStaticMarkup(
    createElement(ControlPlaneNodesView, { view: singleNodeView }),
  )
  assert.match(html, /Control plane nodes/)
  assert.equal(html.split('node-a').length - 1, 1)
  assert.match(html, /1\.2\.3/)
  assert.match(html, /Serving/)
  assert.match(html, /Healthy/)
  assert.doesNotMatch(html, /Success/)
  assert.doesNotMatch(html, /system-node-warnings/)
  assert.doesNotMatch(html, /Runs on this node|Configuration differs/)
  assert.doesNotMatch(html, new RegExp(servingNode.nodeId))
})

test('several nodes show the lease holder, a lost node and each warning in words', () => {
  const html = renderToStaticMarkup(
    createElement(ControlPlaneNodesView, {
      view: {
        ...singleNodeView,
        maintenanceLease: {
          holderNodeId: servingNode.nodeId,
          expiresAt: '2026-12-21T10:00:30Z',
        },
        nodes: [
          { ...servingNode, holdsMaintenanceLease: true },
          {
            ...servingNode,
            nodeId: '44444444-4444-4444-8444-444444444444',
            hostLabel: 'node-b',
            releaseVersion: '1.2.4',
            live: false,
            configurationMatches: false,
          },
          {
            ...servingNode,
            nodeId: '55555555-5555-4555-8555-555555555555',
            hostLabel: 'node-c',
            configurationMatches: false,
          },
        ],
        warnings: ['mixed-release', 'configuration-differs'],
      },
    }),
  )
  assert.match(html, /node-a/)
  assert.match(html, /node-b/)
  assert.equal(html.split('Runs on this node').length - 1, 1)
  assert.match(html, /Not responding/)
  // Only the live node-c: a node that no longer answers has no settings to fix.
  assert.equal(html.split('Configuration differs').length - 1, 1)
  assert.match(html, /Nodes are running different releases/)
  assert.match(html, /configuration that differs from the others/)
  assert.doesNotMatch(html, /mixed-release|configuration-differs/)
})

test('a node reads by whether it still answers, then by its state', () => {
  assert.deepEqual(nodeStateReading({ state: 'serving', live: true }), {
    status: 'ok',
    note: 'Serving',
  })
  assert.equal(
    nodeStateReading({ state: 'starting', live: true }).status,
    'info',
  )
  assert.deepEqual(nodeStateReading({ state: 'draining', live: true }), {
    status: 'warn',
    note: 'Stopping',
  })
  assert.deepEqual(nodeStateReading({ state: 'serving', live: false }), {
    status: 'fail',
    note: 'Not responding',
  })
  for (const warning of controlPlaneNodeWarnings) {
    const sentence = nodeWarningSentence(warning)
    assert.equal(typeof sentence, 'string', warning)
    assert.match(sentence, /^[A-Z].*\.$/u, warning)
  }
})

test('System counts affected devices once and rejects invalid refusal counts', async () => {
  const view = await readNodes({ ...singleNodeView, refusedDeviceCount: 1 })
  const html = renderToStaticMarkup(
    createElement(ControlPlaneNodesView, { view }),
  )
  assert.equal(html.match(/1 device has a check-in warning/gu)?.length, 1)
  for (const refusedDeviceCount of [-1, 0, 1.1, '2', null]) {
    await assert.rejects(readNodes({ ...singleNodeView, refusedDeviceCount }))
  }
})
