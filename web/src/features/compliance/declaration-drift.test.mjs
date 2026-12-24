import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const { countRule, filterByCompliance, noComplianceEvidence } =
  await server.ssrLoadModule('/src/features/compliance/compliance-model.ts')

const mdm = (id, platformValue = 'macos', state = 'active') => ({
  key: id,
  platformValue,
  mdm: { enrolmentId: id, state },
  agent: null,
  managementValue: 'mdm',
})
const agent = (id, managementValue) => ({
  key: id,
  platformValue: 'macos',
  mdm: null,
  agent: { id },
  managementValue,
})

// Even a compliant posture verdict cannot make a Mac with unread drift pass.
test('declaration drift counts and filters agree, without passing unreported or untargeted Macs', () => {
  const rows = [
    mdm('sync'),
    agent('dual', 'both'),
    mdm('unreported'),
    mdm('untargeted'),
    mdm('missing'),
    mdm('phone', 'ios'),
    mdm('disabled', 'macos', 'disabled'),
    agent('agent-only', 'agent'),
    agent('unlinked', 'both'),
  ]
  const posture = {
    byDeviceId: new Map([
      ['dual', { enrolmentId: 'drift', state: 'compliant' }],
    ]),
  }
  const evidence = {
    ...noComplianceEvidence,
    declarationDrift: new Map([
      ['sync', 'in-sync'],
      ['drift', 'drifting'],
      ['unreported', 'unreported'],
      ['untargeted', 'not-targeted'],
      ['phone', 'in-sync'],
      ['disabled', 'in-sync'],
    ]),
  }
  const key = 'baseline-drift'
  assert.deepEqual(countRule(key, rows, posture, evidence), {
    passing: 1,
    failing: 1,
    unknown: 3,
  })
  for (const [outcome, expected] of [
    ['passing', ['sync']],
    ['failing', ['dual']],
    ['unknown', ['unreported', 'missing', 'unlinked']],
  ])
    assert.deepEqual(
      filterByCompliance(rows, { key, outcome }, posture, evidence).map(
        (row) => row.key,
      ),
      expected,
    )
  assert.deepEqual(
    filterByCompliance(
      rows,
      { key, outcome: 'passing' },
      posture,
      noComplianceEvidence,
    ),
    [],
  )
})

// The server's own vectors: the Go test proves it answers these verdicts and
// channels, this one that the console counts and shows them so.
test('a declaration the server derives keeps a Mac verdict and is shown pending', async () => {
  const { cases } = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/mdm/deviceread/testdata/server_derived_drift.v1.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const { ChannelSummary, DeclarationDrift } = await server.ssrLoadModule(
    '/src/features/fleet/device-declarations-tab.tsx',
  )
  const derived = 'com.brewmdm.server-capabilities'
  let pendingWhileConverged = 0
  for (const { name, channel: evidence, verdict, compliance } of cases) {
    const counts = countRule('baseline-drift', [mdm('mac')], null, {
      ...noComplianceEvidence,
      declarationDrift: new Map([['mac', verdict]]),
    })
    const expected = { passing: 0, failing: 0, unknown: 0 }
    if (compliance !== null) expected[compliance] = 1
    assert.deepEqual(counts, expected, name)

    const channel = {
      agentPackages: [],
      enrolmentId: '11111111-1111-4111-8111-111111111111',
      channel: 'device',
      enabled: true,
      enabledAt: null,
      enabledBy: null,
      enabledByDisplayName: null,
      supervisionKnown: true,
      supervised: true,
      preSyncRefusal: { refused: false, reason: null },
      capabilities: 'advertised',
      manifestWithheld: false,
      manifestRecomputeFailedAt: null,
      lastReportAt: null,
      lastFullReportAt: null,
      receipts: [],
      statusFacts: [],
      inventoryFacts: [],
      ...evidence,
    }
    const summary = renderToStaticMarkup(
      createElement(ChannelSummary, { channel, reload: async () => {} }),
    )
    const badge = { converged: 'OK', drifting: 'WARN', unreported: 'INFO' }
    assert.match(
      summary,
      new RegExp(`>${badge[evidence.drift]}<[^]*? ${evidence.drift}</dd>`, 'u'),
      name,
    )
    // The manifest is not empty while it carries the server's declaration.
    assert.doesNotMatch(summary, /empty declaration manifest/u, name)
    const table = renderToStaticMarkup(
      createElement(DeclarationDrift, { channel }),
    )
    for (const row of evidence.declarations) {
      assert.ok(table.includes(row.identifier), name)
      assert.ok(table.includes(` ${row.state}<`), name)
      if (
        row.identifier === derived &&
        row.state === 'pending' &&
        evidence.drift === 'converged'
      )
        pendingWhileConverged += 1
    }
  }
  assert.equal(pendingWhileConverged, 2)
  const empty = renderToStaticMarkup(
    createElement(ChannelSummary, {
      channel: {
        ...cases[0].channel,
        channel: 'device',
        enabled: true,
        enabledAt: null,
        supervisionKnown: false,
        supervised: null,
        preSyncRefusal: { refused: false, reason: null },
        lastReportAt: null,
        assignedCount: 0,
        declarations: [],
      },
      reload: async () => {},
    }),
  )
  assert.match(empty, /Enabled with an empty declaration manifest\./u)
})
