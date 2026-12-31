import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const model = await server.ssrLoadModule(
  '/src/features/fleet/fleet-triage-model.ts',
)
const { FleetRoute } = await server.ssrLoadModule(
  '/src/features/fleet/FleetRoute.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
test.after(async () => {
  await server.close()
})

function agent(name, liveness, extra = {}) {
  return {
    key: 'agent:' + name,
    name,
    managementValue: 'agent',
    agent: { authorityStatus: 'active', retiredAt: null, liveness, ...extra },
    mdm: null,
  }
}
function mdm(name, state = 'active', inactivity = undefined) {
  return {
    key: 'mdm:' + name,
    name,
    managementValue: 'mdm',
    agent: null,
    mdm: { state, inactivity },
  }
}
const rows = [
  agent('b-current', 'current'),
  agent('a-stale', 'stale'),
  agent('c-never', 'never-seen'),
  agent('d-revoked', 'current', { authorityStatus: 'revoked' }),
  mdm('e-mdm'),
  mdm('f-inactive', 'active', { lastSeenAt: 'x', hiddenByDefault: false }),
  agent('g-dual', 'current', {
    mdmEnrolment: {
      status: 'enrolled',
      inactivity: { lastSeenAt: 'x', hiddenByDefault: false },
    },
  }),
]

test('triage status separates the states an operator follows up', () => {
  assert.deepEqual(
    rows.map((row) => model.triageStatus(row)),
    [
      'current',
      'stale',
      'never-seen',
      'revoked',
      'current',
      'inactive',
      'inactive',
    ],
  )
})

test('quick filters count and select rows', () => {
  const counts = model.triageCounts(rows)
  assert.equal(counts.all, 7)
  assert.equal(counts.attention, 5)
  assert.equal(counts.stale, 1)
  assert.equal(counts['mdm-only'], 2)
  const names = (filter, search = '') =>
    model.triageRows(rows, filter, search).map((row) => row.name)
  assert.deepEqual(names('attention'), [
    'd-revoked',
    'c-never',
    'a-stale',
    'f-inactive',
    'g-dual',
  ])
  assert.deepEqual(names('all', ' STALE '), ['a-stale'])
})

test('Needs attention includes checking-in devices that fail MDM posture, not stale or unknown verdicts alone', async () => {
  const { mergeAllDevices } = await server.ssrLoadModule(
    '/src/features/fleet/all-devices-model.ts',
  )
  const { complianceIndex } = await server.ssrLoadModule(
    '/src/features/fleet/all-devices-sources.ts',
  )
  const lastSeenAt = '2026-11-01T11:30:00Z'
  const fleet = mergeAllDevices({
    agents: [
      {
        ...agent('Agent', 'current').agent,
        id: 'agent',
        name: 'Agent',
        platform: 'macos',
        lastSeenAt,
      },
      {
        ...agent('Dual', 'current').agent,
        id: 'dual',
        name: 'Dual',
        platform: 'macos',
        lastSeenAt,
        mdmEnrolment: { status: 'enrolled' },
      },
    ],
    mdm: ['failed', 'unknown', 'stale-posture', 'not-evaluated'].map(
      (enrolmentId) => ({
        enrolmentId,
        state: 'active',
        modelFamily: 'iPad',
        platform: 'ios',
        lastSeenAt,
      }),
    ),
    ade: [],
    adeIdentity: 'enrolment-only',
    compliance: complianceIndex({
      devices: [
        {
          enrolmentId: 'paired-enrolment',
          deviceId: 'dual',
          verdict: { state: 'non-compliant' },
        },
        {
          enrolmentId: 'failed',
          deviceId: null,
          verdict: { state: 'non-compliant' },
        },
        {
          enrolmentId: 'unknown',
          deviceId: null,
          verdict: { state: 'unknown' },
        },
        {
          enrolmentId: 'stale-posture',
          deviceId: null,
          verdict: { state: 'stale' },
        },
      ],
    }),
    groups: null,
  })
  assert.equal(model.triageCounts(fleet).attention, 2)
  assert.deepEqual(
    model.triageRows(fleet, 'attention', '').map((row) => row.key),
    ['agent:dual', 'mdm:failed'],
  )
  const mdmOnly = fleet.filter((row) => row.managementValue === 'mdm')
  assert.equal(model.triageCounts(mdmOnly).attention, 1)
  assert.deepEqual(
    model.triageRows(mdmOnly, 'attention', '').map((row) => row.key),
    ['mdm:failed'],
  )
})

test('compliance, group and ADE cells say what is and is not known', () => {
  const row = (extra) => ({
    ...mdm('m'),
    complianceValue: null,
    groups: null,
    groupMembershipPartial: false,
    ...extra,
  })
  assert.equal(model.complianceCellLabel(row({})), 'Not evaluated')
  assert.equal(
    model.complianceCellLabel(row({ complianceValue: 'compliant' })),
    'Compliant',
  )
  assert.equal(
    model.complianceCellTone(row({ complianceValue: 'non-compliant' })),
    'danger',
  )
  assert.equal(model.groupsCellLabel(row({})), 'Not available')
  assert.equal(model.groupsCellLabel(row({ groups: [] })), 'None')
  assert.equal(
    model.groupsCellLabel(row({ groups: [], groupMembershipPartial: true })),
    'Not confirmed',
  )
  assert.equal(
    model.groupsCellLabel(
      row({
        groups: [
          { id: '1', name: 'A' },
          { id: '2', name: 'B' },
        ],
        groupMembershipPartial: true,
      }),
    ),
    'A, B (partial)',
  )
  assert.equal(
    model.adeCellLabel(row({ mdm: { state: 'active', ade: true } })),
    'ADE',
  )
  assert.equal(
    model.adeCellLabel(row({ mdm: { state: 'active', ade: false } })),
    'Manual',
  )
  assert.equal(model.adeCellLabel(agent('x', 'current')), 'Not reported')
})

test('the Devices route offers the triage view beside the full list', async () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/devices?view=triage'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(FleetRoute),
      ),
    ),
  )
  assert.match(markup, /<h1[^>]*>All devices<\/h1>/)
  assert.match(markup, /<a\b[^>]*aria-current="page"[^>]*>Triage<\/a>/)
  assert.match(markup, /href="\/devices\?view=triage"[^>]*>[^<]*Triage/)
  assert.match(markup, /href="\/devices"[^>]*>[^<]*Full list/)
  const router = await readFile('src/app/router.tsx', 'utf8')
  assert.match(router, /id: 'fleet', path: 'devices'[^\n]*FleetRoute/)
})
