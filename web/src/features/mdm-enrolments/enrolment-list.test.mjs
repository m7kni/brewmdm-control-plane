import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const model = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/enrolment-list-model.ts',
)
const fleetPage = await server.ssrLoadModule(
  '/src/features/fleet/FleetPage.tsx',
)
const review = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/correlation-review-model.ts',
)
const devices = await server.ssrLoadModule(
  '/src/features/fleet/all-devices-model.ts',
)

const enrolment = (id, facts = {}) => ({
  enrolmentId: id,
  platform: 'ios',
  modelFamily: 'iPhone',
  osVersion: '26.1',
  state: 'active',
  correlation: 'pending',
  lastSeenAt: '2026-10-01T10:00:00Z',
  createdAt: '2026-10-01T09:00:00Z',
  enrolmentType: 'device',
  supervised: null,
  ade: false,
  bootstrapEscrow: 'absent',
  serialNumber: null,
  ...facts,
})

test('supervision that was never reported reads Not reported, never No', () => {
  assert.equal(model.supervisionLabel(null), 'Not reported')
  assert.equal(model.supervisionLabel(true), 'Yes')
  assert.equal(model.supervisionLabel(false), 'No')
})

test('every enrolment type, escrow state and correlation has operator wording', () => {
  assert.deepEqual(Object.keys(model.enrolmentTypeLabels).sort(), [
    'device',
    'shared-ipad',
    'user',
    'user-enrollment',
    'user-enrollment-device',
  ])
  assert.equal(model.bootstrapEscrowLabels.present, 'Escrowed')
  assert.equal(model.bootstrapEscrowLabels.absent, 'Not escrowed')
  assert.equal(model.bootstrapEscrowLabels['not-applicable'], 'Not applicable')
  assert.equal(model.correlationLabel('pending'), 'Pending / unknown')
  assert.equal(model.correlationLabel('conflict'), 'conflict')
  assert.equal(model.correlationLabel('high'), 'Suggested link')
  assert.equal(
    model.enrolmentPlatformLabel({ platform: 'ios', modelFamily: 'iPad' }),
    'iPadOS',
  )
  assert.equal(
    model.enrolmentPlatformLabel({ platform: null, modelFamily: null }),
    'Unknown',
  )
})

test('the list sorts the rows it was given by last contact in time order, not text order', () => {
  const rows = [
    enrolment('a', { lastSeenAt: '2026-10-01T10:00:00+01:00' }),
    enrolment('b', { lastSeenAt: '2026-10-01T09:30:00Z' }),
    enrolment('c', { lastSeenAt: '2026-10-02T00:00:00Z' }),
  ]
  const ids = (sort) =>
    model.sortEnrolments(rows, sort).map((item) => item.enrolmentId)
  assert.deepEqual(ids(null), ['a', 'b', 'c'])
  assert.deepEqual(ids({ key: 'lastSeenAt', direction: 'ascending' }), [
    'a',
    'b',
    'c',
  ])
  assert.deepEqual(ids({ key: 'lastSeenAt', direction: 'descending' }), [
    'c',
    'b',
    'a',
  ])
  // The input is never reordered in place.
  assert.deepEqual(
    rows.map((item) => item.enrolmentId),
    ['a', 'b', 'c'],
  )
})

test('OS versions sort by number, so 9 comes before 26', () => {
  const rows = [
    enrolment('a', { osVersion: '26.1' }),
    enrolment('b', { osVersion: '9.3' }),
    enrolment('c', { osVersion: null }),
  ]
  assert.deepEqual(
    model
      .sortEnrolments(rows, { key: 'osVersion', direction: 'ascending' })
      .map((item) => item.enrolmentId),
    ['c', 'b', 'a'],
  )
})

test('an MDM-only row in All devices shows the serial and the reported supervision', () => {
  const reported = enrolment('11111111-1111-4111-8111-111111111111', {
    serialNumber: 'SYNTHETIC-1',
    supervised: true,
  })
  const silent = enrolment('22222222-2222-4222-8222-222222222222', {
    serialNumber: null,
    supervised: null,
  })
  const unsupervised = enrolment('33333333-3333-4333-8333-333333333333', {
    supervised: false,
  })
  const rows = devices.mergeAllDevices({
    agents: [],
    mdm: [reported, silent, unsupervised],
    ade: [],
    compliance: null,
    groups: null,
  })
  const text = (row, key) => fleetPage.allDevicesCellText(row, key)
  assert.equal(text(rows[0], 'serialNumber'), 'SYNTHETIC-1')
  assert.equal(text(rows[1], 'serialNumber'), 'Not reported')
  assert.equal(text(rows[0], 'supervision'), 'Supervised')
  assert.equal(text(rows[1], 'supervision'), 'Unknown')
  assert.equal(text(rows[2], 'supervision'), 'Not supervised')
})

test('All devices search finds an MDM-only device by its serial', () => {
  const rows = devices.mergeAllDevices({
    agents: [],
    mdm: [
      enrolment('11111111-1111-4111-8111-111111111111', {
        serialNumber: 'SYNTHETIC-1',
      }),
      enrolment('22222222-2222-4222-8222-222222222222'),
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  const found = devices.filterDeviceCandidates(
    rows,
    { search: 'synthetic-1', agentOnly: false },
    null,
  )
  assert.deepEqual(
    found.map((row) => row.mdm.enrolmentId),
    ['11111111-1111-4111-8111-111111111111'],
  )
})

const channel = (facts = {}) => ({
  modelIdentifier: null,
  operatingSystem: null,
  osVersion: null,
  supportFlags: [],
  correlation: {
    status: 'uncorrelated',
    confidence: 'none',
    evaluatedAt: '2026-10-01T10:00:00Z',
    evidence: { basis: 'current-correlation-evaluation', tuple: 'unavailable' },
  },
  ...facts,
})

test('a correlation review row names the channel by what it reported, or says Not reported', () => {
  const rows = review.correlationReviewRows([
    channel({
      modelIdentifier: 'Mac15,3',
      operatingSystem: 'macOS',
      osVersion: '26.1',
    }),
    channel({ osVersion: '18.2' }),
    channel(),
  ])
  assert.deepEqual(
    rows.map((row) => row.channel),
    ['Mac15,3 · macOS · 26.1', '18.2', 'Not reported'],
  )
})

test('a correlation review row words the status and evidence, and keys rows apart', () => {
  const [first, second] = review.correlationReviewRows([
    channel(),
    channel({ correlation: { ...channel().correlation, status: 'conflict' } }),
  ])
  assert.equal(first.correlation, 'Uncorrelated')
  assert.equal(second.correlation, 'Conflict')
  assert.equal(first.evidence, 'current-correlation-evaluation · unavailable')
  assert.equal(first.evaluatedAt, '2026-10-01T10:00:00Z')
  assert.notEqual(first.key, second.key)
})
