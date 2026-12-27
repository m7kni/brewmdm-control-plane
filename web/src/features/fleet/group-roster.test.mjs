import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { createServer } from 'vite'

let server
let roster
let groupsAPI
before(async () => {
  server = await createServer({
    server: { middlewareMode: true, ws: false },
    appType: 'custom',
  })
  roster = await server.ssrLoadModule('/src/features/fleet/group-roster.ts')
  groupsAPI = await server.ssrLoadModule(
    '/src/features/fleet/device-groups-api.ts',
  )
})
after(() => server.close())

const device = (id, serialNumber) => ({
  id,
  name: `Mac ${id}`,
  placement: null,
  liveness: 'current',
  authorityStatus: 'active',
  facts: { serialNumber },
})
const enrolment = (enrolmentId, serialNumber, correlation = 'none') => ({
  enrolmentId,
  serialNumber,
  correlation,
  deviceName: `Tablet ${enrolmentId}`,
  logicalName: null,
  modelFamily: 'iPad',
  modelName: null,
  productName: null,
})

// Two lists, each searched and paged as its route does.
function owner({ devices = [], enrolments = [], size = 2 }) {
  const reads = []
  const failing = new Set()
  const read = (list, rows, { search = '', cursor }, serial) => {
    reads.push({ list, search, cursor })
    if (failing.has(list)) throw new Error('unavailable')
    const found = rows.filter((row) =>
      serial(row).toLowerCase().includes(search.toLowerCase()),
    )
    const start = Number(cursor ?? 0)
    return {
      rows: found.slice(start, start + size),
      nextCursor: start + size < found.length ? String(start + size) : null,
    }
  }
  return {
    reads,
    failing,
    async listDevices(query) {
      const page = read(
        'agent',
        devices,
        query,
        (row) => row.facts.serialNumber,
      )
      return { items: page.rows, nextCursor: page.nextCursor }
    },
    async getMDMEnrolments(query) {
      const page = read('mdm', enrolments, query, (row) => row.serialNumber)
      return { enrolments: page.rows, nextCursor: page.nextCursor }
    },
  }
}

test('the member picker offers both lists and counts what it leaves out', async () => {
  const client = owner({
    devices: [device('a', 'SER-1'), device('b', 'SER-2')],
    enrolments: [
      enrolment('x', 'SER-3'),
      enrolment('y', 'SER-4', 'conflict'),
      enrolment('z', 'SER-5'),
    ],
  })
  const source = roster.groupRosterSource(client, { existing: ['b'] })
  const first = await source.read('')
  assert.deepEqual(
    first.options.map((option) => option.identifier),
    ['a', 'mdm:x'],
  )
  assert.deepEqual(first.leftOut, {
    'already in the group': 1,
    'with conflicting identity evidence': 1,
  })
  // Only the list that has another page is read again.
  const second = await first.more()
  assert.deepEqual(
    second.options.map((option) => option.identifier),
    ['mdm:z'],
  )
  assert.equal(second.more, null)
  assert.equal(client.reads.filter((read) => read.list === 'agent').length, 1)
})

test('a list that fails is said to be incomplete and is read again', async () => {
  const client = owner({
    devices: [device('a', 'SER-1')],
    enrolments: [enrolment('x', 'SER-3')],
  })
  client.failing.add('mdm')
  const first = await roster.groupRosterSource(client).read('')
  assert.equal(first.incomplete, true)
  assert.deepEqual(
    first.options.map((option) => option.identifier),
    ['a'],
  )
  client.failing.clear()
  const second = await first.more()
  assert.equal(second.incomplete, false)
  assert.deepEqual(
    second.options.map((option) => option.identifier),
    ['mdm:x'],
  )
  client.failing.add('agent').add('mdm')
  await assert.rejects(roster.groupRosterSource(client).read(''))
})

test('serial numbers are matched exactly and by search', async () => {
  const client = owner({
    devices: [
      device('a', 'SER-1'),
      device('b', 'SER-10'),
      device('c', 'SAME'),
      ...Array.from({ length: 9 }, (_, index) =>
        device(`w${index}`, `WIDE${index}`),
      ),
    ],
    enrolments: [
      enrolment('x', 'SAME'),
      enrolment('y', 'ODD', 'conflict'),
      enrolment('z', 'TAB-1'),
    ],
  })
  const review = await roster.matchRosterSerials(
    client,
    'ser-1\nSER-1\nSAME\nODD\nTAB-1\nNONE\nWIDE',
  )
  assert.deepEqual([...review.matched].sort(), ['a', 'mdm:z'])
  assert.deepEqual(review.options.map((option) => option.identifier).sort(), [
    'a',
    'mdm:z',
  ])
  assert.deepEqual(review.unmatched, ['NONE'])
  assert.deepEqual([...review.ambiguous].sort(), ['ODD', 'SAME', 'WIDE'])
  assert.deepEqual(review.unchecked, [])
})

test('a serial number that could not be checked is reported, never unmatched', async () => {
  const client = owner({ devices: [device('a', 'SER-1')] })
  client.failing.add('mdm')
  const review = await roster.matchRosterSerials(client, 'SER-1\nNONE')
  assert.deepEqual([...review.unchecked].sort(), ['NONE', 'SER-1'])
  assert.deepEqual(review.matched, [])
  assert.deepEqual(review.unmatched, [])
})

test('a long serial list reads both lists once instead of searching for each', async () => {
  const devices = Array.from({ length: 60 }, (_, index) =>
    device(`d${index}`, `LONG-${index}`),
  )
  const client = owner({ devices, size: 50 })
  const review = await roster.matchRosterSerials(
    client,
    devices.map((row) => row.facts.serialNumber).join('\n'),
  )
  assert.equal(review.matched.length, 60)
  assert.equal(client.reads.length, 3)
})

test('device-reported fact warning detects direct and transitive group dependencies', () => {
  const reportedGroupId = '11111111-1111-4111-8111-111111111111'
  const serverGroupId = '22222222-2222-4222-8222-222222222222'
  const groups = [
    {
      ownership: null,
      id: reportedGroupId,
      name: 'Reported macOS',
      description: null,
      kind: 'dynamic',
      currentRevision: 1,
      memberCount: 0,
      endpointCount: 0,
      deviceReportedMembership: true,
      createdAt: '2026-08-20T08:00:00Z',
      updatedAt: '2026-08-20T08:00:00Z',
    },
    {
      ownership: null,
      id: serverGroupId,
      name: 'London static',
      description: null,
      kind: 'static',
      currentRevision: 1,
      memberCount: 0,
      endpointCount: 0,
      createdAt: '2026-08-20T08:00:00Z',
      updatedAt: '2026-08-20T08:00:00Z',
    },
  ]
  const options = [
    { fact: 'os_version', operators: ['equals'] },
    { fact: 'department', operators: ['equals'] },
    { fact: 'assigned_directory_group', operators: ['present'] },
    {
      fact: 'custom_attribute.admin-id',
      operators: ['equals'],
      source: 'The value an admin set for this device.',
    },
    {
      fact: 'custom_attribute.agent-id',
      operators: ['equals'],
      source: 'The value the agent last reported for this custom attribute.',
    },
  ]
  assert.equal(
    groupsAPI.ruleUsesDeviceReportedFacts(
      { predicate: { fact: 'os_version', op: 'equals', value: '15.0' } },
      options,
      groups,
    ),
    true,
  )
  assert.equal(
    groupsAPI.ruleUsesDeviceReportedFacts(
      {
        any: [
          { predicate: { fact: 'department', op: 'equals', value: 'Ops' } },
          {
            predicate: {
              fact: 'device_group',
              op: 'equals',
              value: reportedGroupId,
            },
          },
        ],
      },
      options,
      groups,
    ),
    true,
  )
  assert.equal(
    groupsAPI.ruleUsesDeviceReportedFacts(
      {
        all: [
          { predicate: { fact: 'department', op: 'equals', value: 'Ops' } },
          {
            predicate: {
              fact: 'assigned_directory_group',
              op: 'present',
              value: 'eng',
            },
          },
          {
            predicate: {
              fact: 'custom_attribute.admin-id',
              op: 'equals',
              value: 'tier-1',
            },
          },
          {
            predicate: {
              fact: 'device_group',
              op: 'equals',
              value: serverGroupId,
            },
          },
        ],
      },
      options,
      groups,
    ),
    false,
  )
  assert.equal(
    groupsAPI.ruleUsesDeviceReportedFacts(
      {
        predicate: {
          fact: 'custom_attribute.agent-id',
          op: 'equals',
          value: 'yes',
        },
      },
      options,
      groups,
    ),
    true,
  )
})
