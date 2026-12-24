import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const target = await server.ssrLoadModule(
  '/src/features/mdm-configuration/import-target.ts',
)

const agentId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
const otherAgentId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'
const enrolmentId = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc'
const otherEnrolmentId = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
const groupId = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'

const agent = (id, name, extra = {}) => ({
  id,
  name,
  authorityStatus: 'active',
  mdmEnrolment: { status: 'enrolled', supervised: null },
  ddmFacts: null,
  ...extra,
})
const enrolment = (id, modelFamily, state = 'active') => ({
  enrolmentId: id,
  modelFamily,
  state,
})

// A device read that carries one correlated device channel, as the device
// detail does, for loadDeviceMDMIdentity.
const mdmRead = (id) => ({
  mdm: {
    status: 'observed',
    correlation: { status: 'verified' },
    declarative: {
      status: 'observed',
      channels: [{ channel: 'device', enrolmentId: id }],
    },
  },
})
const owner = (byDevice) => ({
  getDeviceMDM: async (deviceId) => {
    const id = byDevice[deviceId]
    if (id === undefined) throw new Error('no MDM')
    return id === null
      ? { mdm: { status: 'unavailable', declarative: { channels: [] } } }
      : mdmRead(id)
  },
})
test('devices are offered by name, an enrolment an agent already names once, and none by bare id', () => {
  const options = target.buildImportDevices(
    [
      agent(otherAgentId, 'Zed Mac'),
      agent(agentId, 'Alice Mac', {
        ddmFacts: { enrolmentId, deviceFacts: {} },
      }),
      agent('99999999-9999-4999-8999-999999999999', 'No MDM', {
        mdmEnrolment: null,
      }),
    ],
    [
      enrolment(enrolmentId, 'Mac'),
      enrolment(otherEnrolmentId, 'iPad'),
      enrolment('12345678-1234-4234-8234-123456789012', 'iPad', 'retired'),
    ],
  )
  assert.deepEqual(
    options.map((option) => option.name),
    ['Alice Mac', 'iPad', 'Zed Mac'],
  )
})

test('a device resolves to its one MDM enrolment, and one without a channel is refused', async () => {
  const [alice] = target.buildImportDevices([agent(agentId, 'Alice Mac')], [])
  const resolved = await target.resolveImportSelection(
    owner({ [agentId]: enrolmentId }),
    alice,
  )
  assert.deepEqual(resolved, {
    kind: 'device',
    name: 'Alice Mac',
    enrolmentId,
  })
  const refused = await target.resolveImportSelection(
    owner({ [agentId]: null }),
    alice,
  )
  assert.match(refused.refusal, /Alice Mac has no MDM device channel/u)
  const [ipad] = target.buildImportDevices(
    [],
    [enrolment(otherEnrolmentId, 'iPad')],
  )
  const direct = await target.resolveImportSelection(owner({}), ipad)
  assert.equal(direct.enrolmentId, otherEnrolmentId)
})

test('a named group resolves to standing intent without a device read', async () => {
  const design = { key: 'group:' + groupId, id: groupId, name: 'Design' }
  const resolved = await target.resolveImportSelection(
    { getDeviceMDM: () => assert.fail('a group must not resolve a device') },
    design,
  )
  assert.deepEqual(resolved, { kind: 'group', name: 'Design', groupId })
})

test('one failed device read is flagged as partial, both as failed, neither as neither', async () => {
  const page = { items: [], nextCursor: null }
  const ok = {
    listDevices: async () => ({
      items: [agent(agentId, 'Alice Mac')],
      nextCursor: null,
    }),
    getMDMEnrolments: async () => ({
      enrolments: [enrolment(otherEnrolmentId, 'iPad')],
      nextCursor: null,
    }),
  }
  const boom = async () => {
    throw new Error('read failed')
  }
  const groupsApi = { list: async () => page }
  const both = await target.loadImportTargets(ok, groupsApi)
  assert.equal(both.devicesPartial, false)
  assert.equal(both.devicesFailed, false)
  const noAgents = await target.loadImportTargets(
    { ...ok, listDevices: boom },
    groupsApi,
  )
  assert.equal(noAgents.devicesPartial, true)
  assert.equal(noAgents.devicesFailed, false)
  const noEnrolments = await target.loadImportTargets(
    { ...ok, getMDMEnrolments: boom },
    groupsApi,
  )
  assert.equal(noEnrolments.devicesPartial, true)
  assert.equal(noEnrolments.devicesFailed, false)
  const neither = await target.loadImportTargets(
    { listDevices: boom, getMDMEnrolments: boom },
    groupsApi,
  )
  assert.equal(neither.devicesFailed, true)
  assert.equal(neither.devicesPartial, false)
})

test('the import page targets a device or group by name and keeps no pasted enrolment id field', async () => {
  const source = await readFile(
    new URL('../mdm-profiles/MDMProfilesPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(source, /<ProfileImportTarget/u)
  assert.doesNotMatch(source, /label="Enrolment ID"/u)
  assert.doesNotMatch(source, /setEnrolmentId\(/u)
})
