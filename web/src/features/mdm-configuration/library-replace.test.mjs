import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const replace = await server.ssrLoadModule(
  '/src/features/mdm-configuration/library-replace.ts',
)
const client = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-client.ts',
)
const api = await server.ssrLoadModule(
  '/src/features/mdm-profiles/mdm-profiles-api.ts',
)

const previous = '11111111-1111-4111-8111-111111111111'
const next = '22222222-2222-4222-8222-222222222222'
const workloadId = '33333333-3333-4333-8333-333333333333'
const standingId = '44444444-4444-4444-8444-444444444444'
const groupId = '55555555-5555-4555-8555-555555555555'

const replacement = (reinstall) => ({
  profileId: next,
  revision: 2,
  previousProfileId: previous,
  reinstall,
  workloads: [workloadId],
  standingAssignments: [standingId],
})
const workload = {
  id: workloadId,
  kind: 'profile',
  revision: 'sha256:earlier',
  sourceId: previous,
  roles: ['server'],
  includeGroups: [groupId],
  excludeGroups: [],
  exceptions: { [standingId]: false },
}
function recorder(publishable = true) {
  const calls = []
  return {
    calls,
    preview: async (workloads) => {
      calls.push(['preview', workloads])
      return {
        id: 'preview-1',
        publishable,
        counts: { unknown: 1, conflicting: 0 },
      }
    },
    publish: async (id, reason) => {
      calls.push(['publish', id, reason])
    },
    repin: async (assignment, profile, key) => {
      calls.push(['repin', assignment, profile, key])
    },
  }
}

test('newly assigned only republishes the workload and keeps the standing pin', async () => {
  const only = replacement(false)
  const steps = replace.carrySteps(only)
  assert.deepEqual(steps, [{ kind: 'workload', id: workloadId }])
  const fake = recorder()
  assert.deepEqual(
    await replace.carryReplacement(only, steps, [workload], fake),
    [],
  )
  assert.deepEqual(fake.calls, [
    ['preview', [{ ...workload, revision: '', sourceId: next }]],
    ['publish', 'preview-1', ''],
  ])
})

test('reinstall on all also re-pins the standing assignment', async () => {
  const all = replacement(true)
  const steps = replace.carrySteps(all)
  assert.deepEqual(steps, [
    { kind: 'workload', id: workloadId },
    { kind: 'standing', id: standingId },
  ])
  const fake = recorder()
  assert.deepEqual(
    await replace.carryReplacement(all, steps, [workload], fake),
    [],
  )
  assert.deepEqual(fake.calls.at(-1), [
    'repin',
    standingId,
    next,
    `library-repin-${standingId}-${next}`,
  ])
})

test('an unpublishable preview is reported and never published', async () => {
  const fake = recorder(false)
  const failures = await replace.carryReplacement(
    replacement(true),
    [{ kind: 'workload', id: workloadId }],
    [workload],
    fake,
  )
  assert.equal(failures.length, 1)
  assert.match(failures[0].text, /1 unknown and 0 conflicting/)
  assert.equal(
    fake.calls.some(([call]) => call === 'publish'),
    false,
  )
})

test('a missing workload and a failed re-pin are owed, not dropped', async () => {
  const fake = recorder()
  fake.repin = async () => {
    throw new Error('refused')
  }
  const failures = await replace.carryReplacement(
    replacement(true),
    replace.carrySteps(replacement(true)),
    [],
    fake,
  )
  assert.deepEqual(
    failures.map((failure) => failure.step),
    replace.carrySteps(replacement(true)),
  )
})

test('the replacement receipt is parsed strictly', () => {
  const receipt = replacement(false)
  assert.deepEqual(api.parseLibraryReplacement(receipt), receipt)
  for (const broken of [
    { ...receipt, revision: 1 },
    { ...receipt, previousProfileId: next },
    { ...receipt, workloads: ['not-a-uuid'] },
    { ...receipt, extra: true },
    { ...receipt, reinstall: 'false' },
  ])
    assert.throws(() => api.parseLibraryReplacement(broken))
})

test('a library profile carries its current revision number', () => {
  const item = {
    kind: 'profile',
    id: next,
    identifier: 'com.example.library',
    name: 'Library',
    class: 'profile',
    type: null,
    payloadTypes: ['com.apple.wifi.managed'],
    revisionId: next,
    revisionCount: 2,
    updatedAt: '2026-12-12T10:00:00Z',
    targets: {
      total: 0,
      ok: 0,
      warn: 0,
      fail: 0,
      withdrawing: 0,
      unactivated: 0,
    },
    layerAssignments: { groups: 0, devices: 0, groupNames: [] },
    worst: 'INFO',
  }
  const read = (items) =>
    client.parseLibrary({
      status: 'complete',
      readAt: '2026-12-12T10:00:00Z',
      items,
    })
  assert.equal(
    read([{ ...item, libraryRevision: 2 }]).items[0].libraryRevision,
    2,
  )
  assert.equal(Object.hasOwn(read([item]).items[0], 'libraryRevision'), false)
  assert.throws(() => read([{ ...item, libraryRevision: 0 }]))
  assert.throws(() =>
    read([{ ...item, libraryRevision: 2, editorKind: 'pppc' }]),
  )
})
