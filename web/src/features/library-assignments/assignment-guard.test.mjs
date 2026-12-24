import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const mod = await server.ssrLoadModule(
  '/src/features/library-assignments/assignment-guard.ts',
)

test.after(async () => {
  await server.close()
})
const { assignmentRefusal } = mod

const sourceId = 'ce8604f2-eb44-448d-bd8d-32ea34c3da3f'
function choices(complete, count = 1) {
  return {
    sources: [],
    devices: [],
    groups: [],
    workloads: Array.from({ length: count }, (_, index) => ({
      id: `c0000000-0000-4000-8000-00000000000${index}`,
      kind: 'declaration',
      revision: '',
      sourceId,
      roles: [],
      includeGroups: [],
      excludeGroups: [],
      exceptions: {},
    })),
    complete,
    asOf: '2026-11-26T10:00:00Z',
  }
}

test('a truncated collection refuses item-level edits and names Group assignments', () => {
  const refusal = assignmentRefusal(choices(false, 0), 'declaration', sourceId)
  assert.equal(refusal?.reason, 'incomplete')
  assert.match(refusal.text, /Group assignments/)
})

test('a truncated collection refuses even when one workload is visible', () => {
  assert.equal(
    assignmentRefusal(choices(false), 'declaration', sourceId)?.reason,
    'incomplete',
  )
})

test('a complete collection allows one workload and refuses several', () => {
  assert.equal(assignmentRefusal(choices(true), 'declaration', sourceId), null)
  assert.equal(
    assignmentRefusal(choices(true, 2), 'declaration', sourceId)?.reason,
    'several',
  )
})
