import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const mod = await server.ssrLoadModule(
  '/src/features/brewfiles/brewfile-counts.ts',
)

test.after(async () => {
  await server.close()
})
const { brewfileCounts } = mod

function delivery(endpointId, policyRevision, applicationState, recordedAt) {
  return {
    endpointId,
    policyRevision,
    effectiveRevision: policyRevision,
    event: 'policy-delivered',
    selectorKind: 'fleet',
    recordedAt,
    applicationState,
    applicationReason: null,
    applicationAt: null,
    applicationSeenAt: null,
  }
}

test('a device still on an older revision after activation counts as pending', () => {
  const history = [
    delivery('a', 3, 'applied', '2026-11-01T10:00:00Z'),
    delivery('b', 3, 'applied', '2026-11-01T10:00:00Z'),
    delivery('b', 4, 'applied', '2026-11-02T10:00:00Z'),
    delivery('c', 3, 'failed', '2026-11-01T10:00:00Z'),
  ]
  // Revision 3 active: both applied devices are deployed.
  assert.deepEqual(brewfileCounts(history, 3), {
    deployed: 2,
    pending: 0,
    failed: 1,
  })
  // Revision 4 activated: only b has it. a is pending, c is still behind.
  assert.deepEqual(brewfileCounts(history, 4), {
    deployed: 1,
    pending: 2,
    failed: 0,
  })
})

test('a failure on the active revision still counts as failed', () => {
  const history = [delivery('a', 4, 'refused', '2026-11-02T10:00:00Z')]
  assert.deepEqual(brewfileCounts(history, 4), {
    deployed: 0,
    pending: 0,
    failed: 1,
  })
})

test('an item with no active revision keeps the newest delivery state', () => {
  const history = [delivery('a', 3, 'applied', '2026-11-01T10:00:00Z')]
  assert.deepEqual(brewfileCounts(history, null), {
    deployed: 1,
    pending: 0,
    failed: 0,
  })
})
