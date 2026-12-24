import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const mod = await server.ssrLoadModule(
  '/src/features/vetted-commands/latest-run-counts.ts',
)

test.after(async () => {
  await server.close()
})
const { latestRunText } = mod

function run(createdAt, outcomes) {
  return {
    id: createdAt,
    createdAt,
    results: outcomes.map((outcome) => ({ outcome })),
  }
}

test('a check with no run says so instead of counting zeros', () => {
  assert.equal(latestRunText({ runs: [] }), 'Not run yet')
})

test('counts come from the newest run whatever order the server lists runs in', () => {
  const check = {
    runs: [
      run('2026-11-02T00:00:00Z', ['passed', 'passed', 'failed', 'pending']),
      run('2026-11-01T00:00:00Z', ['failed', 'failed']),
    ],
  }
  assert.equal(latestRunText(check), '2 deployed, 1 pending, 1 failed')
})

test('timestamps compare as instants, not text, when fractional digits differ', () => {
  // Go omits trailing zeros: .1Z is 100 ms, earlier than .12Z, yet sorts later as text.
  const check = {
    runs: [
      run('2026-11-27T11:55:59.1Z', ['failed']),
      run('2026-11-27T11:55:59.12Z', ['passed']),
    ],
  }
  assert.equal(latestRunText(check), '1 deployed, 0 pending, 0 failed')
})

test('runs at the same instant keep the server newest-first order', () => {
  const check = {
    runs: [
      run('2026-11-27T11:55:59Z', ['passed']),
      run('2026-11-27T11:55:59.000Z', ['failed']),
    ],
  }
  assert.equal(latestRunText(check), '1 deployed, 0 pending, 0 failed')
})

test('unreachable devices are named apart and never counted as failed', () => {
  const check = {
    runs: [
      run('2026-11-02T00:00:00Z', ['passed', 'unreachable', 'unreachable']),
    ],
  }
  assert.equal(
    latestRunText(check),
    '1 deployed, 0 pending, 0 failed, 2 unreachable',
  )
})
