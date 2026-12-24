import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, ws: false },
})
const stepUp = await server.ssrLoadModule('/src/lib/step-up.ts')

test.after(async () => {
  await server.close()
})

const origin = 'https://console.example.test'
const refusal = () =>
  new Response(JSON.stringify({ error: 'step-up-required' }), {
    status: 403,
    headers: { 'Content-Type': 'application/json' },
  })

function erase(answers) {
  const sent = []
  const fetcher = stepUp.createStepUpFetch(
    async (request) => {
      sent.push([request.method, request.url, await request.clone().text()])
      const answer = answers[sent.length - 1]
      if (answer === undefined) throw new Error('sent too often')
      return answer()
    },
    async () => true,
    origin,
  )
  return {
    sent,
    run: () =>
      fetcher(`${origin}/api/v1/mdm/enrolments/e1/destructive-commands`, {
        method: 'POST',
        headers: { 'Idempotency-Key': 'erase-key-0001' },
        body: '{"command":"EraseDevice"}',
      }),
  }
}

// A retry follows only the server's definite pre-effect refusal. Once it has
// been sent, an answer that never arrives may mean it ran, so nothing sends it
// again.
test('a destructive action whose retry has an unknown outcome is never sent again', async () => {
  const action = erase([
    refusal,
    () => {
      throw new TypeError('network lost')
    },
  ])
  await assert.rejects(action.run(), /network lost/)
  assert.equal(action.sent.length, 2)
  assert.deepEqual(action.sent[0], action.sent[1])
})

test('an unknown first outcome is never confirmed or retried', async () => {
  const lost = erase([
    () => {
      throw new TypeError('network lost')
    },
  ])
  await assert.rejects(lost.run(), /network lost/)
  assert.equal(lost.sent.length, 1)
  const unavailable = erase([
    () =>
      new Response(JSON.stringify({ error: 'unavailable' }), {
        status: 503,
        headers: { 'Content-Type': 'application/json' },
      }),
  ])
  assert.equal((await unavailable.run()).status, 503)
  assert.equal(unavailable.sent.length, 1)
})

test('a retry refused again is handed back, not retried', async () => {
  const action = erase([refusal, refusal])
  assert.equal((await action.run()).status, 403)
  assert.equal(action.sent.length, 2)
})
