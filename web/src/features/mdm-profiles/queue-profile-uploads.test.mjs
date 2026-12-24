import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { queueProfileUploads } = await server.ssrLoadModule(
  '/src/features/mdm-profiles/queue-profile-uploads.ts',
)

test('a retry after a partial group failure replays the same key for the channels that already succeeded', async () => {
  const keys = new Map()
  const sent = []
  let failSecond = true
  const upload = async (id, key) => {
    sent.push([id, key])
    if (id === 'b' && failSecond) throw new Error('refused')
  }
  const first = await queueProfileUploads(['a', 'b', 'c'], keys, upload)
  assert.equal(first.queued, 2)
  assert.notEqual(first.failure, null)
  failSecond = false
  const second = await queueProfileUploads(['a', 'b', 'c'], keys, upload)
  assert.equal(second.queued, 3)
  assert.equal(second.failure, null)
  for (const id of ['a', 'b', 'c']) {
    const used = sent.filter(([sentId]) => sentId === id).map(([, key]) => key)
    assert.equal(new Set(used).size, 1, id + ' reused one key across the retry')
  }
  assert.equal(keys.size, 0, 'keys are cleared once every channel succeeded')
})
