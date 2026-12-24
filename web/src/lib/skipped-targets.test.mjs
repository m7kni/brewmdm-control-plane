import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { parseSkippedTargets, skippedTargetsNotice } =
  await server.ssrLoadModule('/src/lib/skipped-targets.ts')

test('a skipped Linux device is counted and given its reason', () => {
  const skipped = parseSkippedTargets([
    { endpointId: 'device', reason: 'platform-unsupported' },
  ])
  assert.equal(
    skippedTargetsNotice(skipped),
    '1 Linux device skipped: this action is not available on Linux.',
  )
  assert.equal(parseSkippedTargets(undefined), undefined)
  assert.equal(skippedTargetsNotice(undefined), '')
  assert.throws(() => parseSkippedTargets([{ endpointId: 'device' }]))
})
