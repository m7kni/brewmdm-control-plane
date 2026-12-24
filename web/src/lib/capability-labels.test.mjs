import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { capabilityKeys } = await server.ssrLoadModule('/src/auth-client.ts')
const { capabilityLabel } = await server.ssrLoadModule(
  '/src/lib/capability-labels.ts',
)

test('every permission has plain words', () => {
  for (const capability of capabilityKeys) {
    assert.ok(capabilityLabel(capability), capability)
  }
  assert.equal(capabilityLabel('not.a.capability'), null)
})
