import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const { changedParameters } = await server.ssrLoadModule(
  '/src/lib/url-parameters.ts',
)

test('changed parameters set, replace and remove only the names given', () => {
  const current = new URLSearchParams('search=curl&severity=high&other=kept')
  const next = changedParameters(current, {
    search: 'curl & tls',
    severity: '',
    signal: 'kev',
  })
  assert.equal(next.toString(), 'search=curl+%26+tls&other=kept&signal=kev')
  // The router's own copy is not changed underneath it.
  assert.equal(current.toString(), 'search=curl&severity=high&other=kept')
})
