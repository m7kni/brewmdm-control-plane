import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const {
  createBrewConfiguration,
  listBrewConfiguration,
  listBrewConfigurationEndpointStates,
} = await server.ssrLoadModule(
  '/src/features/brew-configuration/brew-configuration-api.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

async function withRequestStubs(handler, fn) {
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.fetch = handler
  try {
    return await fn()
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
}

test('brew configuration client keeps method, headers, credentials, cache setting and structured errors', async () => {
  const calls = []
  const sampleSet = {
    id: '11111111-1111-4111-8111-111111111111',
    revision: 1,
    targetGroup: null,
    document: {
      hashRevision: 'brewmdm.brew-configuration/v1',
      revision: 1,
      issuedAt: '2026-01-01T00:00:00Z',
      settings: [],
    },
    createdAt: '2026-01-01T00:00:00Z',
  }

  await withRequestStubs(
    async (path, init) => {
      calls.push({ path, init })
      if (path === '/api/v1/brew-configuration' && init.method === 'POST') {
        return new Response(JSON.stringify(sampleSet), { status: 201 })
      }
      return new Response(JSON.stringify({ items: [] }), { status: 200 })
    },
    async () => {
      await listBrewConfiguration()
      await listBrewConfigurationEndpointStates()
      await createBrewConfiguration(null, [])
    },
  )

  assert.equal(calls.length, 3)
  assert.equal(calls[0].path, '/api/v1/brew-configuration')
  assert.equal(calls[0].init.method, undefined)
  assert.equal(calls[0].init.credentials, 'same-origin')
  assert.equal(calls[0].init.cache, undefined)
  assert.deepEqual(calls[0].init.headers, {
    Accept: 'application/json',
    'X-CSRF-Token': 'fixture',
  })

  assert.equal(calls[1].path, '/api/v1/brew-configuration/effective')
  assert.equal(calls[1].init.method, undefined)
  assert.equal(calls[1].init.credentials, 'same-origin')
  assert.equal(calls[1].init.cache, undefined)
  assert.deepEqual(calls[1].init.headers, {
    Accept: 'application/json',
    'X-CSRF-Token': 'fixture',
  })

  assert.equal(calls[2].path, '/api/v1/brew-configuration')
  assert.equal(calls[2].init.method, 'POST')
  assert.equal(calls[2].init.credentials, 'same-origin')
  assert.equal(calls[2].init.cache, undefined)
  assert.deepEqual(calls[2].init.headers, {
    Accept: 'application/json',
    'Content-Type': 'application/json',
    'X-CSRF-Token': 'fixture',
  })

  await assert.rejects(
    () =>
      withRequestStubs(
        async () =>
          new Response(
            JSON.stringify({
              error: 'invalid-request',
              cause: 'Unknown configuration setting.',
            }),
            { status: 400 },
          ),
        () => createBrewConfiguration(null, []),
      ),
    (error) => {
      assert.ok(error instanceof ConsoleAPIError)
      assert.equal(error.cause.kind, 'http-status')
      assert.equal(error.cause.status, 400)
      assert.equal(error.cause.code, 'invalid-request')
      assert.equal(error.cause.detail, 'Unknown configuration setting.')
      return true
    },
  )
})
