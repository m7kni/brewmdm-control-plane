import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const { saveBinding } = await server.ssrLoadModule(
  '/src/features/mdm-baseline/mdm-baseline-api.ts',
)
const { listServiceCertificates } = await server.ssrLoadModule(
  '/src/features/mdm-service-certificates/service-certificates-api.ts',
)
const { getRemediationSettings } = await server.ssrLoadModule(
  '/src/features/remediation/remediation-api.ts',
)
const { listEndpointSecrets } = await server.ssrLoadModule(
  '/src/features/endpoint-secrets/endpoint-secrets-api.ts',
)
const { listBrewConfiguration } = await server.ssrLoadModule(
  '/src/features/brew-configuration/brew-configuration-api.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { subscribeUnauthenticated } = await server.ssrLoadModule(
  '/src/lib/session-signal.ts',
)

function browser(t, cookie, fetch) {
  const originalDocument = Object.getOwnPropertyDescriptor(
    globalThis,
    'document',
  )
  globalThis.document = { cookie }
  t.after(() => {
    if (originalDocument)
      Object.defineProperty(globalThis, 'document', originalDocument)
    else delete globalThis.document
  })
  return t.mock.method(globalThis, 'fetch', fetch)
}

const cookie = '__Host-brewmdm-csrf=synthetic-csrf'
const binding = { values: [], pppc: [] }
const bindingSummary = {
  revision: 2,
  values: 0,
  grants: 0,
  createdAt: '2026-10-30T10:00:00Z',
}
const remediation = {
  globalEnabled: false,
  minimumSeverity: 'high',
  minimumConfidence: 0.8,
  minimumDwellSeconds: 3600,
  maximumEvidenceAgeSeconds: 86400,
  remediateKnownExploited: false,
  manualHalted: false,
  failureHalted: false,
  revision: 2,
  items: [],
  promotedRings: [],
  excludedPackages: [],
  excludedGroupIds: [],
}

for (const [name, call, path, cache, reply, result, extra = {}] of [
  [
    'baseline binding',
    () => saveBinding(binding),
    '/api/v1/mdm/baseline/bindings',
    'no-store',
    bindingSummary,
    bindingSummary,
    {
      method: 'PUT',
      body: binding,
      headers: { 'content-type': 'application/json' },
    },
  ],
  [
    'service certificates',
    listServiceCertificates,
    '/api/v1/mdm/service-certificates',
    'no-store',
    { format: 'brewmdm.mdm-service-certificates.v1', configurations: [] },
    [],
  ],
  [
    'background remediation',
    () => getRemediationSettings({ background: true }),
    '/api/v1/remediation',
    undefined,
    remediation,
    { ...remediation, enabled: false },
    { headers: { 'x-brewmdm-background': '1' } },
  ],
  [
    'endpoint secrets',
    listEndpointSecrets,
    '/api/v1/endpoint-secrets',
    undefined,
    { items: [] },
    [],
  ],
  [
    'brew configuration control',
    listBrewConfiguration,
    '/api/v1/brew-configuration',
    undefined,
    { items: [] },
    [],
    { redirect: undefined },
  ],
]) {
  test(`authenticated request contract: ${name}`, async (t) => {
    const fetch = browser(t, cookie, async () => Response.json(reply))
    assert.deepEqual(await call(), result)
    assert.equal(fetch.mock.callCount(), 1)
    const [url, init] = fetch.mock.calls[0].arguments
    assert.equal(url, path)
    assert.equal(init.method, extra.method)
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.redirect, { redirect: 'error', ...extra }.redirect)
    assert.equal(init.cache, cache)
    assert.deepEqual(Object.fromEntries(new Headers(init.headers)), {
      accept: 'application/json',
      'x-csrf-token': 'synthetic-csrf',
      ...extra.headers,
    })
    if (extra.body) assert.deepEqual(JSON.parse(init.body), extra.body)
    else assert.equal(init.body, undefined)
  })
}

test('authenticated request contract: missing CSRF refuses locally and HTTP 401 stays a request error', async (t) => {
  const fetch = browser(t, '', async () =>
    Response.json({ error: 'unauthenticated' }, { status: 401 }),
  )
  const listener = t.mock.fn()
  t.after(subscribeUnauthenticated(listener))
  const is401 = (error, code) =>
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 401 &&
    error.cause.code === code

  await assert.rejects(listEndpointSecrets, (error) => is401(error, null))
  assert.equal(fetch.mock.callCount(), 0)
  globalThis.document.cookie = cookie
  await assert.rejects(listEndpointSecrets, (error) =>
    is401(error, 'unauthenticated'),
  )
  assert.equal(fetch.mock.callCount(), 1)
  assert.equal(listener.mock.callCount(), 0)
})

test('authenticated request contract: a transport rejection is not remapped', async (t) => {
  const rejection = new TypeError('synthetic network failure')
  browser(t, cookie, async () => {
    throw rejection
  })
  await assert.rejects(listServiceCertificates, (error) => error === rejection)
})
