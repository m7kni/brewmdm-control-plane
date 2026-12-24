import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  MDMPushOnboardingPage,
  PushCertificateRenewalNotice,
  certificateImportError,
} = await server.ssrLoadModule(
  '/src/features/mdm-onboarding/MDMPushOnboardingPage.tsx',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

const { getPushOnboardingStatus, importPushCertificate } =
  await server.ssrLoadModule(
    '/src/features/mdm-onboarding/mdm-onboarding-api.ts',
  )
const { readFile } = await import('node:fs/promises')
const captures = JSON.parse(
  await readFile(
    new URL(
      '../../../e2e/fixtures/mdm-push-status-captures.json',
      import.meta.url,
    ),
    'utf8',
  ),
).captures

async function withStatus(body, run) {
  const previousFetch = globalThis.fetch
  const previousDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=status-test-csrf' }
  globalThis.fetch = async (url, options) => {
    assert.equal(url, '/api/v1/mdm/onboarding/status')
    assert.equal(options.method, 'GET')
    assert.equal(options.credentials, 'same-origin')
    assert.equal(options.redirect, 'error')
    assert.equal(options.cache, 'no-store')
    assert.deepEqual(options.headers, { 'X-CSRF-Token': 'status-test-csrf' })
    assert.equal(options.body, undefined)
    return new Response(JSON.stringify(body), { status: 200 })
  }
  try {
    await run()
  } finally {
    globalThis.fetch = previousFetch
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  }
}

test('status GET uses only matching CSRF and parses the captured public projections', async () => {
  for (const name of [
    'missing',
    'pending',
    'active-pending',
    'expired-pending',
  ]) {
    const body = captures[name].capture.body
    await withStatus(body, async () =>
      assert.deepEqual(await getPushOnboardingStatus(), body),
    )
  }
})

test('status distinguishes host prerequisites from a missing push certificate', async () => {
  const body = {
    ...captures.missing.capture.body,
    readiness: {
      assetOriginConfigured: true,
      hostedAssetKeyLoaded: false,
      scepAuthorityReady: true,
      signingCredentialAvailable: false,
      pushCredentialReady: false,
    },
  }
  await withStatus(body, async () =>
    assert.deepEqual(await getPushOnboardingStatus(), body),
  )
  const leaked = { ...body, readiness: { ...body.readiness, file: '/private' } }
  await withStatus(leaked, async () =>
    assert.rejects(getPushOnboardingStatus()),
  )
})

test('status parser refuses unknown, missing, malformed and inconsistent metadata', async () => {
  const valid = captures['active-pending'].capture.body
  const cert = valid.certificate
  const values = [
    { ...valid, coordinate: 'not-public' },
    { certificate: null, pending: false },
    { ...valid, pending: 'true' },
    { ...valid, readAt: 'infinity' },
    { ...valid, readAt: '2026-02-30T00:00:00Z' },
    { ...valid, readAt: '2026-10-24T03:22:37+00:00' },
    { ...valid, certificate: { ...cert, certificate: 'not-public' } },
    { ...valid, certificate: { ...cert, status: 'healthy' } },
    { ...valid, certificate: { ...cert, status: 'expired' } },
    { ...valid, certificate: { ...cert, expiresAt: valid.readAt } },
    { ...valid, certificate: { ...cert, expiresAt: '0001-01-01T00:00:00Z' } },
    { ...valid, certificate: { ...cert, topic: 'not-push' } },
    { ...valid, certificate: { ...cert, accountHint: '' } },
    { ...valid, certificate: { ...cert, accountHint: 'bad\nline' } },
    { ...valid, certificate: { ...cert, accountHint: 'é'.repeat(129) } },
    {
      ...valid,
      certificate: {
        status: cert.status,
        topic: cert.topic,
        expiresAt: cert.expiresAt,
      },
    },
  ]
  for (const value of values)
    await withStatus(value, async () =>
      assert.rejects(getPushOnboardingStatus()),
    )
})

test('status classification preserves database microseconds and equality; null hint stays null', async () => {
  const valid = captures['active-pending'].capture.body
  for (const [expiresAt, status] of [
    ['2026-10-24T03:22:37.123455Z', 'expired'],
    ['2026-10-24T03:22:37.123456Z', 'expired'],
    ['2026-10-24T03:22:37.123457Z', 'active'],
  ]) {
    const body = {
      ...valid,
      readAt: '2026-10-24T03:22:37.123456Z',
      certificate: {
        ...valid.certificate,
        expiresAt,
        status,
        accountHint: null,
      },
    }
    await withStatus(body, async () =>
      assert.deepEqual(await getPushOnboardingStatus(), body),
    )
  }
})

test('certificate import preserves the distinct refusal through the real API parser', async () => {
  const previousFetch = globalThis.fetch
  const previousDocument = globalThis.document
  const previousWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=import-csrf' }
  globalThis.window = { location: { origin: 'https://instance.example' } }
  try {
    for (const code of ['mdm-push-topic-changed', 'invalid-state']) {
      globalThis.fetch = async (url, options) => {
        assert.equal(
          url,
          '/api/v1/mdm/onboarding/11111111-1111-4111-8111-111111111111/certificate',
        )
        assert.equal(options.method, 'POST')
        assert.equal(options.headers['X-CSRF-Token'], 'import-csrf')
        assert.equal(options.credentials, 'same-origin')
        assert.equal(options.redirect, 'error')
        return new Response(
          JSON.stringify({
            error: code,
            cause: 'Certificate refused.',
            retryable: false,
          }),
          { status: 409 },
        )
      }
      await assert.rejects(
        importPushCertificate(
          '11111111-1111-4111-8111-111111111111',
          new Uint8Array([1, 2, 3]),
          'owner@example.test',
        ),
        (error) => {
          assert.equal(error.cause.code, code)
          assert.equal(
            /topic/.test(certificateImportError(error)),
            code === 'mdm-push-topic-changed',
          )
          return true
        },
      )
    }
  } finally {
    globalThis.fetch = previousFetch
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
    if (previousWindow === undefined) delete globalThis.window
    else globalThis.window = previousWindow
  }
})

test.after(async () => {
  await server.close()
})

test('push onboarding explains the verified customer gate and saved recovery state', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const markup = renderToStaticMarkup(createElement(MDMPushOnboardingPage))

  assert.match(markup, /verified customer/)
  assert.match(markup, /pending request remains saved/)
  assert.match(markup, /Recover pending request/)
  assert.doesNotMatch(markup, /committed/)
})

test('renewal explains before upload and on refusal why a topic-changing certificate is refused', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const topic = 'com.apple.mgmt.External.renewal-topic'
  const notice = renderToStaticMarkup(
    createElement(PushCertificateRenewalNotice, { topic }),
  )
  assert.match(notice, /Renew this certificate/)
  assert.ok(notice.includes(`must keep the topic ${topic}`))
  assert.match(notice, /different topic is refused/)
  assert.match(notice, /every enrolled device unmanaged until it re-enrols/)

  const refused = certificateImportError(
    ConsoleAPIError.fromHTTPStatus(409, { code: 'mdm-push-topic-changed' }),
  )
  assert.match(refused, /was refused/)
  assert.match(
    refused,
    /topic differs from the recorded topic is always refused/,
  )
  assert.match(refused, /every enrolled device is bound to that topic/)
  assert.match(refused, /Managed Apple Account recorded for it/)
  for (const code of [null, 'invalid-state', 'unknown-code']) {
    assert.doesNotMatch(
      certificateImportError(ConsoleAPIError.fromHTTPStatus(409, { code })),
      /topic/,
    )
  }
  assert.doesNotMatch(
    certificateImportError(ConsoleAPIError.fromHTTPStatus(503)),
    /topic/,
  )
})
