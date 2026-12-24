// Non-Web regression only: execute the real receiver with Vite/process edges
// stubbed. This starts no helper, socket or browser and is not browser evidence.
// Run with node --experimental-vm-modules --test web/test/p1-wire-server.test.mjs.
import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createContext, SourceTextModule, SyntheticModule } from 'node:vm'

async function receiver() {
  const sourceURL = new URL(
    '../e2e/fixtures/p1-wire-server.mjs',
    import.meta.url,
  )
  let middleware
  let ready
  const started = new Promise((resolve) => {
    ready = resolve
  })
  const signals = new Map()
  const context = createContext({
    URL,
    Buffer,
    console,
    setTimeout,
    clearTimeout,
    process: {
      // The receiver reads BREWMDM_E2E_PORT; unset means the default origin.
      env: {},
      exitCode: 0,
      once(name, fn) {
        signals.set(name, fn)
        if (name === 'SIGTERM') ready()
      },
      removeListener: (name) => signals.delete(name),
      exit: () => assert.fail('unexpected process exit'),
    },
  })
  const synthetic = (values) =>
    new SyntheticModule(
      Object.keys(values),
      function () {
        for (const [key, value] of Object.entries(values))
          this.setExport(key, value)
      },
      { context },
    )
  const module = new SourceTextModule(await readFile(sourceURL, 'utf8'), {
    context,
    identifier: sourceURL.href,
    initializeImportMeta: (meta) => {
      meta.url = sourceURL.href
    },
  })
  await module.link(async (specifier) => {
    if (specifier === 'vite')
      return synthetic({
        preview: async (config) => {
          for (const plugin of config.plugins)
            plugin.configurePreviewServer({
              middlewares: {
                use: (fn) => {
                  middleware = fn
                },
              },
            })
          return { httpServer: {}, close: async () => {} }
        },
      })
    if (specifier === 'node:url') return synthetic({ fileURLToPath })
    assert.ok(specifier.endsWith('.json'), 'only fixture imports are stubbed')
    return synthetic({
      default: JSON.parse(
        await readFile(new URL(specifier, sourceURL), 'utf8'),
      ),
    })
  })
  const evaluation = module.evaluate({ timeout: 1000 })
  await Promise.race([
    started,
    evaluation.then(() => assert.fail('receiver stopped before ready')),
  ])
  assert.equal(typeof middleware, 'function')
  return {
    async send(url, method, headers = {}, body = '') {
      const request = {
        url,
        method,
        headers,
        async *[Symbol.asyncIterator]() {
          if (body) yield body
        },
      }
      const result = {}
      const response = {
        writeHead: (status) => {
          result.status = status
        },
        end: (raw) => {
          result.body = JSON.parse(raw)
        },
      }
      await middleware(request, response, () =>
        assert.fail('unexpected middleware fallthrough'),
      )
      return result
    },
    async close() {
      await signals.get('SIGTERM')()
      await evaluation
      assert.equal(context.process.exitCode, 0)
    },
  }
}

async function assertIsolatedSessionWitnesses() {
  const wire = await receiver()
  try {
    const a = '11111111-1111-4111-8111-111111111111'
    const b = '22222222-2222-4222-8222-222222222222'
    const common = {
      'x-fleet-session-fixture': 'owner',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'cors',
    }
    const headers = (id) => ({ ...common, 'x-fleet-session-witness': id })
    const cookie = { cookie: '__Host-brewmdm-csrf=fleet-browser-csrf' }
    const observe = (id) =>
      wire.send(
        '/__p1wire/observation',
        'POST',
        {},
        JSON.stringify({ key: `/api/v1/session/${id}` }),
      )
    // Deterministic interleaving from the actual race: A has no cookie, then
    // B has one, then A reads before B. Neither read may consume B's state.
    assert.equal(
      (await wire.send('/api/v1/session', 'GET', headers(a))).status,
      200,
    )
    assert.equal(
      (
        await wire.send('/api/v1/session', 'GET', {
          ...headers(b),
          ...cookie,
        })
      ).status,
      200,
    )
    const firstA = await observe(a)
    assert.equal(
      firstA.status,
      200,
      'A must have its own request-derived witness',
    )
    assert.deepEqual(firstA.body, {
      key: `/api/v1/session/${a}`,
      method: 'GET',
      sameOrigin: true,
      cors: true,
      csrfHeaderAbsent: true,
      csrfCookiePresent: false,
      count: 1,
    })
    const firstB = await observe(b)
    assert.equal(firstB.status, 200, 'A must not delete B state')
    assert.deepEqual(firstB.body, {
      ...firstA.body,
      key: `/api/v1/session/${b}`,
      csrfCookiePresent: true,
    })
    assert.deepEqual(
      await observe(a),
      firstA,
      'reads must not consume evidence',
    )
    assert.deepEqual(await observe(b), firstB)
    // Within A, every negative must survive a later positive and prior reads.
    assert.equal(
      (
        await wire.send('/api/v1/session', 'GET', {
          ...headers(a),
          ...cookie,
          'sec-fetch-site': 'cross-site',
          'sec-fetch-mode': 'navigate',
          'x-csrf-token': 'unexpected-test-header',
        })
      ).status,
      200,
    )
    assert.equal(
      (
        await wire.send('/api/v1/session', 'GET', {
          ...headers(a),
          ...cookie,
        })
      ).status,
      200,
    )
    const finalA = await observe(a)
    assert.equal(finalA.status, 200)
    assert.deepEqual(finalA.body, {
      ...firstA.body,
      sameOrigin: false,
      cors: false,
      csrfHeaderAbsent: false,
      count: 3,
    })
    assert.deepEqual(
      await observe(b),
      firstB,
      'A negatives must not contaminate B',
    )
    assert.deepEqual(await observe(a), finalA, 'negative evidence must persist')
    assert.equal(
      (await observe('33333333-3333-4333-8333-333333333333')).status,
      409,
    )
    // Missing identity must refuse, not create the old shared path witness.
    assert.equal(
      (await wire.send('/api/v1/session', 'GET', common)).status,
      400,
    )
    assert.equal(
      (await wire.send('/api/v1/session', 'GET', headers('invalid'))).status,
      400,
    )
    assert.equal(
      (
        await wire.send(
          '/__p1wire/observation',
          'POST',
          {},
          JSON.stringify({ key: '/api/v1/session' }),
        )
      ).status,
      409,
    )
    // The ADE receiver is observational, not a production authorization mock.
    // A missing CSRF / cross-site request must remain a negative witness even
    // after a later valid request and repeated reads; another context stays true.
    const adePath = '/api/v1/mdm/ade-devices'
    const adeHeaders = (id) => ({
      ...headers(id),
      ...cookie,
      'x-ade-fixture-mode': 'observed',
      'x-csrf-token': 'fleet-browser-csrf',
    })
    const observeADE = (id) =>
      wire.send(
        '/__p1wire/observation',
        'POST',
        {},
        JSON.stringify({ key: `/api/v1/ade-wire/${id}${adePath}` }),
      )
    assert.equal(
      (
        await wire.send(adePath, 'GET', {
          ...adeHeaders(a),
          'x-csrf-token': undefined,
          'sec-fetch-site': 'cross-site',
        })
      ).status,
      200,
    )
    assert.equal((await wire.send(adePath, 'GET', adeHeaders(b))).status, 200)
    assert.equal((await wire.send(adePath, 'GET', adeHeaders(a))).status, 200)
    const adeA = await observeADE(a)
    assert.equal(adeA.status, 200)
    assert.equal(adeA.body.sameOrigin, false)
    assert.equal(adeA.body.csrfMatches, false)
    assert.equal(adeA.body.count, 2)
    assert.deepEqual(await observeADE(a), adeA)
    const adeB = await observeADE(b)
    assert.equal(adeB.status, 200)
    assert.equal(adeB.body.sameOrigin, true)
    assert.equal(adeB.body.cors, true)
    assert.equal(adeB.body.csrfMatches, true)
    assert.equal(adeB.body.forbiddenHeadersAbsent, true)
    assert.deepEqual(await observeADE(a), adeA)
  } finally {
    await wire.close()
  }
}

test(
  'fixed enrolment observations retain aggregated receiver headers while transient keys are consumed',
  { timeout: 5000 },
  async () => {
    const wire = await receiver()
    try {
      const detail = JSON.parse(
        await readFile(
          new URL(
            '../../internal/httpapi/testdata/mdm-enrolment-read/detail.json',
            import.meta.url,
          ),
          'utf8',
        ),
      )
      const paths = [
        '/api/v1/mdm/enrolment-rebind-refusals',
        '/api/v1/mdm/enrolments',
        `/api/v1/mdm/enrolments/${detail.enrolment.enrolmentId}`,
      ]
      const observe = (key) =>
        wire.send('/__p1wire/observation', 'POST', {}, JSON.stringify({ key }))
      for (const path of paths) {
        assert.equal(
          (
            await wire.send(path, 'GET', {
              'sec-fetch-site': 'cross-site',
              'sec-fetch-mode': 'navigate',
            })
          ).status,
          200,
        )
        const first = await observe(path)
        assert.equal(first.status, 200)
        assert.deepEqual(first.body, {
          method: 'GET',
          sameOrigin: false,
          cors: false,
          count: 1,
        })
        assert.deepEqual(
          await observe(path),
          first,
          `${path}: reads retain evidence`,
        )
        assert.equal(
          (
            await wire.send(path, 'GET', {
              'sec-fetch-site': 'same-origin',
              'sec-fetch-mode': 'cors',
            })
          ).status,
          200,
        )
        const aggregate = await observe(path)
        assert.equal(aggregate.status, 200)
        assert.deepEqual(
          aggregate.body,
          {
            ...first.body,
            count: 2,
          },
          `${path}: later valid headers cannot hide an earlier negative`,
        )
        assert.deepEqual(await observe(path), aggregate)
      }
      // Ordinary one-shot observations must still be consumed, not retained.
      const key = 'transient-editor-observation'
      assert.equal(
        (
          await wire.send(
            '/__p1wire/fixture',
            'POST',
            {},
            JSON.stringify({
              key,
              body: '{}',
              status: 202,
              json: { accepted: true },
            }),
          )
        ).status,
        200,
      )
      assert.equal(
        (
          await wire.send(
            '/api/v1/mdm/profile-editors/sysext',
            'POST',
            {
              'idempotency-key': key,
              'sec-fetch-site': 'same-origin',
              'sec-fetch-mode': 'cors',
              origin: 'http://127.0.0.1:4173',
            },
            '{}',
          )
        ).status,
        202,
      )
      assert.equal((await observe(key)).status, 200)
      assert.equal((await observe(key)).status, 409)
    } finally {
      await wire.close()
    }
  },
)

test(
  'session and ADE witnesses isolate contexts and retain every negative across reads',
  { timeout: 5000 },
  assertIsolatedSessionWitnesses,
)
