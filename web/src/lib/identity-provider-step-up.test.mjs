import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const idp = await server.ssrLoadModule('/src/lib/identity-provider-step-up.ts')
const elevation = await server.ssrLoadModule('/src/lib/session-elevation.ts')
const stepUp = await server.ssrLoadModule('/src/lib/step-up.ts')

test.after(async () => {
  await server.close()
})

function memoryStorage() {
  const values = new Map()
  return {
    getItem: (key) => (values.has(key) ? values.get(key) : null),
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key),
    values,
  }
}

function fakeChannel() {
  const channel = {
    onmessage: null,
    closed: false,
    close() {
      channel.closed = true
    },
  }
  return channel
}

function startedAttempt(authorizationUrl = 'https://idp.example.test/a') {
  return {
    authorizationUrl,
    attemptRef: '33333333-3333-4333-8333-333333333333',
  }
}

function environment(overrides = {}) {
  const channel = fakeChannel()
  const assigned = []
  const popup = {
    location: { href: 'about:blank' },
    closed: false,
    close() {
      popup.closed = true
    },
  }
  return {
    channel,
    assigned,
    popup,
    env: {
      openPopup: () => popup,
      channel: () => channel,
      assign: (url) => assigned.push(url),
      storage: memoryStorage(),
      returnTo: () => '/devices/abc?tab=security',
      nonce: () => 'return-nonce-0123456789ab',
      timeoutMs: 1000,
      ...overrides,
    },
  }
}

test('the popup goes to the provider and the step-up resolves on the channel outcome', async () => {
  const { env, channel, popup } = environment()
  const nonces = []
  const cancelled = []
  const controller = new AbortController()
  const running = idp.stepUpWithIdentityProvider(
    async (nonce) => {
      nonces.push(nonce)
      return startedAttempt(
        'https://idp.example.test/authorize?prompt=login&max_age=0',
      )
    },
    env,
    {
      signal: controller.signal,
      settle: async (ref) => {
        cancelled.push(ref)
        return 'already-settled'
      },
      report: () => {},
    },
  )
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(
    popup.location.href,
    'https://idp.example.test/authorize?prompt=login&max_age=0',
  )
  channel.onmessage({
    data: idp.stepUpChannelMessage('confirmed', 'return-nonce-0123456789ab'),
  })
  assert.equal(await running, 'confirmed')
  assert.equal(channel.closed, true)
  controller.abort()
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(cancelled, [], 'a confirmed attempt needs no cancellation')
  // A popup attempt carries its own nonce, which the server echoes back.
  assert.deepEqual(nonces, ['return-nonce-0123456789ab'])
})

// Two tabs waiting on the provider both hear every callback on the channel:
// each accepts only the message of its own attempt.
test("a popup attempt ignores another attempt's outcome on the channel", async () => {
  const { env, channel } = environment()
  const running = idp.stepUpWithIdentityProvider(
    async () => startedAttempt(),
    env,
  )
  await new Promise((resolve) => setImmediate(resolve))
  const settled = Symbol('pending')
  const waiting = () =>
    Promise.race([
      running,
      new Promise((resolve) => setTimeout(() => resolve(settled), 5)),
    ])
  // Another tab's popup or a return page without a nonce.
  for (const data of [
    {
      type: 'brewmdm-step-up',
      result: 'confirmed',
      nonce: 'other-tab-nonce-0123456789',
    },
    { type: 'brewmdm-step-up', result: 'confirmed', nonce: null },
    { type: 'brewmdm-step-up', result: 'confirmed' },
  ]) {
    channel.onmessage({ data })
    assert.equal(await waiting(), settled, 'still waiting for its own attempt')
    assert.equal(channel.closed, false)
  }
  channel.onmessage({
    data: idp.stepUpChannelMessage('cancelled', 'return-nonce-0123456789ab'),
  })
  assert.equal(await running, 'cancelled')
  assert.equal(channel.closed, true)
})

test('an unrelated message is ignored and an unknown result is a failure', async () => {
  const { env, channel } = environment()
  const running = idp.stepUpWithIdentityProvider(
    async () => startedAttempt(),
    env,
  )
  await new Promise((resolve) => setImmediate(resolve))
  channel.onmessage({
    data: {
      type: 'something-else',
      result: 'confirmed',
      nonce: 'return-nonce-0123456789ab',
    },
  })
  channel.onmessage({
    data: {
      type: 'brewmdm-step-up',
      result: 'granted',
      nonce: 'return-nonce-0123456789ab',
    },
  })
  assert.equal(await running, 'failed')
})

test('a provider without auth_time is reported with its own message', async () => {
  const { env, channel } = environment()
  const running = idp.stepUpWithIdentityProvider(
    async () => startedAttempt(),
    env,
  )
  await new Promise((resolve) => setImmediate(resolve))
  channel.onmessage({
    data: idp.stepUpChannelMessage(
      'auth-time-missing',
      'return-nonce-0123456789ab',
    ),
  })
  const outcome = await running
  assert.equal(outcome, 'auth-time-missing')
  assert.match(idp.identityProviderOutcomeMessage(outcome), /auth_time/)
})

test('an unconfirmed provider result leaves the exact attempt available for cancellation', async (t) => {
  for (const result of ['cancelled', 'failed', 'auth-time-missing']) {
    await t.test(result, async () => {
      const { env, channel, popup } = environment()
      const controller = new AbortController()
      const attempt = startedAttempt()
      const cancelled = []
      const reports = []
      const running = idp.stepUpWithIdentityProvider(async () => attempt, env, {
        signal: controller.signal,
        settle: async (ref) => {
          cancelled.push(ref)
          return 'cancelled'
        },
        report: (outcome) => reports.push(outcome),
      })
      await new Promise((resolve) => setImmediate(resolve))
      channel.onmessage({ data: idp.stepUpChannelMessage(result, env.nonce()) })
      assert.equal(await running, result)
      assert.equal(popup.closed, true)
      assert.equal(channel.closed, true)
      assert.equal(channel.onmessage, null)
      assert.deepEqual(cancelled, [], 'closing the browser is not settlement')

      controller.abort()
      await new Promise((resolve) => setImmediate(resolve))
      assert.deepEqual(cancelled, [attempt.attemptRef])
      assert.deepEqual(reports, ['cancelled'])
    })
  }
})

test('a blocked popup leaves the console open and does not start a provider attempt', async () => {
  const { env, assigned } = environment({ openPopup: () => null })
  let attempts = 0
  const outcome = await idp.stepUpWithIdentityProvider(async () => {
    attempts++
    return startedAttempt('https://idp.example.test/authorize')
  }, env)
  assert.equal(outcome, 'popup-blocked')
  assert.equal(attempts, 0)
  assert.deepEqual(assigned, [])
  assert.equal(env.storage.values.size, 0)
})

test('cancelling while start is pending closes the popup and settles the late attempt', async () => {
  const { env, popup } = environment()
  const controller = new AbortController()
  const attemptRef = '33333333-3333-4333-8333-333333333333'
  let started
  const start = new Promise((resolve) => {
    started = resolve
  })
  const cancelled = []
  const running = idp.stepUpWithIdentityProvider(() => start, env, {
    signal: controller.signal,
    settle: async (ref) => {
      cancelled.push(ref)
      return 'cancelled'
    },
    report: () => {},
  })

  controller.abort()
  started({ authorizationUrl: 'https://idp.example.test/a', attemptRef })
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(popup.closed, true)
  assert.equal(popup.location.href, 'about:blank')
  assert.deepEqual(cancelled, [attemptRef])
  assert.equal(await running, 'cancelled')
})

test('an elapsed browser wait times out and only settles a late start', async (t) => {
  t.mock.timers.enable({ apis: ['setTimeout', 'Date'] })
  const { env, popup } = environment()
  let started
  const start = new Promise((resolve) => {
    started = resolve
  })
  const settled = []
  const reports = []
  const running = idp.stepUpWithIdentityProvider(() => start, env, {
    signal: new AbortController().signal,
    settle: async (ref) => {
      settled.push(ref)
      return 'already-settled'
    },
    report: (outcome) => reports.push(outcome),
  })

  t.mock.timers.tick(env.timeoutMs)
  assert.equal(await running, 'timed-out')
  assert.equal(popup.closed, true)
  assert.deepEqual(reports, ['unconfirmed'])
  started(startedAttempt())
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(popup.location.href, 'about:blank')
  assert.deepEqual(settled, [startedAttempt().attemptRef])
  assert.deepEqual(reports, ['unconfirmed', 'already-settled'])
})

test('a resumed tab rejects a matching callback past the browser deadline', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] })
  const { env, channel, popup } = environment()
  const running = idp.stepUpWithIdentityProvider(
    async () => startedAttempt(),
    env,
  )
  await new Promise((resolve) => setImmediate(resolve))
  t.mock.timers.setTime(Date.now() + env.timeoutMs)
  channel.onmessage({
    data: idp.stepUpChannelMessage('confirmed', env.nonce()),
  })
  assert.equal(await running, 'timed-out')
  assert.equal(channel.closed, true)
  assert.equal(popup.closed, true)
})

test('a failed start closes the popup and fails', async () => {
  const { env, popup } = environment()
  const outcome = await idp.stepUpWithIdentityProvider(async () => {
    throw new Error('refused')
  }, env)
  assert.equal(outcome, 'failed')
  assert.equal(popup.closed, true)
})

test('cancelling an open ceremony detaches its listener and reports a lost reply as unconfirmed', async () => {
  const { env, channel, popup } = environment()
  const controller = new AbortController()
  const reports = []
  const running = idp.stepUpWithIdentityProvider(
    async () => startedAttempt(),
    env,
    {
      signal: controller.signal,
      settle: (ref) =>
        idp.cancelIdentityProviderStepUp(
          async () => {
            throw new Error('response lost')
          },
          'csrf-1',
          ref,
          new AbortController().signal,
        ),
      report: (result) => reports.push(result),
    },
  )
  await new Promise((resolve) => setImmediate(resolve))
  assert.equal(popup.location.href, startedAttempt().authorizationUrl)
  controller.abort()
  assert.equal(await running, 'cancelled')
  assert.equal(channel.onmessage, null)
  assert.equal(channel.closed, true)
  assert.equal(popup.closed, true)
  await new Promise((resolve) => setImmediate(resolve))
  assert.deepEqual(reports, ['unconfirmed'])
})

test('the start call sends the CSRF token and accepts only an HTTPS provider URL with an attempt reference', async () => {
  const calls = []
  const ok = await idp.startIdentityProviderStepUp(
    async (input, init) => {
      calls.push([input, init])
      return new Response(JSON.stringify(startedAttempt()), { status: 200 })
    },
    'csrf-1',
    'return-nonce-0123456789ab',
  )
  assert.deepEqual(ok, startedAttempt())
  assert.equal(calls[0][0], '/api/v1/session/step-up/identity-provider/start')
  assert.equal(calls[0][1].headers['X-CSRF-Token'], 'csrf-1')
  await assert.rejects(
    idp.startIdentityProviderStepUp(
      async () =>
        new Response(JSON.stringify(startedAttempt('javascript:alert(1)')), {
          status: 200,
        }),
      'csrf-1',
      'return-nonce-0123456789ab',
    ),
  )
  await assert.rejects(
    idp.startIdentityProviderStepUp(
      async () => new Response('{}', { status: 403 }),
      'csrf-1',
      'return-nonce-0123456789ab',
    ),
  )
})

test('session elevation parses the closed shape and formats the time left', () => {
  const parsed = elevation.parseSessionElevation({
    method: 'identity-provider',
    elevatedUntil: '2026-11-29T12:05:00Z',
    windowSeconds: 300,
  })
  assert.equal(parsed.method, 'identity-provider')
  assert.equal(parsed.elevatedUntil.toISOString(), '2026-11-29T12:05:00.000Z')
  assert.throws(() =>
    elevation.parseSessionElevation({
      method: 'identity-provider',
      elevatedUntil: null,
      windowSeconds: 300,
      extra: 1,
    }),
  )
  for (const method of ['sudo', 'passkey'])
    assert.throws(() =>
      elevation.parseSessionElevation({
        method,
        elevatedUntil: null,
        windowSeconds: 300,
      }),
    )
  assert.equal(elevation.formatRemaining(245_100), '4:06')
  assert.equal(elevation.formatRemaining(-5), '0:00')
})

test('the elevation client reads and ends the window with the CSRF token', async () => {
  const calls = []
  const client = elevation.createElevationClient(
    async (input, init) => {
      calls.push([input, init])
      return new Response(
        JSON.stringify({
          method: 'identity-provider',
          elevatedUntil: null,
          windowSeconds: 300,
        }),
        { status: 200 },
      )
    },
    () => '__Host-brewmdm-csrf=token-1',
  )
  await client.read()
  await client.end()
  assert.deepEqual(
    calls.map(([input, init]) => [
      input,
      init.method,
      init.headers['X-CSRF-Token'],
    ]),
    [
      ['/api/v1/session/step-up', 'GET', 'token-1'],
      ['/api/v1/session/step-up/end', 'POST', 'token-1'],
    ],
  )
})

test('a secret rotation prompts without handing the request to the confirmation UI', async () => {
  const promptArgumentCounts = []
  const sent = []
  const fetcher = stepUp.createStepUpFetch(
    async (request) => {
      sent.push(await request.text())
      return sent.length === 1
        ? new Response(JSON.stringify({ error: 'step-up-required' }), {
            status: 403,
            headers: { 'Content-Type': 'application/json' },
          })
        : new Response('{}', { status: 200 })
    },
    async (...args) => {
      promptArgumentCounts.push(args.length)
      return true
    },
    'https://console.example.test',
  )
  const body = JSON.stringify({ value: 'synthetic-fixture-value' })
  const response = await fetcher(
    'https://console.example.test/api/v1/endpoint-secrets/fixture/rotate',
    { method: 'POST', body },
  )
  assert.equal(response.status, 200)
  assert.deepEqual(sent, [body, body])
  assert.deepEqual(promptArgumentCounts, [0])
})

test('the return nonce is 24 base64url characters', () => {
  const nonce = idp.randomReturnNonce((bytes) => bytes.fill(255))
  assert.equal(nonce, '________________________')
  assert.match(idp.randomReturnNonce(), /^[A-Za-z0-9_-]{24}$/)
})
