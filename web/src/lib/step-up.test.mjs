import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  createStepUpFetch,
  createStepUpPromptController,
  isStepUpRefusal,
  runBoundStepUpCeremony,
  stepUpRecoveryMessage,
} = await server.ssrLoadModule('/src/lib/step-up.ts')
const { ConsoleAPIError, consoleAPIErrorMessage, consoleAPIErrorIsStepUp } =
  await server.ssrLoadModule('/src/lib/console-api-error.ts')
const { identityProviderStepUpCeremony } = await server.ssrLoadModule(
  '/src/features/auth/step-up-prompt.tsx',
)
const { AuthClientError } = await server.ssrLoadModule('/src/auth-client.ts')
const { elevationEvents } = await server.ssrLoadModule(
  '/src/lib/session-elevation.ts',
)

test.after(async () => {
  await server.close()
})

const origin = 'https://console.example.test'

function stepUpRefusal() {
  return new Response(
    JSON.stringify({
      error: 'step-up-required',
      cause: 'This action needs a recent sign-in confirmation.',
      retryable: false,
      requestId: 'request-1',
    }),
    { status: 403, headers: { 'Content-Type': 'application/json' } },
  )
}

function recordingFetch(responses) {
  const calls = []
  const fetch = async (input) => {
    const request = input instanceof Request ? input : new Request(input)
    calls.push({
      url: request.url,
      method: request.method,
      headers: Object.fromEntries(request.headers),
      body: await request.text(),
    })
    const next = responses.shift()
    return typeof next === 'function' ? next() : next
  }
  return { fetch, calls }
}

test('a step-up refusal prompts once and replays the exact original request', async () => {
  const { fetch, calls } = recordingFetch([
    stepUpRefusal(),
    new Response('{"status":"queued"}', { status: 202 }),
  ])
  let prompts = 0
  const wrapped = createStepUpFetch(
    fetch,
    async () => {
      prompts += 1
      return true
    },
    origin,
  )
  const body = JSON.stringify({ domain: 'com.example.app', values: { a: 1 } })
  const response = await wrapped(origin + '/api/v1/mdm/profiles', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Idempotency-Key': 'intent-key-0123456789',
      'X-CSRF-Token': 'csrf-token',
    },
    body,
  })
  assert.equal(response.status, 202)
  assert.equal(prompts, 1)
  assert.equal(calls.length, 2)
  for (const call of calls) {
    assert.equal(call.method, 'POST')
    assert.equal(call.url, origin + '/api/v1/mdm/profiles')
    assert.equal(call.body, body)
    assert.equal(call.headers['idempotency-key'], 'intent-key-0123456789')
    assert.equal(call.headers['x-csrf-token'], 'csrf-token')
  }
})

test('a declined prompt hands the original refusal back and sends nothing more', async () => {
  const { fetch, calls } = recordingFetch([stepUpRefusal()])
  const wrapped = createStepUpFetch(fetch, async () => false, origin)
  const response = await wrapped(origin + '/api/v1/mdm/enrolments/x/lock', {
    method: 'POST',
    body: '{}',
  })
  assert.equal(response.status, 403)
  assert.equal((await response.json()).error, 'step-up-required')
  assert.equal(calls.length, 1)
})

test('a failing prompt counts as declined', async () => {
  const { fetch, calls } = recordingFetch([stepUpRefusal()])
  const wrapped = createStepUpFetch(
    fetch,
    async () => {
      throw new Error('ceremony failed')
    },
    origin,
  )
  const response = await wrapped(origin + '/api/v1/x', {
    method: 'POST',
    body: '{}',
  })
  assert.equal(response.status, 403)
  assert.equal(calls.length, 1)
})

test('other refusals, other origins and the step-up routes never prompt', async () => {
  let prompts = 0
  const confirm = async () => {
    prompts += 1
    return true
  }
  const forbidden = () =>
    new Response('{"error":"forbidden"}', {
      status: 403,
      headers: { 'Content-Type': 'application/json' },
    })
  const { fetch, calls } = recordingFetch([
    forbidden(),
    stepUpRefusal(),
    stepUpRefusal(),
    stepUpRefusal(),
  ])
  const wrapped = createStepUpFetch(fetch, confirm, origin)
  assert.equal(
    (await wrapped(origin + '/api/v1/x', { method: 'POST', body: '{}' }))
      .status,
    403,
  )
  assert.equal(
    (
      await wrapped(origin + '/api/v1/session/step-up/verify', {
        method: 'POST',
        body: '{}',
      })
    ).status,
    403,
  )
  assert.equal(
    (
      await wrapped('https://elsewhere.example.test/api/v1/x', {
        method: 'POST',
        body: '{}',
      })
    ).status,
    403,
  )
  assert.equal((await wrapped(origin + '/index.html')).status, 403)
  assert.equal(prompts, 0)
  assert.equal(calls.length, 4)
})

test('concurrent step-up refusals share one prompt', async () => {
  const { fetch, calls } = recordingFetch([
    stepUpRefusal(),
    stepUpRefusal(),
    new Response('{}', { status: 200 }),
    new Response('{}', { status: 200 }),
  ])
  let prompts = 0
  let release
  const gate = new Promise((resolve) => {
    release = resolve
  })
  const wrapped = createStepUpFetch(
    fetch,
    async () => {
      prompts += 1
      await gate
      return true
    },
    origin,
  )
  const first = wrapped(origin + '/api/v1/a', { method: 'POST', body: '{}' })
  const second = wrapped(origin + '/api/v1/b', { method: 'POST', body: '{}' })
  await new Promise((resolve) => setTimeout(resolve, 10))
  release()
  const results = await Promise.all([first, second])
  assert.deepEqual(
    results.map((r) => r.status),
    [200, 200],
  )
  assert.equal(prompts, 1)
  assert.equal(calls.length, 4)
})

test('minting or rotating an API token cannot share a pending step-up prompt', async () => {
  const mint = origin + '/api/v1/access/api-tokens'
  const rotate = mint + '/11111111-1111-4111-8111-111111111111/rotate'
  const other = origin + '/api/v1/other'
  const first = '{"name":"First","scopes":["fleet-config:export"]}'
  const second = '{"name":"Second","scopes":["agent:operations"]}'
  for (const [firstPath, secondPath] of [
    [mint, mint],
    [other, mint],
    [mint, other],
    [rotate, other],
    [other, rotate],
  ]) {
    const opened = deferred()
    const confirm = deferred()
    const readSecondRefusal = deferred()
    const secondRefusal = stepUpRefusal()
    const clone = secondRefusal.clone.bind(secondRefusal)
    secondRefusal.clone = () => {
      const copy = clone()
      const json = copy.json.bind(copy)
      copy.json = async () => {
        const value = await json()
        // The wrapper observes the refusal before the first prompt completes.
        setImmediate(readSecondRefusal.resolve)
        return value
      }
      return copy
    }
    const { fetch, calls } = recordingFetch([
      stepUpRefusal(),
      secondRefusal,
      new Response('{}', { status: 201 }),
      new Response('{}', { status: 201 }),
    ])
    let prompts = 0
    const wrapped = createStepUpFetch(
      fetch,
      async () => {
        prompts += 1
        opened.resolve()
        return confirm.promise
      },
      origin,
    )
    const firstBody = firstPath === rotate ? '' : first
    const secondBody = secondPath === rotate ? '' : second
    const firstHeaders =
      firstPath === rotate
        ? { 'X-CSRF-Token': 'first' }
        : { 'Content-Type': 'application/json', 'X-CSRF-Token': 'first' }
    const firstResult = wrapped(firstPath, {
      method: 'POST',
      headers: firstHeaders,
      body: firstBody || undefined,
    })
    await opened.promise
    const secondResult = wrapped(secondPath, {
      method: 'POST',
      body: secondBody || undefined,
    })
    await readSecondRefusal.promise
    confirm.resolve(true)
    assert.deepEqual(
      (await Promise.all([firstResult, secondResult])).map((r) => r.status),
      [201, 403],
    )
    assert.equal(prompts, 1)
    assert.equal(calls.length, 3)
    assert.deepEqual(calls[0], {
      url: firstPath,
      method: 'POST',
      headers: Object.fromEntries(new Headers(firstHeaders)),
      body: firstBody,
    })
    assert.equal(calls[1].url, secondPath)
    assert.equal(calls[1].body, secondBody)
    assert.deepEqual(calls[2], calls[0])
  }
})

test('isStepUpRefusal reads a clone and leaves the body for the caller', async () => {
  const response = stepUpRefusal()
  assert.equal(await isStepUpRefusal(response), true)
  assert.equal((await response.json()).error, 'step-up-required')
  assert.equal(
    await isStepUpRefusal(new Response('not json', { status: 403 })),
    false,
  )
})

test('the prompt controller opens, settles and replaces an abandoned prompt', async () => {
  const controller = createStepUpPromptController()
  const seen = []
  controller.subscribe((state) => seen.push(state.open))
  const first = controller.confirm()
  assert.equal(controller.state().open, true)
  const abandoned = controller.state().generation
  const second = controller.confirm()
  assert.equal(await first, false)
  // The abandoned prompt's generation settles nothing.
  assert.equal(controller.settle(abandoned, true), false)
  assert.equal(controller.state().open, true)
  assert.equal(controller.settle(controller.state().generation, true), true)
  assert.equal(await second, true)
  assert.equal(controller.state().open, false)
  assert.deepEqual(seen, [true, true, false])
})

test('manual confirmation neither displaces nor supplies a replay prompt', async () => {
  const controller = createStepUpPromptController()
  const { fetch, calls } = recordingFetch([
    stepUpRefusal(),
    stepUpRefusal(),
    new Response('{}', { status: 200 }),
  ])
  const wrapped = createStepUpFetch(fetch, controller.confirm, origin)
  const manual = {
    windowSeconds: 30,
    isCurrent: () => true,
    onCancel: () => {},
  }
  const generation = controller.openManual(manual)
  assert.notEqual(generation, null)
  const send = () => wrapped(origin + '/api/v1/settings', { method: 'PUT' })
  assert.equal((await send()).status, 403)
  assert.equal(controller.state().generation, generation)
  assert.equal(controller.state().manual, manual)
  assert.deepEqual(
    await runBoundStepUpCeremony(controller, async () => ({
      kind: 'confirmed',
    })),
    { kind: 'confirmed' },
  )
  assert.equal(
    calls.length,
    1,
    'manual confirmation did not replay the refusal',
  )

  const opened = deferred()
  const unsubscribe = controller.subscribe((state) => {
    if (state.open) opened.resolve()
  })
  const action = send()
  await opened.promise
  assert.equal(controller.openManual(manual), null)
  assert.equal(controller.state().manual, null)
  await runBoundStepUpCeremony(controller, async () => ({ kind: 'confirmed' }))
  assert.equal((await action).status, 200)
  assert.deepEqual(calls[2], calls[1])
  unsubscribe()
})

test('a session change during manual verification cannot settle the old prompt', async () => {
  const controller = createStepUpPromptController()
  const serverStatus = deferred()
  let current = true
  controller.openManual({
    windowSeconds: 30,
    isCurrent: () => current,
    onCancel: () => {},
  })
  const result = runBoundStepUpCeremony(controller, () => serverStatus.promise)
  current = false
  serverStatus.resolve({ kind: 'confirmed' })
  assert.equal(await result, null)
})

function deferred() {
  let resolve
  let reject
  const promise = new Promise((done, fail) => {
    resolve = done
    reject = fail
  })
  return { promise, resolve, reject }
}

const tick = () => new Promise((resolve) => setTimeout(resolve, 5))

async function settledYet(promise) {
  const pending = Symbol('pending')
  return (await Promise.race([promise, tick().then(() => pending)])) !== pending
}

// A ceremony run through this helper confirms or fails, never throws.
function ceremonyOf(run) {
  return async () => {
    try {
      await run()
    } catch {
      return { kind: 'failed', message: 'failed' }
    }
    elevationEvents.notify()
    return { kind: 'confirmed' }
  }
}

// Issue 1658: a confirmation ceremony still pending when its prompt is cancelled
// must not settle the next prompt, or the second action is sent again without
// that prompt being confirmed.
test('a late confirmation result after cancel leaves the second prompt open until it is confirmed', async () => {
  const { fetch, calls } = recordingFetch([
    stepUpRefusal(),
    stepUpRefusal(),
    new Response('{"status":"done"}', { status: 200 }),
  ])
  const controller = createStepUpPromptController()
  const wrapped = createStepUpFetch(fetch, controller.confirm, origin)

  const firstCeremony = deferred()
  let stepUps = 0
  const ceremony = () => {
    stepUps += 1
    return stepUps === 1 ? firstCeremony.promise : Promise.resolve()
  }

  // The first sensitive action opens a prompt and the user confirms: the
  // ceremony is pending.
  const first = wrapped(origin + '/api/v1/first', {
    method: 'POST',
    body: '{}',
  })
  await tick()
  assert.equal(controller.state().open, true)
  const late = runBoundStepUpCeremony(controller, ceremonyOf(ceremony))

  // The user cancels that prompt: the first action gets its refusal back.
  assert.equal(controller.settle(controller.state().generation, false), true)
  assert.equal((await first).status, 403)

  // A second sensitive action opens a new prompt.
  const second = wrapped(origin + '/api/v1/second', {
    method: 'POST',
    body: '{}',
  })
  await tick()
  assert.equal(controller.state().open, true)

  // The first ceremony now succeeds late: it is ignored.
  firstCeremony.resolve()
  await tick()
  assert.equal(controller.state().open, true, 'the second prompt stays open')
  assert.equal(await settledYet(second), false, 'the second action waits')
  assert.equal(calls.length, 2, 'nothing was sent again')
  assert.equal(await late, null)

  // Only confirming the second prompt sends the second action again.
  assert.deepEqual(
    await runBoundStepUpCeremony(controller, ceremonyOf(ceremony)),
    { kind: 'confirmed' },
  )
  assert.equal(controller.state().open, false)
  assert.equal((await second).status, 200)
  assert.equal(calls.length, 3)
  assert.equal(calls[2].url, origin + '/api/v1/second')
})

test('a late failure after cancel is ignored and shows nothing on the next prompt', async () => {
  const controller = createStepUpPromptController()
  const ceremony = deferred()
  const prompt = controller.confirm()
  const late = runBoundStepUpCeremony(
    controller,
    ceremonyOf(() => ceremony.promise),
  )
  controller.settle(controller.state().generation, false)
  assert.equal(await prompt, false)
  const next = controller.confirm()
  ceremony.reject(new AuthClientError('unavailable'))
  assert.equal(await late, null)
  assert.equal(controller.state().open, true)
  assert.equal(await settledYet(next), false)
  // A failure on the prompt it belongs to is reported, and keeps it open.
  assert.deepEqual(
    await runBoundStepUpCeremony(
      controller,
      ceremonyOf(() => Promise.reject(new AuthClientError('forbidden'))),
    ),
    { kind: 'failed', message: 'failed' },
  )
  assert.equal(controller.state().open, true)
  controller.settle(controller.state().generation, false)
  assert.equal(await next, false)
})

test('a late identity-provider confirmation after cancel settles nothing', async () => {
  const controller = createStepUpPromptController()
  const ceremony = deferred()
  const prompt = controller.confirm()
  const late = runBoundStepUpCeremony(
    controller,
    identityProviderStepUpCeremony(
      () => ceremony.promise,
      300,
      async () => ({
        method: 'identity-provider',
        elevatedUntil: new Date('2030-01-01T00:00:00Z'),
        windowSeconds: 300,
      }),
    ),
  )
  controller.settle(controller.state().generation, false)
  assert.equal(await prompt, false)
  const next = controller.confirm()
  ceremony.resolve('confirmed')
  assert.equal(await late, null)
  assert.equal(controller.state().open, true)
  assert.equal(await settledYet(next), false)
  controller.settle(controller.state().generation, false)
  assert.equal(await next, false)
})

test('a popup result does not permit a replay until the server confirms elevation', async () => {
  const controller = createStepUpPromptController()
  const prompt = controller.confirm()
  const run = (readElevation) =>
    runBoundStepUpCeremony(
      controller,
      identityProviderStepUpCeremony(
        async () => 'confirmed',
        300,
        readElevation,
      ),
    )

  const closed = {
    method: 'identity-provider',
    elevatedUntil: null,
    windowSeconds: 300,
  }
  const ended = await run(async () => closed)
  assert.equal(ended?.kind, 'failed')
  assert.equal(controller.state().open, true)
  assert.equal(await settledYet(prompt), false)

  const unread = await run(async () => {
    throw new Error('status unavailable')
  })
  assert.equal(unread?.kind, 'failed')
  assert.equal(await settledYet(prompt), false)

  const statusRequested = deferred()
  const status = deferred()
  const pending = run(() => {
    statusRequested.resolve()
    return status.promise
  })
  await statusRequested.promise
  assert.equal(await settledYet(prompt), false)
  status.resolve({ ...closed, elevatedUntil: new Date('2030-01-01T00:00:00Z') })
  assert.deepEqual(await pending, { kind: 'confirmed' })
  assert.equal(await prompt, true)
})

test('an elevation invalidation during verification makes its held active read unusable', async () => {
  const read = deferred()
  const requested = deferred()
  const controller = createStepUpPromptController()
  const prompt = controller.confirm()
  const confirmation = runBoundStepUpCeremony(
    controller,
    identityProviderStepUpCeremony(
      async () => 'confirmed',
      30,
      () => {
        requested.resolve()
        return read.promise
      },
    ),
  )
  await requested.promise
  elevationEvents.notify() // End now or a cross-tab change overtook this read.
  read.resolve({
    method: 'identity-provider',
    elevatedUntil: new Date('2030-01-01T00:00:00Z'),
    windowSeconds: 30,
  })
  assert.equal((await confirmation)?.kind, 'failed')
  assert.equal(controller.state().open, true)
  controller.settle(controller.state().generation, false)
  assert.equal(await prompt, false)
})

test('a declined step-up shows the recovery step next to the control', () => {
  const refusal = ConsoleAPIError.fromHTTPStatus(403, {
    code: 'step-up-required',
    detail: 'server text',
  })
  assert.equal(consoleAPIErrorIsStepUp(refusal), true)
  assert.equal(consoleAPIErrorMessage(refusal, 'write'), stepUpRecoveryMessage)
  assert.match(stepUpRecoveryMessage, /confirm with your identity provider/u)
  assert.doesNotMatch(stepUpRecoveryMessage, /passkey/iu)
  const forbidden = ConsoleAPIError.fromHTTPStatus(403, { code: 'forbidden' })
  assert.equal(consoleAPIErrorIsStepUp(forbidden), false)
  assert.equal(
    consoleAPIErrorMessage(forbidden, 'write'),
    'This session is not permitted to perform this action.',
  )
})
