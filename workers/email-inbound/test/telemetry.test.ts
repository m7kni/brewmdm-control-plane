import { env } from 'cloudflare:test'
import { afterEach, describe, expect, it, vi } from 'vitest'

import worker, { type Env } from '../src/index'

const endpoint = 'https://otlp.placeholder.test/otlp'
const authorization = 'Basic synthetic-test-only-authorization'
const readToken = 'synthetic-test-read-token-32-characters'

type Attribute = { key: string; value: Record<string, string> }
type ExportedSpan = {
  traceId: string
  spanId: string
  parentSpanId?: string
  name: string
  kind: number
  attributes: Attribute[]
  status: { code: number }
}
type Export = {
  url: string
  headers: Record<string, string>
  resource: Record<string, string>
  spans: ExportedSpan[]
}

function pairs(attributes: Attribute[]): Record<string, string> {
  return Object.fromEntries(
    attributes.map(({ key, value }) => [key, Object.values(value)[0]!]),
  )
}

function telemetryEnv(environment?: string): Env {
  return {
    ...(env as Env),
    INBOUND_READ_TOKEN: readToken,
    OTLP_EXPORT_ENDPOINT: endpoint,
    OTLP_EXPORT_AUTHORIZATION_STORE: { get: async () => authorization },
    ...(environment === undefined
      ? {}
      : { DEPLOYMENT_ENVIRONMENT_NAME: environment }),
  }
}

// The fake sits at the process edge: the global fetch every export goes through.
function captureExports() {
  const exports: Export[] = []
  vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
    const body = JSON.parse(String(init?.body))
    const resourceSpans = body.resourceSpans[0]
    exports.push({
      url: String(input),
      headers: init?.headers as Record<string, string>,
      resource: pairs(resourceSpans.resource.attributes),
      spans: resourceSpans.scopeSpans[0].spans,
    })
    return new Response(null, { status: 200 })
  })
  const pending: Promise<unknown>[] = []
  return {
    exports,
    ctx: {
      waitUntil: (promise: Promise<unknown>) => void pending.push(promise),
    } as unknown as ExecutionContext,
    settle: async () => {
      await Promise.all(pending)
    },
  }
}

function message(to: string) {
  const raw = new TextEncoder().encode(
    [
      'From: a@example.invalid',
      `To: ${to}`,
      'Subject: telemetry',
      '',
      'body',
    ].join('\r\n'),
  )
  return {
    raw: new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(raw)
        controller.close()
      },
    }),
    from: 'envelope@example.net',
    to,
    setReject: () => undefined,
  }
}

afterEach(() => {
  vi.restoreAllMocks()
})

describe('in-code OTLP trace export', () => {
  it.each([
    ['production', 'production'],
    ['test', 'test'],
    ['staging', 'test'],
    [undefined, 'production'],
  ])(
    'email delivery exports a resource for environment %s as %s',
    async (configured, expected) => {
      const { exports, ctx, settle } = captureExports()
      await worker.email(
        message('telemetry@example.invalid'),
        telemetryEnv(configured),
        ctx,
      )
      await settle()

      const exported = exports.find(({ spans }) =>
        spans.some(({ name }) => name === 'email receive'),
      )
      expect(exported).toBeDefined()
      expect(exported!.url).toBe(`${endpoint}/v1/traces`)
      expect(exported!.headers.authorization).toBe(authorization)
      expect(exported!.resource).toMatchObject({
        'service.name': 'brewmdm-email-inbound',
        'service.namespace': 'brewmdm',
        'deployment.environment.name': expected,
      })
      expect(exported!.resource).not.toHaveProperty('deployment.environment')
      expect(JSON.stringify(exported)).not.toContain('example.invalid')
    },
  )

  it('draws service-graph edges: a SERVER root with CLIENT children carrying peer attributes', async () => {
    const { exports, ctx, settle } = captureExports()
    await worker.email(
      message('graph@example.invalid'),
      telemetryEnv('production'),
      ctx,
    )
    await settle()

    const spans = exports.find(({ spans: batch }) =>
      batch.some(({ name }) => name === 'email receive'),
    )!.spans
    const root = spans.find(({ name }) => name === 'email receive')!
    expect(root.kind).toBe(2)
    expect(root.parentSpanId).toBeUndefined()
    const clients = spans.filter(({ kind }) => kind === 3)
    expect(clients.map(({ name }) => name).sort()).toEqual([
      'InboxSweep.register',
      'RecipientInbox store',
    ])
    for (const client of clients) {
      expect(client.parentSpanId).toBe(root.spanId)
      expect(client.traceId).toBe(root.traceId)
      expect(pairs(client.attributes)).toMatchObject({
        'peer.service': 'cloudflare-durable-object',
        'server.address': expect.stringContaining('.durable-object.cloudflare'),
      })
    }
  })

  it('exports an authenticated read as a SERVER span with its status code', async () => {
    const { exports, ctx, settle } = captureExports()
    const response = await worker.fetch(
      new Request(
        'https://worker.example/messages?recipient=r%40example.invalid&correlation=c',
        {
          headers: { authorization: `Bearer ${readToken}` },
        },
      ),
      telemetryEnv('production'),
      ctx,
    )
    await settle()

    expect(response.status).toBe(404)
    const exported = exports.find(({ spans }) =>
      spans.some(({ name }) => name === 'GET /messages'),
    )!
    const server = exported.spans.find(({ name }) => name === 'GET /messages')!
    expect(pairs(server.attributes)).toMatchObject({
      'http.request.method': 'GET',
      'http.response.status_code': '404',
    })
    expect(JSON.stringify(exported)).not.toContain('example.invalid')
  })

  it('exports an unlisted HTTP method as _OTHER', async () => {
    const { exports, ctx, settle } = captureExports()
    const method = 'PROPFIND'
    const request = new Request('https://worker.example/messages')
    // Set the method at the handler boundary, independently of the HTTP parser.
    Object.defineProperty(request, 'method', { value: method })
    const response = await worker.fetch(
      request,
      telemetryEnv('production'),
      ctx,
    )
    await settle()

    expect(response.status).toBe(401)
    const server = exports
      .flatMap(({ spans }) => spans)
      .find(
        ({ kind, parentSpanId }) => kind === 2 && parentSpanId === undefined,
      )
    expect(server).toBeDefined()
    expect(
      pairs(server!.attributes)['http.request.method'],
      'exported request method',
    ).toBe('_OTHER')
    expect(server!.name).toBe('HTTP /messages')
    expect(JSON.stringify(exports)).not.toContain(method)
  })

  it('never exports a caller-controlled pathname for an unmatched route', async () => {
    const { exports, ctx, settle } = captureExports()
    const response = await worker.fetch(
      new Request(
        'https://worker.example/private-probe-a1b2c3/user%40example.invalid',
      ),
      telemetryEnv('production'),
      ctx,
    )
    await settle()

    expect(response.status).toBe(404)
    const server = exports
      .flatMap(({ spans }) => spans)
      .find(({ name }) => name === 'GET unmatched')!
    expect(server).toBeDefined()
    expect(pairs(server.attributes)).not.toHaveProperty('url.path')
    expect(JSON.stringify(exports)).not.toContain('private-probe-a1b2c3')
  })

  it('exports a scheduled sweep with a CLIENT edge to the sweep Durable Object', async () => {
    const { exports, ctx, settle } = captureExports()
    await worker.scheduled(
      { cron: '*/5 * * * *', scheduledTime: Date.now() } as ScheduledController,
      telemetryEnv('test'),
      ctx,
    )
    await settle()

    const exported = exports.find(({ spans }) =>
      spans.some(({ name }) => name === 'scheduled sweep'),
    )!
    expect(exported.resource['deployment.environment.name']).toBe('test')
    const client = exported.spans.find(
      ({ name }) => name === 'InboxSweep.advance',
    )!
    expect(client.kind).toBe(3)
    expect(pairs(client.attributes)['peer.service']).toBe(
      'cloudflare-durable-object',
    )
  })

  it('exports nothing without the endpoint or the authorisation Store binding', async () => {
    const { exports, ctx, settle } = captureExports()
    const { OTLP_EXPORT_AUTHORIZATION_STORE: _store, ...withoutStore } =
      telemetryEnv('production')
    const { OTLP_EXPORT_ENDPOINT: _endpoint, ...withoutEndpoint } =
      telemetryEnv('production')
    await worker.email(
      message('off-one@example.invalid'),
      withoutStore as Env,
      ctx,
    )
    await worker.email(
      message('off-two@example.invalid'),
      withoutEndpoint as Env,
      ctx,
    )
    await settle()
    expect(
      exports.filter(({ spans }) =>
        spans.some(({ name }) => name === 'email receive'),
      ),
    ).toEqual([])
  })

  it('still exports the SERVER and CLIENT spans when the Durable Object call rejects', async () => {
    const { exports, ctx, settle } = captureExports()
    const failing = {
      ...telemetryEnv('production'),
      INBOUND_RECIPIENTS: {
        idFromName: () => ({}),
        get: () => ({
          fetch: async () => {
            throw new Error('durable object unavailable')
          },
        }),
      },
    } as unknown as Env
    await expect(
      worker.fetch(
        new Request(
          'https://worker.example/messages?recipient=r%40example.invalid&correlation=c',
          {
            headers: { authorization: `Bearer ${readToken}` },
          },
        ),
        failing,
        ctx,
      ),
    ).rejects.toThrow('durable object unavailable')
    await settle()

    const exported = exports.find(({ spans }) =>
      spans.some(({ name }) => name === 'GET /messages'),
    )!
    expect(exported).toBeDefined()
    const server = exported.spans.find(({ name }) => name === 'GET /messages')!
    const client = exported.spans.find(
      ({ name }) => name === 'RecipientInbox read',
    )!
    expect(server.kind).toBe(2)
    expect(server.status.code).toBe(2)
    expect(client.kind).toBe(3)
    expect(client.status.code).toBe(2)
    expect(client.parentSpanId).toBe(server.spanId)
    expect(pairs(client.attributes)).toMatchObject({ 'error.type': 'Error' })
  })

  it('never lets an export failure reach the caller', async () => {
    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('collector down'))
    const pending: Promise<unknown>[] = []
    const ctx = {
      waitUntil: (promise: Promise<unknown>) => void pending.push(promise),
    } as unknown as ExecutionContext
    await expect(
      worker.email(
        message('down@example.invalid'),
        telemetryEnv('production'),
        ctx,
      ),
    ).resolves.toBeUndefined()
    await expect(Promise.all(pending)).resolves.toBeDefined()
  })
})
