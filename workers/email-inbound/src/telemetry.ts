// In-code OpenTelemetry export for this Worker. Spans are collected request-locally and posted as
// OTLP/HTTP JSON inside waitUntil, so the resource carries deployment.environment.name (the native
// Workers Observability trace export cannot). no module-level buffer, no new dependency, authorisation read from a Secrets Store binding.

export const SERVICE_NAME = 'brewmdm-email-inbound'
export const SERVICE_NAMESPACE = 'brewmdm'
export const maximumSpansPerBatch = 64

export type EnvironmentName = 'production' | 'test'
export type SpanKind = 'server' | 'client' | 'internal'
export type AttributeValue = string | number | boolean

export interface TelemetryEnv {
  OTLP_EXPORT_ENDPOINT?: string
  OTLP_EXPORT_AUTHORIZATION_STORE?: Pick<SecretsStoreSecret, 'get'>
  DEPLOYMENT_ENVIRONMENT_NAME?: string
}

export interface SpanContext {
  traceId: string
  spanId: string
}

export interface ActiveSpan {
  readonly context: SpanContext
  readonly traceparent: string
  setAttribute(key: string, value: AttributeValue): void
  setAttributes(attributes: Record<string, AttributeValue>): void
  setError(description?: string): void
}

export interface SpanInit {
  kind: SpanKind
  attributes?: Record<string, AttributeValue>
  // A parent span, or an incoming W3C traceparent header value. Anything malformed starts a new trace.
  parent?: SpanContext | string | null
}

export interface TracerOptions {
  fetcher?: (input: string, init: RequestInit) => Promise<unknown>
  now?: () => number
  randomBytes?: (length: number) => Uint8Array
}

interface FinishedSpan {
  traceId: string
  spanId: string
  parentSpanId: string | undefined
  name: string
  kind: SpanKind
  startMs: number
  endMs: number
  attributes: Record<string, AttributeValue>
  error: string | undefined
}

const kindCodes: Record<SpanKind, number> = {
  internal: 1,
  server: 2,
  client: 3,
}
const traceparentPattern = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/

// This Worker has one deployment, production. "test" is accepted for a future non-production
// deployment, with the common aliases mapped to it; nothing else is ever emitted.
export function environmentName(value: string | undefined): EnvironmentName {
  const normalised = value?.trim().toLowerCase()
  return normalised === 'test' ||
    normalised === 'staging' ||
    normalised === 'stage'
    ? 'test'
    : 'production'
}

export function parseTraceparent(
  value: string | null | undefined,
): SpanContext | undefined {
  const match =
    value === null || value === undefined
      ? null
      : traceparentPattern.exec(value.trim())
  if (match === null || /^0+$/.test(match[1]!) || /^0+$/.test(match[2]!)) {
    return undefined
  }
  return { traceId: match[1]!, spanId: match[2]! }
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, '0')).join('')
}

function defaultRandomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  return bytes
}

function exportUrl(endpoint: string | undefined): string | undefined {
  const trimmed = endpoint?.trim()
  if (trimmed === undefined || trimmed === '') {
    return undefined
  }
  try {
    const base = new URL(trimmed)
    if (
      base.protocol !== 'https:' ||
      base.username !== '' ||
      base.password !== '' ||
      base.search !== '' ||
      base.hash !== ''
    ) {
      return undefined
    }
    if (!base.pathname.endsWith('/')) {
      base.pathname += '/'
    }
    return new URL('v1/traces', base).toString()
  } catch {
    return undefined
  }
}

function otlpValue(
  value: AttributeValue,
): Record<string, string | boolean | number> {
  if (typeof value === 'string') return { stringValue: value }
  if (typeof value === 'boolean') return { boolValue: value }
  return Number.isInteger(value)
    ? { intValue: String(value) }
    : { doubleValue: value }
}

function otlpAttributes(attributes: Record<string, AttributeValue>) {
  return Object.entries(attributes).map(([key, value]) => ({
    key,
    value: otlpValue(value),
  }))
}

function nanos(milliseconds: number): string {
  return String(BigInt(Math.trunc(milliseconds)) * 1_000_000n)
}

export class Tracer {
  readonly enabled: boolean
  private readonly url: string | undefined
  private readonly finished: FinishedSpan[] = []
  private readonly fetcher: NonNullable<TracerOptions['fetcher']>
  private readonly now: () => number
  private readonly randomBytes: (length: number) => Uint8Array

  constructor(
    private readonly env: TelemetryEnv,
    options: TracerOptions = {},
  ) {
    this.url = exportUrl(env.OTLP_EXPORT_ENDPOINT)
    this.enabled =
      this.url !== undefined &&
      env.OTLP_EXPORT_AUTHORIZATION_STORE !== undefined
    // Late-bound so a test can replace the global fetch at the process edge.
    this.fetcher = options.fetcher ?? ((input, init) => fetch(input, init))
    this.now = options.now ?? Date.now
    this.randomBytes = options.randomBytes ?? defaultRandomBytes
  }

  async span<T>(
    name: string,
    init: SpanInit,
    operation: (span: ActiveSpan) => T | Promise<T>,
  ): Promise<T> {
    const parent =
      typeof init.parent === 'string'
        ? parseTraceparent(init.parent)
        : (init.parent ?? undefined)
    const traceId = parent?.traceId ?? hex(this.randomBytes(16))
    const spanId = hex(this.randomBytes(8))
    const attributes: Record<string, AttributeValue> = { ...init.attributes }
    let error: string | undefined
    const startMs = this.now()
    const active: ActiveSpan = {
      context: { traceId, spanId },
      traceparent: `00-${traceId}-${spanId}-01`,
      setAttribute: (key, value) => {
        attributes[key] = value
      },
      setAttributes: (values) => {
        Object.assign(attributes, values)
      },
      setError: (description) => {
        error = description ?? 'error'
      },
    }
    try {
      return await operation(active)
    } catch (thrown) {
      error = 'exception'
      attributes['error.type'] = thrown instanceof Error ? thrown.name : 'Error'
      throw thrown
    } finally {
      if (this.finished.length < maximumSpansPerBatch) {
        this.finished.push({
          traceId,
          spanId,
          parentSpanId: parent?.spanId,
          name,
          kind: init.kind,
          startMs,
          endMs: this.now(),
          attributes,
          error,
        })
      }
    }
  }

  // Posts every finished span inside waitUntil. Never throws and never reports its own failure.
  flush(
    context: { waitUntil(promise: Promise<unknown>): void } | undefined,
  ): void {
    if (!this.enabled || context === undefined || this.finished.length === 0) {
      return
    }
    const spans = this.finished.splice(0)
    try {
      context.waitUntil(this.send(spans))
    } catch {
      // Telemetry is optional: a non-standard execution context must not become an application error.
    }
  }

  private async send(spans: FinishedSpan[]): Promise<void> {
    try {
      const authorization = (
        await this.env.OTLP_EXPORT_AUTHORIZATION_STORE?.get()
      )?.trim()
      if (
        authorization === undefined ||
        authorization === '' ||
        this.url === undefined
      ) {
        return
      }
      await this.fetcher(this.url, {
        method: 'POST',
        headers: { authorization, 'content-type': 'application/json' },
        body: JSON.stringify(this.payload(spans)),
      })
    } catch {
      // A Store or collector failure drops this batch only.
    }
  }

  private payload(spans: FinishedSpan[]) {
    return {
      resourceSpans: [
        {
          resource: {
            attributes: otlpAttributes({
              'service.name': SERVICE_NAME,
              'service.namespace': SERVICE_NAMESPACE,
              'deployment.environment.name': environmentName(
                this.env.DEPLOYMENT_ENVIRONMENT_NAME,
              ),
              'cloud.provider': 'cloudflare',
              'cloud.platform': 'cloudflare_workers',
              'telemetry.export.mode': 'direct',
            }),
          },
          scopeSpans: [
            {
              scope: { name: SERVICE_NAME, version: '1.0.0' },
              spans: spans.map((span) => ({
                traceId: span.traceId,
                spanId: span.spanId,
                ...(span.parentSpanId === undefined
                  ? {}
                  : { parentSpanId: span.parentSpanId }),
                name: span.name,
                kind: kindCodes[span.kind],
                startTimeUnixNano: nanos(span.startMs),
                endTimeUnixNano: nanos(span.endMs),
                attributes: otlpAttributes(span.attributes),
                status:
                  span.error === undefined
                    ? { code: 1 }
                    : { code: 2, message: span.error },
              })),
            },
          ],
        },
      ],
    }
  }
}

// Peer attributes for a Durable Object call, so the trace service graph draws an edge to it.
export function durableObjectPeer(
  className: string,
  method: string,
): Record<string, AttributeValue> {
  return {
    'peer.service': 'cloudflare-durable-object',
    'server.address': `${className}.durable-object.cloudflare`,
    'rpc.system': 'cloudflare-durable-object',
    'rpc.service': className,
    'rpc.method': method,
  }
}
