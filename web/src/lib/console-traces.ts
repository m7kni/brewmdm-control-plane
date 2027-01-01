import type { Faro, TraceEvent } from '@grafana/faro-web-sdk'
import { ROOT_CONTEXT, SpanKind, SpanStatusCode } from '@opentelemetry/api'
import { JsonTraceSerializer } from '@opentelemetry/otlp-transformer'
import { resourceFromAttributes } from '@opentelemetry/resources'
import { TracerProvider } from '@opentelemetry/sdk-trace'

// Only the private provider below can enrol an OTLP payload for export.
// Never forward auto-instrumented spans, network addresses or page attributes.
const generated = new WeakSet<object>()
export function isConsoleTrace(payload: unknown): payload is TraceEvent {
  return (
    typeof payload === 'object' && payload !== null && generated.has(payload)
  )
}

export function requestTracer(
  faro: Faro,
  release: { environment: string; version: string },
) {
  const provider = new TracerProvider({
    resource: resourceFromAttributes({
      'service.name': 'brewmdm-console',
      'service.version': release.version,
      'deployment.environment.name': release.environment,
    }),
    spanProcessors: [
      {
        onStart() {},
        onEnd(span) {
          const data = JsonTraceSerializer.serializeRequest([span])
          if (!data) return
          const payload = JSON.parse(
            new TextDecoder().decode(data),
          ) as TraceEvent
          generated.add(payload)
          faro.api.pushTraces(payload)
        },
        forceFlush: () => Promise.resolve(),
        shutdown: () => Promise.resolve(),
      },
    ],
  })
  const tracer = provider.getTracer('brewmdm-console')
  // The gateway owns trace context. Join the two independent spans by the
  // server-minted request ID, without adding headers to the operator request.
  return (
    method: string,
    status: number,
    duration: number,
    view: string,
    kind: string,
    requestId?: string,
  ) => {
    const end = performance.timeOrigin + performance.now()
    const span = tracer.startSpan(
      method + ' console API',
      {
        kind: SpanKind.CLIENT,
        startTime: end - duration,
        attributes: {
          'http.request.method': method,
          'http.response.status_code': status || undefined,
          'request.id': requestId,
          'request.kind': kind,
          'session.id': faro.api.getSession()?.id,
          'view.name': view,
        },
      },
      ROOT_CONTEXT,
    )
    if (status === 0 || status >= 400)
      span.setStatus({ code: SpanStatusCode.ERROR })
    span.end(end)
  }
}
