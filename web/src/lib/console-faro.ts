import { ReplayInstrumentation } from '@grafana/faro-instrumentation-replay'
import {
  EVENT_SESSION_START,
  EVENT_VIEW_CHANGED,
  FetchTransport,
  InternalLoggerLevel,
  TransportItemType,
  VERSION,
  WebVitalsInstrumentation,
  genShortID,
  initializeFaro,
  browserMeta,
  osMeta,
  type EventAttributes,
  type Faro,
  type TransportItem,
  type UserActionInternalInterface,
} from '@grafana/faro-web-sdk'
import { consoleRoutes } from '../app/route-manifest'
import { isConsoleTrace, requestTracer } from './console-traces'
import { replayOptions } from './console-replay'

interface ConsoleFaroConfig {
  url: string
  environment: string
  version: string
  replay: boolean
}
interface ConsoleFaro {
  currentView(): string
  action(name: string): void
  view(name: string, duration?: number): void
  request(
    method: string,
    status: number,
    durationMs: number,
    requestId: string | undefined,
    startedOn?: string,
    background?: boolean,
  ): void
  stop(): void
}

const views = new Set<string>(consoleRoutes.map((route) => route.id))
const safeView = (name?: string) => (name && views.has(name) ? name : 'unknown')
const actions = new Set([
  'navigation.open',
  'navigation.select',
  'search.open',
  'search.empty',
  'search.select',
  'support.open',
  'profile.open',
  'appearance.change',
  'filters.apply',
  'filters.clear',
  'detail.open',
  'route.error',
  'retry',
  'click.repeated',
  'security.policy',
])
const methods = new Set([
  'GET',
  'POST',
  'PATCH',
  'PUT',
  'DELETE',
  'HEAD',
  'OPTIONS',
])
const requestUUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const categories = new Set([
  'RuntimeError',
  'TypeError',
  'ReferenceError',
  'RangeError',
  'SyntaxError',
  'UnhandledRejection',
])
const resourceTypes = new Set(['script', 'link', 'css', 'img'])
const navigationTiming = 'faro.performance.navigation'
const resourceTiming = 'faro.performance.resource'
const shortId = /^[a-zA-Z0-9]{10}$/u
const fingerprintPattern = /^[a-zA-Z0-9_-]{8}:\d{1,8}:\d{1,8}$/u
const recording = 'faro.session_recording.'
const lifecycle = new Set(
  ['started', 'paused', 'resumed'].map((state) => recording + state),
)

function eventFields(
  name: string,
  fields: EventAttributes,
  approved?: Map<string, number>,
): EventAttributes | null {
  if (name === 'console.action')
    return actions.has(fields.action) ? { action: fields.action } : null
  if (name === EVENT_SESSION_START) return {}
  if (name === 'faro.navigation' && /^\d{1,10}$/u.test(fields.duration)) {
    return {
      fromUrl: safeView(fields.fromUrl),
      toUrl: safeView(fields.toUrl),
      sameDocument: 'true',
      duration: fields.duration,
    }
  }
  if (name === EVENT_VIEW_CHANGED)
    return {
      fromView: safeView(fields.fromView),
      toView: safeView(fields.toView),
    }
  if (name === navigationTiming || name === resourceTiming) {
    const { initiatorType, duration, ttfb } = fields
    if (
      name === navigationTiming
        ? initiatorType !== 'navigation'
        : !resourceTypes.has(initiatorType)
    )
      return null
    if (!/^\d{1,10}$/u.test(duration) || !/^\d{1,10}$/u.test(ttfb)) return null
    return { name: initiatorType, initiatorType, duration, ttfb }
  }
  if (name === 'console.request') {
    const { method, status, duration_ms, request_id } = fields
    if (
      !methods.has(method) ||
      !/^(?:0|[1-5]\d\d)$/u.test(status) ||
      !/^\d{1,10}$/u.test(duration_ms)
    )
      return null
    const result: EventAttributes = {
      method,
      status,
      duration_ms,
      request_view: safeView(fields.request_view),
      request_kind:
        fields.request_kind === 'background' ? 'background' : 'foreground',
    }
    if (requestUUID.test(request_id)) result.request_id = request_id
    return result
  }
  const { recording_id, event, gen, seq } = fields
  if (!approved || !shortId.test(recording_id)) return null
  if (lifecycle.has(name)) return { recording_id }
  if (
    name === recording + 'event' &&
    /^\d+$/u.test(gen) &&
    /^\d+$/u.test(seq) &&
    approved.has(event)
  ) {
    const remaining = (approved.get(event) ?? 0) - 1
    if (remaining > 0) approved.set(event, remaining)
    else approved.delete(event)
    return { recording_id, event, gen, seq }
  }
  return null
}

// Build a fresh envelope. SDK metadata, attribution, stack frames, tracing
// contexts and newly introduced signal types must never be forwarded by default.
function filterItem(
  item: TransportItem,
  session: Session,
): TransportItem | null {
  if (item.meta.session?.id !== session.id) return null
  const { type, payload } = item
  const { environment, version } = session.config
  const meta = {
    app: { name: 'brewmdm-console', environment, version },
    ...session.platform,
    sdk: { name: 'faro', version: VERSION },
    session: {
      id: session.id,
      attributes: session.display,
      overrides: { geoLocationTrackingEnabled: false },
    },
    page: { id: safeView(item.meta.view?.name) },
    view: { name: safeView(item.meta.view?.name) },
  }
  if (type === TransportItemType.TRACE)
    return isConsoleTrace(payload) ? { type, meta, payload } : null
  if (!('timestamp' in payload)) return null
  const { timestamp } = payload
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(timestamp))
    return null
  if (type === TransportItemType.EVENT && 'name' in payload) {
    const { name } = payload
    if (name === 'faro.user.action') {
      if (!payload.action || !payload.attributes) return null
      const { id, name: action } = payload.action
      const {
        userActionStartTime: start,
        userActionEndTime: end,
        userActionDuration: duration,
      } = payload.attributes
      if (
        !id ||
        !shortId.test(id) ||
        !action ||
        !actions.has(action) ||
        !/^\d{13}$/u.test(start) ||
        !/^\d{13}$/u.test(end) ||
        !Number.isFinite(Number(duration))
      )
        return null
      return {
        type,
        meta,
        payload: {
          timestamp,
          name,
          action: { id, name: action },
          attributes: {
            userActionName: action,
            userActionStartTime: start,
            userActionEndTime: end,
            userActionDuration: String(Number(duration)),
            userActionTrigger: 'faroApiCall',
            userActionImportance: 'normal',
          },
        },
      }
    }
    const attributes = eventFields(
      name,
      payload.attributes ?? {},
      session.approved,
    )
    if (!attributes) return null
    const parent = payload.action
    const action =
      parent?.parentId &&
      shortId.test(parent.parentId) &&
      actions.has(parent.name)
        ? { parentId: parent.parentId, name: parent.name }
        : undefined
    return { type, meta, payload: { timestamp, name, attributes, action } }
  }
  if (
    type === TransportItemType.EXCEPTION &&
    'value' in payload &&
    categories.has(payload.type)
  ) {
    return {
      type,
      meta,
      payload: {
        timestamp,
        type: payload.type,
        value: payload.type,
        fingerprint:
          payload.fingerprint && fingerprintPattern.test(payload.fingerprint)
            ? payload.fingerprint
            : undefined,
      },
    }
  }
  if (
    type === TransportItemType.MEASUREMENT &&
    'values' in payload &&
    payload.type === 'web-vitals'
  ) {
    for (const key of ['lcp', 'cls', 'inp', 'ttfb', 'fcp']) {
      const value = payload.values[key]
      if (Number.isFinite(value))
        return {
          type,
          meta,
          payload: { timestamp, type: 'web-vitals', values: { [key]: value } },
        }
    }
  }
  return null
}

// Only the generated chunk hash and numeric position can identify a crash.
function crashPosition(event: ErrorEvent) {
  if (!event.isTrusted || !event.filename) return undefined
  const file = new URL(event.filename, location.origin)
  if (file.origin !== location.origin) return undefined
  const hash = /^\/assets\/[a-zA-Z0-9_-]+-([a-zA-Z0-9_-]{8})\.js$/u.exec(
    file.pathname,
  )?.[1]
  return hash ? [hash, event.lineno, event.colno].join(':') : undefined
}

function coarsePlatform() {
  const { browser } =
    typeof browserMeta === 'function' ? browserMeta() : browserMeta
  const { os } = osMeta()
  const family = [
    'Chrome',
    'Chrome Mobile',
    'Edge',
    'Firefox',
    'Safari',
    'Mobile Safari',
    'HeadlessChrome',
    'Samsung Internet',
  ].find((name) => name === browser?.name)
  const platform = [
    'Windows',
    'macOS',
    'Mac OS',
    'Android',
    'iOS',
    'Linux',
    'Ubuntu',
    'Chromium OS',
  ].find((name) => name === os?.name)
  return {
    browser: { name: family ?? 'Other', mobile: browser?.mobile === true },
    os: { name: platform ?? 'Other' },
  }
}

// Read only timing and asset category. The SDK's general performance observer
// also reads server timing trace headers and records complete resource URLs.
let firstDocumentObservation = true
function observeTimings(session: Session, api: Faro['api']) {
  const observer = new PerformanceObserver((entries) => {
    if (session !== active || typeof PerformanceResourceTiming === 'undefined')
      return
    for (const entry of entries.getEntries()) {
      if (!(entry instanceof PerformanceResourceTiming)) continue
      const navigation = entry.entryType === 'navigation'
      if (!navigation && !resourceTypes.has(entry.initiatorType)) continue
      const ttfb = entry.responseStart - (navigation ? 0 : entry.requestStart)
      api.pushEvent(navigation ? navigationTiming : resourceTiming, {
        initiatorType: navigation ? 'navigation' : entry.initiatorType,
        duration: String(Math.round(entry.duration)),
        ttfb: String(Math.round(Math.max(ttfb, 0))),
      })
    }
  })
  session.observer = observer
  if (firstDocumentObservation)
    observer.observe({ type: 'navigation', buffered: true })
  observer.observe({ type: 'resource', buffered: firstDocumentObservation })
  firstDocumentObservation = false
}

interface Session {
  display?: Record<string, string>
  platform?: ReturnType<typeof coarsePlatform>
  observer?: PerformanceObserver
  id: string
  config: ConsoleFaroConfig
  approved?: Map<string, number>
  stop(): void
}

// Faro installs document-lifetime Web Vitals and batch listeners. Reuse those
// across sign-ins, but never a session ID, replay recorder or pending signals.
let client: Faro | undefined
let endpoint: string | undefined
let active: Session | undefined

function openClient(config: ConsoleFaroConfig) {
  if (client) return config.url === endpoint ? client : undefined
  endpoint = config.url
  client = initializeFaro({
    app: {
      name: 'brewmdm-console',
      environment: config.environment,
      version: config.version,
    },
    isolate: true,
    preventGlobalExposure: true,
    internalLoggerLevel: InternalLoggerLevel.OFF,
    metas: [],
    instrumentations: [],
    sessionTracking: { enabled: false, persistent: false },
    trackGeolocation: false,
    dedupe: false,
    paused: true,
    batching: { enabled: true, sendTimeout: 1000 },
    transports: [
      new FetchTransport({
        url: config.url,
        requestOptions: {
          credentials: 'omit',
          referrerPolicy: 'no-referrer',
          redirect: 'error',
        },
        requestCompression: true,
      }),
    ],
    beforeSend: (item) => (active ? filterItem(item, active) : null),
  })
  attempt(() => client?.instrumentations.add(new WebVitalsInstrumentation()))
  return client
}

function attempt(work: () => void) {
  try {
    work()
  } catch {
    // Optional telemetry must not interrupt the authenticated console.
  }
}

/** Start a fresh, memory-only session using the authenticated console configuration. */
export function startConsoleFaro(
  config: ConsoleFaroConfig,
  initialView: string,
): ConsoleFaro {
  active?.stop()
  let current = ''
  let instance: Faro | undefined
  let recorder: ReplayInstrumentation | undefined
  let span: ReturnType<typeof requestTracer> | undefined
  let endAction: ((cancel?: boolean) => void) | undefined
  const session: Session = { id: '', config, stop }
  // Faro expires a session after 15 minutes idle or four hours overall.
  // Renew just before those boundaries without persisting an operator ID.
  // Changing the session also starts a new replay checkpoint.
  let began = Date.now()
  let lastActivity = began
  function touch() {
    if (active !== session) return
    const now = Date.now()
    const due =
      now - lastActivity >= 14 * 60_000 ||
      now - began >= 235 * 60_000 ||
      now < lastActivity
    lastActivity = now
    if (!due) return
    began = now
    attempt(() => {
      endAction?.(true)
      session.approved?.clear()
      session.id = genShortID()
      instance?.api.setSession({
        id: session.id,
        attributes: { isSampled: 'true' },
      })
      instance?.api.pushEvent(EVENT_SESSION_START)
    })
  }
  const signals = ['focus', 'pointerdown', 'keydown', 'scroll'] as const
  function stop() {
    if (active !== session) return
    active = undefined
    session.observer?.disconnect()
    for (const event of signals) window.removeEventListener(event, touch, true)
    window.removeEventListener('error', onError)
    window.removeEventListener('unhandledrejection', onRejection)
    attempt(() => instance?.pause())
    attempt(() => endAction?.(true))
    if (recorder) {
      const previous = recorder
      attempt(() => instance?.instrumentations.remove(previous))
    }
    session.approved?.clear()
    attempt(() => instance?.api.resetSession())
  }
  function report(category: string, fingerprint?: string) {
    touch()
    if (active === session)
      attempt(() =>
        instance?.api.pushError(new Error(category), {
          type: category,
          stackFrames: [],
          fingerprint,
        }),
      )
  }
  function onError(event: ErrorEvent) {
    attempt(() => {
      const type = event.error?.name
      report(categories.has(type) ? type : 'RuntimeError', crashPosition(event))
    })
  }
  function onRejection() {
    report('UnhandledRejection')
  }
  function view(name: string, duration?: number) {
    const next = safeView(name)
    if (active !== session || next === current) return
    touch()
    const fromView = current || 'unknown'
    current = next
    attempt(() => {
      instance?.api.setView({ name: next })
      instance?.api.pushEvent(EVENT_VIEW_CHANGED, { fromView, toView: next })
      if (duration !== undefined)
        instance?.api.pushEvent('faro.navigation', {
          fromUrl: fromView,
          toUrl: next,
          duration: String(Math.round(duration)),
        })
    })
  }
  function action(name: string) {
    if (active !== session || !actions.has(name)) return
    touch()
    // Faro 2.18 exposes end/cancel on its internal action interface. Drive
    // that lifecycle here to avoid auto-instrumenting arbitrary DOM targets.
    attempt(() => {
      endAction?.()
      const started = instance?.api.startUserAction(name) as
        UserActionInternalInterface | undefined
      if (!started) return
      let frame: number | undefined
      const finish = (cancel = false) => {
        if (endAction !== finish) return
        endAction = undefined
        clearTimeout(timer)
        if (frame !== undefined) cancelAnimationFrame(frame)
        attempt(() => (cancel ? started.cancel() : started.end()))
      }
      endAction = finish
      const timer = window.setTimeout(() => finish(), 250)
      frame = requestAnimationFrame(() => finish())
    })
    attempt(() => instance?.api.pushEvent('console.action', { action: name }))
  }
  function request(
    method: string,
    status: number,
    durationMs: number,
    requestId: string | undefined,
    startedOn = current,
    background = false,
  ) {
    if (active !== session || durationMs < 0) return
    const fields = eventFields('console.request', {
      method,
      status: String(status),
      duration_ms: String(Math.round(durationMs)),
      request_id: requestId ?? '',
      request_view: startedOn,
      request_kind: background ? 'background' : 'foreground',
    })
    if (!fields) return
    if (!background) touch()
    attempt(() => instance?.api.pushEvent('console.request', fields))
    attempt(() =>
      span?.(
        method,
        status,
        durationMs,
        fields.request_view,
        fields.request_kind,
        fields.request_id,
      ),
    )
  }
  try {
    instance = openClient(config)
    if (instance) {
      session.id = genShortID()
      attempt(() => {
        session.platform = coarsePlatform()
        const { theme, density } = document.documentElement.dataset
        session.display = {
          viewport:
            innerWidth < 768
              ? 'narrow'
              : innerWidth < 1200
                ? 'medium'
                : innerWidth < 1500
                  ? 'laptop'
                  : 'wide',
          theme: theme === 'dark' ? 'dark' : 'light',
          density:
            density === 'comfortable' || density === 'dense'
              ? density
              : 'compact',
        }
      })
      active = session
      instance.api.setSession({
        id: session.id,
        attributes: { isSampled: 'true' },
      })
      instance.api.setView({ name: safeView(initialView) })
      instance.unpause()
      instance.api.pushEvent(EVENT_SESSION_START)
      view(initialView)
      for (const event of signals) window.addEventListener(event, touch, true)
      window.addEventListener('error', onError)
      window.addEventListener('unhandledrejection', onRejection)
      const faro = instance
      attempt(() => {
        span = requestTracer(faro, config)
      })
      const api = instance.api
      attempt(() => observeTimings(session, api))
      if (config.replay)
        attempt(() => {
          const options = replayOptions(() => current)
          const approved = new Map<string, number>()
          session.approved = approved
          recorder = new ReplayInstrumentation({
            ...options,
            beforeSend(event) {
              const safe = options.beforeSend?.(event)
              // Admit exactly the sanitised output once, never arbitrary strings
              // passed to the SDK under the name of a replay event.
              if (safe && active === session) {
                const json = JSON.stringify(safe)
                approved.set(json, (approved.get(json) ?? 0) + 1)
              }
              return safe
            },
          })
          instance?.instrumentations.add(recorder)
        })
    }
  } catch {
    stop()
  }
  return { currentView: () => current, view, action, request, stop }
}
