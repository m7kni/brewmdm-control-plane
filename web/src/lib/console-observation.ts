import type { startConsoleFaro } from './console-faro'

type Observer = ReturnType<typeof startConsoleFaro>
let current: Observer | undefined

export function observationConfig() {
  if (typeof document === 'undefined') return
  const tag = document.head.querySelector<HTMLMetaElement>(
    'meta[name="brewmdm-faro"]',
  )
  if (!tag) return
  const { environment, replay, version } = tag.dataset
  if (
    !/^https:\/\/faro-collector-[a-z0-9]+(?:-[a-z0-9]+)*\.grafana\.net\/collect\/[a-zA-Z0-9_-]+$/u.test(
      tag.content,
    ) ||
    !environment ||
    !['development', 'test', 'preprod', 'production'].includes(environment) ||
    (replay !== 'false' && replay !== 'true')
  )
    return
  return {
    url: tag.content,
    environment,
    replay: replay === 'true',
    version:
      version && /^[a-z0-9][a-z0-9.+_-]{0,95}$/iu.test(version)
        ? version
        : 'unknown',
  }
}

export function connectObservation(observer: Observer) {
  current = observer
  return () => {
    if (observer === current) current = undefined
    observer.stop()
  }
}

export function consoleAction(name: string) {
  current?.action(name)
}

// Called solely for same-origin API requests. The URL, request and response
// never reach the SDK. Exclude authentication and secret-handling routes.
const excluded =
  /(?:^|\/)(?:session|access|auth|login|credentials?|(?:api-)?tokens?|secrets?|recovery|step-up)(?:\/|$)/u
export function observeRequest(
  path: string,
  method: string,
  background: boolean,
) {
  const observer = current
  if (!observer || !path.startsWith('/api/v1/') || excluded.test(path)) return
  const view = observer.currentView()
  const start = performance.now()
  return (response?: Response) => {
    if (current !== observer) return
    try {
      observer.request(
        method,
        response?.status ?? 0,
        performance.now() - start,
        response?.headers.get('X-Request-ID') ?? undefined,
        view,
        background,
      )
    } catch {
      // Diagnostics cannot affect the result of a request.
    }
  }
}
