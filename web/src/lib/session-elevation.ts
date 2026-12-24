// Elevated mode ("sudo mode", issue 1550). After a step-up the session holds a
// fresh proof for the server's step-up window; during it, every sensitive
// action (key reveals included) runs without asking again. The sidebar shows
// the time left and can end the window early. The window length is the
// server's, read from the session: the console holds no literal for it.

import { readCSRFCookie } from './csrf-cookie.ts'
import { reportUnauthenticated } from './session-signal.ts'

export { readCSRFCookie }

export type StepUpMethod = 'identity-provider' | 'none'

export interface SessionElevation {
  readonly method: StepUpMethod
  /** When the step-up window closes; null when it is not open. */
  readonly elevatedUntil: Date | null
  readonly windowSeconds: number
}

const elevationPath = '/api/v1/session/step-up'

export function parseSessionElevation(value: unknown): SessionElevation {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw new Error('invalid session elevation')
  const record = value as Record<string, unknown>
  const keys = Object.keys(record).sort()
  if (keys.join(',') !== 'elevatedUntil,method,windowSeconds')
    throw new Error('invalid session elevation')
  const { method, elevatedUntil, windowSeconds } = record
  if (
    (method !== 'identity-provider' && method !== 'none') ||
    typeof windowSeconds !== 'number' ||
    !Number.isSafeInteger(windowSeconds) ||
    windowSeconds < 1 ||
    (elevatedUntil !== null &&
      (typeof elevatedUntil !== 'string' ||
        Number.isNaN(Date.parse(elevatedUntil))))
  )
    throw new Error('invalid session elevation')
  return {
    method,
    elevatedUntil: elevatedUntil === null ? null : new Date(elevatedUntil),
    windowSeconds,
  }
}

type FetchFunction = (
  input: RequestInfo | URL,
  init?: RequestInit,
) => Promise<Response>

export interface ElevationClient {
  readonly read: (signal?: AbortSignal) => Promise<SessionElevation>
  /** Ends elevated mode now; the session stays signed in. */
  readonly end: () => Promise<SessionElevation>
}

export function createElevationClient(
  fetcher: FetchFunction = (input, init) => window.fetch(input, init),
  cookies: () => string = () => document.cookie,
): ElevationClient {
  const call = async (
    method: 'GET' | 'POST',
    path: string,
    signal?: AbortSignal,
  ) => {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw new Error('signed out')
    const headers: Record<string, string> = { 'X-CSRF-Token': csrf }
    if (method === 'POST') headers['Content-Type'] = 'application/json'
    const response = await fetcher(path, {
      method,
      headers,
      credentials: 'same-origin',
      ...(signal === undefined ? {} : { signal }),
      ...(method === 'POST' ? { body: '{}' } : {}),
    })
    if (method === 'GET' && response.status === 401 && !signal?.aborted)
      reportUnauthenticated()
    if (!response.ok) throw new Error(`elevation ${response.status}`)
    return parseSessionElevation(await response.json())
  }
  return {
    read: (signal) => call('GET', elevationPath, signal),
    end: () => call('POST', elevationPath + '/end'),
  }
}

type Listener = () => void

/** Elevation changed (a step-up finished or the window was ended). */
export function createElevationEvents(channel?: BroadcastChannel) {
  const listeners = new Set<Listener>()
  let revision = 0
  const refresh = () => {
    revision += 1
    for (const listener of listeners) listener()
  }
  channel?.addEventListener('message', refresh)
  return {
    revision: () => revision,
    subscribe(listener: Listener) {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
    notify() {
      refresh()
      // Other tabs read their own status from the server. Never share proof,
      // session details, or the action that needed confirmation.
      channel?.postMessage(null)
    },
  }
}

// One notification channel per console document; messages never replay actions.
export const elevationEvents = createElevationEvents(
  typeof window !== 'undefined' && typeof window.BroadcastChannel === 'function'
    ? new window.BroadcastChannel('brewmdm-elevation-changed')
    : undefined,
)

/** "4:05" for the seconds left; never negative. */
export function formatRemaining(milliseconds: number): string {
  const total = Math.max(0, Math.ceil(milliseconds / 1000))
  const minutes = Math.floor(total / 60)
  const seconds = total % 60
  return `${minutes}:${String(seconds).padStart(2, '0')}`
}
