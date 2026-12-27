import { ConsoleAPIError } from './console-api-error.ts'
import { readCSRFCookie } from './csrf-cookie.ts'

function mergeHeaders(
  csrf: string,
  extra?: HeadersInit,
): Record<string, string> {
  const headers: Record<string, string> = { 'X-CSRF-Token': csrf }
  if (extra === undefined) return headers
  const entries =
    extra instanceof Headers
      ? extra.entries()
      : Array.isArray(extra)
        ? extra
        : Object.entries(extra)
  for (const [key, value] of entries) {
    if (key.toLowerCase() !== 'x-csrf-token') headers[key] = value
  }
  return headers
}

function requireCSRF(source: string): string {
  const csrf = readCSRFCookie(source)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  return csrf
}

async function sendRequest(path: string, init: RequestInit): Promise<Response> {
  const response = await fetch(path, { credentials: 'same-origin', ...init })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}

/**
 * Sends a same-origin console API request with the CSRF header, and converts
 * missing credentials or non-OK responses into ConsoleAPIError.
 */
export async function apiRequest(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const csrf = requireCSRF(
    typeof document === 'undefined' ? '' : document.cookie,
  )
  return sendRequest(path, {
    ...init,
    headers: mergeHeaders(csrf, init?.headers),
  })
}

/** Requests JSON with the browser's CSRF cookie and rejects redirects by default. */
export async function apiJSONRequest(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const headers = new Headers(init?.headers)
  headers.set('Accept', 'application/json')
  headers.set('X-CSRF-Token', requireCSRF(document.cookie))
  return sendRequest(path, { redirect: 'error', ...init, headers })
}
