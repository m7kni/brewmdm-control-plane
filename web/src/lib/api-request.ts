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

/**
 * Sends a same-origin console API request with the CSRF header, and converts
 * missing credentials or non-OK responses into ConsoleAPIError.
 */
export async function apiRequest(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const csrf = readCSRFCookie(
    typeof document === 'undefined' ? '' : document.cookie,
  )
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: mergeHeaders(csrf, init?.headers),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}
