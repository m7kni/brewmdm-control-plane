// Why a console session ended on its own (#1567), for the sign-in page.
//
// The server names the reason when the browser still presents the ended
// session's credentials. Single sign-on cookies can outlast the server's idle
// window, but not the absolute end. If the cookies are already gone, the console
// can use a hint saved while signed in. It holds only the session's absolute
// end, never a credential.

import type { SessionEndReason } from '../auth-client'

export type { SessionEndReason }

export const sessionEndHintKey = 'brewmdm.session-end-hint'

export interface SessionEndHint {
  readonly absoluteExpiresAt: string
}

/**
 * What the console can say. Only the server can know a session was idle.
 */
export type SessionEnd = SessionEndReason | 'timed-out'

export function sessionEndNotice(reason: SessionEnd): string {
  switch (reason) {
    case 'idle-timeout':
      return 'You were signed out because your session was inactive for too long. Sign in again to continue.'
    case 'absolute-lifetime':
      return 'You were signed out because your session reached its maximum length. Sign in again to continue.'
    case 'timed-out':
      return 'You were signed out because your session timed out. Sign in again to continue.'
  }
}

// Presence only, unlike readCSRFCookie: two cookies still show that this
// browser holds a session, though neither is safe to send.
export function csrfCookiePresent(cookie: string): boolean {
  return cookie
    .split(';')
    .map((part) => part.trim())
    .some(
      (part) =>
        part.startsWith('__Host-brewmdm-csrf=') &&
        part.length > '__Host-brewmdm-csrf='.length,
    )
}

/**
 * The reason a session that was signed in has ended, or null when nothing
 * shows it ended on its own (a sign-out, a revoked session, or no session).
 */
export function inferSessionEnd(input: {
  readonly serverReason: SessionEndReason | null
  readonly hint: SessionEndHint | null
  readonly csrfCookiePresent: boolean
  readonly now: number
}): SessionEnd | null {
  if (input.serverReason !== null) return input.serverReason
  // With the CSRF cookie still held, the session ended some other way.
  if (input.hint === null || input.csrfCookiePresent) return null
  const absolute = Date.parse(input.hint.absoluteExpiresAt)
  return Number.isFinite(absolute) && input.now >= absolute
    ? 'absolute-lifetime'
    : 'timed-out'
}

type HintStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

export function readSessionEndHint(
  storage: HintStorage | null,
): SessionEndHint | null {
  try {
    const raw = storage?.getItem(sessionEndHintKey)
    if (raw === null || raw === undefined) return null
    const value: unknown = JSON.parse(raw)
    if (
      typeof value === 'object' &&
      value !== null &&
      !Array.isArray(value) &&
      Object.keys(value).length === 1 &&
      typeof (value as Record<string, unknown>).absoluteExpiresAt ===
        'string' &&
      Number.isFinite(
        Date.parse((value as Record<string, string>).absoluteExpiresAt),
      )
    ) {
      return {
        absoluteExpiresAt: (value as Record<string, string>).absoluteExpiresAt,
      }
    }
  } catch {
    // An unreadable hint is no hint.
  }
  return null
}

export function writeSessionEndHint(
  storage: HintStorage | null,
  hint: SessionEndHint,
): void {
  try {
    storage?.setItem(sessionEndHintKey, JSON.stringify(hint))
  } catch {
    // Storage may be unavailable; the server reason still applies.
  }
}

export function clearSessionEndHint(storage: HintStorage | null): void {
  try {
    storage?.removeItem(sessionEndHintKey)
  } catch {
    // Nothing to clear.
  }
}
