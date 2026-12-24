// The FileVault recovery key reveal gate. An open reveal subscribes here and
// detaches its attempt, and clears any key it shows, synchronously when the
// gate is notified: on sign-out (before the logout request is sent), on any
// authentication publication, on a 401 recheck and at the earlier of the
// session's last known idle and absolute expiries. The gate carries no key
// or target.

const listeners = new Set<() => void>()
let epoch = 0
let sessionExpiresAt: number | null = null
let expiryTimer: ReturnType<typeof setTimeout> | undefined

/** The current epoch; an attempt captures it and is stale once it changes. */
export function secretRevealEpoch(): number {
  return epoch
}

/** Invalidates every open reveal, synchronously, before returning. */
export function invalidateSecretReveals(): void {
  epoch++
  for (const listener of Array.from(listeners)) listener()
}

export function subscribeSecretRevealInvalidation(
  listener: () => void,
): () => void {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

function armSessionExpiry(deadline: number): void {
  // Longer waits need another timer: setTimeout cannot take a larger delay.
  const delay = Math.min(Math.max(0, deadline - Date.now()), 2 ** 31 - 1)
  expiryTimer = setTimeout(() => {
    expiryTimer = undefined
    if (Date.now() < deadline) {
      armSessionExpiry(deadline)
      return
    }
    sessionExpiresAt = null
    invalidateSecretReveals()
  }, delay)
}

function parseRevealDeadline(value: string | null | undefined): number {
  // Parse the server's UTC format at JS millisecond precision. Round-tripping
  // also rejects impossible dates and times that Date would normalise.
  const match =
    /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/u.exec(
      value ?? '',
    )
  if (match === null) return Number.NaN
  const millis = (match[2] ?? '').padEnd(3, '0').slice(0, 3)
  const timestamp = `${match[1]}.${millis}Z`
  const date = new Date(timestamp)
  const deadline = date.getTime()
  return Number.isFinite(deadline) && date.toISOString() === timestamp
    ? deadline
    : Number.NaN
}

/**
 * Publishes the console's session for reveals only. A stale idle deadline can
 * end a reveal early; this does not expire or renew the console session.
 */
export function publishSecretRevealSession(
  session: {
    readonly idleExpiresAt: string | null
    readonly absoluteExpiresAt: string | null
  } | null,
): void {
  if (expiryTimer !== undefined) clearTimeout(expiryTimer)
  expiryTimer = undefined
  const deadline = Math.min(
    parseRevealDeadline(session?.idleExpiresAt),
    parseRevealDeadline(session?.absoluteExpiresAt),
  )
  sessionExpiresAt =
    Number.isFinite(deadline) && Date.now() < deadline ? deadline : null
  invalidateSecretReveals()
  if (sessionExpiresAt !== null) armSessionExpiry(sessionExpiresAt)
}

/** A missing, invalid or passed deadline never authorises a reveal. */
export function secretRevealSessionLive(): boolean {
  return sessionExpiresAt !== null && Date.now() < sessionExpiresAt
}
