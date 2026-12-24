import type { SessionView } from '../auth-client'

import { readCSRFCookie } from '../lib/session-elevation.ts'

// Keep proof out of the session projection, including copies of that view.
const proofs = new WeakMap<object, string>()

export function bindProtectedRelayProof(
  session: SessionView,
  csrf: string | null,
) {
  if (session.protectedRelayWriteEligible === true && csrf !== null)
    proofs.set(session, csrf)
  return session
}

// Match the current cookie against the proof that accompanied the eligible
// session response. A positive view cannot be paired with a later cookie.
export function currentProtectedRelayProof(session: object): string | null {
  const proof = proofs.get(session)
  return proof !== undefined && readCSRFCookie(document.cookie) === proof
    ? proof
    : null
}
