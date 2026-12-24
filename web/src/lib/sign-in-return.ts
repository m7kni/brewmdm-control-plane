// Where to come back to after signing in (issue 1669). Sign-in leaves the page
// for the identity provider and the server always returns to the console root,
// so the address the person asked for is kept in this tab for that one trip.
// Only a known console path and its query are kept, never the fragment: an old
// link's fragment may carry a one-time secret. Keeping it is best effort: a
// store that is full or refused costs the return, never the sign-in.

export const signInReturnKey = 'brewmdm.sign-in.return-to'

type ReturnStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>
type KnownPath = (pathname: string) => boolean

/** Keeps the current address for one sign-in, or forgets an earlier one. */
export function rememberSignInReturn(
  storage: ReturnStorage | null,
  location: Pick<Location, 'pathname' | 'search'>,
  known: KnownPath,
): void {
  if (storage === null) return
  const target = location.pathname + location.search
  try {
    // First, so a refused write does not leave an earlier sign-in's address.
    storage.removeItem(signInReturnKey)
    if (signInReturnPath(target, known) !== null)
      storage.setItem(signInReturnKey, target)
  } catch {
    // The person signs in and comes back to the console root.
  }
}

/** Reads and forgets the address kept for this sign-in. */
export function takeSignInReturn(
  storage: ReturnStorage | null,
  known: KnownPath,
): string | null {
  if (storage === null) return null
  try {
    const target = storage.getItem(signInReturnKey)
    // An address that cannot be forgotten would be followed again: not followed.
    storage.removeItem(signInReturnKey)
    return target === null ? null : signInReturnPath(target, known)
  } catch {
    return null
  }
}

/** A console path with its query, or null for anything else. */
function signInReturnPath(target: string, known: KnownPath): string | null {
  // One leading slash: "//host" and "/\\host" name another origin.
  if (!/^\/(?![/\\])[^\\#]*$/u.test(target)) return null
  const pathname = target.split('?', 1)[0]!
  return pathname !== '/' && known(pathname) ? target : null
}

/** This tab's storage, or null where the browser refuses it. */
export function signInReturnStorage(): Storage | null {
  try {
    return typeof window === 'undefined' ? null : window.sessionStorage
  } catch {
    return null
  }
}
