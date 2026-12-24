import {
  consoleRedirectForPath,
  consoleRouteForPath,
} from './app/route-manifest'
import type { AuthClient } from './auth-client'
import { rememberSignInReturn, signInReturnStorage } from './lib/sign-in-return'

export function isConsolePath(pathname: string): boolean {
  // A saved address can still be a router alias. Keep it as written so the
  // router can redirect it with its original query after sign-in.
  return (
    consoleRouteForPath(pathname) !== undefined ||
    consoleRedirectForPath(pathname) !== undefined
  )
}

/** Keep the requested console address for one trip to the identity provider. */
export function startOrganisationSignIn(
  auth: Pick<AuthClient, 'startOIDC'>,
): void {
  rememberSignInReturn(signInReturnStorage(), window.location, isConsolePath)
  auth.startOIDC()
}

/** Discard old recovery links without reading, retaining or sending the bearer. */
export function discardRetiredSignInFragment(
  location: Pick<Location, 'hash' | 'pathname' | 'search'>,
  history: Pick<History, 'replaceState' | 'state'>,
): void {
  if (location.hash.startsWith('#recovery-token')) {
    history.replaceState(history.state, '', location.pathname + location.search)
  }
}
