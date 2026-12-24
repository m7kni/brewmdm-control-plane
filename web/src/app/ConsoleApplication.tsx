import { useCallback, useEffect, useState } from 'react'
import {
  createAuthClient,
  type SessionRole,
  type SessionView,
} from '../auth-client'
import { DataLoadingState, ErrorState } from '../components'
import { PrimaryAuthFlows } from '../primary-auth-flows'
// The console chunk is loaded after sign-in. Its two stylesheets stay here so
// that they keep their place before the shared styles in the cascade.
import '../features/dashboard/dashboard.css'
import '../features/global-search/global-search.css'

const authClient = createAuthClient({ bindSearchReads: true })

/** Enter the routed console only after an authenticated general session. */
export function ConsoleApplication() {
  const [session, setSession] = useState<SessionView | null | undefined>(
    undefined,
  )
  const [shell, setShell] = useState<
    typeof import('./AuthenticatedConsole') | 'failed'
  >()
  const sessionChanged = useCallback(
    (next: SessionView | null | undefined) => setSession(next),
    [],
  )

  const authenticated =
    session?.authenticated === true &&
    session.role !== null &&
    session.scope === 'general'

  useEffect(() => {
    if (session?.authenticated !== true) document.title = 'Sign in - BrewMDM'
  }, [session])

  useEffect(() => {
    if (!authenticated) return
    void import('./AuthenticatedConsole').then(setShell, () =>
      setShell('failed'),
    )
  }, [authenticated])

  return (
    <div className="console-application">
      <PrimaryAuthFlows client={authClient} onSessionChange={sessionChanged} />
      {!authenticated ? null : shell === undefined ? (
        <main>
          <DataLoadingState label="Loading console" />
        </main>
      ) : shell === 'failed' ? (
        <main>
          <ErrorState message="Console unavailable. Reload the page." />
        </main>
      ) : (
        <shell.AuthenticatedConsole
          session={session as SessionView & { readonly role: SessionRole }}
        />
      )}
    </div>
  )
}
