import { observationConfig } from './lib/console-observation'
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import { Button as PublishedButton, NativeSelect } from '@m7kni/ui'
import { createPortal } from 'react-dom'
import { DisplayControl } from './app/Navigation'
import mark from './app/brewmdm-mark.svg'
import {
  AuthClientError,
  type AuthClient,
  type SessionView,
} from './auth-client'
import { Button, Icon, Panel, Timestamp } from './components'
import { useAccountElevation } from './features/auth/account-elevation'
import {
  displayDensities,
  useAppearancePreference,
  useDisplayDensity,
} from './lib/appearance'
import { subscribeUnauthenticated } from './lib/session-signal'
import { enrolPagePath } from './lib/user-enrolment'
import {
  discardRetiredSignInFragment,
  startOrganisationSignIn,
} from './organisation-sign-in'
import {
  clearSessionEndHint,
  csrfCookiePresent,
  inferSessionEnd,
  readSessionEndHint,
  sessionEndNotice,
  writeSessionEndHint,
  type SessionEnd,
  type SessionEndReason,
} from './lib/session-end'
import {
  invalidateSecretReveals,
  publishSecretRevealSession,
} from './lib/secret-reveal-gate'

type SessionState = 'checking' | 'anonymous' | 'authenticated' | 'failed'
type MutationState = 'idle' | 'loading' | 'success' | 'failed'

export type SessionRecheck =
  | { readonly kind: 'authenticated'; readonly session: SessionView }
  | { readonly kind: 'anonymous'; readonly endReason?: SessionEndReason }
  | { readonly kind: 'unknown' }

/** Only an anonymous projection or a 401 proves that a session has ended. */
export async function recheckSession(
  client: Pick<AuthClient, 'getSession'>,
): Promise<SessionRecheck> {
  try {
    const session = await client.getSession()
    if (session.authenticated) return { kind: 'authenticated', session }
    return session.endReason === undefined
      ? { kind: 'anonymous' }
      : { kind: 'anonymous', endReason: session.endReason }
  } catch (error) {
    return error instanceof AuthClientError && error.kind === 'unauthenticated'
      ? { kind: 'anonymous' }
      : { kind: 'unknown' }
  }
}

export function PrimaryAuthFlows({
  client,
  onSessionChange,
}: {
  readonly client: AuthClient
  readonly onSessionChange: (session: SessionView | null | undefined) => void
}) {
  const [session, setSession] = useState<SessionView | null>(null)
  const [sessionState, setSessionState] = useState<SessionState>('checking')
  const [refreshState, setRefreshState] = useState<MutationState>('idle')
  const [logoutState, setLogoutState] = useState<MutationState>('idle')
  const [sessionUnverified, setSessionUnverified] = useState(false)
  const [sessionEnd, setSessionEnd] = useState<SessionEnd | null>(null)
  const [sessionPanelTarget, setSessionPanelTarget] =
    useState<HTMLElement | null>(null)
  const [readGeneration, setReadGeneration] = useState(0)

  useEffect(
    () => discardRetiredSignInFragment(window.location, window.history),
    [],
  )

  useEffect(() => {
    if (sessionState !== 'authenticated' || session === null) {
      setSessionPanelTarget(null)
      return
    }
    const updateTarget = () => {
      const mobile = window.matchMedia('(max-width: 56.1875rem)').matches
      setSessionPanelTarget(
        document.getElementById(
          mobile && document.getElementById('console-session-panel-mobile')
            ? 'console-session-panel-mobile'
            : 'console-session-panel',
        ),
      )
    }
    updateTarget()
    window.addEventListener('console-session-target-change', updateTarget)
    window.addEventListener('resize', updateTarget)
    return () => {
      window.removeEventListener('console-session-target-change', updateTarget)
      window.removeEventListener('resize', updateTarget)
    }
  }, [session, sessionState])

  const setAuthenticated = useCallback(
    (next: SessionView) => {
      publishSecretRevealSession(next)
      setSession(next)
      setSessionUnverified(false)
      setSessionState('authenticated')
      setSessionEnd(null)
      if (
        next.absoluteExpiresAt !== null &&
        csrfCookiePresent(document.cookie)
      ) {
        writeSessionEndHint(sessionEndHintStorage(), {
          absoluteExpiresAt: next.absoluteExpiresAt,
        })
      }
      onSessionChange(next)
    },
    [onSessionChange],
  )

  const setAnonymous = useCallback(
    (serverReason: SessionEndReason | null = null) => {
      const storage = sessionEndHintStorage()
      setSessionEnd(
        inferSessionEnd({
          serverReason,
          hint: readSessionEndHint(storage),
          csrfCookiePresent: csrfCookiePresent(document.cookie),
          now: Date.now(),
        }),
      )
      clearSessionEndHint(storage)
      publishSecretRevealSession(null)
      setSession(null)
      setSessionState('anonymous')
      onSessionChange(null)
    },
    [onSessionChange],
  )

  useEffect(() => {
    let disposed = false
    void recheckSession(client).then((result) => {
      if (disposed) return
      if (result.kind === 'authenticated') setAuthenticated(result.session)
      else if (result.kind === 'anonymous')
        setAnonymous(result.endReason ?? null)
      else {
        setSession(null)
        setSessionState('failed')
        onSessionChange(undefined)
      }
    })
    return () => {
      disposed = true
    }
  }, [client, onSessionChange, readGeneration, setAnonymous, setAuthenticated])

  // Re-read a refused owner request without unmounting the routed form.
  const sessionRef = useRef<SessionView | null>(null)
  useEffect(() => {
    sessionRef.current = session
  }, [session])
  useEffect(() => {
    if (sessionState !== 'authenticated') return
    let disposed = false
    let inFlight = false
    const unsubscribe = subscribeUnauthenticated(() => {
      invalidateSecretReveals()
      if (inFlight) return
      inFlight = true
      // Keep the routed form, but don't offer elevation on an unverified view.
      setSessionUnverified(true)
      void recheckSession(client)
        .then((result) => {
          if (disposed) return
          if (result.kind === 'anonymous')
            setAnonymous(result.endReason ?? null)
          else if (result.kind === 'authenticated') {
            if (
              JSON.stringify(result.session) !==
              JSON.stringify(sessionRef.current)
            )
              setAuthenticated(result.session)
            else setSessionUnverified(false)
          }
        })
        .finally(() => {
          inFlight = false
        })
    })
    return () => {
      disposed = true
      unsubscribe()
    }
  }, [client, sessionState, setAnonymous, setAuthenticated])

  async function refreshSession() {
    setRefreshState('loading')
    try {
      const next = await client.refreshSession()
      if (!next.authenticated) throw new AuthClientError('unauthenticated')
      setAuthenticated(next)
      setRefreshState('success')
    } catch (error) {
      if (
        error instanceof AuthClientError &&
        error.kind === 'unauthenticated'
      ) {
        const ended = await recheckSession(client)
        setAnonymous(
          ended.kind === 'anonymous' ? (ended.endReason ?? null) : null,
        )
      }
      setRefreshState('failed')
    }
  }

  async function logout() {
    invalidateSecretReveals()
    setLogoutState('loading')
    try {
      await client.logout()
      clearSessionEndHint(sessionEndHintStorage())
      setRefreshState('idle')
      setAnonymous()
      setLogoutState('success')
    } catch {
      setLogoutState('failed')
    }
  }

  if (sessionState === 'authenticated' && session !== null) {
    return (
      <AuthenticatedSession
        key={JSON.stringify([
          session.userId,
          session.absoluteExpiresAt,
          session.scope,
        ])}
        session={session}
        refreshState={refreshState}
        logoutState={logoutState}
        sessionUnverified={sessionUnverified}
        target={sessionPanelTarget}
        onRefresh={() => void refreshSession()}
        onLogout={() => void logout()}
      />
    )
  }

  return (
    <SignedOutPage>
      {sessionState === 'checking' ? (
        <p role="status">Checking this browser session…</p>
      ) : null}
      {sessionState === 'failed' ? (
        <div className="ui-callout" role="alert">
          <p className="ui-text-danger">
            We could not check whether you are signed in. Check your connection
            and try again. If this continues, contact your administrator.
          </p>
          <Button
            variant="secondary"
            type="button"
            onClick={() => {
              setSessionState('checking')
              setReadGeneration((read) => read + 1)
            }}
          >
            Try again
          </Button>
        </div>
      ) : null}
      {sessionState === 'anonymous' ? (
        <>
          {sessionEnd === null ? (
            <p className="ui-text-secondary" role="status">
              No active browser session.
            </p>
          ) : (
            <div className="ui-callout" role="status">
              <p>{sessionEndNotice(sessionEnd)}</p>
            </div>
          )}
          {logoutState === 'success' ? (
            <p role="status">You are signed out.</p>
          ) : null}
          <OrganisationSignIn client={client} />
          <p>
            <a href={enrolPagePath}>Enrol your Mac</a>
          </p>
        </>
      ) : null}
    </SignedOutPage>
  )
}

/** The page an unauthenticated visitor lands on. */
function SignedOutPage({ children }: { readonly children: ReactNode }) {
  // The session menu owns appearance after sign-in; until then this page does.
  useAppearancePreference()
  return (
    <main className="sign-in-page">
      <Panel>
        <p className="sign-in-page__brand">
          <img src={mark} width="34" height="34" alt="" />
          BrewMDM
        </p>
        <header className="ui-panel__header">
          <h1 className="ui-panel__title">Sign in</h1>
        </header>
        {children}
      </Panel>
    </main>
  )
}

function OrganisationSignIn({
  client,
}: {
  readonly client: Pick<AuthClient, 'startOIDC'>
}) {
  const [state, setState] = useState<'idle' | 'starting' | 'failed'>('idle')
  function start() {
    try {
      setState('starting')
      startOrganisationSignIn(client)
    } catch {
      setState('failed')
    }
  }
  return (
    <>
      <p className="ui-text-secondary">
        Your organisation’s identity provider signs you in.
      </p>
      <div className="ui-action-row">
        <Button type="button" onClick={start} disabled={state === 'starting'}>
          Sign in with organisation account
        </Button>
      </div>
      {state === 'starting' ? (
        <p role="status">Opening your identity provider…</p>
      ) : null}
      {state === 'failed' ? (
        <p className="ui-text-danger" role="alert">
          Sign-in could not be started. Try again.
        </p>
      ) : null}
    </>
  )
}

function AuthenticatedSession({
  session,
  refreshState,
  logoutState,
  sessionUnverified,
  target,
  onRefresh,
  onLogout,
}: {
  readonly session: SessionView
  readonly refreshState: MutationState
  readonly logoutState: MutationState
  readonly sessionUnverified: boolean
  readonly target: HTMLElement | null
  readonly onRefresh: () => void
  readonly onLogout: () => void
}) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])
  const diagnostics = observationConfig()
  const expiresSoon = sessionExpiresSoon(session.idleExpiresAt, now)
  const { appearance, changeAppearance } = useAppearancePreference()
  const { density, changeDensity, sessionOnly } = useDisplayDensity(
    session.userId,
  )
  const displayName = session.displayName?.trim().replace(/^SSO:\s*/u, '')
  const role =
    session.assignments && session.assignments.length > 1
      ? session.assignments
          .map(
            (a) =>
              `${a.role ?? 'Custom'} (${a.limited ? 'group-limited' : 'all devices'})`,
          )
          .join(', ')
      : session.role === null
        ? 'Authorised user'
        : session.role[0].toUpperCase() + session.role.slice(1)
  const busy = refreshState === 'loading' || logoutState === 'loading'
  const { disclosure, onToggle, controls } = useAccountElevation(
    session,
    busy,
    sessionUnverified,
  )
  // Keep the intent above the portal, which can be moved by responsive navigation.
  const content = (
    <details
      data-console-menu
      className="session-menu"
      ref={disclosure}
      onToggle={onToggle}
    >
      <summary className="session-menu__summary">
        <span className="session-menu__identity flex min-w-0 items-center justify-between gap-2">
          <span className="min-w-0 break-words">{displayName || role}</span>
          <Icon name="caret-down" className="shrink-0" />
        </span>
        {displayName ? (
          <span className="session-menu__role">{role}</span>
        ) : null}
      </summary>
      <div className="session-menu__content">
        {target !== null ? (
          <>
            <DisplayControl
              heading="Appearance"
              label="Appearance preference"
              options={['system', 'light', 'dark'] as const}
              value={appearance}
              onChange={changeAppearance}
            />
            <DisplayControl
              heading="Display density"
              options={displayDensities}
              value={density}
              onChange={changeDensity}
            />
            {sessionOnly ? (
              <p className="session-menu__warning" role="status">
                This browser could not save your spacing. It applies for this
                session only.
              </p>
            ) : null}
          </>
        ) : null}
        {diagnostics && target && (
          <p className="session-menu__expiry">
            {diagnostics.replay
              ? 'Diagnostics include masked session replay. Form values and record text are hidden.'
              : 'Performance and error diagnostics are enabled.'}
          </p>
        )}
        <p className="session-menu__expiry">
          Session expires{' '}
          {session.idleExpiresAt === null ? (
            'at the server-defined time'
          ) : (
            <Timestamp
              value={{ kind: 'rfc3339', value: session.idleExpiresAt }}
            />
          )}
        </p>
        {expiresSoon ? (
          <p className="session-menu__warning" role="alert">
            Your session expires soon. Refresh it to keep working.
          </p>
        ) : null}
        <div className="session-menu__actions">
          {controls}
          <PublishedButton
            variant="outline"
            type="button"
            onClick={onRefresh}
            disabled={busy}
          >
            Refresh session
          </PublishedButton>
          <PublishedButton
            variant="outline"
            type="button"
            onClick={onLogout}
            disabled={busy}
          >
            Sign out
          </PublishedButton>
          {busy ? (
            <p role="status">Updating this browser session…</p>
          ) : refreshState === 'failed' || logoutState === 'failed' ? (
            <p className="ui-text-danger" role="alert">
              The request could not be completed. Try again.
            </p>
          ) : refreshState === 'success' ? (
            <p role="status">Your session was refreshed.</p>
          ) : null}
        </div>
      </div>
    </details>
  )
  const densityPanel = target?.ownerDocument.getElementById(
    'console-density-panel',
  )
  return (
    <>
      {target === null ? content : createPortal(content, target)}
      {densityPanel &&
        createPortal(
          <NativeSelect
            aria-label="Table density"
            value={density}
            onChange={(event) => {
              const next = displayDensities.find(
                (option) => option === event.target.value,
              )
              if (next) changeDensity(next)
            }}
          >
            {displayDensities.map((option) => (
              <option key={option} value={option}>
                {option[0].toUpperCase() + option.slice(1)}
              </option>
            ))}
          </NativeSelect>,
          densityPanel,
        )}
    </>
  )
}

function sessionEndHintStorage(): Storage | null {
  try {
    return typeof window === 'undefined' ? null : window.localStorage
  } catch {
    return null
  }
}

export function sessionExpiresSoon(
  idleExpiresAt: string | null,
  now: number,
): boolean {
  if (idleExpiresAt === null) return false
  const expiry = Date.parse(idleExpiresAt)
  return (
    Number.isFinite(expiry) && expiry > now && expiry - now <= 5 * 60 * 1000
  )
}
