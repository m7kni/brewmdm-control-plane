import { useConsoleObservability } from './console-observability'
import { useEffect, useState } from 'react'
import { RouterProvider } from 'react-router'
import { CapabilityProvider } from '../auth/CapabilityContext'
import type { SessionRole, SessionView } from '../auth-client'
import { isConsolePath } from '../organisation-sign-in'
import { signInReturnStorage, takeSignInReturn } from '../lib/sign-in-return'
import { consoleRouter } from './router'
import { consoleTitleForPath } from './route-manifest'

/** Return to the original console path only after a callback to the root. */
function resumeSignInReturn() {
  const target = takeSignInReturn(signInReturnStorage(), isConsolePath)
  if (target === null || consoleRouter.state.location.pathname !== '/') return
  void consoleRouter.navigate(target, { replace: true })
}

/**
 * The routed console. It is loaded only for an authenticated general session,
 * so the sign-in page does not download the router or anything behind it.
 */
export function AuthenticatedConsole({
  session,
}: {
  readonly session: SessionView & { readonly role: SessionRole }
}) {
  // Once, before the router is first rendered.
  useState(resumeSignInReturn)
  useConsoleObservability(session.userId)

  useEffect(() => {
    let lastPath: string | undefined
    const updateTitle = (pathname: string) => {
      // The shell may have replaced the fallback with the loaded record name.
      // Changes to the tab, fragment or search do not replace that name.
      if (lastPath === pathname) return
      lastPath = pathname
      document.title = consoleTitleForPath(pathname)
    }
    updateTitle(consoleRouter.state.location.pathname)
    return consoleRouter.subscribe(({ location }) =>
      updateTitle(location.pathname),
    )
  }, [session])

  return (
    <CapabilityProvider
      role={session.role}
      assignments={session.assignments}
      ownerAuthority={session.ownerAuthority}
      deviceDataErasureAuthority={session.deviceDataErasureAuthority === true}
      deviceGroupScoped={session.deviceGroupScoped === true}
      appleMDMDisabled={session.appleMDMDisabled === true}
      linuxEnrolmentDisabled={session.linuxEnrolmentDisabled === true}
      sessionIdentity={session}
      capabilities={session.capabilities}
    >
      <RouterProvider router={consoleRouter} />
    </CapabilityProvider>
  )
}
