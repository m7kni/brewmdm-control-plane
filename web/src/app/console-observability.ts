import { useLayoutEffect } from 'react'
import {
  consoleAction,
  connectObservation,
  observationConfig,
} from '../lib/console-observation'
import { consoleRouteForPath } from './route-manifest'
import { consoleRouter } from './router'

function currentView() {
  return (
    consoleRouteForPath(consoleRouter.state.location.pathname)?.id ?? 'unknown'
  )
}

function recordPolicyFailure(event: SecurityPolicyViolationEvent) {
  // A blocked upload must never trigger another upload.
  if (
    event.effectiveDirective === 'connect-src' ||
    event.effectiveDirective === 'default-src'
  )
    return
  // Do not forward the blocked URI, source or sample.
  consoleAction('security.policy')
}

function observeClicks() {
  let last: Element | null = null
  let first = 0
  let clicks = 0
  function click(event: MouseEvent) {
    if (!event.isTrusted || !(event.target instanceof Element)) return
    const control = event.target.closest('button,a,summary,[role="button"]')
    if (!control) return
    if (control !== last || event.timeStamp - first > 1000) {
      last = control
      first = event.timeStamp
      clicks = 0
    }
    if (++clicks === 3) consoleAction('click.repeated')
    if (control.matches('.console-v2-shell__menu-trigger'))
      consoleAction('navigation.open')
    else if (
      control.matches('.session-menu__summary') &&
      !control.closest('details[open]')
    )
      consoleAction('profile.open')
    else if (control.closest('.appearance-control'))
      consoleAction('appearance.change')
    else if (control.matches('a') && control.closest('nav'))
      consoleAction('navigation.select')
    else if (control.matches('a') && control.closest('.fleet-inventory'))
      consoleAction('detail.open')
  }
  document.addEventListener('click', click, true)
  return () => document.removeEventListener('click', click, true)
}

/** Lifetime follows the authorised shell, including a change of operator. */
export function useConsoleObservability(operator: string | null) {
  useLayoutEffect(() => {
    const config = observationConfig()
    if (!config) return
    let disposed = false
    let detach: (() => void) | undefined
    void import('../lib/console-faro')
      .then(({ startConsoleFaro }) => {
        if (disposed) return
        const observer = startConsoleFaro(config, currentView())
        const disconnect = connectObservation(observer)
        let started: number | undefined
        let last = consoleRouter.state.location.pathname
        const unsubscribe = consoleRouter.subscribe(
          ({ location, navigation }) => {
            if (navigation.state !== 'idle') {
              started ??= performance.now()
              return
            }
            if (location.pathname !== last) {
              last = location.pathname
              observer.view(
                currentView(),
                started === undefined ? undefined : performance.now() - started,
              )
            }
            started = undefined
          },
        )
        const removeClicks = observeClicks()
        document.addEventListener(
          'securitypolicyviolation',
          recordPolicyFailure,
        )
        detach = () => {
          disconnect()
          unsubscribe()
          removeClicks()
          document.removeEventListener(
            'securitypolicyviolation',
            recordPolicyFailure,
          )
        }
      })
      .catch(() => {
        // Keep the console available even when the optional SDK cannot load.
      })
    return () => {
      disposed = true
      detach?.()
    }
  }, [operator])
}
