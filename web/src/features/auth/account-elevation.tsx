import { Timestamp } from '../../components/timestamp'
import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import { searchSessionProofMatches, type SessionView } from '../../auth-client'
import { Button } from '../../components'
import {
  createElevationClient,
  elevationEvents,
  readCSRFCookie,
  type SessionElevation,
} from '../../lib/session-elevation'
import { stepUpPrompt } from '../../lib/step-up'

const client = createElevationClient()
const browserCSRF = () => readCSRFCookie(document.cookie)

type Status =
  | { readonly kind: 'loading' }
  | { readonly kind: 'unknown' }
  | {
      readonly kind: 'observed'
      readonly value: SessionElevation
      readonly isCurrent: () => boolean
    }

/** Account disclosure status is a projection of a server read, not an admission rule. */
export function useAccountElevation(
  session: SessionView,
  busy: boolean,
  sessionUnverified: boolean,
) {
  const eligible = session.scope === 'general'
  const canRead = eligible && !busy && !sessionUnverified
  const disclosure = useRef<HTMLDetailsElement>(null)
  const request = useRef<AbortController | null>(null)
  const budget = useRef<number | undefined>(undefined)
  const manual = useRef<{ generation: number | null } | null>(null)
  const [readback, setStatus] = useState<Status>({ kind: 'loading' })
  const [dismissed, setDismissed] = useState(false)
  const [occupied, setOccupied] = useState(false)
  const [view, setView] = useState({ session, canRead })

  // Reset feedback before committing a different session or read availability.
  if (view.session !== session || view.canRead !== canRead) {
    setView({ session, canRead })
    setStatus({ kind: 'loading' })
    setDismissed(false)
    setOccupied(false)
  }

  const refresh = useCallback(() => {
    if (!canRead) return
    request.current?.abort()
    const csrf = browserCSRF()
    const isCurrent = () =>
      csrf !== null &&
      csrf === browserCSRF() &&
      searchSessionProofMatches(session)
    if (!isCurrent()) {
      setStatus({ kind: 'unknown' })
      return
    }
    const next = new AbortController()
    request.current = next
    const signal =
      budget.current === undefined
        ? next.signal
        : AbortSignal.any([next.signal, AbortSignal.timeout(budget.current)])
    setStatus({ kind: 'loading' })
    const apply = (value: SessionElevation | null) => {
      if (next.signal.aborted) return
      if (value !== null) budget.current = value.windowSeconds * 1000
      if (
        value === null ||
        signal.aborted ||
        !isCurrent() ||
        (value.elevatedUntil !== null &&
          value.elevatedUntil.getTime() <= Date.now())
      ) {
        // A non-null deadline that disagrees with the local clock is not proof
        // of expiry. Don't keep scheduling reads for an already elapsed time.
        setStatus({ kind: 'unknown' })
      } else {
        setStatus({
          kind: 'observed',
          value,
          isCurrent,
        })
      }
    }
    void client.read(signal).then(apply, () => apply(null))
  }, [canRead, session])

  useLayoutEffect(() => {
    if (!canRead) return
    if (disclosure.current?.open) refresh()
    const visible = () => {
      if (disclosure.current?.open && document.visibilityState === 'visible')
        refresh()
    }
    const unsubscribe = elevationEvents.subscribe(refresh)
    document.addEventListener('visibilitychange', visible)
    return () => {
      unsubscribe()
      document.removeEventListener('visibilitychange', visible)
      request.current?.abort()
      const generation = manual.current?.generation
      manual.current = null
      if (generation !== undefined && generation !== null)
        stepUpPrompt.discardManual(generation)
    }
  }, [canRead, refresh])

  useLayoutEffect(() => {
    if (!canRead) return
    const value = readback.kind === 'observed' ? readback.value : null
    if (!value?.elevatedUntil) return
    const delay = Math.min(
      value.elevatedUntil.getTime() - Date.now(),
      value.windowSeconds * 1000,
    )
    const timer = window.setTimeout(
      () => {
        if (document.hidden) setStatus({ kind: 'unknown' })
        else refresh()
      },
      Math.max(0, delay),
    )
    return () => window.clearTimeout(timer)
  }, [canRead, readback, refresh])

  const status: Status =
    sessionUnverified || (readback.kind === 'observed' && !readback.isCurrent())
      ? { kind: 'unknown' }
      : readback
  const onToggle = () => {
    if (disclosure.current?.open) refresh()
  }
  const elevate = () => {
    if (
      !canRead ||
      status.kind !== 'observed' ||
      status.value.method !== 'identity-provider' ||
      status.value.elevatedUntil !== null
    )
      return
    const isCurrent = status.isCurrent
    if (!isCurrent()) {
      refresh()
      return
    }
    if (stepUpPrompt.state().open) {
      setOccupied(true)
      return
    }
    const lease: { generation: number | null } = { generation: null }
    manual.current = lease
    lease.generation = stepUpPrompt.openManual({
      windowSeconds: status.value.windowSeconds,
      isCurrent: () => manual.current === lease && isCurrent(),
      onCancel: () => setDismissed(true),
    })
    setOccupied(false)
    setDismissed(false)
  }

  const until = status.kind === 'observed' ? status.value.elevatedUntil : null
  // Elevation feedback belongs to these controls. The footer's status reports
  // the browser session mutation, and takes precedence while it is running.
  if (!eligible || busy) return { disclosure, onToggle, controls: null }
  const controls = (
    <>
      {status.kind === 'loading' ? (
        <p aria-live="polite">Checking elevation status…</p>
      ) : status.kind === 'unknown' ? (
        <>
          <p aria-live="polite">Elevation status could not be checked.</p>
          {!sessionUnverified ? (
            <Button variant="secondary" type="button" onClick={refresh}>
              Retry status
            </Button>
          ) : null}
        </>
      ) : until !== null ? (
        <p aria-live="polite" data-testid="account-elevation-status">
          Elevated until{' '}
          <Timestamp value={{ kind: 'rfc3339', value: until.toISOString() }} />
        </p>
      ) : status.value.method === 'identity-provider' ? (
        <Button variant="secondary" type="button" onClick={elevate}>
          Elevate
        </Button>
      ) : null}
      {dismissed ? (
        <p aria-live="polite">Sign-in confirmation dismissed.</p>
      ) : null}
      {occupied ? (
        <p aria-live="polite">Finish or cancel the open confirmation first.</p>
      ) : null}
    </>
  )
  return { disclosure, onToggle, controls }
}
