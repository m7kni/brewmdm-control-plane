import { useState, useEffect, useRef } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button } from '../../components'
import {
  readVersionComparison,
  type VersionComparison as Comparison,
} from './builder-client'

export function VersionComparison({
  kind,
  id,
  from,
  to,
}: {
  readonly kind: 'profile' | 'declaration'
  readonly id: string
  readonly from: string
  readonly to: string
}) {
  const { administrativeAuthority, sessionIdentity } = useCapabilities()
  const [state, setState] = useState<{
    session: object
    values: boolean
    result: Comparison | 'failed' | 'loading'
  } | null>(null)
  const active = useRef<AbortController | null>(null)
  useEffect(() => () => active.current?.abort(), [sessionIdentity])
  const load = (values: boolean) => {
    active.current?.abort()
    const controller = new AbortController()
    active.current = controller
    const set = (result: Comparison | 'failed' | 'loading') => {
      if (!controller.signal.aborted)
        setState({ session: sessionIdentity, values, result })
    }
    set('loading')
    void readVersionComparison(kind, id, from, to, values, controller.signal)
      .then(set)
      .catch(() => set('failed'))
  }
  const result =
    state?.session === sessionIdentity &&
    (!state.values || administrativeAuthority)
      ? state.result
      : null
  return (
    <div className="flex flex-col gap-2 text-sm">
      {kind === 'profile' ? (
        <Button variant="secondary" onClick={() => load(false)}>
          Compare two revisions
        </Button>
      ) : null}
      {administrativeAuthority ? (
        <>
          <p className="m-0">
            Viewing values requires a recent sign-in and is recorded in the
            audit log. Secrets stay hidden.
          </p>
          <Button variant="secondary" onClick={() => load(true)}>
            Compare setting values
          </Button>
        </>
      ) : (
        <p className="m-0">
          Only Owners and Admins can see setting values. You can still compare
          setting names.
        </p>
      )}
      {result === 'loading' ? (
        <p role="status">Loading comparison…</p>
      ) : result === 'failed' ? (
        <p role="alert">
          Comparison unavailable. Check your access and sign in again.
        </p>
      ) : result ? (
        <section aria-label="Setting changes">
          {result.changes.length === 0 && !result.truncated ? (
            <p>No setting changed.</p>
          ) : null}
          {result.changes.map((row) => (
            <p className="break-words" key={JSON.stringify(row.keys)}>
              <strong>{row.path}</strong> · {row.change}
              {state?.values
                ? row.masked
                  ? ' · Value hidden'
                  : ` · ${row.fromKind === null ? 'Not set' : JSON.stringify(row.from)} → ${row.toKind === null ? 'Not set' : JSON.stringify(row.to)}`
                : null}
            </p>
          ))}
          {result.truncated ? (
            <p>Only part of this comparison is shown.</p>
          ) : null}
        </section>
      ) : null}
    </div>
  )
}
