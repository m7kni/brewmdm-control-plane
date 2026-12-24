import { useEffect, useRef, useState } from 'react'
import { Button, StatusWord, Timestamp } from '../../components'
import {
  readRevisionDiff,
  readRevisions,
  type RevisionDiff,
  type Revisions,
} from './builder-client'
import { revisionText } from './library-presentation'

// Revision history and key-path diff (frozen frames ConfigDetail and
// BuilderEdit). The diff read carries key paths and value kinds only; values
// need the Owner read BMC-0400 adds later, so no value link is shown.

type Loaded<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'loaded'; readonly value: T }

export function useRevisions(declarationId: string): Loaded<Revisions> {
  const [state, setState] = useState<{
    readonly id: string
    readonly value: Loaded<Revisions>
  }>({ id: declarationId, value: { kind: 'loading' } })
  useEffect(() => {
    const controller = new AbortController()
    readRevisions(declarationId, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted)
          setState({ id: declarationId, value: { kind: 'loaded', value } })
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setState({ id: declarationId, value: { kind: 'failed' } })
      })
    return () => controller.abort()
  }, [declarationId])
  return state.id === declarationId ? state.value : { kind: 'loading' }
}

export function DiffChanges({ diff }: { readonly diff: RevisionDiff }) {
  if (diff.changes.length === 0)
    return <p className="text-sm text-ink-muted">No key changed.</p>
  return (
    <ul className="m-0 flex list-none flex-col gap-1 p-0 font-mono text-sm">
      {diff.changes.map((change) => (
        <li key={`${change.change}:${change.keys.join('\u0000')}`}>
          {change.path}{' '}
          <span className="text-ink-muted">{change.fromKind ?? 'not set'}</span>
          {'  →  '}
          {change.toKind ?? 'not set'}{' '}
          <span className="text-ink-muted">{change.change}</span>
        </li>
      ))}
      {diff.truncated ? (
        <li>
          <StatusWord status="warn" note="partial" />
        </li>
      ) : null}
    </ul>
  )
}

export function RevisionHistory({
  declarationId,
}: {
  readonly declarationId: string
}) {
  const revisions = useRevisions(declarationId)
  const [selected, setSelected] = useState<readonly string[]>([])
  const [diff, setDiff] = useState<Loaded<RevisionDiff> | null>(null)
  // Only the latest comparison may set the diff; a superseded read is dropped.
  const request = useRef(0)
  if (revisions.kind === 'loading')
    return <p role="status">Loading revisions</p>
  if (revisions.kind === 'failed')
    return (
      <p role="alert">
        <StatusWord status="fail" /> The revisions could not be loaded. Nothing
        was changed.
      </p>
    )
  const rows = revisions.value.revisions
  const toggle = (id: string) => {
    request.current += 1
    setDiff(null)
    setSelected((old) =>
      old.includes(id)
        ? old.filter((value) => value !== id)
        : [...old, id].slice(-2),
    )
  }
  const compare = () => {
    const [first, second] = selected
    if (first === undefined || second === undefined) return
    const ordinal = (id: string) => rows.find((r) => r.id === id)?.ordinal ?? 0
    const [from, to] =
      ordinal(first) < ordinal(second) ? [first, second] : [second, first]
    setDiff({ kind: 'loading' })
    const token = ++request.current
    readRevisionDiff(declarationId, from, to)
      .then((value) => {
        if (request.current === token) setDiff({ kind: 'loaded', value })
      })
      .catch(() => {
        if (request.current === token) setDiff({ kind: 'failed' })
      })
  }
  return (
    <div className="flex flex-col gap-3">
      <nav aria-label="Revisions">
        <p className="m-0 font-mono text-xs uppercase text-ink-muted">
          Revisions, immutable
        </p>
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {rows.map((revision) => (
            <li key={revision.id}>
              <label className="flex flex-wrap items-baseline gap-2">
                <input
                  type="checkbox"
                  checked={selected.includes(revision.id)}
                  onChange={() => toggle(revision.id)}
                />
                <span className="font-mono">
                  {revision.ordinal} {revisionText(revision.id)}
                </span>
                <span className="text-sm text-ink-muted">
                  <Timestamp
                    value={{ kind: 'rfc3339', value: revision.createdAt }}
                  />
                  {revision.current && revision.reportedTargets > 0
                    ? `, live on ${revision.reportedTargets}`
                    : null}
                </span>
              </label>
            </li>
          ))}
        </ul>
        <div className="pt-2">
          <Button
            variant="secondary"
            disabled={selected.length !== 2}
            onClick={compare}
          >
            Compare two revisions
          </Button>
        </div>
      </nav>
      {diff === null ? null : diff.kind === 'loading' ? (
        <p role="status">Loading changes</p>
      ) : diff.kind === 'failed' ? (
        <p role="alert">
          <StatusWord status="fail" /> The changes could not be loaded. Nothing
          was changed.
        </p>
      ) : (
        <section aria-labelledby="revision-diff-heading">
          <h2
            id="revision-diff-heading"
            className="m-0 font-mono text-xs uppercase text-ink-muted"
          >
            Changes against revision{' '}
            {rows.find((r) => r.id === diff.value.from.id)?.ordinal}
          </h2>
          <DiffChanges diff={diff.value} />
        </section>
      )}
    </div>
  )
}
