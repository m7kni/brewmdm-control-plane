import { RestoreVersion } from './RestoreVersion'
import { useRef, useState } from 'react'
import { Button, StatusWord, Timestamp } from '../../components'
import {
  readRevisionDiff,
  readRevisions,
  type RevisionDiff,
  type Revision,
} from './builder-client'
import { VersionComparison } from './VersionComparison'
import { revisionText } from './library-presentation'
import {
  RevisionPageButtons,
  useRevisionPages,
  useSelectedRevisions,
} from './revision-pages'

type Loaded<T> =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'loaded'; readonly value: T }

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
  onSaved,
}: {
  readonly declarationId: string
  readonly onSaved?: (declarationId: string) => void
}) {
  const historyPages = useRevisionPages(declarationId, readRevisions)
  const { state } = historyPages
  const { selected, select } = useSelectedRevisions<Revision>(declarationId)
  const [diff, setDiff] = useState<Loaded<RevisionDiff> | null>(null)
  // Only the latest comparison may set the diff; a superseded read is dropped.
  const request = useRef(0)
  if (state.kind === 'loading') return <p role="status">Loading revisions</p>
  if (state.kind !== 'loaded')
    return (
      <div className="flex flex-col items-start gap-2">
        <p role="alert">
          <StatusWord status="fail" /> The revisions could not be loaded.
          Nothing was changed.
        </p>
        {historyPages.newer ? (
          <Button variant="secondary" onClick={historyPages.newer}>
            Newer revisions
          </Button>
        ) : null}
        <Button variant="secondary" onClick={historyPages.retry}>
          Retry revisions read
        </Button>
      </div>
    )
  const rows = state.value.revisions
  const toggle = (revision: Revision) => {
    request.current += 1
    setDiff(null)
    select(revision)
  }
  const compare = () => {
    const [first, second] = [...selected].sort((a, b) => a.ordinal - b.ordinal)
    if (first === undefined || second === undefined) return
    const from = first.id
    const to = second.id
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
        <RevisionPageButtons {...historyPages} selected={selected.length} />
        <ul className="m-0 flex list-none flex-col gap-1 p-0">
          {rows.map((revision) => (
            <li key={revision.id}>
              <label className="flex flex-wrap items-baseline gap-2">
                <input
                  type="checkbox"
                  checked={selected.some((choice) => choice.id === revision.id)}
                  onChange={() => toggle(revision)}
                />
                <span className="font-mono">
                  {revision.ordinal} {revisionText(revision.id)}
                </span>
                <span className="text-sm text-ink-muted">
                  <Timestamp
                    value={{ kind: 'rfc3339', value: revision.createdAt }}
                  />
                  {' · '}
                  {revision.author ?? 'Author unavailable'}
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
            {selected.find((r) => r.id === diff.value.from.id)?.ordinal}
          </h2>
          <DiffChanges diff={diff.value} />
          <VersionComparison
            key={diff.value.from.id + diff.value.to.id}
            kind="declaration"
            id={declarationId}
            from={diff.value.from.id}
            to={diff.value.to.id}
          />
          {onSaved &&
          selected.some((row) => row.current && row.id === diff.value.to.id) ? (
            <RestoreVersion
              key={diff.value.from.id}
              id={declarationId}
              source={diff.value.from.id}
              current={diff.value.to.id}
              onSaved={onSaved}
            />
          ) : null}
        </section>
      )}
    </div>
  )
}
