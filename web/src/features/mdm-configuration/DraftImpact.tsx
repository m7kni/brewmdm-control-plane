import { useEffect, useState } from 'react'
import * as cohort from '../mdm-cohorts/cohort-api'

const categories = [
  ['change', 'Updated'],
  ['add', 'Added'],
  ['withdraw', 'Removed'],
  ['unchanged', 'Unchanged'],
  ['unavailable', 'Ineligible or unconfirmed'],
] as const

export function DraftImpact({
  input,
  label,
}: {
  readonly input: string
  readonly label: (id: string) => string
}) {
  const [impact, setImpact] = useState<cohort.DraftImpact | 'failed' | null>(
    null,
  )
  useEffect(() => {
    let live = true
    const [workload, draft] = JSON.parse(input) as Parameters<
      typeof cohort.draftImpact
    >
    const timer = window.setTimeout(() => {
      void cohort
        .draftImpact(workload, draft)
        .then((value) => {
          if (live) setImpact(value)
        })
        .catch(() => {
          if (live) setImpact('failed')
        })
    }, 150)
    return () => {
      live = false
      window.clearTimeout(timer)
    }
  }, [input])
  if (impact === null) return <p role="status">Checking group eligibility…</p>
  if (impact === 'failed')
    return (
      <p role="alert">
        Group impact is unavailable. Check your access and try selecting the
        group again.
      </p>
    )
  const eligible = impact.targets.filter(
    (row) => !row.reason && row.delta !== 'withdraw',
  )
  return (
    <section
      aria-label="Group impact"
      className="flex flex-col gap-2 break-words text-sm"
    >
      <strong role="status">
        {eligible.length} eligible{' '}
        {eligible.length === 1 ? 'device' : 'devices'} in the selected groups
      </strong>
      <p className="m-0 text-ink-muted">
        Estimated from current group membership and device support. The saved
        preview checks delivery before publication.
      </p>
      {categories.map(([key, title]) => {
        const rows = impact.targets.filter(
          (row) => (row.reason ? 'unavailable' : row.delta) === key,
        )
        return (
          <details key={key}>
            <summary className="cursor-pointer">
              {title} ({rows.length})
            </summary>
            {rows.length === 0 ? (
              'No devices.'
            ) : (
              <ul>
                {rows.map((row) => (
                  <li key={row.id}>
                    {label(row.id)}
                    {row.reason ? ' · ' + row.reason : null}
                  </li>
                ))}
              </ul>
            )}
          </details>
        )
      })}
      {eligible
        .filter((row) => row.overlaps.length > 0)
        .map((row) => (
          <p key={row.id} className="m-0">
            Setting overlap on {label(row.id)} · {row.overlaps.join(', ')}
          </p>
        ))}
      {impact.partial ? (
        <p className="m-0">
          Only some devices or settings could be checked for overlaps.
        </p>
      ) : null}
    </section>
  )
}
