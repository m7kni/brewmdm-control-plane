import type { CSSProperties } from 'react'

export type SegmentedMeterProps = {
  readonly label: string
  readonly total: number | null
  readonly succeeded: number
  readonly failed: number
  readonly exhausted: number
  readonly running: number
  readonly rowBackground?: string
}

/** Operation-level counts only. A device phase is not a measurable fraction. */
export function SegmentedMeter({
  label,
  total,
  succeeded,
  failed,
  exhausted,
  running,
  rowBackground = 'var(--color-bg-canvas)',
}: SegmentedMeterProps) {
  const counts = [succeeded, failed, exhausted, running]
  const sum = counts.reduce((left, right) => left + right, 0)
  if (
    total === null ||
    !Number.isSafeInteger(total) ||
    total < 0 ||
    counts.some((count) => !Number.isSafeInteger(count) || count < 0) ||
    !Number.isSafeInteger(sum) ||
    sum > total
  ) {
    return (
      <span className="console-meter" aria-label={label}>
        Unavailable
      </span>
    )
  }
  if (total === 0)
    return (
      <span className="console-meter" aria-label={label}>
        0
      </span>
    )
  const queued = total - sum
  const completed = succeeded + failed + exhausted
  const segments = [
    {
      key: 'succeeded',
      name: 'Succeeded',
      count: succeeded,
      tone: 'var(--color-status-ok)',
    },
    {
      key: 'failed',
      name: 'Failed',
      count: failed,
      tone: 'var(--color-status-fail)',
    },
    {
      key: 'exhausted',
      name: 'Attempts exhausted',
      count: exhausted,
      tone: 'var(--color-status-warn)',
    },
    {
      key: 'running',
      name: 'Running',
      count: running,
      tone: 'var(--color-bg-accent)',
    },
    { key: 'queued', name: 'Queued', count: queued, tone: 'transparent' },
  ].filter((segment) => segment.count !== 0)
  const legend = segments
    .map((segment) => `${segment.name}: ${segment.count}`)
    .join(', ')
  return (
    <div
      className="console-meter"
      style={{ '--meter-background': rowBackground } as CSSProperties}
    >
      <p>
        {completed}/{total}
        {total > 0 ? ` · ${Math.floor((completed * 100) / total)}%` : ''}
      </p>
      {total > 0 ? (
        <div
          className="console-meter__track"
          role="progressbar"
          aria-label={label}
          aria-valuemin={0}
          aria-valuemax={total}
          aria-valuenow={completed}
          aria-valuetext={legend}
        >
          {segments.map((segment) => (
            <span
              key={segment.key}
              data-segment={segment.key}
              style={{
                width: `${(segment.count / total) * 100}%`,
                background: segment.tone,
              }}
            />
          ))}
        </div>
      ) : null}
      {segments.length > 0 ? (
        <ul aria-label={`${label} counts`}>
          {segments.map((segment) => (
            <li key={segment.key}>
              {segment.name}: {segment.count}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  )
}
