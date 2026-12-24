import type { CSSProperties } from 'react'

export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type SeverityGaugeProps = {
  readonly severity: Severity
  /** Set by the enclosing row when its background changes. */
  readonly rowBackground?: string
}
const grades = { critical: 4, high: 3, medium: 2, low: 1 } as const

export function SeverityGauge({
  severity,
  rowBackground = 'var(--color-bg-canvas)',
}: SeverityGaugeProps) {
  const filled = grades[severity]
  const tone =
    severity === 'critical' || severity === 'high'
      ? 'var(--color-status-fail)'
      : severity === 'medium'
        ? 'var(--color-status-warn)'
        : 'var(--color-fg-muted)'
  const style = {
    '--severity-tone': tone,
    '--meter-background': rowBackground,
  } as CSSProperties
  return (
    <span className="console-severity" style={style}>
      <span className="console-severity__ladder" aria-hidden="true">
        {[1, 2, 3, 4].map((segment) => (
          <span key={segment} data-filled={segment <= filled} />
        ))}
      </span>
      <span>{severity.toUpperCase()}</span>
    </span>
  )
}
