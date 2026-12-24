import type { ReactNode } from 'react'

export type BadgeProps = {
  readonly tone?: 'neutral' | 'info' | 'success' | 'warn' | 'danger' | 'outline'
  readonly dot?: boolean
  readonly children?: ReactNode
}

export function Badge({ tone = 'neutral', dot = false, children }: BadgeProps) {
  return (
    <span className={`ui-badge ui-badge--${tone}`}>
      {dot ? <span aria-hidden="true" className="ui-badge__dot" /> : null}
      {children}
    </span>
  )
}
