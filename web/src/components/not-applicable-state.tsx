import type { ReactNode } from 'react'

import { EmptyState } from './empty-state'

export type NotApplicableStateProps = {
  /** The tab or section that does not apply, such as "Software". */
  readonly subject: string
  /** The kind of device, such as "iPad". */
  readonly device: string
  /** What supplies this data, such as "the BrewMDM macOS agent". */
  readonly missing: string
  readonly action?: ReactNode
}

/** Says why a section does not apply, so absent data never reads as a zero. */
export function NotApplicableState({
  subject,
  device,
  missing,
  action,
}: NotApplicableStateProps) {
  return (
    <EmptyState
      title={`${subject} does not apply to this ${device}`}
      description={`This data comes from ${missing}, which this ${device} does not have.`}
      action={action}
    />
  )
}
