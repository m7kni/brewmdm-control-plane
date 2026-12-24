import { Skeleton as PublishedSkeleton } from '@m7kni/ui'

export type SkeletonProps = {
  readonly label?: string
  readonly lines?: number
}

export function Skeleton({ label = 'Loading', lines }: SkeletonProps) {
  return (
    <PublishedSkeleton
      role="status"
      style={{ minHeight: 'var(--space-4)' }}
      aria-label={lines === undefined ? label : `${label} (${lines})`}
    />
  )
}
