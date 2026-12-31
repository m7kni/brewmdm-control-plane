import type {
  FailureRatioV1,
  ReleaseState,
  ReleaseSummaryV1,
  RolloutRing,
  RolloutState,
} from './releases-api'

const percentage = new Intl.NumberFormat(undefined, {
  style: 'percent',
  maximumFractionDigits: 2,
})

export function failureRatioPresentation(ratio: FailureRatioV1): string {
  return `${percentage.format(ratio.basisPoints / ratio.denominator)} (limit ${percentage.format(ratio.limitBasisPoints / ratio.denominator)})`
}

export function failureCausePresentation(cause: string): string {
  return cause
    .split('-')
    .map((word) =>
      word === 'macos' ? 'macOS' : word[0].toUpperCase() + word.slice(1),
    )
    .join(' ')
}

export function releaseOutcomeCounts(release: ReleaseSummaryV1) {
  let applied = 0n
  let failed = 0n
  let pending = 0n
  for (const { counts } of Object.values(release.rings)) {
    applied += BigInt(counts.applied)
    failed += BigInt(counts.failed)
    pending += BigInt(counts.assigned) + BigInt(counts.staged)
  }
  return { applied, failed, pending }
}

export function aggregateFailureRatio(
  release: ReleaseSummaryV1,
): FailureRatioV1 {
  const { applied, failed } = releaseOutcomeCounts(release)
  const denominator = release.rings.canary.failureRatio.denominator
  const terminal = applied + failed
  return {
    basisPoints:
      terminal === 0n ? 0 : Number((failed * BigInt(denominator)) / terminal),
    limitBasisPoints: release.rings.canary.failureRatio.limitBasisPoints,
    denominator,
  }
}

export function releaseStatePresentation(
  state: ReleaseState | RolloutState,
): string {
  switch (state) {
    case 'active':
      return 'Active'
    case 'halted':
      return 'Halted'
    case 'complete':
      return 'Complete'
    case 'pending':
      return 'Pending'
  }
}

export const rolloutRings = ['canary', 'early', 'broad'] as const

export function ringName(ring: RolloutRing): string {
  return ring === 'canary' ? 'Canary' : ring === 'early' ? 'Early' : 'Broad'
}

export type ReleaseRollup = {
  readonly state: RolloutState
  /** The ring that decides the rollup; null once every ring is complete. */
  readonly ring: RolloutRing | null
  readonly label: string
}

// The worst ring decides: a halted ring outranks an active one, an active ring
// outranks one still pending, and only a release whose rings are all complete
// reads as complete.
const rollupSeverity: readonly RolloutState[] = [
  'halted',
  'active',
  'pending',
  'complete',
]

/** One row status for a release: its worst ring state, naming that ring. */
export function releaseRollup(release: ReleaseSummaryV1): ReleaseRollup {
  for (const state of rollupSeverity) {
    const ring = rolloutRings.find(
      (name) => release.rings[name].state === state,
    )
    if (ring === undefined) continue
    switch (state) {
      case 'halted':
        return { state, ring, label: `Halted at ${ringName(ring)}` }
      case 'active':
        return { state, ring, label: `Active at ${ringName(ring)}` }
      case 'pending':
        return { state, ring, label: 'Pending' }
      case 'complete':
        return { state, ring: null, label: 'Complete' }
    }
  }
  return { state: 'pending', ring: null, label: 'Pending' }
}
