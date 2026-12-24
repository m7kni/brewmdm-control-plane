import type {
  ReleaseDetailV1,
  ReleaseMutationV1,
  ReleaseSummaryV1,
  ReleasesApiClient,
  RolloutState,
} from './releases-api'

export function mergeReleasePageItems(
  current: readonly ReleaseSummaryV1[],
  incoming: readonly ReleaseSummaryV1[],
  append: boolean,
): readonly ReleaseSummaryV1[] {
  return append ? [...current, ...incoming] : incoming
}

export interface ReleaseTransitionResult {
  readonly desiredStateConfirmed: boolean
  readonly release: ReleaseDetailV1
  readonly cause: unknown | null
}

export async function performReleaseTransition(
  api: Pick<ReleasesApiClient, 'getRelease' | 'promoteRelease' | 'haltRelease'>,
  before: ReleaseDetailV1,
  action: 'promote' | 'halt',
): Promise<ReleaseTransitionResult> {
  let mutation: ReleaseMutationV1
  try {
    mutation =
      action === 'promote'
        ? await api.promoteRelease(before.id)
        : await api.haltRelease(before.id)
  } catch (cause) {
    return {
      desiredStateConfirmed: false,
      release: await api.getRelease(before.id),
      cause,
    }
  }
  const release = await api.getRelease(before.id)
  return {
    desiredStateConfirmed:
      mutation.id === before.id &&
      releaseTransitionMatches(before, mutation, release, action),
    release,
    cause: null,
  }
}

function releaseTransitionMatches(
  before: ReleaseDetailV1,
  mutation: ReleaseMutationV1,
  refreshed: ReleaseDetailV1,
  action: 'promote' | 'halt',
): boolean {
  const expected = expectedRolloutStates(before, action)
  return (
    expected !== null &&
    mutation.endpointUpdateVariant === before.endpointUpdateVariant &&
    refreshed.endpointUpdateVariant === before.endpointUpdateVariant &&
    sameRolloutStates(mutation.rings, expected) &&
    sameRolloutStates(statesOf(refreshed), expected)
  )
}

function expectedRolloutStates(
  release: ReleaseDetailV1,
  action: 'promote' | 'halt',
): ReleaseMutationV1['rings'] | null {
  const current = statesOf(release)
  if (action === 'promote') {
    if (
      sameRolloutStates(current, {
        canary: 'active',
        early: 'pending',
        broad: 'pending',
      })
    )
      return { canary: 'complete', early: 'active', broad: 'pending' }
    if (
      sameRolloutStates(current, {
        canary: 'complete',
        early: 'active',
        broad: 'pending',
      })
    )
      return { canary: 'complete', early: 'complete', broad: 'active' }
    if (
      sameRolloutStates(current, {
        canary: 'complete',
        early: 'complete',
        broad: 'active',
      })
    )
      return { canary: 'complete', early: 'complete', broad: 'complete' }
    return null
  }
  if (
    current.canary === 'complete' &&
    current.early === 'complete' &&
    current.broad === 'complete'
  )
    return null
  return {
    canary: current.canary === 'complete' ? 'complete' : 'halted',
    early: current.early === 'complete' ? 'complete' : 'halted',
    broad: current.broad === 'complete' ? 'complete' : 'halted',
  }
}

function statesOf(release: ReleaseDetailV1): ReleaseMutationV1['rings'] {
  return {
    canary: release.rings.canary.state,
    early: release.rings.early.state,
    broad: release.rings.broad.state,
  }
}

function sameRolloutStates(
  left: Record<'canary' | 'early' | 'broad', RolloutState>,
  right: Record<'canary' | 'early' | 'broad', RolloutState>,
): boolean {
  return (
    left.canary === right.canary &&
    left.early === right.early &&
    left.broad === right.broad
  )
}
