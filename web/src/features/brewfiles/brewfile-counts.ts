import type { BrewfileHistory } from './brewfiles-api'

export interface BrewfileCounts {
  readonly deployed: number
  readonly pending: number
  readonly failed: number
}

// One state per device: the newest delivery wins. Applied is deployed;
// refused and failed are failed; an unknown outcome is still pending. A
// device whose newest delivery is older than the item's active compiled
// policy revision has not received it yet, so it is pending whatever the
// older delivery's outcome was. A null active revision (not activated)
// compares nothing.
export function brewfileCounts(
  history: readonly BrewfileHistory[],
  activeRevision: number | null,
): BrewfileCounts {
  const latest = new Map<string, BrewfileHistory>()
  for (const entry of history) {
    const seen = latest.get(entry.endpointId)
    if (
      seen === undefined ||
      entry.policyRevision > seen.policyRevision ||
      (entry.policyRevision === seen.policyRevision &&
        entry.recordedAt > seen.recordedAt)
    )
      latest.set(entry.endpointId, entry)
  }
  let deployed = 0
  let pending = 0
  let failed = 0
  for (const entry of latest.values()) {
    if (activeRevision !== null && entry.policyRevision < activeRevision)
      pending += 1
    else if (entry.applicationState === 'applied') deployed += 1
    else if (
      entry.applicationState === 'failed' ||
      entry.applicationState === 'refused'
    )
      failed += 1
    else pending += 1
  }
  return { deployed, pending, failed }
}
