import type * as cohort from '../mdm-cohorts/cohort-api'
import type { LibraryReplacement } from '../mdm-profiles/mdm-profiles-api'

// After a library profile is replaced, the console carries the new revision to
// the assignments that serve an earlier one. Each group workload is
// republished with the new revision as its source, keeping its targeting: the
// server keeps existing targets on their earlier revision unless the
// replacement was saved to reinstall. A standing all-devices pin is a floor:
// it already serves later revisions to newly enrolled devices without a
// re-pin, and a reinstall replacement moves existing devices up to it; the
// console still advances the pin on reinstall, and rollback is a new revision.

export type ReplaceChoice = 'reinstall' | 'new-only'

export interface CarryAPI {
  readonly preview: (workloads: cohort.Workload[]) => Promise<cohort.Preview>
  readonly publish: (id: string, overrideReason: string) => Promise<unknown>
  readonly repin: (
    assignmentId: string,
    libraryProfileId: string,
    idempotencyKey: string,
  ) => Promise<unknown>
}

export type CarryStep =
  | { readonly kind: 'workload'; readonly id: string }
  | { readonly kind: 'standing'; readonly id: string }

export interface CarryFailure {
  readonly step: CarryStep
  readonly text: string
}

/** The steps a replacement still owes, in a fixed order. */
export function carrySteps(replacement: LibraryReplacement): CarryStep[] {
  return [
    ...replacement.workloads.map((id) => ({ kind: 'workload' as const, id })),
    ...(replacement.reinstall
      ? replacement.standingAssignments.map((id) => ({
          kind: 'standing' as const,
          id,
        }))
      : []),
  ]
}

/**
 * Runs each step and returns those that failed, so the operator can retry
 * them. A workload preview that is not publishable is never published.
 */
export async function carryReplacement(
  replacement: LibraryReplacement,
  steps: readonly CarryStep[],
  workloads: readonly cohort.Workload[],
  api: CarryAPI,
): Promise<CarryFailure[]> {
  const failures: CarryFailure[] = []
  for (const step of steps) {
    try {
      if (step.kind === 'standing') {
        await api.repin(
          step.id,
          replacement.profileId,
          `library-repin-${step.id}-${replacement.profileId}`,
        )
        continue
      }
      const workload = workloads.find((candidate) => candidate.id === step.id)
      if (workload === undefined) {
        failures.push({
          step,
          text: 'A group assignment was not in the loaded list. Reload the page and edit it on Group assignments.',
        })
        continue
      }
      const preview = await api.preview([
        { ...workload, revision: '', sourceId: replacement.profileId },
      ])
      if (!preview.publishable) {
        failures.push({
          step,
          text: `A group assignment was not republished: ${preview.counts.unknown} unknown and ${preview.counts.conflicting} conflicting devices.`,
        })
        continue
      }
      await api.publish(preview.id, '')
    } catch {
      failures.push({
        step,
        text:
          step.kind === 'standing'
            ? 'The All devices assignment was not moved to the new revision.'
            : 'A group assignment could not be republished.',
      })
    }
  }
  return failures
}
