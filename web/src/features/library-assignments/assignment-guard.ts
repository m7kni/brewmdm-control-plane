import type { Choices, Kind } from '../mdm-cohorts/cohort-api'

export interface AssignmentRefusal {
  readonly reason: 'incomplete' | 'several'
  readonly text: string
}

// The item editor updates one workload from the bounded workload read. It
// refuses when that read was truncated (an existing workload for the item may
// be hidden, so saving could duplicate it) or when several workloads already
// assign the item. Both send the Owner to Group assignments.
export function assignmentRefusal(
  choices: Choices,
  kind: Kind,
  sourceId: string,
): AssignmentRefusal | null {
  if (!choices.complete)
    return {
      reason: 'incomplete',
      text: 'The list of assignments is incomplete, so an existing assignment for this item may be hidden and cannot be edited here. Change it on Group assignments.',
    }
  const count = choices.workloads.filter(
    (workload) => workload.kind === kind && workload.sourceId === sourceId,
  ).length
  if (count > 1)
    return {
      reason: 'several',
      text: `${count} workloads assign this item, so it cannot be edited here. Change them on Group assignments.`,
    }
  return null
}
