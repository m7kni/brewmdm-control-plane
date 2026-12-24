import type { Choices } from '../mdm-cohorts/cohort-api'

// Library items carry their assignment: the groups a cohort workload includes
// or excludes for the item. The join uses only the cohort sources read, which
// already names every source, workload and group; nothing here invents a name.

export interface AssignedGroup {
  readonly id: string
  readonly name: string
  readonly relation: 'included' | 'excluded'
}

export const unnamedGroup = 'Unnamed group'

/** Every workload's groups, keyed by the library item (source) they apply to. */
export function assignedGroupsBySource(
  choices: Pick<Choices, 'groups' | 'workloads'>,
): ReadonlyMap<string, readonly AssignedGroup[]> {
  const names = new Map(choices.groups.map((group) => [group.id, group.name]))
  const bySource = new Map<string, AssignedGroup[]>()
  const add = (sourceId: string, group: AssignedGroup) => {
    const list = bySource.get(sourceId)
    if (list === undefined) bySource.set(sourceId, [group])
    else list.push(group)
  }
  for (const workload of choices.workloads) {
    for (const id of workload.includeGroups)
      add(workload.sourceId, {
        id,
        name: names.get(id) ?? unnamedGroup,
        relation: 'included',
      })
    for (const id of workload.excludeGroups)
      add(workload.sourceId, {
        id,
        name: names.get(id) ?? unnamedGroup,
        relation: 'excluded',
      })
  }
  for (const list of bySource.values())
    list.sort(
      (left, right) =>
        left.name.localeCompare(right.name) ||
        left.relation.localeCompare(right.relation),
    )
  return bySource
}

export function assignedGroupsText(groups: readonly AssignedGroup[]): string {
  return groups.length === 0
    ? 'No groups'
    : groups
        .map((group) =>
          group.relation === 'excluded'
            ? `${group.name} (excluded)`
            : group.name,
        )
        .join(', ')
}

/** The deployed, pending and failed words every Library row and detail use. */
export function countsText(counts: {
  readonly deployed: number
  readonly pending: number
  readonly failed: number
}): string {
  return `${counts.deployed} deployed, ${counts.pending} pending, ${counts.failed} failed`
}
