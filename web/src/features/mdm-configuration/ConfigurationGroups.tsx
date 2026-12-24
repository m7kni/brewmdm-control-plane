import { AssignedGroups } from '../library-assignments/AssignedGroups'
import type { AssignedGroupsState } from '../library-assignments/use-assigned-groups'
import type { LibraryItem } from './builder-client'

export function ConfigurationGroups({
  item,
  cohorts,
}: {
  readonly item: LibraryItem
  readonly cohorts: AssignedGroupsState
}) {
  const standing =
    item.layerAssignments === null ? [] : item.layerAssignments.groupNames
  if (standing !== null && standing.length === 0)
    return <AssignedGroups state={cohorts} sourceId={item.id} />

  const showCohorts =
    cohorts.kind !== 'loaded' ||
    (cohorts.bySource.get(item.id)?.length ?? 0) > 0
  return (
    <div className="flex flex-col gap-1">
      {standing === null ? (
        <span className="text-ink-muted">Standing group names withheld</span>
      ) : (
        <div>
          <span className="text-ink-muted">Standing groups</span>
          <ul className="m-0 flex list-none flex-wrap gap-x-2 p-0">
            {standing.map((name) => (
              <li key={name}>{name}</li>
            ))}
          </ul>
        </div>
      )}
      {showCohorts ? (
        <div>
          <span className="text-ink-muted">Cohort groups</span>
          <AssignedGroups state={cohorts} sourceId={item.id} />
        </div>
      ) : null}
    </div>
  )
}
