import { Link } from 'react-router'
import { groupDetailPath } from '../fleet-groups/group-model'
import { allMacOSDevices } from '../mdm-cohorts/cohort-api'
import type { AssignedGroupsState } from './use-assigned-groups'
import type { AssignedGroup } from './assigned-groups'

/** The groups one library item is assigned to, each opening its group. */
export function AssignedGroups({
  state,
  sourceId,
}: {
  readonly state: AssignedGroupsState
  readonly sourceId: string
}) {
  if (state.kind === 'loading')
    return <span className="text-ink-muted">Loading groups</span>
  if (state.kind === 'failed')
    return <span className="text-ink-muted">Groups could not be loaded</span>
  return <GroupLinks groups={state.bySource.get(sourceId) ?? []} />
}

export function GroupLinks({
  groups,
}: {
  readonly groups: readonly AssignedGroup[]
}) {
  if (groups.length === 0)
    return <span className="text-ink-muted">No groups</span>
  return (
    <ul className="m-0 flex list-none flex-wrap gap-x-2 p-0">
      {groups.map((group) => (
        <li key={`${group.relation}:${group.id}`}>
          {group.id === allMacOSDevices ? (
            group.name
          ) : (
            <Link to={groupDetailPath(group.id)}>{group.name}</Link>
          )}
          {group.relation === 'excluded' ? (
            <span className="text-ink-muted"> (excluded)</span>
          ) : null}
        </li>
      ))}
    </ul>
  )
}
