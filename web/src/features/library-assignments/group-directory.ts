import {
  createDeviceGroupsAPI,
  groupDirectoryPageLimit,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import { toConsoleAPIError } from '../../lib/console-api-error'
import type { AssignedGroup } from './assigned-groups'
import { unnamedGroup } from './assigned-groups'

export interface GroupOption {
  readonly id: string
  readonly name: string
}

export interface GroupDirectory {
  readonly groups: readonly GroupOption[]
  /** False when the group list was cut short, so a missing name proves nothing. */
  readonly complete: boolean
}

/** Every device group the session can read, followed page by page. */
export async function loadGroupDirectory(
  api: Pick<DeviceGroupsAPI, 'list'> = createDeviceGroupsAPI(),
  kind?: 'static' | 'dynamic',
): Promise<GroupDirectory> {
  const groups: GroupOption[] = []
  let cursor: string | undefined
  for (let page = 0; page < groupDirectoryPageLimit; page += 1) {
    const read = await api.list(cursor === undefined ? {} : { cursor })
    for (const group of read.items)
      if (kind === undefined || group.kind === kind)
        groups.push({ id: group.id, name: group.name })
    if (read.nextCursor === null) return { groups, complete: true }
    cursor = read.nextCursor
  }
  return { groups, complete: false }
}

/** The included groups of one library item, named where the directory knows them. */
export function assignedFromIds(
  ids: readonly string[],
  directory: Pick<GroupDirectory, 'groups'>,
): readonly AssignedGroup[] {
  const names = new Map(directory.groups.map((group) => [group.id, group.name]))
  return ids
    .map((id) => ({
      id,
      name: names.get(id) ?? unnamedGroup,
      relation: 'included' as const,
    }))
    .sort((left, right) => left.name.localeCompare(right.name))
}

/** True when both lists hold the same groups, whatever their order. */
export function sameGroups(
  left: readonly string[],
  right: readonly string[],
): boolean {
  const members = new Set(left)
  return (
    members.size === new Set(right).size && right.every((id) => members.has(id))
  )
}

/** The checklist's options: every known group, plus any assigned id the directory lacks. */
export function checklistOptions(
  directory: GroupDirectory,
  assigned: readonly string[],
): readonly GroupOption[] {
  const known = new Set(directory.groups.map((group) => group.id))
  return [
    ...directory.groups,
    ...assigned
      .filter((id) => !known.has(id))
      .map((id) => ({ id, name: unnamedGroup })),
  ]
}

/**
 * What an operator reads when saving an assignment fails. A server cause (the
 * installation-wide row cap names itself) is shown as sent; anything else keeps
 * the generic wording.
 */
export function assignmentSaveFailure(error: unknown): string {
  // The owner transport throws OwnerApiError wrapping the ConsoleAPIError, so
  // unwrap before reading the server's cause.
  const failure = toConsoleAPIError(error)
  if (
    failure !== null &&
    failure.cause.kind === 'http-status' &&
    failure.cause.detail !== null &&
    failure.message === failure.cause.detail
  )
    return `${failure.cause.detail} Nothing was changed.`
  return 'The assignment could not be saved. Nothing was changed.'
}
