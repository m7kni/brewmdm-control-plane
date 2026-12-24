import type { DeviceGroup, DeviceGroupsAPI } from '../fleet/device-groups-api'

// The list snapshot identifies static choices. The server checks that each
// chosen group is still static when the owner saves.
export interface StaticGroupChoices {
  readonly groups: readonly DeviceGroup[]
  // False when some list pages could not be read.
  readonly complete: boolean
}

export const maximumGroupPages = 20

export async function loadStaticGroups(
  api: Pick<DeviceGroupsAPI, 'list'>,
): Promise<StaticGroupChoices> {
  const groups: DeviceGroup[] = []
  let complete = true
  let cursor: string | undefined
  for (let page = 0; ; page++) {
    if (page === maximumGroupPages) {
      complete = false
      break
    }
    let loaded
    try {
      loaded = await api.list(cursor === undefined ? {} : { cursor })
    } catch (error) {
      // Nothing to offer at all is a failure; a later page is a partial list.
      if (page === 0) throw error
      complete = false
      break
    }
    groups.push(...loaded.items.filter((group) => group.kind === 'static'))
    if (loaded.nextCursor === null) break
    cursor = loaded.nextCursor
  }
  return { groups, complete }
}

export function sameGroupSet(
  left: readonly string[],
  right: readonly string[],
): boolean {
  return left.length === right.length && left.every((id) => right.includes(id))
}
