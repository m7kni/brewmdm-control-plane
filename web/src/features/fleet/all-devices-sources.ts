import type {
  MDMFleetEnrolment,
  MDMFleetEnrolmentListState,
  OwnerApiClient,
} from '../../admin-api'
import { loadBulkDeviceMDMIdentity } from '../mdm-configuration/load-device-mdm-identity'
import type { ADEAPI, ADEDevice } from './ade-api'
import type {
  DeviceGroup,
  DeviceGroupsAPI,
  DeviceGroupRevision,
} from './device-groups-api'
import type { Fleet as PostureFleet } from '../mdm-posture/posture-api'
import type {
  AllDevicesRow,
  ComplianceIndex,
  ComplianceVerdict,
  GroupIndex,
  GroupReference,
} from './all-devices-model'

// Every secondary read is bounded: the unified list is a client merge of the
// existing list routes, not a new server read, so it stops after these pages
// and says that it stopped.
export const mdmPageLimit = 10
export const adePageLimit = 10
export const groupPageLimit = 5
export const groupReadLimit = 50

export interface BoundedList<T> {
  readonly items: readonly T[]
  readonly truncated: boolean
}

export async function loadMDMOnlyEnrolments(
  api: Pick<OwnerApiClient, 'getMDMEnrolments'>,
  state: MDMFleetEnrolmentListState,
  pageLimit = mdmPageLimit,
): Promise<BoundedList<MDMFleetEnrolment>> {
  const items: MDMFleetEnrolment[] = []
  let cursor: string | undefined
  for (let page = 0; page < pageLimit; page++) {
    const next = await api.getMDMEnrolments({ cursor, state })
    items.push(...next.enrolments)
    if (next.nextCursor === null) return { items, truncated: false }
    cursor = next.nextCursor
  }
  return { items, truncated: true }
}

export async function loadADERecords(
  api: Pick<ADEAPI, 'list'>,
  pageLimit = adePageLimit,
): Promise<BoundedList<ADEDevice>> {
  const items: ADEDevice[] = []
  let cursor: string | undefined
  for (let page = 0; page < pageLimit; page++) {
    const next = await api.list(cursor)
    if (next.status === 'no-token') return { items, truncated: false }
    items.push(...next.devices)
    if (next.nextCursor === null) return { items, truncated: false }
    cursor = next.nextCursor
  }
  return { items, truncated: true }
}

export function complianceIndex(
  fleet: Pick<PostureFleet, 'devices'>,
): ComplianceIndex {
  const byDeviceId = new Map<string, ComplianceVerdict>()
  const byEnrolmentId = new Map<string, ComplianceVerdict>()
  const ambiguous = new Set<string>()
  for (const device of fleet.devices) {
    const verdict = {
      enrolmentId: device.enrolmentId,
      state: device.verdict.state,
      // A verdict that lists no rules (an unevaluated device) has no rule state.
      rules: new Map(
        (device.verdict.rules ?? []).map((rule) => [rule.ruleId, rule.state]),
      ),
    }
    byEnrolmentId.set(device.enrolmentId, verdict)
    if (device.deviceId === null) continue
    // Two enrolments naming one endpoint is not a verdict for it.
    if (byDeviceId.has(device.deviceId)) ambiguous.add(device.deviceId)
    else byDeviceId.set(device.deviceId, verdict)
  }
  for (const deviceId of ambiguous) byDeviceId.delete(deviceId)
  return { byDeviceId, byEnrolmentId }
}

export interface MDMTarget {
  readonly enrolmentId: string
  readonly name: string
  readonly platform: 'ios' | 'macos' | null
}

function targetPlatform(row: AllDevicesRow): MDMTarget['platform'] {
  if (row.platformValue === 'ios' || row.platformValue === 'ipados')
    return 'ios'
  return row.platformValue === 'macos' ? 'macos' : null
}

export function nativeMDMTarget(row: AllDevicesRow): MDMTarget | null {
  return row.mdm?.state === 'active'
    ? {
        enrolmentId: row.mdm.enrolmentId,
        name: row.name,
        platform: targetPlatform(row),
      }
    : null
}

const concurrentMDMReads = 4

/**
 * Read at most one small batch at a time, preserving target order.
 * The caller discards the result when its review is no longer current.
 */
export async function readMDMInBatches<T, R>(
  items: readonly T[],
  read: (item: T) => Promise<R>,
  current = () => true,
): Promise<R[]> {
  const results: R[] = []
  for (
    let start = 0;
    start < items.length && current();
    start += concurrentMDMReads
  ) {
    const batch = items.slice(start, start + concurrentMDMReads)
    // Drain the running reads before propagating a refusal.
    const settled = await Promise.allSettled(batch.map(read))
    for (const result of settled) {
      if (result.status === 'rejected') throw result.reason
      results.push(result.value)
    }
  }
  return results
}

/** Resolved device channels by agent device ID, for the page's lifetime. */
export type MDMTargetCache = Map<string, string | null>

/**
 * The exact MDM channels for checked rows. An MDM-only row is its enrolment;
 * a dual-channel row reads its device's MDM identity, the one correlated
 * device channel the device detail also uses. Rows with none are counted.
 */
export async function resolveMDMTargets(
  api: Pick<OwnerApiClient, 'getDeviceMDMIdentity'>,
  rows: readonly AllDevicesRow[],
  cache: MDMTargetCache = new Map(),
  current?: () => boolean,
): Promise<{
  readonly targets: readonly MDMTarget[]
  readonly unresolved: number
}> {
  const resolved = await readMDMInBatches(
    rows,
    async (row): Promise<MDMTarget | null | undefined> => {
      if (row.mdm !== null) return nativeMDMTarget(row)
      if (row.agent === null || row.managementValue !== 'both') return undefined
      const deviceId = row.agent.id
      let enrolmentId: string | null
      if (cache.has(deviceId)) enrolmentId = cache.get(deviceId)!
      else {
        // A failed read is not cached: the next selection retries it.
        enrolmentId = await loadBulkDeviceMDMIdentity(api, deviceId).then(
          (value) => {
            cache.set(deviceId, value)
            return value
          },
          () => null,
        )
      }
      return enrolmentId === null
        ? null
        : { enrolmentId, name: row.name, platform: targetPlatform(row) }
    },
    current,
  )
  const targets = new Map<string, MDMTarget>()
  let unresolved = 0
  for (const target of resolved) {
    if (target === undefined) continue
    if (target === null) unresolved += 1
    else if (!targets.has(target.enrolmentId))
      targets.set(target.enrolmentId, target)
  }
  return { targets: [...targets.values()], unresolved }
}

export interface GroupMembership {
  readonly groups: readonly DeviceGroup[]
  readonly directoryTruncated: boolean
  readonly byEndpoint: GroupIndex
  readonly byEnrolment: GroupIndex
  readonly truncated: boolean
}

export const hasMembers = (group: DeviceGroup) => group.memberCount > 0

export const hasEnrolmentMembers = (group: DeviceGroup) =>
  group.memberCount > group.endpointCount

// The list says how many members a group has, so only a group with members
// this view shows is read, and only its current revision: the group detail
// also resolves member names and directory evidence, which are not used here.
export async function loadGroupMembership(
  api: Pick<DeviceGroupsAPI, 'list' | 'readRevision'>,
  wanted: (group: DeviceGroup) => boolean = hasMembers,
  pageLimit = groupPageLimit,
  readLimit = groupReadLimit,
): Promise<GroupMembership> {
  const groups: DeviceGroup[] = []
  // Each revision is pinned by the page that named it. Start it while
  // the remaining directory pages are in flight, within the same read cap.
  type Membership = { group: DeviceGroup; revision: DeviceGroupRevision }
  const pending: Promise<PromiseSettledResult<Membership>[]>[] = []
  let requested = 0
  let cursor: string | undefined
  let directoryTruncated = true
  let truncated = false
  for (let page = 0; page < pageLimit; page++) {
    const next = await api.list(cursor === undefined ? {} : { cursor })
    groups.push(...next.items)
    const populated = next.items.filter(wanted)
    const batch = populated.slice(0, readLimit - requested)
    if (batch.length < populated.length) truncated = true
    requested += batch.length
    pending.push(
      Promise.allSettled(
        batch.map(async (group) => ({
          group,
          revision: await api.readRevision(group.id, group.currentRevision),
        })),
      ),
    )
    if (next.nextCursor === null) {
      directoryTruncated = false
      break
    }
    cursor = next.nextCursor
  }
  truncated ||= directoryTruncated
  const revisions = (await Promise.all(pending)).flat().map((result) => {
    if (result.status === 'rejected') throw result.reason
    return result.value
  })
  const byEndpoint = new Map<string, GroupReference[]>()
  const byEnrolment = new Map<string, GroupReference[]>()
  const add = (
    index: Map<string, GroupReference[]>,
    id: string,
    group: GroupReference,
  ) => {
    const memberships = index.get(id) ?? []
    memberships.push(group)
    index.set(id, memberships)
  }
  for (const { group, revision } of revisions) {
    const reference = { id: group.id, name: group.name }
    for (const endpointId of revision.endpointIds)
      add(byEndpoint, endpointId, reference)
    for (const member of revision.mdmMembers)
      add(byEnrolment, member.enrolmentId, reference)
  }
  for (const index of [byEndpoint, byEnrolment])
    for (const memberships of index.values())
      memberships.sort((left, right) => left.name.localeCompare(right.name))
  return { groups, byEndpoint, byEnrolment, directoryTruncated, truncated }
}
