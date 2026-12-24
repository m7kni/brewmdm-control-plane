import type {
  DeviceSummary,
  MDMFleetEnrolment,
  OwnerApiClient,
} from '../../admin-api'
import {
  deviceOption,
  type DeviceOption,
  type DeviceOptionPage,
  type DeviceOptionSource,
} from '../../components/device-picker'
import { toConsoleAPIError } from '../../lib/console-api-error'
import {
  deviceListPlatformLabels,
  mdmEnrolmentName,
  mdmPlatform,
  type AllDevicesRow,
} from './all-devices-model'
import type {
  DeviceGroup,
  DeviceGroupDetail,
  DeviceGroupRevision,
} from './device-groups-api'

// The group reader validates unique endpoint IDs against this revision.
// An empty or incomplete roster cannot rule out an Apple member.
export function linuxOnlyGroup(detail: DeviceGroupDetail): boolean {
  const { revision, endpointMembers, endpointMembersIncomplete } = detail
  return (
    !endpointMembersIncomplete &&
    revision.mdmMembers.length === 0 &&
    revision.endpointIds.length > 0 &&
    endpointMembers?.length === revision.endpointIds.length &&
    endpointMembers.every((member) => member.platform === 'linux')
  )
}

const mdmPrefix = 'mdm:'

export function mdmRosterKey(enrolmentId: string): string {
  return mdmPrefix + enrolmentId
}

export function groupRosterKeys(revision: DeviceGroupRevision): string[] {
  return [
    ...revision.endpointIds,
    ...revision.mdmMembers.map((member) => mdmRosterKey(member.enrolmentId)),
  ]
}

export function groupRosterInput(keys: readonly string[]) {
  const endpointIds: string[] = []
  const enrolmentIds: string[] = []
  for (const key of [...new Set(keys)].sort()) {
    if (key.startsWith(mdmPrefix))
      enrolmentIds.push(key.slice(mdmPrefix.length))
    else endpointIds.push(key)
  }
  return { endpointIds, enrolmentIds }
}

export function editableStaticGroup(group: DeviceGroup): boolean {
  return group.kind === 'static' && group.ownership?.state !== 'code-owned'
}

export function groupRevisionInput(
  group: DeviceGroup,
  revision: DeviceGroupRevision,
  roster: readonly string[],
) {
  return {
    name: group.name,
    ...(group.description ? { description: group.description } : {}),
    ...groupRosterInput(roster),
    expectedRevision: revision.revision,
  }
}

export function groupRosterTarget(row: AllDevicesRow) {
  if (!row.selectable) return []
  if (row.agent !== null) return [{ key: row.agent.id, name: row.name }]
  if (row.mdm === null || row.mdm.correlation === 'conflict') return []
  return [{ key: mdmRosterKey(row.mdm.enrolmentId), name: row.name }]
}

export type GroupRosterClient = Pick<
  OwnerApiClient,
  'listDevices' | 'getDevice' | 'getMDMEnrolments' | 'getMDMEnrolment'
>

function rosterDeviceOption(device: DeviceSummary): DeviceOption {
  return {
    ...deviceOption(device),
    status: device.liveness ?? 'Liveness unavailable',
  }
}

function rosterEnrolmentOption(
  enrolment: Parameters<typeof mdmEnrolmentName>[0] &
    Parameters<typeof mdmPlatform>[0] &
    Pick<MDMFleetEnrolment, 'enrolmentId' | 'serialNumber'>,
): DeviceOption {
  const platform = mdmPlatform(enrolment)
  return {
    kind: 'device',
    identifier: mdmRosterKey(enrolment.enrolmentId),
    name: mdmEnrolmentName(enrolment),
    serialNumber: enrolment.serialNumber,
    status: platform === null ? 'MDM only' : deviceListPlatformLabels[platform],
  }
}

/** The members a group read names, so that a picker need not find them. */
export function groupMemberOptions(
  detail: Pick<DeviceGroupDetail, 'endpointMembers' | 'mdmDisplay'>,
): readonly DeviceOption[] {
  return [
    ...(detail.endpointMembers ?? []).map((member) => ({
      kind: 'device' as const,
      identifier: member.endpointId,
      name: member.name,
      serialNumber: null,
      status: member.liveness ?? 'Liveness unavailable',
    })),
    ...[...(detail.mdmDisplay ?? [])].map(([enrolmentId, display]) =>
      rosterEnrolmentOption({ ...display, enrolmentId }),
    ),
  ]
}

interface RosterPage {
  readonly options: readonly DeviceOption[]
  /** Serial numbers of enrolments whose identity evidence conflicts. */
  readonly conflicts: readonly string[]
  readonly conflictCount: number
  readonly incomplete: boolean
  readonly more: (() => Promise<RosterPage>) | null
}

// Where to read a list next: its first page, a cursor, or not at all.
type Position = { readonly cursor?: string } | null

function nextPosition(at: Position, nextCursor: string | null): Position {
  if (nextCursor === null) return null
  if (nextCursor === at?.cursor)
    throw new Error('The device list repeated a page cursor.')
  return { cursor: nextCursor }
}

/**
 * One page of each list a group member can come from: devices with the agent,
 * and active enrolments that only use MDM. The server searches both. A list
 * that fails keeps its position, so `more` reads it again.
 */
async function readRosterPage(
  owner: GroupRosterClient,
  search: string,
  agentsAt: Position = {},
  mdmAt: Position = {},
): Promise<RosterPage> {
  const [agents, mdm] = await Promise.allSettled([
    agentsAt === null
      ? null
      : owner
          .listDevices({ search, filters: { status: 'active' }, ...agentsAt })
          .then(({ items, nextCursor }) => ({
            items,
            next: nextPosition(agentsAt, nextCursor),
          })),
    mdmAt === null
      ? null
      : owner.getMDMEnrolments({ search, state: 'active', ...mdmAt }).then(
          ({ enrolments, nextCursor }) => ({
            items: enrolments,
            next: nextPosition(mdmAt, nextCursor),
          }),
          (error: unknown) => {
            // A server without MDM has no enrolment list at all.
            const cause = toConsoleAPIError(error)?.cause
            if (
              mdmAt.cursor === undefined &&
              cause?.kind === 'http-status' &&
              cause.status === 404
            )
              return { items: [], next: null }
            throw error
          },
        ),
  ])
  const read = [agents, mdm].filter(
    (result) => result.status === 'rejected' || result.value !== null,
  )
  const failed = read.filter((result) => result.status === 'rejected')
  if (failed.length > 0 && failed.length === read.length)
    throw failed[0]!.reason
  const enrolments = mdm.status === 'fulfilled' ? (mdm.value?.items ?? []) : []
  const conflicts = enrolments.filter(
    (enrolment) => enrolment.correlation === 'conflict',
  )
  const nextAgents =
    agents.status === 'rejected' ? agentsAt : (agents.value?.next ?? null)
  const nextMDM = mdm.status === 'rejected' ? mdmAt : (mdm.value?.next ?? null)
  return {
    options: [
      ...(agents.status === 'fulfilled'
        ? (agents.value?.items ?? []).map(rosterDeviceOption)
        : []),
      ...enrolments
        .filter((enrolment) => enrolment.correlation !== 'conflict')
        .map(rosterEnrolmentOption),
    ],
    conflicts: conflicts
      .map((enrolment) => normaliseRosterSerial(enrolment.serialNumber ?? ''))
      .filter((serial) => serial !== ''),
    conflictCount: conflicts.length,
    incomplete: failed.length > 0,
    more:
      nextAgents === null && nextMDM === null
        ? null
        : () => readRosterPage(owner, search, nextAgents, nextMDM),
  }
}

/** The devices a group can hold, for the shared device picker. */
export function groupRosterSource(
  owner: GroupRosterClient,
  options: {
    /** Members to leave out of the list, because the group has them. */
    readonly existing?: readonly string[]
    /** A rule-based roster is edited by agent device only. */
    readonly agentsOnly?: boolean
  } = {},
): DeviceOptionSource {
  const existing = new Set(options.existing)
  const offer = (page: RosterPage): DeviceOptionPage => {
    const offered = page.options.filter(
      (option) => !existing.has(option.identifier),
    )
    const { more } = page
    return {
      options: offered,
      more: more === null ? null : async () => offer(await more()),
      incomplete: page.incomplete,
      leftOut: {
        'already in the group': page.options.length - offered.length,
        'with conflicting identity evidence': page.conflictCount,
      },
    }
  }
  return {
    read: async (search) =>
      offer(
        await readRosterPage(
          owner,
          search,
          {},
          options.agentsOnly === true ? null : {},
        ),
      ),
    readOne: async (key) =>
      key.startsWith(mdmPrefix)
        ? rosterEnrolmentOption(
            (await owner.getMDMEnrolment(key.slice(mdmPrefix.length)))
              .enrolment,
          )
        : rosterDeviceOption(await owner.getDevice(key)),
  }
}

const normaliseRosterSerial = (serial: string) => serial.trim().toUpperCase()

export interface RosterSerialReview {
  /** The matched devices, so that a caller can name them. */
  readonly options: readonly DeviceOption[]
  readonly matched: readonly string[]
  readonly unmatched: readonly string[]
  readonly ambiguous: readonly string[]
  /** Serial numbers the server could not be asked about. */
  readonly unchecked: readonly string[]
}

// Up to this many serial numbers are searched for one by one. For a longer
// list, reading both device lists once takes fewer requests.
const serialSearchLimit = 50
const serialSearchPages = 3
const concurrentSerialSearches = 5

interface RosterEvidence {
  readonly options: readonly DeviceOption[]
  readonly conflicts: readonly string[]
  readonly complete: boolean
}

async function readRoster(
  owner: GroupRosterClient,
  search: string,
  pageLimit = Number.POSITIVE_INFINITY,
): Promise<RosterEvidence> {
  const options: DeviceOption[] = []
  const conflicts: string[] = []
  let read: (() => Promise<RosterPage>) | null = () =>
    readRosterPage(owner, search)
  for (let page = 0; read !== null && page < pageLimit; page++) {
    const next: RosterPage = await read()
    if (next.incomplete)
      throw new Error('One of the device lists could not be read.')
    options.push(...next.options)
    conflicts.push(...next.conflicts)
    read = next.more
  }
  return { options, conflicts, complete: read === null }
}

/** Finds the one device each pasted serial number names. */
export async function matchRosterSerials(
  owner: GroupRosterClient,
  draft: string,
): Promise<RosterSerialReview> {
  const serials = pastedSerials(draft)
  const options: DeviceOption[] = []
  const unresolved = new Set<string>()
  const unchecked = new Map<string, string>()
  const accept = (evidence: RosterEvidence) => {
    options.push(...evidence.options)
    for (const serial of evidence.conflicts) unresolved.add(serial)
  }
  if (serials.size > serialSearchLimit) {
    try {
      accept(await readRoster(owner, ''))
    } catch {
      return {
        options: [],
        matched: [],
        unmatched: [],
        ambiguous: [],
        unchecked: [...serials.values()],
      }
    }
  } else {
    const queue = [...serials]
    const work = async () => {
      for (let next = queue.shift(); next; next = queue.shift()) {
        const [serial, label] = next
        try {
          const evidence = await readRoster(owner, label, serialSearchPages)
          accept(evidence)
          // Too little of a serial number to name one device.
          if (!evidence.complete) unresolved.add(serial)
        } catch {
          unchecked.set(serial, label)
        }
      }
    }
    await Promise.all(Array.from({ length: concurrentSerialSearches }, work))
  }
  const checked = [...serials].filter(([serial]) => !unchecked.has(serial))
  const result = resolveRosterSerials(
    checked.map(([, label]) => label).join('\n'),
    options,
    unresolved,
  )
  const matched = new Set(result.matched)
  return {
    ...result,
    options: options.filter((option) => matched.has(option.identifier)),
    unchecked: [...unchecked.values()],
  }
}

function pastedSerials(draft: string): ReadonlyMap<string, string> {
  const unique = new Map<string, string>()
  for (const line of draft.split(/\r?\n/u)) {
    const serial = normaliseRosterSerial(line)
    if (serial !== '' && !unique.has(serial)) unique.set(serial, line.trim())
  }
  return unique
}

export function resolveRosterSerials(
  draft: string,
  options: readonly DeviceOption[],
  unresolved: ReadonlySet<string>,
) {
  const bySerial = new Map<string, Set<string>>()
  for (const option of options) {
    const serial = normaliseRosterSerial(option.serialNumber ?? '')
    if (serial === '') continue
    const keys = bySerial.get(serial) ?? new Set<string>()
    keys.add(option.identifier)
    bySerial.set(serial, keys)
  }
  const unique = pastedSerials(draft)
  const matched: string[] = []
  const unmatched: string[] = []
  const ambiguous: string[] = []
  for (const [serial, label] of unique) {
    const keys = bySerial.get(serial)
    if (unresolved.has(serial)) ambiguous.push(label)
    else if (keys === undefined) unmatched.push(label)
    else if (keys.size !== 1) ambiguous.push(label)
    else matched.push(...keys)
  }
  return { matched, unmatched, ambiguous }
}
