import type { EntityPickerOption } from '../../components/entity-picker'
import { consoleHref } from '../../lib/console-links'
import type {
  DeviceGroup,
  DeviceGroupRevision,
} from '../fleet/device-groups-api'

// One group object serves every assignment surface. A group is a saved roster
// of devices; it is rule-based when it also carries a dynamic rule that
// evaluation turns into new immutable membership revisions, and static
// otherwise. Nothing here introduces a second kind of group: the helpers only
// join what the device-group, assignment (cohort sources) and Brewfile reads
// already return.

export function groupDetailPath(groupID: string): string {
  return `/devices/groups/${encodeURIComponent(groupID)}`
}

export function groupKindLabel(kind: DeviceGroup['kind']): string {
  return kind === 'dynamic' ? 'Rule-based' : 'Static'
}

type LegacyAssignmentKind =
  'profile' | 'declaration' | 'app' | 'update-policy' | 'brewfile'

export type AssignedItemKind = keyof typeof itemKindLabels

export type AssignedItemRelation = 'included' | 'excluded' | 'targeted'

export interface AssignedItem {
  readonly id: string
  readonly key: string
  readonly kind: AssignedItemKind
  readonly name: string
  readonly relation: AssignedItemRelation
}

const itemKindLabels = {
  profile: 'Configuration profile',
  declaration: 'Declaration',
  app: 'App',
  'update-policy': 'OS update policy',
  'profile-layer': 'Standing profile layer',
  'declaration-layer': 'Standing declaration layer',
  brewfile: 'Brewfile',
  'brew-configuration': 'Homebrew settings',
  'remediation-exclusion': 'Remediation exclusion',
  'diagnostics-level': 'Diagnostics override',
  operation: 'One-off operation',
  'operation-schedule': 'Operation schedule',
  'operation-campaign': 'Operation campaign',
  'maintenance-window': 'Quiet hours',
  'posture-exception': 'Posture exception',
  'endpoint-secret': 'Endpoint secret',
} as const

/** Cohort declarations and update policies are only used by the legacy list. */
export function isAssignedItemKind(value: unknown): value is AssignedItemKind {
  return (
    typeof value === 'string' &&
    value !== 'declaration' &&
    value !== 'update-policy' &&
    Object.hasOwn(itemKindLabels, value)
  )
}

export function isAssignedItemRelation(
  value: unknown,
): value is AssignedItemRelation {
  return typeof value === 'string' && Object.hasOwn(relationLabels, value)
}

export function assignedItemKindLabel(kind: AssignedItemKind): string {
  return itemKindLabels[kind]
}

const relationLabels: Readonly<Record<AssignedItemRelation, string>> = {
  included: 'Included',
  excluded: 'Excluded',
  targeted: 'Targeted',
}

export function assignedItemRelationLabel(
  relation: AssignedItemRelation,
): string {
  return relationLabels[relation]
}

export const standingGroupAssignmentsAnchor = 'standing-group-assignments'

/** The console page that owns each kind of assigned item. */
export function assignedItemPath(
  kind: AssignedItemKind,
  id?: string,
): string | null {
  switch (kind) {
    case 'profile':
      return '/library'
    case 'profile-layer':
      return `${consoleHref('mdm-profiles', undefined, { assignment: id })}#${standingGroupAssignmentsAnchor}`
    case 'declaration':
    case 'declaration-layer':
      return '/library/declarations'
    case 'app':
      return '/library/apps'
    case 'update-policy':
      return '/compliance/os-updates'
    case 'brewfile':
      return '/library/brewfiles'
    default:
      return null
  }
}

interface AssignmentChoices {
  readonly sources: readonly {
    readonly id: string
    readonly kind: string
    readonly name: string
  }[]
  readonly workloads: readonly {
    readonly id: string
    readonly kind: string
    readonly sourceId: string
    readonly includeGroups: readonly string[]
    readonly excludeGroups: readonly string[]
  }[]
}

interface AssignmentBrewfile {
  readonly id: string
  readonly name: string
  readonly targetGroup: { readonly groupId: string } | null
}

const workloadKinds: readonly string[] = [
  'profile',
  'declaration',
  'app',
  'update-policy',
]

const unnamedItem: Readonly<Record<LegacyAssignmentKind, string>> = {
  profile: 'Unnamed profile',
  declaration: 'Unnamed declaration',
  app: 'Unnamed app',
  'update-policy': 'Unnamed update policy',
  brewfile: 'Unnamed Brewfile',
}

/**
 * Every item that names a group, keyed by group. Workloads come from the
 * assignment sources read and Brewfiles from the Brewfile list; either input
 * may be absent when the signed-in role cannot read it.
 */
export function assignedItemsByGroup(input: {
  readonly choices?: AssignmentChoices | null
  readonly brewfiles?: readonly AssignmentBrewfile[] | null
}): Map<string, readonly AssignedItem[]> {
  const byGroup = new Map<string, AssignedItem[]>()
  const add = (groupId: string, item: AssignedItem) => {
    const list = byGroup.get(groupId)
    if (list === undefined) byGroup.set(groupId, [item])
    else list.push(item)
  }
  const choices = input.choices
  if (choices !== undefined && choices !== null) {
    const names = new Map(choices.sources.map((source) => [source.id, source]))
    for (const workload of choices.workloads) {
      const kind = workloadKinds.includes(workload.kind)
        ? (workload.kind as LegacyAssignmentKind)
        : 'profile'
      const name = names.get(workload.sourceId)?.name ?? unnamedItem[kind]
      for (const groupId of workload.includeGroups)
        add(groupId, {
          id: workload.id,
          key: `workload:${workload.id}:included`,
          kind,
          name,
          relation: 'included',
        })
      for (const groupId of workload.excludeGroups)
        add(groupId, {
          id: workload.id,
          key: `workload:${workload.id}:excluded`,
          kind,
          name,
          relation: 'excluded',
        })
    }
  }
  for (const brewfile of input.brewfiles ?? []) {
    if (brewfile.targetGroup === null) continue
    add(brewfile.targetGroup.groupId, {
      id: brewfile.id,
      key: `brewfile:${brewfile.id}`,
      kind: 'brewfile',
      name: brewfile.name,
      relation: 'targeted',
    })
  }
  for (const list of byGroup.values())
    list.sort(
      (left, right) =>
        left.name.localeCompare(right.name) ||
        left.key.localeCompare(right.key),
    )
  return byGroup
}

// Keep endpoint and enrolment IDs in distinct namespaces, including when
// comparing revisions for the History tab.
export function revisionMemberKeys(
  revision: DeviceGroupRevision,
): readonly string[] {
  return [
    ...revision.endpointIds.map((id) => `agent:${id}`),
    ...revision.mdmMembers.map(
      (member) => `${member.source}:${member.enrolmentId}`,
    ),
  ]
}

/** Members added and removed relative to the revision before it. */
export function revisionChange(
  previous: readonly string[] | null,
  current: readonly string[],
): { readonly added: number; readonly removed: number } {
  const before = new Set(previous ?? [])
  const after = new Set(current)
  let added = 0
  let removed = 0
  for (const id of after) if (!before.has(id)) added++
  for (const id of before) if (!after.has(id)) removed++
  return { added, removed }
}

const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu

/** A device named for an owner. A raw identifier is never a name. */
export function deviceLabel(
  names: ReadonlyMap<string, string>,
  deviceId: string,
): string {
  const name = names.get(deviceId)
  return name === undefined || name === '' || uuidPattern.test(name)
    ? 'Unknown device'
    : name
}

/**
 * The first block of an identifier. It tells two unnamed records apart without
 * putting a whole identifier on screen as a name.
 */
export function shortIdentifier(identifier: string): string {
  return identifier.slice(0, 8)
}

/** The enrolment record a target or role row refers to. */
export function enrolmentPath(deviceId: string): string {
  return `/devices/enrolments/${encodeURIComponent(deviceId)}`
}

export interface DeviceReference {
  /** True when the control plane returned a real name for the device. */
  readonly named: boolean
  /** The name, or "Unknown device (enrolment <first block>)" when unnamed. */
  readonly label: string
  /** The enrolment record to open when the device has no name. */
  readonly path: string
}

/**
 * A device named for an owner, with enough to tell it apart when it has no
 * name. A User Enrollment device has no serial number, the sources read names
 * a device by its identifier then, and a target past the sources page is not
 * named at all: both read as unknown devices that link to their record.
 */
export function deviceReference(
  names: ReadonlyMap<string, string>,
  deviceId: string,
): DeviceReference {
  const label = deviceLabel(names, deviceId)
  const named = label !== 'Unknown device'
  return {
    named,
    label: named
      ? label
      : `Unknown device (enrolment ${shortIdentifier(deviceId)})`,
    path: enrolmentPath(deviceId),
  }
}

const roleLabels: Readonly<Record<string, string>> = {
  laptop: 'Laptop',
  server: 'Unattended server',
}

export function groupPickerOptions(
  groups: readonly {
    readonly id: string
    readonly name: string
    readonly memberCount: number | null
  }[],
  canReadCounts: boolean,
): readonly EntityPickerOption[] {
  return groups.map((group) => ({
    kind: 'group' as const,
    identifier: group.id,
    name: group.name,
    memberCount: canReadCounts ? group.memberCount : null,
  }))
}

export function devicePickerOptions(
  devices: readonly {
    readonly id: string
    readonly name: string
    readonly profile: { readonly role: string; readonly current: boolean }
  }[],
): readonly EntityPickerOption[] {
  return devices.map((device) => ({
    kind: 'device' as const,
    identifier: device.id,
    name: uuidPattern.test(device.name)
      ? `Unnamed device (enrolment ${shortIdentifier(device.id)})`
      : device.name,
    serialNumber: null,
    context: device.profile.current
      ? (roleLabels[device.profile.role] ?? device.profile.role)
      : 'Profile role unknown',
  }))
}

/**
 * A selected identifier that the option list does not carry (the sources page
 * is capped, or the record is gone) keeps its place in the selection. It is
 * offered as an unknown record told apart by the first block of its
 * identifier, never as a raw identifier, so an owner can still remove it.
 */
export function withUnlistedSelections(
  options: readonly EntityPickerOption[],
  kind: 'group' | 'device',
  selected: readonly string[],
): readonly EntityPickerOption[] {
  const listed = new Set(
    options
      .filter((option) => option.kind === kind)
      .map((option) => option.identifier),
  )
  const missing = [...new Set(selected)].filter((id) => !listed.has(id))
  if (missing.length === 0) return options
  return [
    ...options,
    ...missing.map((identifier): EntityPickerOption =>
      kind === 'group'
        ? {
            kind: 'group',
            identifier,
            name: `Unknown group (${shortIdentifier(identifier)})`,
            memberCount: null,
            context: 'Not in the current group list',
          }
        : {
            kind: 'device',
            identifier,
            name: `Unknown device (enrolment ${shortIdentifier(identifier)})`,
            serialNumber: null,
            context: 'Not in the current device list',
          },
    ),
  ]
}

/** Revisions merged newest first, one row per revision number. */
export function mergeRevisions<T extends { readonly revision: number }>(
  current: readonly T[],
  more: readonly T[],
): readonly T[] {
  const byNumber = new Map<number, T>()
  for (const row of [...current, ...more])
    if (!byNumber.has(row.revision)) byNumber.set(row.revision, row)
  return [...byNumber.values()].sort((a, b) => b.revision - a.revision)
}

/**
 * Loaded data belongs to the inputs it was loaded for. Reading it under other
 * inputs (another group, another revision, another set of capabilities) yields
 * nothing, so an earlier result is never shown for a later request.
 */
export interface Keyed<T> {
  readonly key: string
  readonly value: T
}

export function keyedValue<T>(state: Keyed<T> | null, key: string): T | null {
  return state !== null && state.key === key ? state.value : null
}

export function splitExceptions(
  exceptions: Readonly<Record<string, boolean>>,
): {
  readonly include: string[]
  readonly exclude: string[]
} {
  const include: string[] = []
  const exclude: string[] = []
  for (const [deviceId, included] of Object.entries(exceptions))
    (included ? include : exclude).push(deviceId)
  return { include, exclude }
}

export function joinExceptions(
  include: readonly string[],
  exclude: readonly string[],
): Record<string, boolean> {
  const joined: Record<string, boolean> = {}
  for (const id of include) joined[id] = true
  // A device chosen on both sides is excluded: the safer reading.
  for (const id of exclude) joined[id] = false
  return joined
}
