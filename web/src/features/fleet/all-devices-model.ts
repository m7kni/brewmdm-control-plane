import type {
  DeviceNames,
  DeviceSummary,
  LivenessEvaluation,
  MDMFleetEnrolment,
  MDMInactivity,
} from '../../admin-api'
import type { ADEDevice } from './ade-api'
import type { DeviceGroup } from './device-groups-api'
import type {
  RuleState,
  State as ComplianceState,
} from '../mdm-posture/posture-api'

// Candidate rows come from the agent endpoint list, MDM-only enrolment list
// and ADE snapshot. A caller may only know the exact link once both records
// have been loaded and filtered.
export type DeviceManagement = 'agent' | 'mdm' | 'both' | 'ade-pending'
export type DeviceListPlatform =
  'macos' | 'ios' | 'ipados' | 'tvos' | 'watchos' | 'visionos' | 'linux'

export const deviceManagementLabels: Readonly<
  Record<DeviceManagement, string>
> = {
  agent: 'Agent',
  mdm: 'MDM only',
  both: 'Agent and MDM',
  'ade-pending': 'ADE pending',
}

export const deviceListPlatformLabels: Readonly<
  Record<DeviceListPlatform, string>
> = {
  macos: 'macOS',
  ios: 'iOS',
  ipados: 'iPadOS',
  tvos: 'tvOS',
  watchos: 'watchOS',
  visionos: 'visionOS',
  linux: 'Linux',
}

export function isDeviceManagement(value: unknown): value is DeviceManagement {
  return (
    value === 'agent' ||
    value === 'mdm' ||
    value === 'both' ||
    value === 'ade-pending'
  )
}

export function isDeviceListPlatform(
  value: unknown,
): value is DeviceListPlatform {
  return (
    typeof value === 'string' && Object.hasOwn(deviceListPlatformLabels, value)
  )
}

/** The posture verdict index, keyed both by agent endpoint and by enrolment. */
export interface ComplianceIndex {
  readonly byDeviceId: ReadonlyMap<string, ComplianceVerdict>
  readonly byEnrolmentId: ReadonlyMap<string, ComplianceVerdict>
}
export interface ComplianceVerdict {
  readonly enrolmentId: string
  readonly state: ComplianceState
  /** Each rule's own state, for the Compliance rule filters. */
  readonly rules?: ReadonlyMap<string, RuleState>
}

export type GroupReference = Pick<DeviceGroup, 'id' | 'name'>

/** Group references per agent endpoint, or per enrolment for MDM-only members. */
export type GroupIndex = ReadonlyMap<string, readonly GroupReference[]>

export interface AllDevicesSourceInput {
  readonly agents: readonly DeviceSummary[]
  readonly mdm: readonly MDMFleetEnrolment[]
  readonly ade: readonly ADEDevice[]
  /** Devices lookup requires exact enrolment identity; other callers retain their existing projection. */
  readonly adeIdentity?: 'enrolment-only'
  readonly compliance: ComplianceIndex | null
  readonly groups: GroupIndex | null
  /** Groups by MDM enrolment; absent where no caller shows groups. */
  readonly mdmGroups?: GroupIndex | null
  readonly groupMembershipPartial?: boolean
}

export interface AllDevicesRow {
  readonly key: string
  readonly name: string
  readonly href: string
  readonly platformValue: DeviceListPlatform | null
  readonly managementValue: DeviceManagement
  readonly complianceValue: ComplianceState | null
  readonly lastSeenValue: string | null
  readonly groups: readonly GroupReference[] | null
  readonly groupMembershipPartial: boolean
  readonly agent: DeviceSummary | null
  readonly mdm: MDMFleetEnrolment | null
  readonly ade: ADEDevice | null
  /** The MDM channel a command goes to: the MDM-only enrolment or the dual channel. */
  readonly enrolmentId: string | null
  readonly selectable: boolean
}

export function agentPlatform(
  platform: DeviceSummary['platform'],
): DeviceListPlatform {
  return platform === 'linux' ? 'linux' : 'macos'
}

export function mdmPlatform(
  enrolment: Pick<MDMFleetEnrolment, 'platform' | 'modelFamily'>,
): DeviceListPlatform | null {
  if (enrolment.platform === 'macos') return 'macos'
  if (enrolment.platform === 'ios')
    return enrolment.modelFamily === 'iPad' ? 'ipados' : 'ios'
  return enrolment.platform
}

// The ADE snapshot reports Apple's marketing model only; the platform is read
// from its family name and left unknown when the name names none.
export function adePlatform(model: string | null): DeviceListPlatform | null {
  const value = model?.trim().toLowerCase() ?? ''
  if (value.startsWith('ipad')) return 'ipados'
  if (value.startsWith('iphone') || value.startsWith('ipod')) return 'ios'
  if (value.startsWith('apple tv')) return 'tvos'
  if (value.startsWith('apple watch')) return 'watchos'
  if (value.startsWith('apple vision')) return 'visionos'
  if (
    value.startsWith('mac') ||
    value.startsWith('imac') ||
    value.startsWith('apple virtual machine')
  )
    return 'macos'
  return null
}

/** An ADE record still waiting for its first enrolment. */
export function isADEPending(device: ADEDevice): boolean {
  return (
    device.enrollment.active === null &&
    device.assignmentState !== 'no-longer-assigned' &&
    device.lastSyncOp?.type !== 'deleted'
  )
}

export function agentManagement(device: DeviceSummary): DeviceManagement {
  return device.mdmEnrolment?.status === 'enrolled' ? 'both' : 'agent'
}

function humanName(value?: string | null): string | undefined {
  const name = value?.trim()
  return name && !/^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i.test(name)
    ? name
    : undefined
}

export function mdmEnrolmentName(
  item: DeviceNames & {
    readonly serialNumber?: string | null
    readonly modelFamily?: string | null
  },
  fallback = 'Device',
): string {
  const model = humanName(item.modelName) ?? humanName(item.modelFamily)
  const serial = humanName(item.serialNumber)
  return (
    humanName(item.deviceName) ??
    humanName(item.logicalName) ??
    (serial === undefined
      ? (model ?? fallback)
      : `${model ?? 'Device'} · ${serial}`)
  )
}

export function agentDeviceName(device: DeviceSummary): string {
  return mdmEnrolmentName({
    ...device,
    deviceName: humanName(device.deviceName) ?? device.name,
    modelName: device.modelName ?? device.facts?.marketingName,
    serialNumber: device.facts?.serialNumber,
  })
}

export function secondaryName(
  primary: string,
  item?: DeviceNames | null,
): string | undefined {
  const logical = humanName(item?.logicalName)
  return logical === primary ? undefined : logical
}

export function rowLogicalName(row: AllDevicesRow): string | undefined {
  return secondaryName(row.name, row.agent ?? row.mdm)
}

export function mergeAllDevices(input: AllDevicesSourceInput): AllDevicesRow[] {
  const rows: AllDevicesRow[] = []
  const seenEnrolments = new Set<string>()
  const seenSerials = new Set<string>()
  for (const device of input.agents) {
    const verdict = input.compliance?.byDeviceId.get(device.id) ?? null
    const management = agentManagement(device)
    // A dual-channel row's MDM target is resolved from the device's own MDM
    // read when a command is sent (resolveMDMTargets), never guessed here.
    const enrolmentId = null
    if (input.adeIdentity !== 'enrolment-only') {
      const serial = normalisedSerial(device.facts?.serialNumber)
      if (serial !== null) seenSerials.add(serial)
    }
    rows.push({
      key: `agent:${device.id}`,
      name: agentDeviceName(device),
      href: `/devices/${encodeURIComponent(device.id)}`,
      platformValue: agentPlatform(device.platform),
      managementValue: management,
      complianceValue: verdict?.state ?? null,
      lastSeenValue:
        device.liveness === 'never-seen' ? null : device.lastSeenAt,
      groups:
        input.groups === null ? null : (input.groups.get(device.id) ?? []),
      groupMembershipPartial: input.groupMembershipPartial === true,
      agent: device,
      mdm: null,
      ade: null,
      enrolmentId,
      selectable: device.authorityStatus === 'active',
    })
  }
  for (const enrolment of input.mdm) {
    if (seenEnrolments.has(enrolment.enrolmentId)) continue
    seenEnrolments.add(enrolment.enrolmentId)
    const verdict =
      input.compliance?.byEnrolmentId.get(enrolment.enrolmentId) ?? null
    rows.push({
      key: `mdm:${enrolment.enrolmentId}`,
      name: mdmEnrolmentName(enrolment),
      href: `/devices/enrolments/${encodeURIComponent(enrolment.enrolmentId)}`,
      platformValue: mdmPlatform(enrolment),
      managementValue: 'mdm',
      complianceValue: verdict?.state ?? null,
      lastSeenValue: enrolment.lastSeenAt,
      groups:
        input.mdmGroups == null
          ? null
          : (input.mdmGroups.get(enrolment.enrolmentId) ?? []),
      groupMembershipPartial: input.groupMembershipPartial === true,
      agent: null,
      mdm: enrolment,
      ade: null,
      enrolmentId: enrolment.enrolmentId,
      selectable: enrolment.state === 'active',
    })
  }
  for (const record of input.ade) {
    if (!isADEPending(record)) continue
    // Retain the older serial-based view for callers outside Devices. Exact
    // enrolment links are resolved after filtering.
    const serial = normalisedSerial(record.serial)
    if (serial !== null && seenSerials.has(serial)) continue
    rows.push({
      key: `ade:${record.id}`,
      name: record.serial,
      href: `/devices/automated/${encodeURIComponent(record.id)}`,
      platformValue: adePlatform(record.model),
      managementValue: 'ade-pending',
      complianceValue: null,
      lastSeenValue: null,
      groups: null,
      groupMembershipPartial: false,
      agent: null,
      mdm: null,
      ade: record,
      enrolmentId: null,
      selectable: false,
    })
  }
  return rows
}

function normalisedSerial(value: string | null | undefined): string | null {
  const serial = value?.trim().toUpperCase() ?? ''
  return serial === '' ? null : serial
}

/** Client-side constraints for the rows the agent list query does not filter. */
export interface AllDevicesClientFilters {
  readonly search?: string
  readonly platform?: DeviceListPlatform
  readonly management?: DeviceManagement
  readonly liveness?: 'current' | 'stale' | 'never-seen'
  readonly retired?: true
  /** MDM enrolments report these; an ADE record reports none of them. */
  readonly user?: string
  readonly osVersion?: string
  readonly supervised?: 'true' | 'false'
  readonly enrolmentType?: MDMFleetEnrolment['enrolmentType']
  /** Any filter that only an agent endpoint can satisfy is active. */
  readonly agentOnly: boolean
}

export function filterDeviceCandidates(
  rows: readonly AllDevicesRow[],
  filters: AllDevicesClientFilters,
  livenessEvaluation: LivenessEvaluation | null,
): AllDevicesRow[] {
  const search = filters.search?.trim().toLowerCase() ?? ''
  return rows.filter((row) => {
    if (
      filters.management !== undefined &&
      row.managementValue !== filters.management
    )
      return false
    if (
      filters.platform !== undefined &&
      row.platformValue !== filters.platform
    )
      return false
    // The server already applied every other constraint to agent rows.
    if (row.agent !== null) return true
    if (filters.agentOnly) return false
    const user = filters.user?.trim().toLowerCase()
    if (user && !row.mdm?.assignedUser?.toLowerCase().includes(user))
      return false
    if (row.ade !== null)
      return (
        filters.osVersion === undefined &&
        filters.supervised === undefined &&
        filters.enrolmentType === undefined &&
        filters.liveness === undefined &&
        filters.retired !== true &&
        matchesSearch(search, [row.ade.serial, row.ade.model ?? '', row.ade.id])
      )
    const enrolment = row.mdm!
    if (
      filters.osVersion !== undefined &&
      (enrolment.osVersion?.trim() ?? '') !== filters.osVersion.trim()
    )
      return false
    if (
      filters.supervised !== undefined &&
      // Null is a device that never reported supervision, not an unsupervised one.
      enrolment.supervised !== (filters.supervised === 'true')
    )
      return false
    if (
      filters.enrolmentType !== undefined &&
      enrolment.enrolmentType !== filters.enrolmentType
    )
      return false
    // Match the state requested from the MDM source even when building the
    // projection from retained pages. Inactive records are not fleet targets.
    if (enrolment.state !== (filters.retired === true ? 'retired' : 'active'))
      return false
    if (filters.liveness !== undefined) {
      if (filters.liveness === 'never-seen' || livenessEvaluation === null)
        return false
      const stale =
        Date.parse(enrolment.lastSeenAt) <
        Date.parse(livenessEvaluation.staleCutoff)
      if ((filters.liveness === 'stale') !== stale) return false
    }
    return matchesSearch(search, [
      row.name,
      enrolment.logicalName ?? '',
      enrolment.modelName ?? '',
      enrolment.modelFamily ?? '',
      enrolment.enrolmentId,
      enrolment.osVersion ?? '',
      enrolment.serialNumber ?? '',
      ...(enrolment.inventorySearch ?? []),
    ])
  })
}

export function filterAllDevices(
  rows: readonly AllDevicesRow[],
  filters: AllDevicesClientFilters,
  livenessEvaluation: LivenessEvaluation | null,
): AllDevicesRow[] {
  const shown = filterDeviceCandidates(rows, filters, livenessEvaluation)
  const renderedEnrolments = new Set(
    shown.flatMap((row) => (row.mdm === null ? [] : [row.mdm.enrolmentId])),
  )
  return withoutLinkedADE(shown, renderedEnrolments)
}

/** Only an exact enrolment link to a row that will render can hide another row. */
export function reconcileDeviceListRows(
  rows: readonly AllDevicesRow[],
): AllDevicesRow[] {
  const agentEnrolments = new Set<string>()
  const renderedEnrolments = new Set<string>()
  for (const row of rows) {
    const agentEnrolment = row.agent?.ddmFacts?.enrolmentId
    if (agentEnrolment !== undefined) {
      agentEnrolments.add(agentEnrolment)
      renderedEnrolments.add(agentEnrolment)
    }
    if (row.mdm !== null) renderedEnrolments.add(row.mdm.enrolmentId)
  }
  return withoutLinkedADE(
    rows.filter(
      (row) => row.mdm === null || !agentEnrolments.has(row.mdm.enrolmentId),
    ),
    renderedEnrolments,
  )
}

/** Read-only MDM evidence. Agent liveness and ADE assignment are not MDM contact. */
export function deviceMDMInactivity(
  row: AllDevicesRow,
): MDMInactivity | undefined {
  return row.mdm?.inactivity ?? row.agent?.mdmEnrolment?.inactivity
}

/** Counts hidden rows in the loaded, deduplicated result, even when revealed. */
export function applyInactivityVisibility(
  rows: readonly AllDevicesRow[],
  showHidden: boolean,
): { readonly rows: readonly AllDevicesRow[]; readonly hiddenCount: number } {
  const visible = rows.filter(
    (row) => !deviceMDMInactivity(row)?.hiddenByDefault,
  )
  return {
    rows: showHidden ? rows : visible,
    hiddenCount: rows.length - visible.length,
  }
}

function withoutLinkedADE(
  rows: readonly AllDevicesRow[],
  renderedEnrolments: ReadonlySet<string>,
): AllDevicesRow[] {
  const links = new Map<AllDevicesRow, string>()
  const claims = new Map<string, number>()
  for (const row of rows) {
    if (row.ade === null) continue
    const ids = new Set(
      row.ade.enrollment.history.flatMap(({ enrolmentId }) =>
        enrolmentId === null ? [] : [enrolmentId],
      ),
    )
    for (const id of ids) claims.set(id, (claims.get(id) ?? 0) + 1)
    // History is not evidence that a conflicting or current attempt belongs
    // to the old enrolment, even if the old enrolment is still displayed.
    const { state } = row.ade.enrollment
    const [id] = ids
    if (
      ids.size === 1 &&
      id !== undefined &&
      state !== 'conflict' &&
      state !== 'pending' &&
      state !== 'stale' &&
      state !== 'unproven'
    )
      links.set(row, id)
  }
  return rows.filter((row) => {
    const id = links.get(row)
    return (
      id === undefined || claims.get(id) !== 1 || !renderedEnrolments.has(id)
    )
  })
}

function matchesSearch(search: string, values: readonly string[]): boolean {
  return (
    search === '' ||
    values.some((value) => value.toLowerCase().includes(search))
  )
}

const compareNames = new Intl.Collator(undefined, { sensitivity: 'base' })
  .compare

/**
 * Agent rows keep the server's order. Name and the derived keys (platform, OS
 * version, compliance, last seen, enrolment date) order all loaded rows
 * together; placement keeps agent rows in server order.
 */
export function sortAllDevices(
  rows: readonly AllDevicesRow[],
  sort: AllDevicesSort,
  direction: 'asc' | 'desc',
): AllDevicesRow[] {
  const sign = direction === 'asc' ? 1 : -1
  if (sort === 'name')
    return [...rows].sort(
      (left, right) =>
        sign *
        (compareNames(left.name, right.name) ||
          compareNames(
            rowLogicalName(left) ?? '',
            rowLogicalName(right) ?? '',
          )),
    )
  const key = derivedSortKey[sort as keyof typeof derivedSortKey]
  if (key === undefined) return [...rows]
  // Every channel reports these, so the loaded rows order together. A row
  // without a value sorts last in both directions, as the server does. The sort
  // is stable, so equal rows keep the server's order.
  return [...rows].sort((left, right) => {
    const a = key(left)
    const b = key(right)
    if (a === null || b === null) return a === b ? 0 : a === null ? 1 : -1
    return a === b ? 0 : a < b ? -sign : sign
  })
}

export type AllDevicesSort =
  | 'name'
  | 'placement'
  | 'createdAt'
  | 'lastSeenAt'
  | 'platform'
  | 'osVersion'
  | 'compliance'

// Dotted versions compare by number: each part is left-padded to ten
// characters, the key the server orders by.
export function osVersionSortKey(
  version: string | null | undefined,
): string | null {
  const value = version?.trim() ?? ''
  if (value === '') return null
  return value
    .split('.')
    .map((part) =>
      part.length >= 10 ? part.slice(0, 10) : part.padStart(10, '0'),
    )
    .join('.')
}

// Worst verdict first, as the server ranks it.
const complianceRank: Record<ComplianceState, string> = {
  'non-compliant': '0',
  stale: '1',
  unknown: '2',
  'evaluation-error': '2',
  compliant: '3',
}

const derivedSortKey = {
  platform: (row: AllDevicesRow): string | null => row.platformValue,
  osVersion: (row: AllDevicesRow): string | null =>
    osVersionSortKey(row.agent?.facts?.osVersion ?? row.mdm?.osVersion),
  compliance: (row: AllDevicesRow): string | null =>
    row.complianceValue === null ? null : complianceRank[row.complianceValue],
  lastSeenAt: (row: AllDevicesRow): string | null =>
    timestampSortKey(row.lastSeenValue),
  createdAt: (row: AllDevicesRow): string | null =>
    timestampSortKey(row.agent?.createdAt ?? row.mdm?.createdAt ?? null),
}

/** Orders parsed timestamps while retaining the API’s sub-millisecond precision. */
export function timestampSortKey(value: string | null): string | null {
  if (value === null) return null
  const time = Date.parse(value)
  if (Number.isNaN(time)) return null
  // Date.parse normalises offsets but drops the API's sub-millisecond digits.
  const fraction = value.match(/\.(\d+)/u)?.[1] ?? ''
  return String(time).padStart(16, '0') + fraction.slice(3, 9).padEnd(6, '0')
}

// These keys are read only for an optional one-time upload from this browser.
const columnPreferencePrefix = 'brewmdm.devices.columns.v1:'
const savedViewsPrefix = 'brewmdm.devices.saved-views.v1:'
const browserReviewPrefix = 'brewmdm.devices.browser-preferences-reviewed.v1:'

export function operatorPreferenceKey(sessionIdentity: object): string | null {
  const userId = (sessionIdentity as { readonly userId?: unknown }).userId
  return typeof userId === 'string' && userId !== '' ? userId : null
}

export interface DevicesSavedView {
  readonly name: string
  readonly query: string
}

function storage(): Storage | null {
  try {
    return typeof window === 'undefined' ? null : window.localStorage
  } catch {
    return null
  }
}

export function readColumnPreference(operator: string | null): string | null {
  if (operator === null) return null
  try {
    const value = storage()?.getItem(columnPreferencePrefix + operator)
    return typeof value === 'string' && value !== '' ? value : null
  } catch {
    return null
  }
}

export function browserDevicePreferencesReviewed(operator: string): boolean {
  try {
    return storage()?.getItem(browserReviewPrefix + operator) === 'yes'
  } catch {
    return false
  }
}

export function markBrowserDevicePreferencesReviewed(operator: string): void {
  try {
    storage()?.setItem(browserReviewPrefix + operator, 'yes')
  } catch {
    // The source remains intact if browser storage cannot record the choice.
  }
}

export function readSavedViews(
  operator: string | null,
): readonly DevicesSavedView[] {
  if (operator === null) return []
  try {
    const parsed: unknown = JSON.parse(
      storage()?.getItem(savedViewsPrefix + operator) ?? '[]',
    )
    if (!Array.isArray(parsed)) return []
    return parsed.flatMap((candidate: unknown) => {
      if (candidate === null || typeof candidate !== 'object') return []
      const { name, query } = candidate as Record<string, unknown>
      if (typeof name !== 'string' || typeof query !== 'string') return []
      return name.trim() === '' ? [] : [{ name: name.trim(), query }]
    })
  } catch {
    return []
  }
}

export function saveView<T extends DevicesSavedView>(
  views: readonly T[],
  name: string,
  query: string,
): readonly (DevicesSavedView | T)[] {
  const trimmed = name.trim()
  if (trimmed === '') return views
  return [
    ...views.filter((view) => view.name !== trimmed),
    { name: trimmed, query },
  ]
}

export function deleteView<T extends DevicesSavedView>(
  views: readonly T[],
  name: string,
): readonly T[] {
  return views.filter((view) => view.name !== name)
}
