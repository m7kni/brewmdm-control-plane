import type { ReactNode } from 'react'
import {
  createOwnerApiClient,
  OwnerApiError,
  type ConsoleListQuery,
  type DevicePlatform,
  type DeviceWorkspace,
  type HomebrewInventory,
  type HomebrewInventoryHistoryItem,
  type HomebrewInventoryItem,
  type HomebrewInventoryPackageChange,
  type PackageKind,
} from '../../admin-api'
import { createAuthClient } from '../../auth-client'
import { Icon } from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import {
  createOperationsApiClient,
  type OperationDetailV1,
  type OperationListSort,
  type OperationState,
  type OperationTargetV1,
} from '../operations/operations-api'
import { createReleasesApiClient } from '../releases/releases-api'

export type LoadState =
  'idle' | 'loading' | 'ready' | 'failed' | 'partial-failed'
export type WorkspaceState = LoadState | 'absent'
export type Direction = 'asc' | 'desc'

export const ownerApi = createOwnerApiClient()
export const authClient = createAuthClient()
export const operationsApi = createOperationsApiClient()
export const releasesApi = createReleasesApiClient()

export interface DeviceOperation {
  readonly operation: OperationDetailV1
  readonly targets: readonly OperationTargetV1[]
}

export const deviceProvenanceMessage =
  'Provenance: accepted device reports; server-recorded device, enrolment, authority, and retirement state; server-derived liveness evaluation; and server-recorded operation outcomes. BrewMDM does not claim independently verified execution on the device.'

export function retainDeviceWorkspaceForRoute(
  workspace: DeviceWorkspace | null,
  deviceId: string,
): DeviceWorkspace | null {
  return workspace?.device.id === deviceId ? workspace : null
}

export function deviceRefreshFailureMessage(
  hasDisplayedWorkspace: boolean,
  cause: string,
  error?: unknown,
): string {
  if (hasDisplayedWorkspace)
    return `Device refresh could not be completed. ${cause} The device already shown remains available; retry when ready.`
  return `${cause} ${isHTTPClientFailure(error) ? 'The server rejected this request.' : 'Check your connection and try again.'}`
}

export function isHTTPClientFailure(error: unknown): boolean {
  const status =
    error instanceof OwnerApiError
      ? error.status
      : error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
        ? error.cause.status
        : null
  return status !== null && status >= 400 && status < 500
}

/** The New operation dialog with this device already chosen as its target. */
export function inventoryUpgradeHref(deviceId: string): string {
  return consoleHref('operations', undefined, {
    create: '1',
    targetEndpointId: deviceId,
  })
}

const filterLabels: Readonly<Record<string, string>> = {
  projectionOutcome: 'Point type',
  changesComplete: 'Diff retention',
  kind: 'Kind',
  changeKind: 'Change',
  operation: 'Operation',
  status: 'Status',
  outcome: 'Outcome',
}
const filterValueLabels: Readonly<Record<string, string>> = {
  'projectionOutcome:baseline': 'Initial inventories',
  'projectionOutcome:advanced-changed': 'Changed inventories',
  'changesComplete:true': 'Diff retained',
  'changesComplete:false': 'Diff aged out',
  'kind:formula': 'Formulae',
  'kind:cask': 'Casks',
  'changeKind:added': 'Added',
  'changeKind:removed': 'Removed',
  'changeKind:changed': 'Changed',
  'operation:install': 'Install',
  'operation:upgrade': 'Upgrade',
  'operation:uninstall': 'Uninstall',
}

/** An active filter named as its control names it, never by its wire key. */
export function detailFilterChipLabel(key: string, value: string): string {
  return `${filterLabels[key] ?? presentation(key)}: ${filterValueLabels[`${key}:${value}`] ?? presentation(value)}`
}

const inventoryPointTime = new Intl.DateTimeFormat(undefined, {
  dateStyle: 'medium',
  timeStyle: 'medium',
})

/** A history point as an operator tells it apart: when, then what. */
export function inventoryPointLabel(
  item: Pick<
    HomebrewInventoryHistoryItem,
    'acceptedAt' | 'observationId' | 'projectionOutcome'
  >,
): string {
  const accepted = new Date(item.acceptedAt)
  if (!Number.isFinite(accepted.getTime())) return item.observationId
  return `${inventoryPointTime.format(accepted)} · ${item.projectionOutcome === 'baseline' ? 'Initial inventory' : 'Inventory changed'}`
}

export function factBoolean(value: boolean | null): string {
  return value === null ? 'Not reported' : value ? 'Enabled' : 'Disabled'
}

// The one Homebrew installation the Linux agent reads. No device read carries an
// enrolled prefix.
export const linuxHomebrewPrefix = '/home/linuxbrew/.linuxbrew'

export function reportedText(
  value: string | null | undefined,
  fallback = 'Not reported',
): string {
  const trimmed = value?.trim()
  return trimmed === undefined || trimmed === '' ? fallback : trimmed
}

export function formatDeviceBytes(value: number | null): string {
  if (value === null) return 'Not reported'
  return new Intl.NumberFormat(undefined, {
    style: 'unit',
    unit: 'gigabyte',
    maximumFractionDigits: 1,
  }).format(value / 1_000_000_000)
}

export function SummaryItem({
  label,
  value,
}: {
  readonly label: string
  readonly value: ReactNode
}) {
  return (
    <div className="fleet-summary__item">
      <dt className="fleet-summary__label">{label}</dt>
      <dd className="fleet-summary__value">{value}</dd>
    </div>
  )
}

export function PostureItem({
  label,
  value,
  healthy,
}: {
  readonly label: string
  readonly value: string
  readonly healthy: boolean | null
}) {
  return (
    <div
      className={`fleet-posture__item${healthy === true ? '' : ' fleet-posture__item--warn'}`}
    >
      <span className="fleet-posture__icon">
        <Icon
          name={healthy === true ? 'circle-check-big' : 'triangle-alert'}
          size={13}
        />
      </span>
      <span>
        <span className="fleet-posture__label">{label}</span>
        <span className="fleet-posture__value ui-machine-value">{value}</span>
      </span>
    </div>
  )
}

export function mergeHomebrewInventoryPages(
  current: HomebrewInventory | null,
  next: HomebrewInventory,
): HomebrewInventory {
  if (
    next.nextCursor === null &&
    (!next.itemsComplete || !next.catalogueMetadataComplete)
  )
    throw ConsoleAPIError.invalidResponse()
  if (
    next.nextCursor !== null &&
    next.itemsComplete &&
    next.catalogueMetadataComplete
  )
    throw ConsoleAPIError.invalidResponse()
  if (current === null) return next
  if (
    current.deviceId !== next.deviceId ||
    current.collectedAt !== next.collectedAt ||
    current.acceptedAt !== next.acceptedAt
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...next,
    items: mergeBy(current.items, next.items, inventoryItemKey),
    catalogueMetadata: mergeBy(
      current.catalogueMetadata,
      next.catalogueMetadata,
      (item) => `${item.kind}:${item.identity}`,
    ),
  }
}

export async function loadOperationForDevice(
  operationID: string,
  deviceID: string,
): Promise<DeviceOperation | null> {
  // A full endpoint UUID can match at most one target within the operation.
  const operation = await operationsApi.getOperation(operationID, {
    search: deviceID,
    sort: 'endpointId',
    direction: 'asc',
  })
  const target = operation.targets.find((item) => item.endpointId === deviceID)
  return target ? { operation, targets: [target] } : null
}

export function collectDeviceOperationDetails(
  results: readonly PromiseSettledResult<DeviceOperation | null>[],
): {
  readonly operations: readonly DeviceOperation[]
  readonly failure: string | null
} {
  const operations: DeviceOperation[] = []
  let failure: string | null = null
  for (const result of results) {
    if (result.status === 'fulfilled') {
      if (result.value !== null) operations.push(result.value)
      continue
    }
    if (failure === null)
      failure =
        result.reason instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(result.reason)
          : 'Unexpected client failure.'
  }
  return { operations, failure }
}

export function inventoryQueryFromSearchParams(
  parameters: URLSearchParams,
): ConsoleListQuery {
  const sort = parameters.get('inventorySort')
  const kind = parameters.get('inventoryKind')
  const outdated = parameters.get('inventoryOutdated')
  return {
    ...(parameters.get('inventorySearch')
      ? { search: parameters.get('inventorySearch') ?? undefined }
      : {}),
    sort:
      sort === 'kind' || sort === 'currentVersion' || sort === 'outdated'
        ? sort
        : 'identity',
    direction: parameters.get('inventoryDirection') === 'desc' ? 'desc' : 'asc',
    filters: {
      ...(kind === 'formula' || kind === 'cask' ? { kind } : {}),
      ...(outdated === 'true' || outdated === 'false' ? { outdated } : {}),
    },
  }
}

export function inventoryQueryToSearchParams(
  query: ConsoleListQuery,
  current: URLSearchParams,
): URLSearchParams {
  return scopedQueryToSearchParams('inventory', query, current, {
    sort: 'identity',
    direction: 'asc',
  })
}

export function inventoryQueryWithSearchDraft(
  query: ConsoleListQuery,
  searchDraft: string,
): ConsoleListQuery {
  const search = searchDraft.trim()
  return { ...query, ...(search === '' ? { search: undefined } : { search }) }
}

export function inventoryRequestIdentity(
  deviceId: string,
  controlsQueryKey: string,
): string {
  return `${deviceId}\u0000${controlsQueryKey}`
}

export function detailListRequestIdentity(
  deviceId: string,
  controlsQueryKey: string,
): string {
  return `${deviceId}\u0000${controlsQueryKey}`
}

export function detailListResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

export function detailHistoryRefreshFailureMessage(
  label: string,
  hasDisplayedRows: boolean,
  cause: string,
): string {
  if (hasDisplayedRows)
    return `${label} could not be refreshed. ${cause} The results already shown remain available; retry when ready.`
  return `${label} could not be loaded. ${cause} Check the controls and try again.`
}

export function inventoryResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

export function inventoryHistoryQueryFromSearchParams(
  parameters: URLSearchParams,
): ConsoleListQuery {
  const sort = parameters.get('inventoryHistorySort')
  const projection = parameters.get('inventoryHistoryProjectionOutcome')
  const complete = parameters.get('inventoryHistoryChangesComplete')
  return {
    ...(parameters.get('inventoryHistorySearch')
      ? { search: parameters.get('inventoryHistorySearch') ?? undefined }
      : {}),
    sort:
      sort === 'collectedAt' ||
      sort === 'lastSeenCollectedAt' ||
      sort === 'lastSeenAcceptedAt'
        ? sort
        : 'acceptedAt',
    direction:
      parameters.get('inventoryHistoryDirection') === 'asc' ? 'asc' : 'desc',
    filters: {
      ...(projection === 'baseline' || projection === 'advanced-changed'
        ? { projectionOutcome: projection }
        : {}),
      ...(complete === 'true' || complete === 'false'
        ? { changesComplete: complete }
        : {}),
    },
  }
}

export function inventoryDiffQueryFromSearchParams(
  parameters: URLSearchParams,
): ConsoleListQuery {
  const sort = parameters.get('inventoryDiffSort')
  const kind = parameters.get('inventoryDiffKind')
  const change = parameters.get('inventoryDiffChangeKind')
  return {
    ...(parameters.get('inventoryDiffSearch')
      ? { search: parameters.get('inventoryDiffSearch') ?? undefined }
      : {}),
    sort: sort === 'kind' || sort === 'changeKind' ? sort : 'identity',
    direction:
      parameters.get('inventoryDiffDirection') === 'desc' ? 'desc' : 'asc',
    filters: {
      ...(kind === 'formula' || kind === 'cask' ? { kind } : {}),
      ...(change === 'added' || change === 'removed' || change === 'changed'
        ? { changeKind: change }
        : {}),
    },
  }
}

export function complianceHistoryQueryFromSearchParams(
  parameters: URLSearchParams,
): ConsoleListQuery {
  const sort = parameters.get('complianceHistorySort')
  const operation = parameters.get('complianceHistoryOperation')
  const status = parameters.get('complianceHistoryStatus')
  const outcome = parameters.get('complianceHistoryOutcome')
  return {
    ...(parameters.get('complianceHistorySearch')
      ? { search: parameters.get('complianceHistorySearch') ?? undefined }
      : {}),
    sort: sort === 'targetIdentity' || sort === 'status' ? sort : 'acceptedAt',
    direction:
      parameters.get('complianceHistoryDirection') === 'asc' ? 'asc' : 'desc',
    filters: compactFilters({
      operation:
        operation === 'install' ||
        operation === 'upgrade' ||
        operation === 'uninstall'
          ? operation
          : null,
      status:
        status === 'compliant' || status === 'non-compliant' ? status : null,
      outcome: complianceOutcomes.includes(
        outcome as (typeof complianceOutcomes)[number],
      )
        ? outcome
        : null,
    }),
  }
}

export function timelineQueryFromSearchParams(
  parameters: URLSearchParams,
): ConsoleListQuery {
  const kind = parameters.get('deviceTimelineKind')
  return {
    ...(parameters.get('deviceTimelineSearch')
      ? { search: parameters.get('deviceTimelineSearch') ?? undefined }
      : {}),
    sort: 'occurredAt',
    direction:
      parameters.get('deviceTimelineDirection') === 'asc' ? 'asc' : 'desc',
    filters: kind === 'enrollment' || kind === 'check-in' ? { kind } : {},
  }
}

export function operationQueryFromSearchParams(parameters: URLSearchParams): {
  readonly search?: string
  readonly state?: OperationState
  readonly sort: OperationListSort
  readonly direction: Direction
} {
  const sort = parameters.get('deviceOperationsSort')
  const state = parameters.get('deviceOperationsState')
  return {
    ...(parameters.get('deviceOperationsSearch')
      ? { search: parameters.get('deviceOperationsSearch') ?? undefined }
      : {}),
    ...(state === 'active' || state === 'cancelled' || state === 'terminal'
      ? { state }
      : {}),
    sort: sort === 'packageIdentity' ? sort : 'createdAt',
    direction:
      parameters.get('deviceOperationsDirection') === 'asc' ? 'asc' : 'desc',
  }
}

export function operationQueryToSearchParams(
  query: {
    readonly search?: string
    readonly state?: OperationState
    readonly sort?: OperationListSort
    readonly direction?: Direction
  },
  current: URLSearchParams,
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  for (const key of [
    'deviceOperationsSearch',
    'deviceOperationsState',
    'deviceOperationsSort',
    'deviceOperationsDirection',
  ])
    parameters.delete(key)
  if (query.search) parameters.set('deviceOperationsSearch', query.search)
  if (query.state) parameters.set('deviceOperationsState', query.state)
  if (query.sort !== undefined && query.sort !== 'createdAt')
    parameters.set('deviceOperationsSort', query.sort)
  if (query.direction !== undefined && query.direction !== 'desc')
    parameters.set('deviceOperationsDirection', query.direction)
  return parameters
}

export function scopedQueryToSearchParams(
  prefix: string,
  query: ConsoleListQuery,
  current: URLSearchParams,
  defaults: { readonly sort: string; readonly direction: Direction },
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  const scopedKeys = new Set<string>()
  parameters.forEach((_value, key) => {
    if (key.startsWith(prefix)) scopedKeys.add(key)
  })
  for (const key of scopedKeys) parameters.delete(key)
  if (query.search) parameters.set(`${prefix}Search`, query.search)
  if (query.sort !== undefined && query.sort !== defaults.sort)
    parameters.set(`${prefix}Sort`, query.sort)
  if (query.direction !== undefined && query.direction !== defaults.direction)
    parameters.set(`${prefix}Direction`, query.direction)
  for (const [key, value] of Object.entries(query.filters ?? {}))
    if (value !== '')
      parameters.set(
        `${prefix}${key[0]?.toUpperCase() ?? ''}${key.slice(1)}`,
        value,
      )
  return parameters
}

export function scopedQueryKey(
  parameters: URLSearchParams,
  prefix: string,
  suffixes: readonly string[],
): string {
  return suffixes
    .map(
      (suffix) =>
        `${prefix}${suffix}=${parameters.get(`${prefix}${suffix}`) ?? ''}`,
    )
    .join('&')
}
export function withFilter(
  filters: Readonly<Record<string, string>> | undefined,
  key: string,
  value: string,
): Readonly<Record<string, string>> {
  const next = { ...filters }
  if (value === '') delete next[key]
  else next[key] = value
  return next
}
export function compactFilters(
  filters: Readonly<Record<string, string | null>>,
): Readonly<Record<string, string>> {
  return Object.fromEntries(
    Object.entries(filters).filter(
      (entry): entry is [string, string] =>
        entry[1] !== null && entry[1] !== '',
    ),
  )
}
export function mergeBy<T>(
  current: readonly T[],
  next: readonly T[],
  key: (item: T) => string,
): readonly T[] {
  const result = new Map(current.map((item) => [key(item), item]))
  for (const item of next) result.set(key(item), item)
  return [...result.values()]
}
export function mergeDeviceOperations(
  current: readonly DeviceOperation[],
  next: readonly DeviceOperation[],
): readonly DeviceOperation[] {
  return mergeBy(current, next, (item) => item.operation.operationId)
}
export function inventoryItemKey(item: HomebrewInventoryItem): string {
  return `${item.kind}:${item.tap ?? ''}:${item.token}`
}
export function inventoryChangeKey(
  item: HomebrewInventoryPackageChange,
): string {
  return `${item.kind}:${item.identity}`
}
export function listErrorMessage(error: unknown): string {
  return ownerAPIErrorMessage(error)
}
export function ownerAPIErrorMessage(error: unknown): string {
  const failure = toConsoleAPIError(error)
  return failure === null
    ? 'The request did not finish.'
    : consoleAPIErrorMessage(failure, 'read')
}
export function formatVersions(
  versions: readonly string[],
  count: number,
  complete: boolean,
): string {
  if (count === 0) return 'Not installed'
  return complete
    ? versions.join(', ')
    : `${count} installed versions (details exceed this page's byte budget)`
}
export function operationLabel(
  kind: OperationDetailV1['operation']['kind'],
): string {
  if (kind === 'homebrew-install') return 'Install'
  if (kind === 'homebrew-upgrade') return 'Upgrade'
  return 'Uninstall'
}
// Visible labels only: wire values and filter submissions are unchanged.
const statusLabels: Readonly<Record<string, string>> = {
  compliant: 'Compliant',
  'non-compliant': 'Non-compliant',
  'not-evaluated': 'Not evaluated',
  broad: 'Broad rollout',
  canary: 'Canary rollout',
  pilot: 'Pilot rollout',
  'policy-unavailable-or-corrupt': 'Policy unavailable or corrupt',
  'target-denied': 'Target denied by policy',
  'prediction-unavailable-or-ambiguous': 'Prediction unavailable or ambiguous',
  'predicted-member-denied': 'Predicted package denied by policy',
  'pre-state-changed': 'State changed before execution',
  'executed-contained': 'Executed within containment',
  'executed-with-admitted-divergence': 'Executed with permitted divergence',
  'execution-failed-contained': 'Execution failed within containment',
  'containment-breach': 'Containment breached',
  'containment-unknown': 'Containment unknown',
}

export function presentation(value: string): string {
  return Object.hasOwn(statusLabels, value)
    ? statusLabels[value]
    : value.replaceAll('-', ' ')
}

const outcomeHints: Readonly<Record<string, string>> = {
  'prediction-unavailable-or-ambiguous':
    'Homebrew could not preview the change. One cause is a formula from a tap this Mac has not added: allow the tap in policy or list it in a published Brewfile for this Mac, then try again.',
}

/** What to do about an outcome, where its name alone does not say. */
export function outcomeHint(
  outcome: string,
  platform?: DevicePlatform,
  kind?: PackageKind,
): string | null {
  if (platform === 'linux' && outcome === 'prediction-unavailable-or-ambiguous')
    return 'Homebrew could not preview the change. Check the formula and its tap in the Linux inventory and effective policy.'
  if (kind === 'cask' && outcome === 'prediction-unavailable-or-ambiguous')
    return "Homebrew could not preview the change. The installed app may not belong to the managed Homebrew account, for example if an administrator installed it, and BrewMDM leaves such an app unchanged. Use the app's own updater, or deploy the vendor's package through device management."
  return Object.hasOwn(outcomeHints, outcome) ? outcomeHints[outcome] : null
}

export const complianceOutcomes = [
  'policy-unavailable-or-corrupt',
  'target-denied',
  'prediction-unavailable-or-ambiguous',
  'predicted-member-denied',
  'pre-state-changed',
  'executed-contained',
  'executed-with-admitted-divergence',
  'execution-failed-contained',
  'containment-breach',
  'containment-unknown',
] as const
