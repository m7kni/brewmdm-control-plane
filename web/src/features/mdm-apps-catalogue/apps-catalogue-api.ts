import { ConsoleAPIError } from '../../lib/console-api-error.ts'
import {
  parseOwnership,
  type CodeOwnership,
} from '../code-ownership/ownership-model.ts'

// Strict client for GET /api/v1/mdm/apps-catalogue (loop191 CATALOGUE freeze,
// read contract). No observation is coverage missing with a null snapshot,
// never an empty success; finite and unlimited licences stay distinct; a
// missing count stays null, never zero.
export type AppsCatalogueAttempt = {
  outcome: 'recorded' | 'unavailable'
  at: string
}
export type AppsCatalogueLicences =
  | {
      kind: 'finite'
      availableCount: number | null
      totalCount: number | null
      retiredCount: number | null
    }
  | { kind: 'unlimited' }
export type AppsCatalogueRow = {
  adamId: string
  pricingParam: string
  bundleIdentifier: string | null
  productType: string | null
  deviceAssignable: boolean | null
  revocable: boolean | null
  supportedPlatforms: string[] | null
  iosQualified: boolean
  assignedCount: number | null
  licences: AppsCatalogueLicences
}
export type AppsCatalogueSnapshot = {
  observationId: string
  recordedAt: string
  source: {
    libraryUid: string
    selection: 'finite' | 'unlimited'
    pageIndex: number
    nextPageIndex: number | null
    totalPages: number
    size: number
    versionId: string
  }
  rows: AppsCatalogueRow[]
}
export type AppsCatalogueLibrary = {
  unitId: string
  displayName?: string
  asset: {
    coverage: 'missing' | 'partial' | 'complete'
    latestAttempt: AppsCatalogueAttempt | null
    snapshot: AppsCatalogueSnapshot | null
  }
  metadata: { coverage: 'missing'; latestAttempt: null; snapshot: null }
}
export type CatalogueIOSApp = {
  id: string
  identifier: string
  displayName: string | null
  source: 'app-store' | 'custom'
  appStoreId: string | null
  bundleId: string | null
}
export type AppsCatalogueRead = {
  status: 'registered' | 'no-library'
  asOf: string
  libraries: AppsCatalogueLibrary[]
  iosApps: CatalogueIOSApp[]
}
export type AppsCatalogueReadTransport = (path: string) => Promise<unknown>
export type AppsCatalogueWriteTransport = (
  path: string,
  body: unknown,
  status?: 200 | 202,
) => Promise<unknown>

// Assignment is recorded intent. The counts are licence assignments per serial
// from the Apps and Books ledger: deployed is a licence Apple confirmed, never
// an observed installation.
export const automaticUpdateChoices = [
  'always-on',
  'store-settings',
  'always-off',
] as const
export type AutomaticUpdates = (typeof automaticUpdateChoices)[number]
export type AppsAssignedGroup = {
  automaticUpdates: AutomaticUpdates
  installMode: 'required' | 'optional'
  removeOnUnassign: boolean
  removeOnUnenrol: boolean
  groupId: string
  assignedAt: string
  /** Set while Git owns the assignment. The ID is what an Owner suspends. */
  owned?: { ownership: CodeOwnership; assignmentId: string }
  selection?: {
    assignmentId: string
    configuration?: GroupLibraryConfiguration
    credentialRefs: readonly SavedCredentialReference[]
  }
}
export type GroupLibraryConfiguration = {
  bundleIdentifier: string
  revision: number
  assigned: boolean
  assignmentId?: string
}
export const credentialKinds = ['password', 'identity', 'certificate'] as const
export type CredentialKind = (typeof credentialKinds)[number]
export type CredentialReference = {
  kind: CredentialKind
  identifier: string
  declarationId: string
  revisionId: string
}
export type SavedCredentialReference = Omit<
  CredentialReference,
  'revisionId'
> & {
  revisionId?: string
}
export type GroupConfigurationChanges = {
  configuration?: GroupLibraryConfiguration
  credentialRefs?: readonly CredentialReference[]
}
export type GroupConfigurationEdit = GroupConfigurationChanges & {
  groupId: string
  assignmentId?: string
}
export type AppsAssetCounts = {
  deployed: number
  pending: number
  failed: number
}
export type AppsAssetAssignment = {
  unitId: string
  adamId: string
  pricingParam: string
  groups: AppsAssignedGroup[]
  counts: AppsAssetCounts
  allocateDeviceLicences?: boolean
}
export type AppsAssignmentRead = {
  asOf: string
  items: AppsAssetAssignment[]
}

const licenceStates = [
  'assigned',
  'released',
  'uncertain',
  'unrecorded',
  'not-device-enrolment',
  'identity-unavailable',
  'identity-ambiguous',
] as const
const requestStates = [
  'prepared',
  'pending',
  'confirmed',
  'failed',
  'abandoned',
  'unconfirmed',
] as const
const licenceAutomationStates = [
  'queued',
  'pending',
  'assigned',
  'withdrawn',
  'device-ineligible',
  'install-right-missing',
  'asset-unavailable',
  'location-unavailable',
  'licence-outcome-unknown',
  'licence-conflict',
  'retry-exhausted',
  'management-app-only',
  'managed-account-pending',
] as const
const installStates = [
  'awaiting-bundle',
  'awaiting-licence',
  'awaiting-delivery',
  'blocked',
  'licence-rejected',
  'licence-failed',
  'install-queued',
  'install-acknowledged',
  'install-failed',
  'install-parked',
  'install-result-unavailable',
  'declaration-assigned',
  'declaration-reported',
  'installed',
] as const
export type AppsAssignmentInstall = {
  installMode: 'Required' | 'Optional'
  state: (typeof installStates)[number]
  reason: string | null
  bundleIdentifier: string | null
  at: string
  reportedVersion?: string
  modeChangeReason?: string
}
export type AppsAssignmentDevice = {
  enrolmentId: string
  licenceAutomation?: (typeof licenceAutomationStates)[number]
  removeOnUnassign?: boolean
  removeOnUnenrol?: boolean
  automaticUpdates?: AutomaticUpdates
  licence: (typeof licenceStates)[number]
  licenceAt: string | null
  request: {
    operation: 'ASSOCIATE' | 'DISASSOCIATE'
    state: (typeof requestStates)[number]
    at: string
  } | null
  install: AppsAssignmentInstall | null
}
// One assigned app and its install outcome on one device, from
// GET /api/v1/mdm/apps-catalogue/installs?enrolmentId=. The outcome is the
// server's reading: an accepted command is not an installation.
export type DeviceAppInstall = {
  unitId: string
  adamId: string
  pricingParam: string
  bundleIdentifier: string | null
  installMode: 'Required' | 'Optional'
  state: (typeof installStates)[number]
  reason: string | null
  at: string
  reportedVersion?: string
  modeChangeReason?: string
}
export type DeviceAppAssignment = Pick<
  DeviceAppInstall,
  'unitId' | 'adamId' | 'pricingParam' | 'bundleIdentifier'
> & {
  installMode: DeviceAppInstall['installMode'] | null
  coverage: 'covered' | 'withdrawn'
  allocation: 'assigned' | 'released' | 'uncertain' | 'unknown'
  allocationAt: string | null
  observation: { source: 'declaration' | 'inventory'; at: string } | null
}
// Same states as the Mac system view readiness: whether the device's current
// managed app report shows the management app named in Settings. Advice only.
export const managementAppStates = [
  'not-configured',
  'not-reported',
  'installed',
] as const
export type ManagementAppState = (typeof managementAppStates)[number]
export type DeviceAppInstalls = {
  asOf: string
  installs: DeviceAppInstall[]
  assignments?: DeviceAppAssignment[]
  /** Set only for an iPhone or iPad. */
  managementApp?: ManagementAppState
}
export type AppsAssignmentDevices = {
  asOf: string
  devices: AppsAssignmentDevice[]
  nextAfter: string | null
  /** Optional iPhone and iPad targets with no current report of the management app. */
  optionalWithoutManagementApp?: {
    count: number
    enrolmentIds: string[]
  }
  /** Devices an Optional offer is held back from for their OS; absent when none. */
  optionalHeldBack?: { count: number; minimumVersion: string }
  installedApps: InstalledApps
}
/** Devices already sent this app that a changed automatic update choice can reach. */
export type InstalledApps = InstalledAppCount & {
  /** Per assigned group; a device with a direct assignment counts in none. */
  groups: ReadonlyMap<string, InstalledAppCount>
}
export type InstalledAppCount = { devices: number; alwaysOn: number }

const configurationsPath = '/api/v1/mdm/apps-catalogue/configurations'
export type AppConfiguration = {
  bundleIdentifier: string
  revision: number
  createdAt: string
}
export type AppConfigurationTargetKind = 'group' | 'enrolment'
export type AppConfigurationView =
  'assignments' | 'deliveries' | 'groups' | 'enrolments'
const configurationTargetKinds = ['group', 'enrolment'] as const
export const appConfigurationChannelLabels = {
  declarative: 'Declarative',
  imperative: 'Imperative',
} as const
export const appConfigurationStateLabels = {
  assigned: 'Assigned',
  selectable: 'Available',
  'ddm-conflict': 'Declarative delivery unavailable',
  pending: 'Pending publication',
  published: 'Published',
  queued: 'Queued',
  in_flight: 'Sent - awaiting acknowledgement',
  acknowledged: 'Acknowledged',
  cleared: 'Clear acknowledged',
  'variable-unresolved': 'Parked - unresolved template variable',
  parked: 'Parked',
  failed: 'Failed',
  cancelled: 'Cancelled',
  unassigned: 'Unassigned',
  ineligible: 'Ineligible',
} as const
export type AppConfigurationTarget = {
  id: string
  targetId: string
  targetKind: AppConfigurationTargetKind
  label: string
  state: keyof typeof appConfigurationStateLabels
  deliveryChannel: keyof typeof appConfigurationChannelLabels | null
  desiredRevision: number | null
  acknowledgedRevision: number | null
}
const declarativeStates: readonly string[] = [
  'ddm-conflict',
  'pending',
  'published',
]
function configurationTarget(
  value: unknown,
  view: AppConfigurationView,
): AppConfigurationTarget {
  const row = exact(value, [
    'id',
    'targetId',
    'targetKind',
    'label',
    'state',
    'deliveryChannel',
    'desiredRevision',
    'acknowledgedRevision',
  ])
  const state = str(row.state)
  if (!Object.hasOwn(appConfigurationStateLabels, state)) return fail()
  function revision(value: unknown): number | null {
    if (value === null) return null
    if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 1)
      return fail()
    return value
  }
  if (row.targetKind !== 'enrolment' && row.targetKind !== 'group')
    return fail()
  const desiredRevision = revision(row.desiredRevision)
  const acknowledgedRevision = revision(row.acknowledgedRevision)
  const deliveryChannel = row.deliveryChannel
  if (view === 'deliveries') {
    if (
      row.targetKind !== 'enrolment' ||
      state === 'assigned' ||
      state === 'selectable'
    )
      return fail()
    if (deliveryChannel === 'declarative') {
      if (
        acknowledgedRevision !== null ||
        !(declarativeStates.includes(state) || state === 'unassigned') ||
        (state === 'published' && desiredRevision === null)
      )
        return fail()
    } else if (
      deliveryChannel !== 'imperative' ||
      declarativeStates.includes(state)
    ) {
      return fail()
    }
  } else if (
    deliveryChannel !== null ||
    desiredRevision !== null ||
    acknowledgedRevision !== null ||
    state !== (view === 'assignments' ? 'assigned' : 'selectable')
  ) {
    return fail()
  }
  return {
    id: uuid(row.id),
    targetId: uuid(row.targetId),
    targetKind: row.targetKind,
    label: str(row.label),
    state: state as AppConfigurationTarget['state'],
    deliveryChannel,
    desiredRevision,
    acknowledgedRevision,
  }
}

function configuration(value: unknown): AppConfiguration {
  const row = exact(value, ['bundleIdentifier', 'revision', 'createdAt'])
  const revision = row.revision
  if (
    typeof revision !== 'number' ||
    !Number.isSafeInteger(revision) ||
    revision < 1
  )
    return fail()
  return {
    bundleIdentifier: str(row.bundleIdentifier),
    revision,
    createdAt: time(row.createdAt),
  }
}

const installsPath = '/api/v1/mdm/apps-catalogue/installs'
const assignmentsPath = '/api/v1/mdm/apps-catalogue/assignments'
const removalPath = '/api/v1/mdm/apps-catalogue/removals'

type DirectAssetKey = { unitId: string; adamId: string; pricingParam: string }

function directAssignment(asset: DirectAssetKey, enrolmentId: string) {
  return {
    unitId: uuid(asset.unitId),
    adamId: asset.adamId,
    pricingParam: asset.pricingParam,
    enrolmentId: uuid(enrolmentId),
  }
}

export interface ManagedAppRemovalRequest {
  readonly bundleIdentifier: string
  readonly targetKind: 'enrolment' | 'group'
  readonly targetId: string
}

export interface ManagedAppRemovalPreview {
  readonly confirmation: string
  readonly enrolmentIds: readonly string[]
}

export interface DirectAppRemovalPreview {
  readonly confirmation: string
  readonly bundleIdentifier: string
  readonly enrolmentId: string
}

function removalConfirmation(value: unknown): string {
  const digest = str(value)
  if (!/^[0-9a-f]{64}$/.test(digest)) return fail()
  return digest
}

export const removalStateLabel = {
  checking: 'Checking whether this app is managed',
  'requester-ended': 'Closed because the requester no longer has access',
  'check-incomplete': 'Management check did not complete',
  'not-confirmed-managed': 'Not confirmed as managed - no removal sent',
  'target-changed': 'Enrolment changed - no removal sent',
  blocked: 'Assignment or licence state blocked removal',
  'removal-pending': 'Waiting for device to acknowledge removal',
  acknowledged: 'Device acknowledged removal',
  failed: 'Removal command failed',
  parked: 'Removal command parked',
  cancelled: 'Removal command cancelled',
} as const

export interface RemovalOutcome {
  readonly enrolmentId: string
  readonly state: keyof typeof removalStateLabel
  readonly blocker: string | null
}

// The root supplies the existing owner client's transports. No auth or fetch implementation here.
export function createAppsCatalogueAPI(
  read: AppsCatalogueReadTransport,
  write?: AppsCatalogueWriteTransport,
  post?: (path: string, body: unknown, status: 200 | 202) => Promise<unknown>,
) {
  return {
    async read() {
      return parseAppsCatalogueRead(await read('/api/v1/mdm/apps-catalogue'))
    },
    async readConfigurations(after: string) {
      const page = exact(
        await read(
          after === ''
            ? configurationsPath
            : `${configurationsPath}?after=${encodeURIComponent(after)}`,
        ),
        ['configurations'],
        ['next'],
      )
      const configurations = array(page.configurations, configuration)
      const next = page.next === undefined ? undefined : str(page.next)
      if (
        next !== undefined &&
        (next === after || configurations.at(-1)?.bundleIdentifier !== next)
      )
        return fail()
      return { configurations, next }
    },
    async saveConfiguration(
      bundleIdentifier: string,
      expectedRevision: number,
      plist: string,
    ) {
      if (post === undefined) return fail()
      const saved = configuration(
        await post(
          configurationsPath,
          { bundleIdentifier, expectedRevision, plist },
          200,
        ),
      )
      if (
        saved.bundleIdentifier !== bundleIdentifier ||
        saved.revision !== expectedRevision + 1
      )
        return fail()
      return saved
    },
    async readConfigurationTargets(
      bundleIdentifier: string,
      view: AppConfigurationView,
      afterId: string,
    ) {
      const query = new URLSearchParams({ bundleIdentifier, view })
      if (afterId !== '') query.set('afterId', uuid(afterId))
      const page = exact(
        await read(`${configurationsPath}?${query}`),
        ['items'],
        ['next'],
      )
      const items = array(page.items, (item) => configurationTarget(item, view))
      const next = page.next === undefined ? undefined : uuid(page.next)
      if (next !== undefined && (next === afterId || items.at(-1)?.id !== next))
        return fail()
      return { items, next }
    },
    async assignConfiguration(
      bundleIdentifier: string,
      targetKind: AppConfigurationTargetKind,
      targetId: string,
      assigned: boolean,
    ) {
      if (post === undefined || !configurationTargetKinds.includes(targetKind))
        return fail()
      const result = exact(
        await post(
          configurationsPath,
          { bundleIdentifier, targetKind, targetId: uuid(targetId), assigned },
          200,
        ),
        ['id', 'targetKind', 'targetId', 'assigned'],
      )
      uuid(result.id)
      if (
        result.targetKind !== targetKind ||
        result.targetId !== targetId ||
        result.assigned !== assigned
      )
        return fail()
    },
    async readAssignments(includeConfiguration = false) {
      return parseAppsAssignmentRead(
        await read(
          includeConfiguration
            ? `${assignmentsPath}?includeConfiguration=true`
            : assignmentsPath,
        ),
        includeConfiguration,
      )
    },
    async previewRemoval(
      input: ManagedAppRemovalRequest,
    ): Promise<ManagedAppRemovalPreview> {
      if (post === undefined) return fail()
      const preview = exact(await post(removalPath, input, 200), [
        'confirmation',
        'enrolmentIds',
      ])
      const enrolmentIds = array(preview.enrolmentIds, uuid)
      if (
        enrolmentIds.length === 0 ||
        new Set(enrolmentIds).size !== enrolmentIds.length ||
        (input.targetKind === 'enrolment' &&
          (enrolmentIds.length !== 1 || enrolmentIds[0] !== input.targetId))
      )
        return fail()
      return {
        confirmation: removalConfirmation(preview.confirmation),
        enrolmentIds,
      }
    },
    async requestRemoval(
      input: ManagedAppRemovalRequest,
      confirmation: string,
    ) {
      if (post === undefined) return fail()
      const receipt = exact(
        await post(
          removalPath,
          { ...input, confirmation: removalConfirmation(confirmation) },
          202,
        ),
        ['requestId', 'checksQueued', 'skipped'],
      )
      const checksQueued = int32(receipt.checksQueued)
      if (checksQueued === 0) return fail()
      return {
        requestId: uuid(receipt.requestId),
        checksQueued,
        skipped: int32(receipt.skipped),
      }
    },
    async readRemoval(id: string): Promise<RemovalOutcome[]> {
      const rows = array(await read(`${removalPath}/${uuid(id)}`), (value) => {
        const row = exact(value, ['enrolmentId', 'state', 'blocker'])
        const state = str(row.state)
        const blocker = nullable(row.blocker, str)
        if (
          !Object.hasOwn(removalStateLabel, state) ||
          (state === 'blocked') !== (blocker !== null)
        )
          return fail()
        return {
          enrolmentId: uuid(row.enrolmentId),
          state: state as keyof typeof removalStateLabel,
          blocker,
        }
      })
      if (
        rows.length === 0 ||
        new Set(rows.map((row) => row.enrolmentId)).size !== rows.length
      )
        return fail()
      return rows
    },
    async readDeviceInstalls(enrolmentId: string): Promise<DeviceAppInstalls> {
      return parseDeviceInstalls(
        await read(
          `${installsPath}?${new URLSearchParams({ enrolmentId: uuid(enrolmentId) })}`,
        ),
      )
    },
    async readAssignmentDevices(
      asset: { unitId: string; adamId: string; pricingParam: string },
      after: string | null,
    ) {
      const query = new URLSearchParams({
        unitId: asset.unitId,
        adamId: asset.adamId,
        pricingParam: asset.pricingParam,
      })
      if (after !== null) query.set('after', after)
      return parseAssignmentDevices(
        await read(`${assignmentsPath}/devices?${query}`),
      )
    },
    async readDirectAssignment(asset: DirectAssetKey, enrolmentId: string) {
      const target = directAssignment(asset, enrolmentId)
      const query = new URLSearchParams(target)
      const page = parseAssignmentDevices(
        await read(`${assignmentsPath}/devices?${query}`),
      )
      const [row] = page.devices
      if (
        page.nextAfter !== null ||
        page.devices.length > 1 ||
        (row !== undefined && row.enrolmentId !== target.enrolmentId)
      )
        return fail()
      return {
        asOf: page.asOf,
        removeOnUnassign: row?.removeOnUnassign ?? null,
        removeOnUnenrol: row?.removeOnUnenrol ?? null,
        automaticUpdates: row?.automaticUpdates ?? null,
        installedApps: page.installedApps,
      }
    },
    async setDeviceAssignment(
      asset: DirectAssetKey,
      enrolmentId: string,
      assigned: boolean,
      removeOnUnassign?: boolean,
      removeOnUnenrol?: boolean,
      automaticUpdates?: AutomaticUpdates,
    ) {
      if (write === undefined) return fail()
      await write(assignmentsPath, {
        ...directAssignment(asset, enrolmentId),
        assigned,
        ...(assigned && removeOnUnassign !== undefined
          ? { removeOnUnassign }
          : {}),
        ...(assigned && removeOnUnenrol !== undefined
          ? { removeOnUnenrol }
          : {}),
        ...(assigned && automaticUpdates !== undefined
          ? { automaticUpdates }
          : {}),
      })
    },
    async previewDirectRemoval(
      asset: DirectAssetKey,
      enrolmentId: string,
    ): Promise<DirectAppRemovalPreview> {
      if (write === undefined) return fail()
      const input = directAssignment(asset, enrolmentId)
      const preview = exact(
        await write(
          assignmentsPath,
          { ...input, assigned: false, previewRemoval: true },
          200,
        ),
        ['confirmation', 'bundleIdentifier', 'enrolmentId'],
      )
      if (preview.enrolmentId !== input.enrolmentId) return fail()
      return {
        confirmation: removalConfirmation(preview.confirmation),
        bundleIdentifier: str(preview.bundleIdentifier),
        enrolmentId: input.enrolmentId,
      }
    },
    async confirmDirectRemoval(
      asset: DirectAssetKey,
      preview: DirectAppRemovalPreview,
    ) {
      if (write === undefined) return fail()
      const receipt = exact(
        await write(
          assignmentsPath,
          {
            ...directAssignment(asset, preview.enrolmentId),
            assigned: false,
            confirmation: removalConfirmation(preview.confirmation),
          },
          202,
        ),
        ['requestId', 'checksQueued', 'skipped'],
      )
      if (receipt.checksQueued !== 1 || receipt.skipped !== 0) return fail()
      return uuid(receipt.requestId)
    },
    async replaceAssignment(
      asset: { unitId: string; adamId: string; pricingParam: string },
      groupIds: readonly string[],
      allocateDeviceLicences?: boolean,
      installMode?: AppsAssignedGroup['installMode'],
      removeOnUnassignGroupIds?: readonly string[],
      removeOnUnenrolGroupIds?: readonly string[],
      groupConfigurations?: readonly GroupConfigurationEdit[],
      automaticUpdates?: ReadonlyMap<string, AutomaticUpdates>,
    ) {
      if (write === undefined) throw ConsoleAPIError.invalidResponse()
      await write(assignmentsPath, {
        unitId: asset.unitId,
        adamId: asset.adamId,
        pricingParam: asset.pricingParam,
        groupIds,
        ...(installMode === undefined ? {} : { installMode }),
        ...(removeOnUnassignGroupIds === undefined
          ? {}
          : { removeOnUnassignGroupIds }),
        ...(removeOnUnenrolGroupIds === undefined
          ? {}
          : { removeOnUnenrolGroupIds }),
        ...(allocateDeviceLicences === undefined
          ? {}
          : { allocateDeviceLicences }),
        ...(automaticUpdates?.size
          ? {
              groupAutomaticUpdates: [...automaticUpdates].map(
                ([groupId, choice]) => ({ groupId, automaticUpdates: choice }),
              ),
            }
          : {}),
        ...(groupConfigurations?.length
          ? {
              groupConfigurations: groupConfigurations.map(
                ({ groupId, assignmentId, configuration, credentialRefs }) => ({
                  groupId,
                  ...(assignmentId === undefined ? {} : { assignmentId }),
                  ...(configuration === undefined
                    ? {}
                    : {
                        configuration: {
                          bundleIdentifier: configuration.bundleIdentifier,
                          revision: configuration.revision,
                          assigned: configuration.assigned,
                          ...(configuration.assignmentId === undefined
                            ? {}
                            : { assignmentId: configuration.assignmentId }),
                        },
                      }),
                  ...(credentialRefs === undefined
                    ? {}
                    : {
                        credentialRefs: credentialRefs.map(
                          ({
                            kind,
                            identifier,
                            declarationId,
                            revisionId,
                          }) => ({
                            kind,
                            identifier,
                            declarationId,
                            revisionId,
                          }),
                        ),
                      }),
                }),
              ),
            }
          : {}),
      })
    },
  }
}
export type AppsCatalogueAPI = ReturnType<typeof createAppsCatalogueAPI>

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    ) ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    fail()
  return record
}
function str(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) return fail()
  return value
}
function bool(value: unknown): boolean {
  if (typeof value !== 'boolean') return fail()
  return value
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  if (!choices.includes(value as T)) return fail()
  return value as T
}
function nullable<T>(value: unknown, parse: (v: unknown) => T): T | null {
  return value === null ? null : parse(value)
}
function int32(value: unknown): number {
  if (
    typeof value !== 'number' ||
    !Number.isInteger(value) ||
    value < 0 ||
    value > 2147483647
  )
    return fail()
  return value
}
function time(value: unknown): string {
  const s = str(value)
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
      s,
    ) ||
    !Number.isFinite(Date.parse(s))
  )
    fail()
  return s
}
function uuid(value: unknown): string {
  const s = str(value)
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s))
    fail()
  return s
}
function array<T>(value: unknown, parse: (v: unknown) => T): T[] {
  if (!Array.isArray(value)) return fail()
  return value.map(parse)
}
function reportedVersion(row: Record<string, unknown>) {
  return Object.hasOwn(row, 'reportedVersion')
    ? { reportedVersion: str(row.reportedVersion) }
    : {}
}
function modeChangeReason(row: Record<string, unknown>) {
  return Object.hasOwn(row, 'modeChangeReason')
    ? { modeChangeReason: str(row.modeChangeReason) }
    : {}
}
function parseAssignmentDevices(value: unknown): AppsAssignmentDevices {
  const page = exact(
    value,
    ['asOf', 'devices', 'nextAfter', 'installedApps'],
    ['optionalWithoutManagementApp', 'optionalHeldBack'],
  )
  const devices = array(page.devices, (value): AppsAssignmentDevice => {
    const row = exact(
      value,
      ['enrolmentId', 'licence', 'licenceAt', 'request', 'install'],
      [
        'licenceAutomation',
        'removeOnUnassign',
        'removeOnUnenrol',
        'automaticUpdates',
      ],
    )
    const licence = one(row.licence, licenceStates)
    const licenceAt = nullable(row.licenceAt, time)
    const request = nullable(row.request, (value) => {
      const job = exact(value, ['operation', 'state', 'at'])
      return {
        operation: one(job.operation, ['ASSOCIATE', 'DISASSOCIATE'] as const),
        state: one(job.state, requestStates),
        at: time(job.at),
      }
    })
    if (
      (licence === 'assigned' || licence === 'released') !==
      (licenceAt !== null)
    )
      fail()
    if (
      (licence.startsWith('identity-') || licence === 'not-device-enrolment') &&
      request !== null
    )
      fail()
    const install = nullable(row.install, (value): AppsAssignmentInstall => {
      const entry = exact(
        value,
        ['installMode', 'state', 'reason', 'bundleIdentifier', 'at'],
        ['reportedVersion', 'modeChangeReason'],
      )
      return {
        installMode: one(entry.installMode, ['Required', 'Optional']),
        state: one(entry.state, installStates),
        reason: nullable(entry.reason, str),
        bundleIdentifier: nullable(entry.bundleIdentifier, str),
        at: time(entry.at),
        ...reportedVersion(entry),
        ...modeChangeReason(entry),
      }
    })
    return {
      enrolmentId: uuid(row.enrolmentId),
      licence,
      licenceAt,
      request,
      install,
      ...(Object.hasOwn(row, 'removeOnUnassign')
        ? { removeOnUnassign: bool(row.removeOnUnassign) }
        : {}),
      ...(Object.hasOwn(row, 'removeOnUnenrol')
        ? { removeOnUnenrol: bool(row.removeOnUnenrol) }
        : {}),
      ...(Object.hasOwn(row, 'automaticUpdates')
        ? {
            automaticUpdates: one(row.automaticUpdates, automaticUpdateChoices),
          }
        : {}),
      ...(Object.hasOwn(row, 'licenceAutomation')
        ? {
            licenceAutomation: one(
              row.licenceAutomation,
              licenceAutomationStates,
            ),
          }
        : {}),
    }
  })
  const nextAfter = nullable(page.nextAfter, uuid)
  if (
    devices.some(
      (device, index) =>
        index > 0 && device.enrolmentId <= devices[index - 1].enrolmentId,
    ) ||
    (nextAfter !== null && devices.at(-1)?.enrolmentId !== nextAfter)
  )
    fail()
  const gap = Object.hasOwn(page, 'optionalWithoutManagementApp')
    ? exact(page.optionalWithoutManagementApp, ['count', 'enrolmentIds'])
    : undefined
  const missing =
    gap === undefined
      ? undefined
      : {
          count: int32(gap.count),
          enrolmentIds: array(gap.enrolmentIds, uuid),
        }
  if (missing !== undefined && missing.enrolmentIds.length > missing.count)
    fail()
  const held = Object.hasOwn(page, 'optionalHeldBack')
    ? exact(page.optionalHeldBack, ['count', 'minimumVersion'])
    : undefined
  const heldCount = held === undefined ? 0 : int32(held.count)
  if (held !== undefined && heldCount === 0) fail()
  return {
    asOf: time(page.asOf),
    devices,
    nextAfter,
    installedApps: parseInstalledApps(page.installedApps),
    ...(missing === undefined ? {} : { optionalWithoutManagementApp: missing }),
    ...(held === undefined
      ? {}
      : {
          optionalHeldBack: {
            count: heldCount,
            minimumVersion: str(held.minimumVersion),
          },
        }),
  }
}
function installedAppCount(row: Record<string, unknown>): InstalledAppCount {
  const count = { devices: int32(row.devices), alwaysOn: int32(row.alwaysOn) }
  return count.alwaysOn > count.devices ? fail() : count
}
function parseInstalledApps(value: unknown): InstalledApps {
  const row = exact(value, ['devices', 'alwaysOn'], ['groups'])
  const groups = Object.hasOwn(row, 'groups')
    ? array(row.groups, (entry) => {
        const group = exact(entry, ['groupId', 'devices', 'alwaysOn'])
        return [uuid(group.groupId), installedAppCount(group)] as const
      })
    : []
  return { ...installedAppCount(row), groups: new Map(groups) }
}
export function parseDeviceInstalls(value: unknown): DeviceAppInstalls {
  const page = exact(
    value,
    ['asOf', 'installs'],
    ['assignments', 'managementApp'],
  )
  const managementApp = Object.hasOwn(page, 'managementApp')
    ? one(page.managementApp, managementAppStates)
    : undefined
  const handheld = managementApp === undefined ? {} : { managementApp }
  const installs = array(page.installs, (value): DeviceAppInstall => {
    const row = exact(
      value,
      [
        'unitId',
        'adamId',
        'pricingParam',
        'bundleIdentifier',
        'installMode',
        'state',
        'reason',
        'at',
      ],
      ['reportedVersion', 'modeChangeReason'],
    )
    return {
      unitId: uuid(row.unitId),
      adamId: str(row.adamId),
      pricingParam: str(row.pricingParam),
      bundleIdentifier: nullable(row.bundleIdentifier, str),
      installMode: one(row.installMode, ['Required', 'Optional']),
      state: one(row.state, installStates),
      reason: nullable(row.reason, str),
      at: time(row.at),
      ...reportedVersion(row),
      ...modeChangeReason(row),
    }
  })
  if (new Set(installs.map(assetKey)).size !== installs.length) fail()
  const asOf = time(page.asOf)
  if (!Object.hasOwn(page, 'assignments'))
    return { asOf, installs, ...handheld }
  const assignments = array(page.assignments, (value): DeviceAppAssignment => {
    const row = exact(value, [
      'unitId',
      'adamId',
      'pricingParam',
      'bundleIdentifier',
      'installMode',
      'coverage',
      'allocation',
      'allocationAt',
      'observation',
    ])
    return {
      unitId: uuid(row.unitId),
      adamId: str(row.adamId),
      pricingParam: str(row.pricingParam),
      bundleIdentifier: nullable(row.bundleIdentifier, str),
      installMode: nullable(row.installMode, (mode) =>
        one(mode, ['Required', 'Optional']),
      ),
      coverage: one(row.coverage, ['covered', 'withdrawn']),
      allocation: one(row.allocation, [
        'assigned',
        'released',
        'uncertain',
        'unknown',
      ]),
      allocationAt: nullable(row.allocationAt, time),
      observation: nullable(row.observation, (value) => {
        const observed = exact(value, ['source', 'at'])
        return {
          source: one(observed.source, ['declaration', 'inventory']),
          at: time(observed.at),
        }
      }),
    }
  })
  if (new Set(assignments.map(assetKey)).size !== assignments.length) fail()
  return { asOf, installs, assignments, ...handheld }
}
function attempt(value: unknown): AppsCatalogueAttempt {
  const a = exact(value, ['outcome', 'at'])
  return {
    outcome: one(a.outcome, ['recorded', 'unavailable'] as const),
    at: time(a.at),
  }
}
function licences(
  value: unknown,
  selection: 'finite' | 'unlimited',
): AppsCatalogueLicences {
  if (selection === 'unlimited') {
    const l = exact(value, ['kind'])
    if (l.kind !== 'unlimited') fail()
    return { kind: 'unlimited' }
  }
  const l = exact(value, [
    'kind',
    'availableCount',
    'totalCount',
    'retiredCount',
  ])
  if (l.kind !== 'finite') fail()
  return {
    kind: 'finite',
    availableCount: nullable(l.availableCount, int32),
    totalCount: nullable(l.totalCount, int32),
    retiredCount: nullable(l.retiredCount, int32),
  }
}
function row(
  value: unknown,
  selection: 'finite' | 'unlimited',
): AppsCatalogueRow {
  const r = exact(value, [
    'adamId',
    'pricingParam',
    'bundleIdentifier',
    'productType',
    'deviceAssignable',
    'revocable',
    'supportedPlatforms',
    'iosQualified',
    'assignedCount',
    'licences',
  ])
  const productType = nullable(r.productType, str)
  const supportedPlatforms = nullable(r.supportedPlatforms, (v) =>
    array(v, str),
  )
  const iosQualified = bool(r.iosQualified)
  // Only an explicit App product type reporting iOS qualifies; never inferred.
  if (
    iosQualified !==
    (productType === 'App' && (supportedPlatforms ?? []).includes('iOS'))
  )
    fail()
  return {
    adamId: str(r.adamId),
    pricingParam: str(r.pricingParam),
    bundleIdentifier: nullable(r.bundleIdentifier, str),
    productType,
    deviceAssignable: nullable(r.deviceAssignable, bool),
    revocable: nullable(r.revocable, bool),
    supportedPlatforms,
    iosQualified,
    assignedCount: nullable(r.assignedCount, int32),
    licences: licences(r.licences, selection),
  }
}
function snapshot(value: unknown): AppsCatalogueSnapshot {
  const s = exact(value, ['observationId', 'recordedAt', 'source', 'rows'])
  const src = exact(s.source, [
    'libraryUid',
    'selection',
    'pageIndex',
    'nextPageIndex',
    'totalPages',
    'size',
    'versionId',
  ])
  const source = {
    libraryUid: str(src.libraryUid),
    selection: one(src.selection, ['finite', 'unlimited'] as const),
    pageIndex: int32(src.pageIndex),
    nextPageIndex: nullable(src.nextPageIndex, int32),
    totalPages: int32(src.totalPages),
    size: int32(src.size),
    versionId: str(src.versionId),
  }
  if (
    (source.totalPages === 0
      ? source.pageIndex !== 0 ||
        source.size !== 0 ||
        source.nextPageIndex !== null
      : source.pageIndex >= source.totalPages) ||
    (source.nextPageIndex !== null &&
      (source.nextPageIndex <= source.pageIndex ||
        source.nextPageIndex >= source.totalPages))
  )
    fail()
  const rows = array(s.rows, (v) => row(v, source.selection))
  if (
    rows.length !== source.size ||
    new Set(rows.map((r) => `${r.adamId}\u0000${r.pricingParam}`)).size !==
      rows.length
  )
    fail()
  return {
    observationId: uuid(s.observationId),
    recordedAt: time(s.recordedAt),
    source,
    rows,
  }
}
function library(value: unknown): AppsCatalogueLibrary {
  const l = exact(value, ['unitId', 'asset', 'metadata'], ['displayName'])
  const a = exact(l.asset, ['coverage', 'latestAttempt', 'snapshot'])
  const coverage = one(a.coverage, ['missing', 'partial', 'complete'] as const)
  const latestAttempt = nullable(a.latestAttempt, attempt)
  const snap = nullable(a.snapshot, snapshot)
  if (
    (coverage === 'missing') !== (snap === null) ||
    (snap !== null && latestAttempt === null) ||
    (latestAttempt?.outcome === 'recorded' &&
      (snap === null ||
        Date.parse(latestAttempt.at) !== Date.parse(snap.recordedAt))) ||
    (latestAttempt !== null &&
      snap !== null &&
      Date.parse(latestAttempt.at) < Date.parse(snap.recordedAt))
  )
    fail()
  const m = exact(l.metadata, ['coverage', 'latestAttempt', 'snapshot'])
  if (
    m.coverage !== 'missing' ||
    m.latestAttempt !== null ||
    m.snapshot !== null
  )
    fail()
  return {
    unitId: uuid(l.unitId),
    ...(l.displayName === undefined ? {} : { displayName: str(l.displayName) }),
    asset: { coverage, latestAttempt, snapshot: snap },
    metadata: { coverage: 'missing', latestAttempt: null, snapshot: null },
  }
}
function iosApp(value: unknown): CatalogueIOSApp {
  const a = exact(value, [
    'id',
    'identifier',
    'displayName',
    'source',
    'appStoreId',
    'bundleId',
  ])
  const source = one(a.source, ['app-store', 'custom'] as const)
  const appStoreId = nullable(a.appStoreId, str)
  const bundleId = nullable(a.bundleId, str)
  if (source === 'custom' && appStoreId !== null) fail()
  if (bundleId !== null && (source === 'custom' || appStoreId !== null)) fail()
  return {
    id: uuid(a.id),
    identifier: str(a.identifier),
    displayName: nullable(a.displayName, str),
    source,
    appStoreId,
    bundleId,
  }
}

export function parseAppsCatalogueRead(value: unknown): AppsCatalogueRead {
  const r = exact(value, ['status', 'asOf', 'libraries', 'iosApps'])
  const status = one(r.status, ['registered', 'no-library'] as const)
  const libraries = array(r.libraries, library)
  const iosApps = array(r.iosApps, iosApp)
  if (
    (status === 'no-library') !== (libraries.length === 0) ||
    new Set(libraries.map((l) => l.unitId)).size !== libraries.length ||
    new Set(iosApps.map((a) => a.id)).size !== iosApps.length
  )
    fail()
  return { status, asOf: time(r.asOf), libraries, iosApps }
}

function groupLibraryConfiguration(value: unknown): GroupLibraryConfiguration {
  const c = exact(
    value,
    ['bundleIdentifier', 'revision', 'assigned'],
    ['assignmentId'],
  )
  const revision = c.revision
  if (
    typeof revision !== 'number' ||
    !Number.isSafeInteger(revision) ||
    revision < 1
  )
    return fail()
  const assigned = bool(c.assigned)
  const assignmentId = Object.hasOwn(c, 'assignmentId')
    ? uuid(c.assignmentId)
    : undefined
  if (assigned !== (assignmentId !== undefined)) return fail()
  return {
    bundleIdentifier: str(c.bundleIdentifier),
    revision,
    assigned,
    ...(assignmentId === undefined ? {} : { assignmentId }),
  }
}

function savedCredentialReference(value: unknown): SavedCredentialReference {
  const ref = exact(
    value,
    ['kind', 'identifier', 'declarationId'],
    ['revisionId'],
  )
  const identifier = str(ref.identifier)
  if (!identifier.trim() || identifier.includes('\0')) return fail()
  return {
    kind: one(ref.kind, credentialKinds),
    identifier,
    declarationId: uuid(ref.declarationId),
    ...(Object.hasOwn(ref, 'revisionId')
      ? { revisionId: uuid(ref.revisionId) }
      : {}),
  }
}

function assignedGroup(
  value: unknown,
  includeConfiguration: boolean,
): AppsAssignedGroup {
  const g = exact(
    value,
    [
      'groupId',
      'assignedAt',
      'installMode',
      'removeOnUnassign',
      'removeOnUnenrol',
      'automaticUpdates',
    ],
    [
      'ownership',
      'ownedAssignmentId',
      ...(includeConfiguration
        ? ['assignmentId', 'configuration', 'credentialRefs']
        : []),
    ],
  )
  if (Object.hasOwn(g, 'ownership') !== Object.hasOwn(g, 'ownedAssignmentId'))
    return fail()
  const hasSelection = ['assignmentId', 'configuration', 'credentialRefs'].some(
    (key) => Object.hasOwn(g, key),
  )
  return {
    ...(hasSelection
      ? {
          selection: {
            assignmentId: uuid(g.assignmentId),
            ...(Object.hasOwn(g, 'configuration')
              ? { configuration: groupLibraryConfiguration(g.configuration) }
              : {}),
            credentialRefs: array(g.credentialRefs, savedCredentialReference),
          },
        }
      : {}),
    installMode: one(g.installMode, ['required', 'optional']),
    removeOnUnassign: bool(g.removeOnUnassign),
    removeOnUnenrol: bool(g.removeOnUnenrol),
    automaticUpdates: one(g.automaticUpdates, automaticUpdateChoices),
    groupId: uuid(g.groupId),
    assignedAt: time(g.assignedAt),
    ...(Object.hasOwn(g, 'ownership')
      ? {
          owned: {
            ownership: parseOwnership(g.ownership) ?? fail(),
            assignmentId: uuid(g.ownedAssignmentId),
          },
        }
      : {}),
  }
}
function counts(value: unknown): AppsAssetCounts {
  const c = exact(value, ['deployed', 'pending', 'failed'])
  return {
    deployed: int32(c.deployed),
    pending: int32(c.pending),
    failed: int32(c.failed),
  }
}
function assetKey(asset: {
  unitId: string
  adamId: string
  pricingParam: string
}): string {
  return JSON.stringify([asset.unitId, asset.adamId, asset.pricingParam])
}
export function parseAppsAssignmentRead(
  value: unknown,
  includeConfiguration = false,
): AppsAssignmentRead {
  const r = exact(value, ['asOf', 'items'])
  const items = array(r.items, (v): AppsAssetAssignment => {
    const i = exact(
      v,
      ['unitId', 'adamId', 'pricingParam', 'groups', 'counts'],
      ['allocateDeviceLicences'],
    )
    const groups = array(i.groups, (group) =>
      assignedGroup(group, includeConfiguration),
    )
    if (new Set(groups.map((g) => g.groupId)).size !== groups.length) fail()
    return {
      unitId: uuid(i.unitId),
      adamId: str(i.adamId),
      pricingParam: str(i.pricingParam),
      groups,
      counts: counts(i.counts),
      ...(Object.hasOwn(i, 'allocateDeviceLicences')
        ? { allocateDeviceLicences: bool(i.allocateDeviceLicences) }
        : {}),
    }
  })
  if (new Set(items.map(assetKey)).size !== items.length) fail()
  return { asOf: time(r.asOf), items }
}

/** The assignment of one asset; an asset the server does not list has no groups and no ledger rows. */
export function assignmentFor(
  read: AppsAssignmentRead | null,
  asset: { unitId: string; adamId: string; pricingParam: string },
): AppsAssetAssignment | null {
  if (read === null) return null
  return (
    read.items.find((item) => assetKey(item) === assetKey(asset)) ?? {
      ...asset,
      groups: [],
      counts: { deployed: 0, pending: 0, failed: 0 },
    }
  )
}
