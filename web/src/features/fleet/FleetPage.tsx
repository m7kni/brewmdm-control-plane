import { IdentifierMenu } from '../../components/identifier-menu'
import { consoleAction } from '../../lib/console-observation'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { useConsolePoll } from '../../lib/use-console-poll'
import {
  Button as PublishedButton,
  NativeSelect,
  NativeSelectOption,
  Input,
} from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import { SavedViewsMenu } from '../../components/saved-views-menu'
import {
  Fragment,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'
import {
  createOwnerApiClient,
  consoleListPath,
  type DevicePlatform,
  type DeviceSummary,
  type FleetCheckInWindow,
  type LivenessEvaluation,
  type MDMFleetEnrolmentDetail,
  type MDMFleetEnrolmentEligibility,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { createAuthClient, type DeviceUpdateRing } from '../../auth-client'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  Field,
  Icon,
  ListControls,
  ListPage,
  Panel,
  QueryBoundary,
  StatusWord,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
  validateUUIDIdentifier,
  IdentifierCopy,
} from '../../components'
import { FilterBar, type FilterBarChip } from '../../components/filter-bar'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { enrolmentLinksHref } from '../add-device/enrolment-links'
import {
  EndpointUpdateVariantBadge,
  UpdateRingBadge,
} from '../endpoint-update-variant'
import { MatchingExportButton } from '../export/MatchingExportPanel'
import { ringName } from '../releases/release-presentation'
import {
  createPolicyAssignmentStateAPI,
  policyAssignmentStateLabel,
  type PolicyAssignmentState,
  type PolicyAssignmentStateResponse,
} from '../policy-assignment-state/policy-assignment-state-api'
import { PolicyAssignmentStateBadge } from '../policy-assignment-state/policy-assignment-state'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'
import {
  loadFleet as loadPostureFleet,
  loadVisiblePosture,
  type PostureTarget,
} from '../mdm-posture/posture-api'
import { stateLabels as complianceLabels } from '../mdm-posture/presentation'
import {
  agentManagement,
  applyInactivityVisibility,
  deviceListPlatformLabels,
  deviceManagementLabels,
  deviceMDMInactivity,
  filterDeviceCandidates,
  isDeviceListPlatform,
  isDeviceManagement,
  mergeAllDevices,
  operatorPreferenceKey,
  reconcileDeviceListRows,
  saveView,
  deleteView,
  rowLogicalName,
  sortAllDevices,
  type AllDevicesSort,
  type AllDevicesRow,
  type ComplianceIndex,
  type DeviceListPlatform,
  type DeviceManagement,
  type GroupIndex,
} from './all-devices-model'
import {
  complianceIndex,
  loadGroupMembership,
  type MDMTargetCache,
} from './all-devices-sources'
import type { ADEDevice } from './ade-api'
import {
  deviceViewLimits,
  deviceViewQuery,
  mergeBrowserDeviceViews,
  type PersonalDeviceView,
} from './device-view-preferences'
import { useDeviceViewPreferences } from './use-device-view-preferences'
import { mayReviewLinks, SuggestedLinksPage } from './SuggestedLinks'
import {
  useDeviceSourcePager,
  type DeviceSourcePage,
} from './device-source-pager'
import {
  createDeviceGroupsAPI,
  groupDirectoryPageLimit,
  type DeviceGroup,
} from './device-groups-api'
import { linuxOnlyGroup } from './group-roster'
import { groupCoverage } from './group-coverage'
import {
  DevicesBulkBar,
  FleetMDMBulkActions,
  fleetBulkSelectionLimit,
} from './device-bulk-bar'
import { FleetCheckInLegend, FleetCheckInStrip } from './check-in-history'
import type { MDMFleetEnrolment } from '../../admin-api'
import {
  agentPageLimit,
  useComplianceEvidence,
} from '../compliance/compliance-api'
import {
  baselineDriftRule,
  complianceAgentsPending,
  complianceFilterNotice,
  complianceSelectionLabel,
  complianceSelectionParameter,
  filterByCompliance,
  mayReadAnotherAgentPage,
  parseComplianceSelection,
  type ComplianceSelection,
} from '../compliance/compliance-model'
import {
  MigrationWaveTotals,
  useMigrationWaveTotals,
} from '../migration-waves/MigrationWaveTotals'
import {
  adeCellLabel,
  complianceCellLabel,
  isTriageFilter,
  triageFilterLabels,
  triageFilters,
  triageRows,
  triageStatus,
  triageStatusLabels,
  triageStatusTones,
  type TriageComplianceCoverage,
  type TriageFilter,
} from './fleet-triage-model'
import {
  deviceRecordHref,
  parseDeviceRecordHref,
} from '../device-record/device-record-addressing'
import './fleet.css'

export { EndpointUpdateVariantBadge } from '../endpoint-update-variant'

type LoadState = 'idle' | 'loading' | 'ready' | 'failed' | 'partial-failed'
type FleetSort = AllDevicesSort
const sortedDisplayPageParam = 'devicePage'
const sortedDisplayPageSize = 25
const incrementalDisplayPageSize = 100
const sourceDepthParameters = ['agentPages', 'mdmPages', 'adePages'] as const

function withoutSourceDepth(current: URLSearchParams) {
  const next = new URLSearchParams(current)
  for (const key of sourceDepthParameters) next.delete(key)
  return next
}

function sourceDepth(
  parameters: URLSearchParams,
  key: (typeof sourceDepthParameters)[number],
): number {
  const value = parameters.get(key)
  return value !== null && /^[1-9]\d?$/u.test(value)
    ? Math.min(Number(value), agentPageLimit)
    : 1
}
const triageDefaultColumns: readonly FleetColumnKey[] = [
  'name',
  'platform',
  'management',
  'compliance',
  'lastSeenAt',
  'groups',
  'enrolmentMethod',
]
type FleetListResult = {
  readonly readOnlyFields: readonly string[]
  readonly queryKey: string
  readonly rows: readonly DeviceSummary[]
  readonly pagesRead: number
  readonly checkInWindow: FleetCheckInWindow | undefined
  readonly assignments: ReadonlyMap<string | null, AssignmentRead>
}
type ReadRefusal = {
  readonly sessionEpoch: number
  readonly failure: ConsoleAPIError
}
type AssignmentRead = {
  readonly endpointIds: readonly string[]
  readonly data: {
    readonly response: PolicyAssignmentStateResponse
    readonly readAt: string
  } | null
  readonly pending: boolean
  readonly failure: ConsoleAPIError | null
}
type FleetDevice = DeviceSummary & {
  readonly policyAssignmentState: PolicyAssignmentState | null
  readonly supervision: string
  readonly serialNumber: string
}

// The unified list's default columns; every other column stays behind the picker.
export const defaultFleetColumnKeys = [
  'name',
  'platform',
  'management',
  'compliance',
  'facts',
  'sourceVersions',
  'lastSeenAt',
  'groups',
] as const

export type FleetColumnKey =
  | (typeof defaultFleetColumnKeys)[number]
  | 'model'
  | 'mdmEnrolment'
  | 'enrolmentMethod'
  | 'supervision'
  | 'serialNumber'
  | 'liveness'
  | 'authorityStatus'
  | 'policyAssignmentState'
  | 'placement'
  | 'assignedUser'
  | 'assetTag'
  | 'department'
  | 'location'
  | 'retiredAt'
  | 'updateRing'
  | 'createdAt'
  | 'approvingOwnerUserId'
  | 'endpointUpdateVariant'

// Picker, table and export order.
const fleetColumnLabels: Record<FleetColumnKey, string> = {
  name: 'Name',
  platform: 'Platform',
  management: 'Management',
  compliance: 'Compliance',
  facts: 'OS version',
  sourceVersions: 'Agent release',
  lastSeenAt: 'Last seen',
  groups: 'Groups',
  model: 'Model',
  mdmEnrolment: 'MDM enrolment',
  enrolmentMethod: 'Enrolment method',
  supervision: 'Supervision',
  serialNumber: 'Serial number',
  liveness: 'Liveness',
  authorityStatus: 'Authority',
  policyAssignmentState: 'Policy assignment',
  updateRing: 'Update ring',
  createdAt: 'Enrolment date',
  placement: 'Placement',
  assignedUser: 'Assigned user',
  assetTag: 'Asset tag',
  department: 'Department',
  location: 'Location',
  approvingOwnerUserId: 'Owner',
  retiredAt: 'Retirement',
  endpointUpdateVariant: 'Agent update variant',
}
const fleetColumnOrder = Object.keys(fleetColumnLabels) as FleetColumnKey[]

export function toggleFleetColumn(
  visible: readonly FleetColumnKey[],
  key: FleetColumnKey,
): readonly FleetColumnKey[] {
  return visible.includes(key)
    ? visible.filter((current) => current !== key)
    : [...visible, key]
}

/** Order chosen columns consistently across the list and its exports. */
export function orderedFleetColumns(
  visible: readonly FleetColumnKey[],
): readonly FleetColumnKey[] {
  return fleetColumnOrder.filter((key) => visible.includes(key))
}

function matchingAgentColumn(key: FleetColumnKey): readonly string[] {
  switch (key) {
    case 'name':
    case 'platform':
    case 'lastSeenAt':
    case 'liveness':
    case 'authorityStatus':
    case 'placement':
    case 'retiredAt':
    case 'updateRing':
    case 'createdAt':
      return [key]
    case 'facts':
      return ['facts.osVersion']
    case 'mdmEnrolment':
      return ['mdmEnrolment.status']
    default:
      return [] // Joined evidence and actions are not in the agent list read.
  }
}

function parseFleetColumns(raw: string | null): readonly FleetColumnKey[] {
  if (raw === null) return []
  const allowed = new Set<string>(fleetColumnOrder)
  return [
    ...new Set(
      raw
        .split(',')
        // Existing links, saved views and browser preferences used id for Model.
        .map((key) => (key === 'id' ? 'model' : key))
        .filter((key): key is FleetColumnKey => allowed.has(key)),
    ),
  ]
}

/**
 * The URL's columns win, so a shared link shows what its sender saw; without
 * them the operator's own stored choice applies, then the defaults.
 */
export function fleetColumnsFromSearchParams(
  parameters: URLSearchParams,
  storedPreference: string | null = null,
): readonly FleetColumnKey[] {
  const fromURL = parseFleetColumns(parameters.get('columns'))
  if (fromURL.length > 0) return fromURL
  const stored = parseFleetColumns(storedPreference)
  return stored.length > 0 ? stored : defaultFleetColumnKeys
}

export function fleetColumnsToSearchParams(
  columns: readonly FleetColumnKey[],
  current = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  if (
    columns.length === defaultFleetColumnKeys.length &&
    columns.every((column, index) => column === defaultFleetColumnKeys[index])
  )
    parameters.delete('columns')
  else parameters.set('columns', columns.join(','))
  return parameters
}

export function fleetDeviceFactsLabel(
  platform: DevicePlatform,
  facts: DeviceSummary['facts'] | undefined,
): string {
  if (facts == null) return 'Not reported'
  const version = facts.osVersion.trim()
  const build = facts.osBuild.trim()
  const prefix = fleetDevicePlatformLabel(platform)
  if (platform === 'linux') {
    const name = facts.distributionId?.trim() || prefix
    return version === '' ? name : `${name} ${version}`
  }
  if (version === '' && build === '') return 'Not reported'
  if (version === '') return `${prefix} (${build})`
  if (build === '') return `${prefix} ${version}`
  return `${prefix} ${version} (${build})`
}

export function fleetDevicePlatformLabel(
  platform: DevicePlatform | DeviceListPlatform,
): string {
  return deviceListPlatformLabels[platform]
}

// Keep the published CSV header even though the table uses plain console copy.
function fleetCSVColumnLabel(key: FleetColumnKey): string {
  return key === 'endpointUpdateVariant'
    ? 'Endpoint variant'
    : fleetColumnLabels[key]
}

// Columns that hold Apple or agent update state, which a Linux device never has.
const notLinuxColumns: ReadonlySet<FleetColumnKey> = new Set([
  'mdmEnrolment',
  'supervision',
  'serialNumber',
  'updateRing',
  'endpointUpdateVariant',
])

function fleetCSVCell(device: FleetDevice, key: FleetColumnKey): string {
  if (device.platform === 'linux' && notLinuxColumns.has(key))
    return 'Not applicable'
  switch (key) {
    case 'name':
      return device.name
    case 'management':
      return deviceManagementLabels[agentManagement(device)]
    case 'compliance':
      return 'Not evaluated'
    case 'groups':
      return 'Not available'
    case 'platform':
      return fleetDevicePlatformLabel(device.platform)
    case 'facts':
      return fleetDeviceFactsLabel(device.platform, device.facts)
    case 'model':
      return fleetDeviceModelLabel(device.facts, device.modelName)
    case 'enrolmentMethod':
      return 'Not reported'
    case 'mdmEnrolment':
      return fleetMDMEnrolmentLabel(device.mdmEnrolment)
    case 'supervision':
      return fleetSupervisionLabel(device.mdmEnrolment)
    case 'serialNumber':
      return device.facts?.serialNumber?.trim() || 'Not reported'
    case 'sourceVersions':
      return device.sourceVersions?.agentVersion.trim() || 'Not reported'
    case 'lastSeenAt':
      return device.liveness === 'never-seen'
        ? 'No authoritative activity'
        : device.lastSeenAt
    case 'liveness':
      return device.liveness ?? 'Not reported'
    case 'authorityStatus':
      return device.authorityStatus
    case 'policyAssignmentState':
      return device.policyAssignmentState === null
        ? 'Not reported'
        : policyAssignmentStateLabel(device.policyAssignmentState)
    case 'updateRing':
      return device.updateRing ?? 'Not reported'
    case 'createdAt':
      return device.createdAt
    case 'placement':
      return device.placement ?? 'Not reported'
    case 'assignedUser':
    case 'assetTag':
    case 'department':
    case 'location':
      return device[key] ?? 'Not reported'
    case 'approvingOwnerUserId':
      return enrollmentApprovalLabel(device)
    case 'retiredAt':
      return device.retiredAt ?? 'Not retired'
    case 'endpointUpdateVariant':
      return device.endpointUpdateVariant
  }
}

const partialGroupMembership = ' (partial)'

/** Each column's text for one unified row: what the cell shows and the export writes. */
export function allDevicesCellText(
  row: AllDevicesRow,
  key: FleetColumnKey,
  policyAssignmentState: PolicyAssignmentState | null = null,
): string {
  switch (key) {
    case 'name':
      return row.name
    case 'platform':
      return row.platformValue === null
        ? 'Not reported'
        : deviceListPlatformLabels[row.platformValue]
    case 'management':
      return deviceManagementLabels[row.managementValue]
    case 'enrolmentMethod':
      return adeCellLabel(row)
    case 'compliance':
      return row.complianceValue === null
        ? 'Not evaluated'
        : complianceLabels[row.complianceValue]
    case 'groups':
      if (row.ade !== null) return 'Not applicable'
      if (row.groups === null) return 'Not available'
      if (row.groups.length === 0)
        return row.groupMembershipPartial ? 'Not confirmed (partial)' : 'None'
      return (
        row.groups.map(({ name }) => name).join('; ') +
        (row.groupMembershipPartial ? partialGroupMembership : '')
      )
  }
  if (row.agent !== null)
    return fleetCSVCell(
      {
        ...row.agent,
        policyAssignmentState,
        supervision: fleetSupervisionLabel(row.agent.mdmEnrolment),
        serialNumber: row.agent.facts?.serialNumber?.trim() || 'Not reported',
      },
      key,
    )
  if (row.mdm !== null) return mdmCellText(row.mdm, row, key)
  return adeCellText(row.ade!, key)
}

function mdmCellText(
  enrolment: MDMFleetEnrolment,
  row: AllDevicesRow,
  key: FleetColumnKey,
): string {
  switch (key) {
    case 'facts': {
      const version = enrolment.osVersion?.trim() ?? ''
      if (version === '') return 'Not reported'
      return row.platformValue === null
        ? version
        : `${deviceListPlatformLabels[row.platformValue]} ${version}`
    }
    case 'sourceVersions':
      return 'No agent'
    case 'lastSeenAt':
      return enrolment.lastSeenAt
    case 'createdAt':
      return enrolment.createdAt
    case 'assignedUser':
    case 'assetTag':
    case 'department':
    case 'location':
      return enrolment[key] ?? 'Not reported'
    case 'model':
      if (enrolment.modelName && enrolment.modelName !== enrolment.modelFamily)
        return enrolment.modelName
      return enrolment.modelFamily === null
        ? 'Not reported'
        : `${enrolment.modelFamily} (model family)`
    case 'mdmEnrolment':
      return enrolment.state === 'active'
        ? 'Enrolled'
        : `Enrolment ${enrolment.state}`
    case 'retiredAt':
      return enrolment.state === 'retired' ? 'Retired' : 'Not retired'
    case 'supervision':
      // Null is a device that never reported supervision, not an unsupervised one.
      return enrolment.supervised === null
        ? 'Unknown'
        : enrolment.supervised
          ? 'Supervised'
          : 'Not supervised'
    case 'serialNumber':
      return enrolment.serialNumber?.trim() || 'Not reported'
    default:
      return 'Not applicable'
  }
}

function adeCellText(record: ADEDevice, key: FleetColumnKey): string {
  switch (key) {
    case 'facts':
    case 'lastSeenAt':
    case 'createdAt':
    case 'mdmEnrolment':
      return 'Not enrolled'
    case 'sourceVersions':
      return 'No agent'
    case 'model':
      return record.model?.trim() || 'Not reported'
    case 'serialNumber':
      return record.serial
    case 'supervision':
      return 'Unknown'
    default:
      return 'Not applicable'
  }
}

/** Download visible CSV: exactly the rows on screen and the columns shown. */
export function allDevicesVisibleCSV(
  rows: readonly AllDevicesRow[],
  columnKeys: readonly FleetColumnKey[],
  policyAssignmentStates: ReadonlyMap<
    string,
    PolicyAssignmentState
  > = new Map(),
  staleAssignments: ReadonlySet<string> = new Set(),
  triageCoverage?: TriageComplianceCoverage,
): string {
  const keys = orderedFleetColumns(columnKeys)
  return visiblePageCSV(
    keys.map(fleetCSVColumnLabel),
    rows.map((row) => {
      const id = row.agent?.id
      const state =
        id === undefined ? null : (policyAssignmentStates.get(id) ?? null)
      return keys.map((key) => {
        const text =
          key === 'compliance' && triageCoverage !== undefined
            ? complianceCellLabel(row, triageCoverage)
            : allDevicesCellText(row, key, state)
        return key === 'policyAssignmentState' &&
          id !== undefined &&
          state !== null &&
          staleAssignments.has(id)
          ? `${text} (stale)`
          : text
      })
    }),
  )
}

function fleetMDMEnrolmentLabel(value: DeviceSummary['mdmEnrolment']): string {
  if (value === null) return 'No correlated MDM channel'
  if (value.status === 'ambiguous')
    return 'Multiple correlated channels or enrolments'
  return value.status === 'enrolled' ? 'Enrolled' : 'No active enrolment'
}

function fleetSupervisionLabel(value: DeviceSummary['mdmEnrolment']): string {
  if (value?.status !== 'enrolled' || value.supervised === null)
    return 'Unknown'
  return value.supervised ? 'Supervised' : 'Not supervised'
}

function enrollmentApprovalLabel(device: FleetDevice): string {
  return device.enrollmentApprovalSource === 'preauthorized'
    ? 'Pre-authorised enrolment'
    : (device.approvingOwnerUserId ?? 'Not reported')
}

function downloadFleetCSV(content: string) {
  downloadVisiblePageCSV('fleet-visible.csv', content)
}

export function fleetDeviceFactsStatusLabel(
  status: NonNullable<DeviceSummary['facts']>['status'],
): string {
  return status === 'current' ? 'Current facts' : 'Stale facts'
}

export function fleetDeviceModelLabel(
  facts: DeviceSummary['facts'] | undefined,
  modelName?: DeviceSummary['modelName'],
): string {
  const model = facts?.marketingName?.trim() || facts?.modelIdentifier?.trim()
  if (model)
    return facts?.status === 'stale' ? `${model} (stale agent facts)` : model
  // Without an agent model, the list can return a correlated MDM model or
  // model family. It does not distinguish the two or give their observation age.
  const mdmModel = modelName?.trim()
  return mdmModel ? `${mdmModel} (MDM model or family)` : 'Not reported'
}

interface FleetListFilters {
  readonly search?: string
  readonly platform?: DeviceListPlatform
  readonly management?: DeviceManagement
  readonly authorityStatus?: DeviceSummary['authorityStatus']
  readonly liveness?: Exclude<DeviceSummary['liveness'], null>
  readonly placement?: string
  readonly ring?: DeviceUpdateRing
  readonly agentReleaseMismatch?: true
  readonly policyDeviation?: true
  readonly compliance?: ComplianceSelection
  readonly retired?: true
  readonly license?: string
  readonly licenseUnknown?: true
  readonly vulnerabilityKind?: 'formula' | 'cask'
  readonly vulnerabilityIdentity?: string
  readonly vulnerabilityAdvisoryId?: string
  readonly osVersion?: string
  readonly supervised?: 'true' | 'false'
  readonly enrolmentType?: 'device' | 'user-enrollment-device'
  readonly user?: string
  readonly group?: string
  /** A free-form device tag, matched whole and without regard to case. */
  readonly tag?: string
  /** Whole days ahead, from today, in which the warranty or lease ends. */
  readonly warrantyEndsWithinDays?: string
  readonly leaseEndsWithinDays?: string
  readonly sort: FleetSort
  readonly explicitSort?: true
  readonly direction: 'asc' | 'desc'
}

export function fleetHasActiveFilters(filters: FleetListFilters): boolean {
  return (
    (filters.search?.trim() ?? '') !== '' ||
    filters.platform !== undefined ||
    filters.management !== undefined ||
    filters.authorityStatus !== undefined ||
    filters.liveness !== undefined ||
    (filters.placement?.trim() ?? '') !== '' ||
    filters.ring !== undefined ||
    filters.agentReleaseMismatch === true ||
    filters.policyDeviation === true ||
    filters.compliance !== undefined ||
    filters.retired === true ||
    (filters.license?.trim() ?? '') !== '' ||
    filters.licenseUnknown === true ||
    filters.vulnerabilityKind !== undefined ||
    (filters.osVersion?.trim() ?? '') !== '' ||
    filters.supervised !== undefined ||
    filters.enrolmentType !== undefined ||
    (filters.user?.trim() ?? '') !== '' ||
    filters.group !== undefined ||
    (filters.tag?.trim() ?? '') !== '' ||
    filters.warrantyEndsWithinDays !== undefined ||
    filters.leaseEndsWithinDays !== undefined
  )
}

type FleetFilterChipKey =
  | 'search'
  | 'platform'
  | 'management'
  | 'authorityStatus'
  | 'liveness'
  | 'placement'
  | 'ring'
  | 'agentReleaseMismatch'
  | 'policyDeviation'
  | 'compliance'
  | 'retired'
  | 'license'
  | 'licenseUnknown'
  | 'vulnerabilityKind'
  | 'vulnerabilityIdentity'
  | 'vulnerabilityAdvisoryId'
  | 'osVersion'
  | 'supervised'
  | 'enrolmentType'
  | 'user'
  | 'group'
  | 'tag'
  | 'warrantyEndsWithinDays'
  | 'leaseEndsWithinDays'

const fleetEnrolmentTypeLabels = {
  device: 'Device enrolment',
  'user-enrollment-device': 'User Enrollment',
} as const

const fleetLivenessLabels: Readonly<
  Record<NonNullable<FleetListFilters['liveness']>, string>
> = {
  current: 'Current',
  stale: 'Stale',
  'never-seen': 'Never seen',
}

export function fleetFilterChips(
  filters: FleetListFilters,
  groupNames?: ReadonlyMap<string, string>,
): readonly { readonly key: FleetFilterChipKey; readonly label: string }[] {
  return [
    filters.search === undefined || filters.search.trim() === ''
      ? null
      : { key: 'search' as const, label: `Search: ${filters.search}` },
    filters.platform === undefined
      ? null
      : {
          key: 'platform' as const,
          label: `Platform: ${fleetDevicePlatformLabel(filters.platform)}`,
        },
    filters.management === undefined
      ? null
      : {
          key: 'management' as const,
          label: `Management: ${deviceManagementLabels[filters.management]}`,
        },
    filters.authorityStatus === undefined
      ? null
      : {
          key: 'authorityStatus' as const,
          label: `Authority: ${filters.authorityStatus === 'active' ? 'Active' : 'Revoked'}`,
        },
    filters.liveness === undefined
      ? null
      : {
          key: 'liveness' as const,
          label: `Liveness: ${fleetLivenessLabels[filters.liveness]}`,
        },
    filters.placement === undefined || filters.placement.trim() === ''
      ? null
      : { key: 'placement' as const, label: `Placement: ${filters.placement}` },
    filters.ring === undefined
      ? null
      : {
          key: 'ring' as const,
          label: `Update ring: ${ringName(filters.ring)}`,
        },
    filters.agentReleaseMismatch !== true
      ? null
      : {
          key: 'agentReleaseMismatch' as const,
          label: 'Agent release mismatch',
        },
    filters.policyDeviation !== true
      ? null
      : { key: 'policyDeviation' as const, label: 'Policy deviation' },
    filters.compliance === undefined
      ? null
      : {
          key: 'compliance' as const,
          label: `Compliance: ${complianceSelectionLabel(filters.compliance)}`,
        },
    filters.retired !== true
      ? null
      : { key: 'retired' as const, label: 'Retired only' },
    filters.licenseUnknown === true
      ? { key: 'licenseUnknown' as const, label: 'Unknown licence' }
      : filters.license === undefined || filters.license.trim() === ''
        ? null
        : { key: 'license' as const, label: `Licence: ${filters.license}` },
    filters.vulnerabilityKind === undefined
      ? null
      : { key: 'vulnerabilityKind' as const, label: 'Vulnerable packages' },
    filters.vulnerabilityIdentity === undefined ||
    filters.vulnerabilityIdentity.trim() === ''
      ? null
      : {
          key: 'vulnerabilityIdentity' as const,
          label: `Package: ${filters.vulnerabilityIdentity}`,
        },
    filters.vulnerabilityAdvisoryId === undefined ||
    filters.vulnerabilityAdvisoryId.trim() === ''
      ? null
      : {
          key: 'vulnerabilityAdvisoryId' as const,
          label: `Advisory: ${filters.vulnerabilityAdvisoryId}`,
        },
    filters.osVersion === undefined || filters.osVersion.trim() === ''
      ? null
      : {
          key: 'osVersion' as const,
          label: `OS version: ${filters.osVersion}`,
        },
    filters.supervised === undefined
      ? null
      : {
          key: 'supervised' as const,
          label:
            filters.supervised === 'true' ? 'Supervised' : 'Not supervised',
        },
    filters.enrolmentType === undefined
      ? null
      : {
          key: 'enrolmentType' as const,
          label: `Enrolment: ${fleetEnrolmentTypeLabels[filters.enrolmentType]}`,
        },
    filters.user === undefined || filters.user.trim() === ''
      ? null
      : { key: 'user' as const, label: `User: ${filters.user}` },
    filters.group === undefined
      ? null
      : {
          key: 'group' as const,
          label: `Group: ${groupNames?.get(filters.group) ?? filters.group}`,
        },
    filters.tag === undefined || filters.tag.trim() === ''
      ? null
      : { key: 'tag' as const, label: `Tag: ${filters.tag}` },
    filters.warrantyEndsWithinDays === undefined
      ? null
      : {
          key: 'warrantyEndsWithinDays' as const,
          label: `Warranty ends within ${expiryWindowLabel(filters.warrantyEndsWithinDays)}`,
        },
    filters.leaseEndsWithinDays === undefined
      ? null
      : {
          key: 'leaseEndsWithinDays' as const,
          label: `Lease ends within ${expiryWindowLabel(filters.leaseEndsWithinDays)}`,
        },
  ].filter(
    (
      filter,
    ): filter is { readonly key: FleetFilterChipKey; readonly label: string } =>
      filter !== null,
  )
}

type DeviceWithRing = DeviceSummary & { readonly updateRing?: DeviceUpdateRing }

const ownerApi = createOwnerApiClient()
const authClient = createAuthClient()
const policyAssignmentStateAPI = createPolicyAssignmentStateAPI()

function agentFleetQueryKey(
  searchParameters: URLSearchParams,
  canReadRing: boolean,
  canReadReleases: boolean,
  canReadVulnerabilities: boolean,
  canReadMetadata: boolean,
  canReadGroups: boolean,
  sessionEpoch: number,
): string {
  const fleetQuery = new URLSearchParams({
    canReadRing: String(canReadRing),
    canReadReleases: String(canReadReleases),
    canReadVulnerabilities: String(canReadVulnerabilities),
    canReadMetadata: String(canReadMetadata),
    canReadGroups: String(canReadGroups),
    sessionEpoch: String(sessionEpoch),
  })
  return agentSourceQuery(searchParameters, fleetQuery)
}

function agentSourceQuery(
  searchParameters: URLSearchParams,
  fleetQuery = new URLSearchParams(),
): string {
  // Triage narrows the pages already loaded. Full list uses the source index.
  const search = searchParameters.get('search')
  if (searchParameters.get('view') !== 'triage' && search !== null)
    fleetQuery.set('search', search)
  for (const key of [
    'status',
    'liveness',
    'placement',
    'ring',
    'agentReleaseMismatch',
    'policyDeviation',
    'retired',
    'license',
    'licenseUnknown',
    'vulnerabilityKind',
    'vulnerabilityIdentity',
    'vulnerabilityAdvisoryId',
    'osVersion',
    'supervised',
    'enrolmentType',
    'user',
    'group',
    'groupId',
    'tag',
    'warrantyEndsWithinDays',
    'leaseEndsWithinDays',
    'sort',
    'direction',
  ]) {
    const value = searchParameters.get(key)
    if (value !== null) fleetQuery.set(key, value)
  }
  if (searchParameters.get('platform') === 'linux')
    fleetQuery.set('platform', 'linux')
  if (searchParameters.get('view') === 'triage')
    fleetQuery.set('view', 'triage')
  return fleetQuery.toString()
}

export function FleetPage({ views }: { readonly views?: ReactNode } = {}) {
  const session = useCapabilities()
  const {
    administrativeAuthority,
    hasFleetCapability,
    hasOperation,
    hasCapability,
    appleMDMDisabled,
    sessionIdentity,
  } = session
  const canAddDevice = consoleLinkVisible('fleet-enrollment', session)
  const canOpenGroup = consoleLinkVisible('fleet-group-detail', session)
  const deviceGroupScoped = !hasFleetCapability('fleet.read')
  const canReview = mayReviewLinks(
    hasFleetCapability('device-groups.manage'),
    deviceGroupScoped,
    administrativeAuthority,
  )
  const canBulkRestart = hasCapability('mdm.remote-operations')
  const canBulkShutdown = hasOperation(
    'mdm.remote-operations',
    'device.destructive',
  )
  // Lost Mode also needs the exact action advertised on each enrolment.
  const canBulkLostMode = hasCapability('mdm.lost-mode.manage')
  const operator = operatorPreferenceKey(sessionIdentity)
  const [sessionScope, setSessionScope] = useState({
    identity: sessionIdentity,
    epoch: 0,
  })
  if (sessionScope.identity !== sessionIdentity)
    setSessionScope({
      identity: sessionIdentity,
      epoch: sessionScope.epoch + 1,
    })
  const [searchParameters, setSearchParameters] = useSearchParams()
  const location = useLocation()
  const navigate = useNavigate()
  const focusedReturn = useRef<string | null>(null)
  useEffect(() => {
    if (
      !location.hash.startsWith('#fleet-row-') ||
      focusedReturn.current === location.key
    )
      return
    const link = document.getElementById(location.hash.slice(1))
    if (!(link instanceof HTMLAnchorElement)) return
    focusedReturn.current = location.key
    link.focus({ preventScroll: true })
    link.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  })
  const triage = searchParameters.get('view') === 'triage'
  // The new first pages can arrive before the router commits the replacement
  // URL. Retire this entry's old depths in the same update as the refresh.
  // A later navigation (including Back) still restores its own page depths.
  const [{ secondaryRefresh, resetEntry }, setRefresh] = useState<{
    secondaryRefresh: number
    resetEntry?: string
  }>({ secondaryRefresh: 0 })
  const restoreDepth = (key: (typeof sourceDepthParameters)[number]) =>
    resetEntry === location.key ? 1 : sourceDepth(searchParameters, key)
  const restoreAgentPages = restoreDepth('agentPages')
  const restoreMDMPages = restoreDepth('mdmPages')
  const restoreADEPages = restoreDepth('adePages')
  // Store depth, never the server's opaque cursors or any device response.
  const rememberNextPage = (
    key: (typeof sourceDepthParameters)[number],
    currentPages: number,
  ) => {
    const pages = Math.min(currentPages + 1, agentPageLimit)
    if (pages <= restoreDepth(key)) return
    setSearchParameters(
      (current) => {
        const next =
          resetEntry === location.key
            ? withoutSourceDepth(current)
            : new URLSearchParams(current)
        next.set(key, String(pages))
        return next
      },
      { replace: true },
    )
  }
  const requestedTriageFilter = searchParameters.get('filter')
  const triageFilter = isTriageFilter(requestedTriageFilter)
    ? requestedTriageFilter
    : 'all'
  const setTriageFilter = (filter: TriageFilter) => {
    setSearchParameters((current) => {
      const next = new URLSearchParams(current)
      if (filter === 'all') next.delete('filter')
      else next.set('filter', filter)
      next.delete(sortedDisplayPageParam)
      return next
    })
  }
  const canReadRing = hasCapability('fleet.ring.read')
  const canReadReleases = hasCapability('endpoint.update.read')
  const canReadVulnerabilities = hasCapability('vulnerabilities.read')
  const canReadMetadata = hasCapability('fleet.metadata.read')
  const canManageRing = hasCapability('fleet.ring.manage')
  // The link queue has its own paged read. Leave the underlying
  // directory, group revisions and posture subscriptions idle.
  const showSuggestions =
    hasCapability('fleet.read') &&
    canReview &&
    searchParameters.get('suggestedLinks') === '1'
  const canReadFleet = hasCapability('fleet.read') && !showSuggestions
  // These sources cannot narrow to assigned groups, unlike the two device lists.
  const canReadFleetWideEvidence = canReadFleet && !deviceGroupScoped
  const [readAccess, setReadAccess] = useState<{
    readonly generation: number
    readonly refusal: ReadRefusal | null
  }>({ generation: 0, refusal: null })
  const readAccessRef = useRef(readAccess)
  const activeFleetRefusal =
    readAccess.refusal?.sessionEpoch === sessionScope.epoch
      ? readAccess.refusal
      : null
  const canShowFleet = canReadFleet && activeFleetRefusal === null
  const canShowFleetWideEvidence = canShowFleet && canReadFleetWideEvidence
  const canReadGroups = hasCapability('device-groups.read')
  const groupID =
    searchParameters.get('group') ?? searchParameters.get('groupId')
  const fleetQueryKey = agentFleetQueryKey(
    searchParameters,
    canReadRing,
    canReadReleases,
    canReadVulnerabilities,
    canReadMetadata,
    canReadGroups,
    sessionScope.epoch,
  )
  const fleetFilters = fleetFiltersFromSearchParams(
    searchParameters,
    canReadRing,
    canReadReleases,
    canReadVulnerabilities,
    canReadMetadata,
    canReadGroups,
  )
  const canReadGroupScope = canShowFleet && canReadGroups
  const groupScope = useConsoleQuery({
    key: JSON.stringify([
      canReadGroupScope,
      sessionScope.epoch,
      readAccess.generation,
      groupID,
    ]),
    load: () => {
      if (groupID === null) return Promise.resolve(null)
      if (!canReadGroupScope || validateUUIDIdentifier(groupID) !== null)
        return Promise.reject(ConsoleAPIError.invalidResponse())
      return deviceGroupsAPI.read(groupID)
    },
  })
  const scopedGroup =
    groupScope.state.status === 'ready' && !groupScope.state.refreshing
      ? groupScope.state.data
      : null
  // Only the reviewed MDM commands check eligibility per platform and
  // report skipped rows. Other actions still require a single platform.
  const canReviewMixed = canBulkRestart || canBulkLostMode
  const canSelect =
    !triage &&
    (canReviewMixed ||
      hasCapability('device.revoke') ||
      hasCapability('operations.create') ||
      hasCapability('device.destructive') ||
      hasCapability('device-groups.manage'))
  const showHidden = searchParameters.get('showHidden') === '1'
  // Filters may hide checked rows. An authority change, group change, or
  // explicit refresh discards the selection and any open review.
  const selectionScope = JSON.stringify([
    sessionScope.epoch,
    canSelect,
    canReviewMixed,
    canReadFleet,
    canReadRing,
    groupID,
    scopedGroup?.revision.revision,
    secondaryRefresh,
  ])
  const [selection, setSelection] = useState<{
    readonly scope: string
    readonly items: readonly { readonly key: string; readonly name: string }[]
  }>({ scope: selectionScope, items: [] })
  if (selection.scope !== selectionScope)
    setSelection({ scope: selectionScope, items: [] })
  const checkedDevices =
    canSelect && selection.scope === selectionScope ? selection.items : []
  const selectedDeviceIDs = checkedDevices.map(({ key }) => key)
  const [moreForSelection, setMoreForSelection] = useState<string | null>(null)
  const setSelectedDeviceIDs = (keys: readonly string[]) => {
    const rows = new Map(
      [...checkedDevices, ...displayedRows].map(({ key, name }) => [
        key,
        { key, name },
      ]),
    )
    setSelection({
      scope: selectionScope,
      items: keys.flatMap((key) => rows.get(key) ?? []),
    })
  }
  const fleetRequest = useRef({
    generation: 0,
    queryKey: null as string | null,
    sessionEpoch: null as number | null,
  })
  const fleetResponse = useRef<FleetListResult | null>(null)
  const [deviceResult, setDeviceResult] = useState<FleetListResult | null>(null)
  const devices = deviceResult?.rows ?? []
  const publishFleet = useCallback((result: FleetListResult | null) => {
    fleetResponse.current = result
    setDeviceResult(result)
  }, [])
  // Bind the session and query before any guarded reader can start at commit.
  // Rendering uses the tagged result, not refs.
  useLayoutEffect(() => {
    const request = fleetRequest.current
    request.queryKey = canReadFleet ? fleetQueryKey : null
    request.sessionEpoch = canReadFleet ? sessionScope.epoch : null
    if (
      fleetResponse.current !== null &&
      fleetResponse.current.queryKey !== request.queryKey
    )
      publishFleet(null)
    return () => {
      request.queryKey = null
      request.sessionEpoch = null
      request.generation++
    }
  }, [canReadFleet, fleetQueryKey, publishFleet, sessionScope.epoch])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [livenessEvaluation, setLivenessEvaluation] =
    useState<LivenessEvaluation | null>(null)
  const livenessEvaluationRef = useRef<LivenessEvaluation | null>(null)
  const [bulkNotice, setBulkNotice] = useState<{
    readonly epoch: number
    readonly content: ReactNode
  } | null>(null)
  const [mdmTargetCache, setMDMTargetCache] = useState<MDMTargetCache>(
    () => new Map(),
  )
  const [loadState, setLoadState] = useState<LoadState>('loading')
  const [fleetFailure, setFleetFailure] = useState<{
    queryKey: string
    error: ConsoleAPIError
    cursor: string | null
  } | null>(null)
  const [incrementalLoading, setIncrementalLoading] = useState(false)
  // Filter/cursor supersession is for results, not authority. A refusal from
  // an older view still applies to its session until the read scope retires.
  const { currentFleetRead, retireFleetRead, readFleetEvidence } =
    useMemo(() => {
      const currentFleetRead = () =>
        fleetRequest.current.sessionEpoch === sessionScope.epoch &&
        readAccessRef.current.generation === readAccess.generation
      const retireFleetRead = (failure: ConsoleAPIError) => {
        if (!currentFleetRead()) return
        const next = {
          generation: readAccess.generation + 1,
          refusal: { sessionEpoch: sessionScope.epoch, failure },
        }
        readAccessRef.current = next
        setReadAccess(next)
        fleetRequest.current.generation++
        publishFleet(null)
        setNextCursor(null)
        livenessEvaluationRef.current = null
        setLivenessEvaluation(null)
        setSelection((current): typeof current => ({
          scope: current.scope,
          items: [],
        }))
        setMoreForSelection(null)
        setMDMTargetCache(new Map())
        setBulkNotice(null)
        setIncrementalLoading(false)
        setFleetFailure(null)
        setLoadState('failed')
      }
      // Only wrap reads whose routes share fleet.read. Group and Conformance
      // grants are separate; their denials are local to those reads.
      const mayReadEvidence = () =>
        currentFleetRead() &&
        readAccessRef.current.refusal?.sessionEpoch !== sessionScope.epoch
      const readFleetEvidence = async <T,>(
        read: () => Promise<T>,
      ): Promise<T> => {
        if (!mayReadEvidence()) throw ConsoleAPIError.invalidResponse()
        try {
          const result = await read()
          if (!mayReadEvidence()) throw ConsoleAPIError.invalidResponse()
          return result
        } catch (error) {
          const failure = toConsoleAPIError(error)
          if (
            mayReadEvidence() &&
            failure?.cause.kind === 'http-status' &&
            (failure.cause.status === 401 || failure.cause.status === 403)
          )
            retireFleetRead(failure)
          throw error
        }
      }
      return { currentFleetRead, retireFleetRead, readFleetEvidence }
    }, [publishFleet, readAccess.generation, sessionScope.epoch])
  // Each loaded agent page owns its own assignment read. Later agent pages
  // can load while an earlier assignment read is still in flight.
  const readAssignments = useCallback(
    async (cursor: string | null, options?: ConsoleReadOptions) => {
      const currentFleet = () => {
        const result = fleetResponse.current
        return currentFleetRead() &&
          result?.queryKey === fleetRequest.current.queryKey
          ? result
          : null
      }
      const initial = currentFleet()
      const page = initial?.assignments.get(cursor)
      if (initial === null || page === undefined || page.pending) return
      const update = (result: FleetListResult, next: AssignmentRead) => {
        publishFleet({
          ...result,
          assignments: new Map(result.assignments).set(cursor, next),
        })
      }
      const pending = { ...page, pending: true }
      update(initial, pending)
      let settled: AssignmentRead
      try {
        const response = await readFleetEvidence(() =>
          policyAssignmentStateAPI.read(page.endpointIds, options),
        )
        settled = {
          ...page,
          pending: false,
          failure: null,
          data: { response, readAt: new Date().toISOString() },
        }
      } catch (error) {
        const failure =
          toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
        settled = { ...page, pending: false, failure }
      }
      const result = currentFleet()
      if (result !== null && result.assignments.get(cursor) === pending)
        update(result, settled)
    },
    [currentFleetRead, publishFleet, readFleetEvidence],
  )
  const viewPreferences = useDeviceViewPreferences(
    sessionScope.epoch,
    operator,
    canShowFleet,
    hasCapability('governance.mutate'),
  )
  const preferences = viewPreferences.preferences
  const storedColumns = preferences?.columns ?? null
  const urlColumnKeys = useMemo(
    () =>
      fleetColumnsFromSearchParams(
        searchParameters,
        storedColumns ?? (triage ? triageDefaultColumns.join(',') : null),
      ),
    [searchParameters, storedColumns, triage],
  )
  const [columnChoice, setColumnChoice] = useState<{
    readonly search: URLSearchParams
    readonly epoch: number
    readonly keys: readonly FleetColumnKey[]
  } | null>(null)
  const visibleColumnKeys =
    columnChoice?.search === searchParameters &&
    columnChoice.epoch === sessionScope.epoch
      ? columnChoice.keys
      : urlColumnKeys
  const savedViews = preferences?.views ?? []
  const [viewName, setViewName] = useState({ epoch: -1, name: '' })
  const savedViewName =
    viewName.epoch === sessionScope.epoch ? viewName.name : ''
  const setSavedViewName = (name: string) =>
    setViewName({ epoch: sessionScope.epoch, name })
  const linuxOnly =
    fleetFilters.platform === 'linux' ||
    (scopedGroup !== null && linuxOnlyGroup(scopedGroup))
  const agentOnly =
    appleMDMDisabled || linuxOnly || fleetFiltersAreAgentOnly(fleetFilters)
  const includesMDMOnly =
    !agentOnly &&
    (fleetFilters.management === undefined || fleetFilters.management === 'mdm')
  const includesADE =
    !triage &&
    canShowFleetWideEvidence &&
    !agentOnly &&
    groupID === null &&
    fleetFilters.retired !== true &&
    fleetFilters.liveness === undefined &&
    (fleetFilters.management === undefined ||
      fleetFilters.management === 'ade-pending')
  // Leave the default landing read incremental. The requested cross-channel
  // order cannot be settled until all its contributing sources reach the end.
  const sortAcrossPages =
    fleetFilters.sort !== 'placement' &&
    (fleetFilters.sort !== 'createdAt' ||
      fleetFilters.explicitSort === true ||
      fleetFilters.direction === 'asc')
  const sortCanAdvance =
    sortAcrossPages &&
    canShowFleet &&
    (groupID === null || scopedGroup !== null)
  const includesAgents =
    fleetFilters.management !== 'mdm' &&
    fleetFilters.management !== 'ade-pending'
  const mdmListState = fleetFilters.retired === true ? 'retired' : 'active'
  // Give React's compiler an explicitly primitive dependency for both pagers.
  const fleetSearch =
    fleetFilters.search === undefined
      ? undefined
      : String(fleetFilters.search.trim())
  const sourceSearch = triage ? undefined : fleetSearch
  const readMDMPage = useCallback(
    async (cursor?: string) => {
      const page = await readFleetEvidence(() =>
        ownerApi.getMDMEnrolments({
          cursor,
          state: mdmListState,
          search: sourceSearch,
        }),
      )
      return { items: page.enrolments, nextCursor: page.nextCursor }
    },
    [sourceSearch, mdmListState, readFleetEvidence],
  )
  const readADE = useCallback(
    (cursor?: string) =>
      readFleetEvidence(() => readADEPage(cursor, fleetSearch)),
    [fleetSearch, readFleetEvidence],
  )
  // A fresh primary read starts clean source pagers, not the denied ones.
  const pagerReadScope = useMemo(
    () => ({ sessionIdentity, generation: readAccess.generation }),
    [sessionIdentity, readAccess.generation],
  )
  const mdmPager = useDeviceSourcePager(
    pagerReadScope,
    secondaryRefresh,
    canShowFleet && !appleMDMDisabled,
    readMDMPage,
    mdmRowID,
    'MDM-only devices',
    includesMDMOnly
      ? sortCanAdvance
        ? agentPageLimit
        : restoreMDMPages
      : undefined,
  )
  const adePager = useDeviceSourcePager(
    pagerReadScope,
    secondaryRefresh,
    !triage && canShowFleetWideEvidence && !appleMDMDisabled,
    readADE,
    adeRowID,
    'ADE records',
    includesADE
      ? sortCanAdvance
        ? agentPageLimit
        : restoreADEPages
      : undefined,
  )
  const scopedReadAPI = useMemo((): OwnerApiClient => {
    function getMDMEnrolment(
      id: string,
      options: ConsoleReadOptions & {
        readonly view: 'eligibility'
        readonly signal?: AbortSignal
      },
    ): Promise<MDMFleetEnrolmentEligibility>
    function getMDMEnrolment(
      id: string,
      options?: ConsoleReadOptions & {
        readonly returnToServiceChoices?: true
        readonly signal?: AbortSignal
      },
    ): Promise<MDMFleetEnrolmentDetail>
    function getMDMEnrolment(
      id: string,
      options?: ConsoleReadOptions & {
        readonly view?: 'eligibility'
        readonly returnToServiceChoices?: true
        readonly signal?: AbortSignal
      },
    ): Promise<MDMFleetEnrolmentDetail | MDMFleetEnrolmentEligibility> {
      return readFleetEvidence(() =>
        options?.view === 'eligibility'
          ? ownerApi.getMDMEnrolment(id, options)
          : ownerApi.getMDMEnrolment(id, options),
      )
    }
    return {
      ...ownerApi,
      getDevice: (id) => readFleetEvidence(() => ownerApi.getDevice(id)),
      getDeviceMDMIdentity: (id) =>
        readFleetEvidence(() => ownerApi.getDeviceMDMIdentity(id)),
      getMDMEnrolment,
      getMDMCommandHistory: (id, query) =>
        readFleetEvidence(() => ownerApi.getMDMCommandHistory(id, query)),
      listDevices: (query) =>
        readFleetEvidence(() => ownerApi.listDevices(query)),
      getMDMDeclarationDrift: (cursor) =>
        readFleetEvidence(() => ownerApi.getMDMDeclarationDrift(cursor)),
    }
  }, [readFleetEvidence])
  // Only a rule that uses an enrolment link or a verdict can change which
  // rows survive the filter. A compliance sort also needs the whole index.
  const needsFleetPosture =
    triage ||
    fleetFilters.sort === 'compliance' ||
    fleetFilters.compliance?.key.startsWith('posture.') === true ||
    fleetFilters.compliance?.key === baselineDriftRule.key
  const postureScope = [sessionScope.epoch, readAccess.generation]
  const fleetPosture = usePostureQuery(
    canShowFleetWideEvidence && needsFleetPosture ? 'fleet' : null,
    postureScope,
    readFleetEvidence,
  )
  // The filter and bulk actions use the directory even when the table
  // does not show the membership column.
  const showMembership = visibleColumnKeys.includes('groups')
  const groupQuery = useConsoleQuery({
    key: JSON.stringify([
      canShowFleet && canReadGroups,
      showMembership,
      sessionScope.epoch,
      readAccess.generation,
    ]),
    load: () =>
      canShowFleet && canReadGroups
        ? loadGroupMembership(
            deviceGroupsAPI,
            showMembership ? undefined : () => false,
            groupDirectoryPageLimit,
          )
        : Promise.resolve(null),
  })
  const waveTotalsQuery = useMigrationWaveTotals(
    canShowFleetWideEvidence && !triage && !linuxOnly,
    sessionScope.epoch,
    readAccess.generation,
  )
  const [lastRead, setLastRead] = useState<Date | null>(null)
  const [extended, setExtended] = useState(false)
  const loadDevices = useCallback(
    async (
      append = false,
      cursor: string | null = null,
      recheck = false,
      options?: ConsoleReadOptions,
    ) => {
      const { queryKey, sessionEpoch } = fleetRequest.current
      if (
        queryKey === null ||
        sessionEpoch === null ||
        !currentFleetRead() ||
        (!recheck &&
          readAccessRef.current.refusal?.sessionEpoch === sessionEpoch) ||
        (append && fleetResponse.current?.queryKey !== queryKey)
      )
        return
      const request = ++fleetRequest.current.generation
      if (append) setIncrementalLoading(true)
      else if (!options?.background) setLoadState('loading')
      setFleetFailure(null)
      try {
        const query = new URLSearchParams(queryKey)
        const agentFilters = fleetFiltersFromSearchParams(
          query,
          query.get('canReadRing') === 'true',
          query.get('canReadReleases') === 'true',
          query.get('canReadVulnerabilities') === 'true',
          query.get('canReadMetadata') === 'true',
          query.get('canReadGroups') === 'true',
        )
        const response = await ownerApi.listDevices(
          {
            ...agentFilters,
            filters: fleetFiltersToAPIParameters(agentFilters),
            ...(append && cursor !== null ? { cursor } : {}),
          },
          options,
        )
        if (
          !fleetListRequestIsCurrent(request, fleetRequest.current.generation)
        )
          return
        if (
          append &&
          livenessEvaluationRef.current !== null &&
          !sameLivenessEvaluation(
            livenessEvaluationRef.current,
            response.livenessEvaluation,
          )
        )
          throw ConsoleAPIError.invalidResponse()
        const before = fleetResponse.current
        const previous = before?.queryKey === queryKey ? before : null
        const assignments = new Map(
          canReadFleetWideEvidence && append
            ? previous?.assignments
            : undefined,
        )
        if (canReadFleetWideEvidence)
          assignments.set(cursor, {
            endpointIds: response.items.map((device) => device.id),
            data: append
              ? null
              : (previous?.assignments.get(null)?.data ?? null),
            pending: false,
            failure: null,
          })
        publishFleet({
          queryKey,
          pagesRead: append ? (previous?.pagesRead ?? 0) + 1 : 1,
          checkInWindow: response.checkInWindow,
          readOnlyFields: response.readOnlyFields ?? [],
          rows: append
            ? mergeDevices(previous?.rows ?? [], response.items)
            : response.items,
          assignments,
        })
        setLastRead(new Date())
        setExtended(append)
        setNextCursor(response.nextCursor)
        livenessEvaluationRef.current = response.livenessEvaluation
        setLivenessEvaluation(response.livenessEvaluation)
        if (readAccessRef.current.refusal !== null) {
          const next = { ...readAccessRef.current, refusal: null }
          readAccessRef.current = next
          setReadAccess(next)
        }
        setLoadState('ready')
        if (
          canReadFleetWideEvidence &&
          (!options?.background || !document.hidden)
        )
          await readAssignments(cursor, options)
      } catch (error) {
        const failure =
          toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
        if (consoleAPIErrorIsPermission(failure)) {
          retireFleetRead(failure)
          return
        }
        if (
          !fleetListRequestIsCurrent(request, fleetRequest.current.generation)
        )
          return
        if (
          fleetResponse.current?.queryKey === queryKey &&
          fleetResponse.current.rows.length > 0
        ) {
          setLoadState('partial-failed')
        } else {
          setNextCursor(null)
          setLoadState('failed')
        }
        setFleetFailure({
          queryKey,
          error: failure,
          cursor: append ? cursor : null,
        })
      } finally {
        if (fleetListRequestIsCurrent(request, fleetRequest.current.generation))
          setIncrementalLoading(false)
      }
    },
    [
      canReadFleetWideEvidence,
      currentFleetRead,
      publishFleet,
      readAssignments,
      retireFleetRead,
    ],
  )

  useEffect(() => {
    if (!canReadFleet) return
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled && fleetRequest.current.queryKey === fleetQueryKey)
        void loadDevices()
    })
    return () => {
      cancelled = true
    }
  }, [canReadFleet, fleetQueryKey, loadDevices])

  // A rule filter and an explicit derived sort share the same bounded agent
  // continuation. Never start two independent reads for the same cursor.
  const complianceEvidence = useComplianceEvidence(
    fleetFilters.compliance?.key,
    canShowFleet,
    scopedReadAPI,
  )
  const agentAutoKey = JSON.stringify([
    fleetQueryKey,
    readAccess.generation,
    secondaryRefresh,
  ])
  const [agentAuto, setAgentAuto] = useState({ key: agentAutoKey, pages: 0 })
  const agentAutoPages = agentAuto.key === agentAutoKey ? agentAuto.pages : 0
  const complianceFilterActive = fleetFilters.compliance !== undefined
  const showingFleetQuery = fleetListResponseMatchesQuery(
    deviceResult?.queryKey ?? null,
    fleetQueryKey,
  )
  const activeFleetFailure =
    fleetFailure?.queryKey === fleetQueryKey ? fleetFailure : null
  const fleetMessage =
    activeFleetFailure === null
      ? ''
      : consoleAPIErrorMessage(activeFleetFailure.error, 'read')
  const complianceAgentsStillReading = complianceAgentsPending(
    {
      active: complianceFilterActive,
      hasMore: nextCursor !== null,
      listState: loadState,
      listMessage: fleetMessage,
      autoPagesRead: agentAutoPages,
    },
    agentPageLimit,
  )
  const autoReadAgents =
    complianceFilterActive || (sortCanAdvance && includesAgents)
  const pagesRead = showingFleetQuery ? (deviceResult?.pagesRead ?? 0) : 0
  const replayAgentPage = includesAgents && pagesRead < restoreAgentPages
  const pauseList =
    extended ||
    selectedDeviceIDs.length > 0 ||
    autoReadAgents ||
    replayAgentPage
  useConsolePoll(
    (options) => loadDevices(false, null, false, options),
    canShowFleet &&
      includesAgents &&
      showingFleetQuery &&
      !pauseList &&
      !incrementalLoading &&
      loadState !== 'loading',
  )
  useEffect(() => {
    if (
      !canShowFleet ||
      (!replayAgentPage &&
        (!autoReadAgents ||
          !mayReadAnotherAgentPage(agentAutoPages, agentPageLimit))) ||
      nextCursor === null ||
      loadState !== 'ready' ||
      incrementalLoading ||
      fleetMessage !== '' ||
      !showingFleetQuery
    )
      return
    setAgentAuto({ key: agentAutoKey, pages: agentAutoPages + 1 })
    void loadDevices(true, nextCursor)
  }, [
    agentAutoKey,
    agentAutoPages,
    autoReadAgents,
    canShowFleet,
    replayAgentPage,
    fleetMessage,
    incrementalLoading,
    loadDevices,
    loadState,
    nextCursor,
    showingFleetQuery,
  ])

  const posture = freshEvidence(fleetPosture.state)
  const groups = freshEvidence(groupQuery.state)
  const shownSecondary = visibleSecondarySources(
    {
      loaded:
        !canShowFleetWideEvidence ||
        !needsFleetPosture ||
        !evidencePending(fleetPosture.state),
      compliance: posture?.index ?? null,
      groups: groups?.byEndpoint ?? null,
      mdmGroups: groups?.byEnrolment ?? null,
      groupList: groups?.groups ?? [],
      notes: [
        ...(posture?.complete === false
          ? [
              triage
                ? 'Compliance covers part of the fleet only. Missing verdicts are not confirmed.'
                : 'Compliance covers part of the fleet only; devices outside it show Not evaluated.',
            ]
          : []),
        ...(groups?.directoryTruncated === true
          ? [
              `Group choices are limited to the first ${groups.groups.length} groups. Search Groups to find another group.`,
            ]
          : []),
        ...(showMembership && groups?.truncated === true
          ? ['Group membership covers the first groups only.']
          : []),
      ],
      mdm: mdmPager.data?.items ?? [],
      ade: adePager.data?.items ?? [],
    },
    canReadFleet,
    canReadGroups,
  )
  const secondaryControls = [
    {
      subject: 'MDM-only devices',
      depth: 'mdmPages' as const,
      pager: mdmPager,
      visible: includesMDMOnly,
    },
    {
      subject: 'ADE records',
      depth: 'adePages' as const,
      pager: adePager,
      visible: includesADE,
    },
  ].filter(({ visible }) => visible)
  const moreSecondaryRows = secondaryControls.some(
    ({ pager }) => pager.data != null && pager.data.nextCursor !== null,
  )
  const awaitingOtherChannels = secondaryControls.some(
    ({ pager: { state } }) =>
      state.status === 'loading' ||
      (state.status === 'ready' && state.refreshing),
  )
  const staleSecondary = secondaryControls.some(({ pager: { state } }) =>
    sourceRowsAreStale(state),
  )
  const otherChannelFailed = secondaryControls.some(
    ({ pager }) =>
      pager.state.status === 'error' || pager.state.status === 'partial',
  )
  const hasUnreadDevicePages =
    (includesAgents && nextCursor !== null) || moreSecondaryRows
  const sortIncomplete =
    sortAcrossPages &&
    (hasUnreadDevicePages ||
      awaitingOtherChannels ||
      staleSecondary ||
      otherChannelFailed ||
      (includesAgents && (!showingFleetQuery || loadState !== 'ready')))
  const complianceSortIncomplete =
    fleetFilters.sort === 'compliance' && posture?.complete !== true
  const enrichmentPending =
    !shownSecondary.loaded ||
    (canReadGroups && evidencePending(groupQuery.state))
  // Each channel can list rows before the others finish and after they fail.
  const loadedRows = mergeAllDevices({
    agents: showingFleetQuery
      ? devices.filter(
          (device) =>
            (device.retiredAt != null) === (fleetFilters.retired === true),
        )
      : [],
    mdm: shownSecondary.mdm,
    ade: triage ? [] : shownSecondary.ade,
    adeIdentity: 'enrolment-only',
    compliance: shownSecondary.compliance,
    groups: shownSecondary.groups,
    mdmGroups: shownSecondary.mdmGroups,
    groupMembershipPartial: groups?.truncated,
  })
  const candidates = filterDeviceCandidates(
    loadedRows,
    {
      platform: fleetFilters.platform,
      management: fleetFilters.management,
      liveness: fleetFilters.liveness,
      retired: fleetFilters.retired,
      user: fleetFilters.user,
      ...(fleetFilters.osVersion?.trim()
        ? { osVersion: fleetFilters.osVersion }
        : {}),
      supervised: fleetFilters.supervised,
      enrolmentType: fleetFilters.enrolmentType,
      agentOnly,
    },
    showingFleetQuery ? livenessEvaluation : null,
  )
  const filteredRows = !triage
    ? sortAllDevices(candidates, fleetFilters.sort, fleetFilters.direction)
    : sortAcrossPages || fleetFilters.sort === 'placement'
      ? sortAllDevices(
          triageRows(candidates, triageFilter, fleetSearch ?? ''),
          fleetFilters.sort,
          fleetFilters.direction,
        )
      : triageRows(candidates, triageFilter, fleetSearch ?? '')
  const assignments = showingFleetQuery ? deviceResult?.assignments : undefined
  const assignmentFailures = [...(assignments ?? [])].filter(
    ([, page]) => page.failure !== null,
  )
  const assignmentFailure = assignmentFailures[0]?.[1].failure ?? null
  const fleetRefreshIncomplete =
    loadState === 'loading' ||
    (activeFleetFailure !== null && activeFleetFailure.cursor === null)
  const countRead = assignments?.get(null)
  const countObservation = countRead?.data ?? null
  const policyAssignmentStates = new Map<string, PolicyAssignmentState>()
  const staleAssignments = new Set<string>()
  for (const page of assignments?.values() ?? []) {
    for (const item of page.data?.response.items ?? []) {
      policyAssignmentStates.set(item.endpointId, item.state)
      if (fleetRefreshIncomplete || page.pending || page.failure !== null)
        staleAssignments.add(item.endpointId)
      else staleAssignments.delete(item.endpointId)
    }
  }
  // Wait for the device-channel links before treating unmatched Macs as unknown.
  const driftLinksPending =
    fleetFilters.compliance?.key === baselineDriftRule.key &&
    (awaitingOtherChannels || enrichmentPending)
  // Until its evidence is read, a rule filter lists nothing rather than guess.
  const complianceRows =
    fleetFilters.compliance === undefined
      ? filteredRows
      : !driftLinksPending &&
          (complianceEvidence.status === 'idle' ||
            complianceEvidence.status === 'ready')
        ? filterByCompliance(
            filteredRows,
            fleetFilters.compliance,
            shownSecondary.compliance,
            complianceEvidence.evidence,
          )
        : []
  const groupScopeLoading =
    groupScope.state.status === 'loading' ||
    (groupScope.state.status !== 'error' && groupScope.state.refreshing)
  const groupScopeRetryable =
    scopedGroup === null &&
    !groupScopeLoading &&
    canReadGroupScope &&
    groupID !== null &&
    validateUUIDIdentifier(groupID) === null
  const groupEndpoints = new Set(scopedGroup?.revision.endpointIds)
  const groupEnrolments = new Set(
    scopedGroup?.revision.mdmMembers.map((member) => member.enrolmentId),
  )
  const changeShowHidden = (checked: boolean) => {
    setSearchParameters((current) => {
      const next = new URLSearchParams(current)
      if (checked) next.set('showHidden', '1')
      else next.delete('showHidden')
      next.delete(sortedDisplayPageParam)
      return next
    })
  }
  const belongsToScope = (row: AllDevicesRow) =>
    groupID === null ||
    (row.agent !== null && groupEndpoints.has(row.agent.id)) ||
    (row.mdm !== null && groupEnrolments.has(row.mdm.enrolmentId))
  const scopedRows = complianceRows.filter(belongsToScope)
  const loadedCount =
    groupID === null
      ? loadedRows.length
      : loadedRows.filter(belongsToScope).length
  // Mixed triage waits for both identities. A failed MDM read cannot block
  // an agent-only view where that source and its retry control are absent.
  const triageReady =
    showingFleetQuery && (!includesMDMOnly || mdmPager.data !== null)
  const { rows: displayedRows, hiddenCount } = triage
    ? { rows: triageReady ? scopedRows : [], hiddenCount: 0 }
    : applyInactivityVisibility(
        reconcileDeviceListRows(scopedRows),
        showHidden || fleetFilters.retired === true,
      )
  // This is a display position in authorised rows already read, not a source
  // cursor. Do not fetch more to reach it or discard it on a short first read.
  const rawPage = searchParameters.get(sortedDisplayPageParam) ?? ''
  const pageNumber = /^[1-9]\d*$/.test(rawPage) ? Number(rawPage) : 1
  const requestedPage = Number.isSafeInteger(pageNumber) ? pageNumber : 1
  const displayPageSize = sortAcrossPages
    ? sortedDisplayPageSize
    : incrementalDisplayPageSize
  const pageCount = Math.max(
    1,
    Math.ceil(displayedRows.length / displayPageSize),
  )
  const displayPage = Math.min(requestedPage, pageCount)
  const pageStart = (displayPage - 1) * displayPageSize
  // Bound mounted rows after source pages are restored. Matching exports and
  // bulk reviews still use the full authorised result and its completeness.
  const pageRows =
    pageCount > 1
      ? displayedRows.slice(pageStart, pageStart + displayPageSize)
      : displayedRows
  // Choose the targets after filtering, reconciliation, inactivity and
  // pagination. A pending ADE record has no enrolment to evaluate.
  const targets: PostureTarget[] = []
  const waitingForIdentities =
    (includesAgents && !showingFleetQuery && loadState === 'loading') ||
    (includesMDMOnly && mdmPager.state.status === 'loading')
  if (
    canShowFleetWideEvidence &&
    !waitingForIdentities &&
    !needsFleetPosture &&
    visibleColumnKeys.includes('compliance')
  ) {
    for (const row of pageRows) {
      if (row.agent !== null) targets.push(['deviceId', row.agent.id])
      else if (row.mdm !== null)
        targets.push(['enrolmentId', row.mdm.enrolmentId])
    }
  }
  const visiblePosture = usePostureQuery(
    targets.length > 0 ? targets : null,
    postureScope,
    readFleetEvidence,
  )
  if (showSuggestions) return <SuggestedLinksPage key={sessionScope.epoch} />
  if (!canReadFleet) return <PermissionDenied />
  if (activeFleetRefusal !== null) {
    return (
      <ListPage
        actions={views}
        title="All devices"
        toolbarActions={
          <Button
            variant="ghost"
            loading={loadState === 'loading'}
            onClick={() => void loadDevices(false, null, true)}
          >
            {loadState === 'loading' ? 'Refreshing…' : 'Refresh'}
          </Button>
        }
      >
        <DataErrorState
          subject="fleet"
          failure={activeFleetRefusal.failure}
          unchanged="Nothing on the server was changed."
        />
      </ListPage>
    )
  }

  const postureQuery = needsFleetPosture ? fleetPosture : visiblePosture
  const visibleIndex = freshEvidence(visiblePosture.state)?.index
  const triageCoverage =
    posture === null ? 'unavailable' : posture.complete ? 'complete' : 'partial'
  const visibleRows =
    visibleIndex === undefined
      ? pageRows
      : pageRows.map((row) => ({
          ...row,
          complianceValue:
            (row.agent !== null
              ? visibleIndex.byDeviceId.get(row.agent.id)
              : row.mdm !== null
                ? visibleIndex.byEnrolmentId.get(row.mdm.enrolmentId)
                : undefined
            )?.state ?? null,
        }))
  const changeDisplayPage = (page: number) => {
    setSearchParameters((current) => {
      const next = new URLSearchParams(current)
      if (page === 1) next.delete(sortedDisplayPageParam)
      else next.set(sortedDisplayPageParam, String(page))
      return next
    })
  }
  // ADE-only rows cannot be hidden for inactivity. Agent and MDM rows can,
  // so an unread source must not look like a fresh zero.
  const missingAgentRows = !showingFleetQuery
  const missingMDMRows = includesMDMOnly && mdmPager.data === null
  const mdmCountStale =
    includesMDMOnly &&
    'stale' in mdmPager.state &&
    mdmPager.state.stale === true
  let hiddenCountLabel: string
  if (
    (needsFleetPosture &&
      shownSecondary.loaded &&
      posture?.complete !== true) ||
    (complianceFilterActive && complianceEvidence.status === 'failed') ||
    (missingAgentRows && activeFleetFailure !== null) ||
    (missingMDMRows && mdmPager.state.status !== 'loading')
  ) {
    hiddenCountLabel = 'count unavailable'
  } else if (
    missingAgentRows ||
    missingMDMRows ||
    !shownSecondary.loaded ||
    complianceEvidence.status === 'loading' ||
    driftLinksPending
  ) {
    hiddenCountLabel = 'count loading'
  } else {
    const stale = fleetRefreshIncomplete || mdmCountStale
    hiddenCountLabel = `${hiddenCount} in loaded results${stale ? ', stale' : ''}`
  }
  const complianceNotice =
    fleetFilters.compliance === undefined
      ? ''
      : complianceFilterNotice({
          key: fleetFilters.compliance.key,
          evidence: complianceEvidence,
          agentsPending: complianceAgentsStillReading,
          hasMoreAgents: nextCursor !== null,
          agentsLoaded: devices.length,
          posture: !shownSecondary.loaded
            ? 'loading'
            : shownSecondary.compliance === null
              ? 'unavailable'
              : 'loaded',
        })
  const exportedColumnKeys = orderedFleetColumns(visibleColumnKeys).filter(
    (key) => canReadRing || key !== 'updateRing',
  )
  const matchingDeviceColumns = exportedColumnKeys.flatMap(matchingAgentColumn)
  // The server can reproduce agent filters and inactivity visibility, not
  // the combined view or filters applied only after joining browser rows.
  const matchingAgentView =
    !triage &&
    canShowFleet &&
    agentOnly &&
    groupID === null &&
    (linuxOnly || fleetFilters.platform === undefined) &&
    fleetFilters.management === undefined &&
    fleetFilters.compliance === undefined
  const selectedRows = displayedRows.filter(
    (row) =>
      row.selectable &&
      row.platformValue !== null &&
      selectedDeviceIDs.includes(row.key),
  )
  const displayedSelection = new Set(selectedRows.map(({ key }) => key))
  const hiddenSelection = checkedDevices
    .filter(({ key }) => !displayedSelection.has(key))
    .map((row) => ({ ...row, reason: 'Outside the current results.' }))
  const selectedPlatform = selectedRows[0]?.platformValue
  const selectionReview = JSON.stringify([
    selectionScope,
    fleetQueryKey,
    selectedDeviceIDs,
    hiddenSelection.map(({ key }) => key),
  ])
  const showMore = moreForSelection === selectionReview
  const reloadAll = async () => {
    if (!currentFleetRead()) return
    if (sourceDepthParameters.some((key) => searchParameters.has(key)))
      setSearchParameters(withoutSourceDepth, { replace: true })
    if (groupID !== null) groupScope.reload()
    // Older MDM reads may still be settling; they cannot populate the new cache.
    setMDMTargetCache(new Map())
    setRefresh((current) => ({
      secondaryRefresh: current.secondaryRefresh + 1,
      resetEntry: location.key,
    }))
    if (canShowFleetWideEvidence) postureQuery.reload()
    if (canShowFleetWideEvidence && !triage && !linuxOnly)
      waveTotalsQuery.reload()
    if (canReadGroups) groupQuery.reload()
    await loadDevices()
  }
  const hasActiveFleetFilters =
    fleetHasActiveFilters(fleetFilters) || (triage && triageFilter !== 'all')
  const hasNonGroupFleetFilters = fleetHasActiveFilters({
    ...fleetFilters,
    group: undefined,
  })
  const bulkResultLabel =
    groupID === null
      ? hasActiveFleetFilters
        ? 'the current filter result'
        : null
      : scopedGroup === null
        ? null
        : `${hasNonGroupFleetFilters ? 'filtered ' : ''}group: ${scopedGroup.group.name} (matching devices only)`
  const bulkResultComplete =
    loadState === 'ready' &&
    showingFleetQuery &&
    activeFleetFailure === null &&
    nextCursor === null &&
    !incrementalLoading &&
    !moreSecondaryRows &&
    !awaitingOtherChannels &&
    !staleSecondary &&
    !otherChannelFailed &&
    complianceNotice === ''
  const coverage =
    scopedGroup && !triage
      ? groupCoverage(
          scopedGroup,
          scopedRows,
          displayedRows,
          hasNonGroupFleetFilters,
          bulkResultComplete,
        )
      : null
  // The empty state counts a group scope among the filters it names, so
  // clearing them clears that scope too.
  const clearFleetFilters = () => {
    const next = fleetFiltersToSearchParams(
      { sort: 'createdAt', direction: 'desc' },
      searchParameters,
    )
    if (triage) next.delete('filter')
    setSearchParameters(next)
  }

  const changeColumns = (columns: readonly FleetColumnKey[]) => {
    const chosen = columns.length === 0 ? defaultFleetColumnKeys : columns
    // Update the controlled checkbox in this event, before the router's
    // transition commits. The new URL then takes over, even without a save.
    setColumnChoice({
      search: searchParameters,
      epoch: sessionScope.epoch,
      keys: chosen,
    })
    // Keep this browser's URL usable even when the server is unavailable.
    setSearchParameters((current) => {
      const next = fleetColumnsToSearchParams(chosen, current)
      if (!next.has('columns')) next.set('columns', chosen.join(','))
      return next
    })
    if (preferences !== null)
      void viewPreferences.save({
        columns: chosen.join(','),
        views: savedViews,
      })
  }
  const storeSavedViews = (views: readonly PersonalDeviceView[]) =>
    viewPreferences.save({ columns: storedColumns, views })
  const uploadBrowserViews = async () => {
    if (preferences === null || viewPreferences.browser === null) return
    const browser = viewPreferences.browser
    const browserColumns = parseFleetColumns(browser.columns)
    const browserViews = browser.views.map(({ name, query }) => {
      const parameters = new URLSearchParams(query)
      return {
        name,
        query: deviceViewQuery(
          parameters,
          fleetColumnsFromSearchParams(parameters, browser.columns),
        ),
      }
    })
    const next = mergeBrowserDeviceViews(
      preferences,
      browserColumns.length === 0 ? null : browserColumns.join(','),
      browserViews,
    )
    if (
      (next.views.length === savedViews.length &&
        next.columns === storedColumns) ||
      (await viewPreferences.save(next))
    )
      viewPreferences.reviewBrowser()
  }

  const ringLocked = deviceResult?.readOnlyFields.includes('updateRing')
  const checkInWindow = showingFleetQuery
    ? deviceResult?.checkInWindow
    : undefined
  // Rebuild the return only from controls this session can use and pages that
  // have finished loading. The API cursors stay with their source readers.
  const initialReturn = triage
    ? new URLSearchParams({ view: 'triage' })
    : new URLSearchParams()
  if (triage && triageFilter !== 'all')
    initialReturn.set('filter', triageFilter)
  const returnQuery = fleetFiltersToSearchParams(fleetFilters, initialReturn)
  if (fleetFilters.search?.trim() === '') returnQuery.delete('search')
  if (!triage && showHidden) returnQuery.set('showHidden', '1')
  if (displayPage > 1)
    returnQuery.set(sortedDisplayPageParam, String(displayPage))
  for (const [source, depth] of [
    [
      'agentPages',
      includesAgents && showingFleetQuery
        ? Math.min(restoreAgentPages, pagesRead)
        : 1,
    ],
    [
      'mdmPages',
      includesMDMOnly ? Math.min(restoreMDMPages, mdmPager.pagesRead) : 1,
    ],
    [
      'adePages',
      includesADE ? Math.min(restoreADEPages, adePager.pagesRead) : 1,
    ],
  ] as const)
    if (depth > 1) returnQuery.set(source, String(depth))
  const linkedColumns = parseFleetColumns(searchParameters.get('columns'))
  if (linkedColumns.length > 0)
    returnQuery.set('columns', linkedColumns.join(','))
  const canShareReturn = returnQuery.size > (triage ? 1 : 0)
  const deviceTable =
    visibleRows.length > 0 ? (
      <DeviceTable
        canOpenGroup={canOpenGroup}
        fleetSearch={returnQuery.toString()}
        canShareReturn={canShareReturn}
        triage={triage}
        triageCoverage={triageCoverage}
        matchingRows={displayedRows}
        rows={visibleRows}
        checkInWindow={checkInWindow}
        policyAssignmentStates={policyAssignmentStates}
        staleAssignments={staleAssignments}
        canReadRing={canReadRing}
        canManageRing={canManageRing && !ringLocked}
        canSelect={canSelect}
        selectedKeys={selectedDeviceIDs}
        selectedPlatform={canReviewMixed ? undefined : selectedPlatform}
        onSelectionChange={setSelectedDeviceIDs}
        busy={loadState === 'loading' || incrementalLoading}
        visibleColumnKeys={visibleColumnKeys}
        sort={{
          key: fleetFilters.sort,
          direction:
            fleetFilters.direction === 'asc' ? 'ascending' : 'descending',
        }}
        onSortChange={(sort) =>
          setSearchParameters(
            fleetFiltersToSearchParams(
              {
                ...fleetFilters,
                sort: sort.key,
                explicitSort: true,
                direction: sort.direction === 'ascending' ? 'asc' : 'desc',
              },
              searchParameters,
            ),
          )
        }
        onRingChanged={() => loadDevices()}
      />
    ) : null

  const moreActions = (
    <details data-console-menu className="fleet-tools">
      <summary className={fleetDisclosureClassName}>More actions</summary>
      <div className="fleet-tools__menu">
        {canReview ? (
          <Link to="/devices?suggestedLinks=1">
            Review suggested device links
          </Link>
        ) : null}
        {consoleLinkVisible('mdm-enrolments', session) &&
        hasFleetCapability('mdm.enrolment-links.manage') ? (
          <Link to={enrolmentLinksHref}>Manage enrolment links</Link>
        ) : null}
        {consoleLinkVisible('device-details', session) ? (
          <Link to={consoleHref('device-details')}>
            Import or export device metadata CSV
          </Link>
        ) : null}
        {hasCapability('endpoint.update.read') ||
        hasCapability('diagnostics.manage') ? (
          <Link to={consoleHref('diagnostics-level')}>
            Device diagnostics settings
          </Link>
        ) : null}
        {triage ? (
          <p>
            Triage includes inactive MDM enrolments and excludes pending
            automated enrolments.
          </p>
        ) : (
          <label>
            <input
              type="checkbox"
              checked={showHidden}
              onChange={(event) =>
                changeShowHidden(event.currentTarget.checked)
              }
            />{' '}
            Show hidden ({hiddenCountLabel})
          </label>
        )}
      </div>
    </details>
  )

  const currentViewQuery = deviceViewQuery(searchParameters, visibleColumnKeys)
  const currentViewName = [
    ...savedViews,
    ...(preferences?.sharedViews ?? []),
  ].find(({ query }) => query === currentViewQuery)?.name
  const inventoryTools = (
    <div
      className="fleet-page__header-actions"
      role="group"
      aria-label="Device list actions"
    >
      <SavedViewsMenu
        id="fleet-saved-view-name"
        menuGroup="devices-toolbar-menu"
        limits={deviceViewLimits}
        views={savedViews}
        currentName={currentViewName}
        ready={preferences !== null}
        busy={viewPreferences.busy}
        unavailable={viewPreferences.unavailable}
        notice={viewPreferences.notice}
        sharing={{
          canShare: viewPreferences.canShare,
          sharedViews: viewPreferences.canShare
            ? (preferences?.sharedViews ?? [])
            : [],
          onShare: (selected) =>
            void storeSavedViews(
              savedViews.map((view) =>
                view.name === selected.name
                  ? { ...view, shared: !view.shared }
                  : view,
              ),
            ),
          offerUpload: viewPreferences.browser !== null,
          onUpload: () => void uploadBrowserViews(),
          onDeclineUpload: viewPreferences.reviewBrowser,
        }}
        name={savedViewName}
        onNameChange={setSavedViewName}
        onSave={async () => {
          const next = saveView(
            savedViews,
            savedViewName,
            currentViewQuery,
          ).map((view) => ({
            ...view,
            shared: 'shared' in view && view.shared === true,
          }))
          if (await storeSavedViews(next)) setSavedViewName('')
        }}
        onOpen={(view) => setSearchParameters(new URLSearchParams(view.query))}
        onDelete={(view) =>
          void storeSavedViews(deleteView(savedViews, view.name))
        }
      />

      {moreActions}
      <ListControls>
        <ColumnPicker
          visibleColumnKeys={visibleColumnKeys}
          canReadRing={canReadRing}
          saving={
            viewPreferences.busy ||
            (preferences === null && !viewPreferences.unavailable)
          }
          notice={
            viewPreferences.unavailable
              ? 'Column changes apply to this URL only while preferences are unavailable.'
              : preferences === null
                ? 'Loading saved columns…'
                : viewPreferences.notice
          }
          onChange={changeColumns}
        />
        <details
          data-console-menu
          className="fleet-tools"
          name="devices-toolbar-menu"
        >
          <summary className={fleetDisclosureClassName}>
            <Icon name="download" size={16} />
            Export
          </summary>
          <div className="fleet-tools__menu">
            <p>{`${visibleRows.length} ${visibleRows.length === 1 ? 'row' : 'rows'} on this page. Uses the selected columns.`}</p>
            <Button
              variant="secondary"
              icon="download"
              disabled={
                visibleRows.length === 0 ||
                awaitingOtherChannels ||
                staleSecondary
              }
              onClick={() => {
                if (!currentFleetRead()) return
                downloadFleetCSV(
                  allDevicesVisibleCSV(
                    visibleRows,
                    exportedColumnKeys,
                    policyAssignmentStates,
                    staleAssignments,
                    triage ? triageCoverage : undefined,
                  ),
                )
              }}
            >
              Download visible CSV
            </Button>
            {matchingAgentView ? (
              matchingDeviceColumns.length === exportedColumnKeys.length &&
              matchingDeviceColumns.length > 0 ? (
                <MatchingExportButton
                  input={{
                    model: 'devices',
                    query: consoleListPath('', {
                      ...fleetFilters,
                      filters: {
                        ...fleetFiltersToAPIParameters(fleetFilters),
                        showHidden: showHidden ? '1' : '',
                      },
                    }).slice(1),
                    columns: matchingDeviceColumns,
                  }}
                />
              ) : (
                <span>
                  To export all matching rows, select at least one supported
                  column. Download visible CSV keeps every selected column.
                  {matchingDeviceColumns.length < exportedColumnKeys.length
                    ? ` Remove unsupported selections: ${exportedColumnKeys
                        .filter((key) => matchingAgentColumn(key).length === 0)
                        .map((key) => fleetColumnLabels[key])
                        .join(', ')}.`
                    : ''}
                </span>
              )
            ) : null}
            {matchingAgentView ? null : (
              <p>
                All matching CSV is available for supported agent-only views.
              </p>
            )}
          </div>
        </details>
        <Button
          variant="ghost"
          icon="refresh"
          loading={loadState === 'loading'}
          onClick={() => {
            viewPreferences.reload()
            void reloadAll()
          }}
        >
          {loadState === 'loading' ? 'Refreshing…' : 'Refresh'}
        </Button>
      </ListControls>
    </div>
  )

  const readsIncomplete =
    activeFleetFailure !== null ||
    otherChannelFailed ||
    staleSecondary ||
    (groupID !== null && scopedGroup === null && !groupScopeLoading) ||
    (triage &&
      triageFilter === 'attention' &&
      shownSecondary.loaded &&
      posture?.complete !== true)
  const readsPending =
    (!showingFleetQuery && loadState !== 'failed') ||
    awaitingOtherChannels ||
    groupScopeLoading ||
    !shownSecondary.loaded ||
    incrementalLoading ||
    (complianceNotice !== '' && complianceEvidence.status === 'loading')
  const resultCount = `${loadedCount} loaded · ${displayedRows.length} matching${
    visibleRows.length < displayedRows.length
      ? ` · ${visibleRows.length} on this page`
      : ''
  }`
  return (
    <ListPage
      title="All devices"
      description={
        deviceGroupScoped
          ? 'Devices in your assigned groups.'
          : triage
            ? 'Enrolled devices for follow-up.'
            : 'Agent, MDM and Apple enrolment records.'
      }
      about="Open a device for inventory, compliance and activity. Triage prioritises enrolled devices and excludes pending Apple enrolments."
      filters={
        <FleetFilters
          views={views}
          filters={fleetFilters}
          triageFilter={triage ? triageFilter : undefined}
          onTriageFilterChange={setTriageFilter}
          linuxOnly={linuxOnly}
          canReadGroups={canReadGroups}
          canBrowseGroups={consoleLinkVisible('fleet-groups', session)}
          canReadMetadata={canReadMetadata}
          canReadRing={canReadRing}
          canReadReleases={canReadReleases}
          groups={shownSecondary.groupList}
          scopedGroup={scopedGroup?.group ?? null}
          onApply={(update, clearPreset) =>
            setSearchParameters((current) => {
              const next = fleetFiltersToSearchParams(
                update(
                  fleetFiltersFromSearchParams(
                    current,
                    canReadRing,
                    canReadReleases,
                    canReadVulnerabilities,
                    canReadMetadata,
                    canReadGroups,
                  ),
                ),
                current,
              )
              if (clearPreset) next.delete('filter')
              return next
            })
          }
        />
      }
      toolbarActions={inventoryTools}
    >
      <div className="fleet-page fleet-inventory">
        <p className="fleet-inventory__count" role="status">
          {triage && !triageReady && readsIncomplete
            ? 'Matching devices unavailable'
            : readsPending && (loadedCount === 0 || (triage && !triageReady))
              ? 'Reading devices…'
              : resultCount}
          {readsIncomplete
            ? ' · Incomplete results'
            : readsPending
              ? ' · Reading sources'
              : hasUnreadDevicePages
                ? ' · More available'
                : ''}
        </p>
        {triage ? (
          <p className="sr-only">Triage lists devices by follow-up priority.</p>
        ) : null}
        {groupID !== null ? (
          <Panel>
            {scopedGroup === null ? (
              <p role="status">
                {groupScopeLoading
                  ? 'Reading group membership.'
                  : 'Group membership is unavailable. No unscoped devices are shown.'}
              </p>
            ) : (
              <section aria-label="Group coverage">
                <p>
                  Group:{' '}
                  {canOpenGroup ? (
                    <Link
                      to={consoleHref('fleet-group-detail', {
                        groupId: scopedGroup.group.id,
                      })}
                    >
                      {scopedGroup.group.name}
                    </Link>
                  ) : (
                    scopedGroup.group.name
                  )}
                  {coverage ? (
                    <> · {coverage.summary}</>
                  ) : (
                    '. Only loaded devices in this membership revision are shown.'
                  )}
                </p>
                {typeof location.state?.groupRevision === 'number' &&
                location.state.groupRevision !==
                  scopedGroup.revision.revision ? (
                  <p role="status">
                    The group changed since you opened it. Review the current
                    membership.
                  </p>
                ) : null}
                {coverage && coverage.notes.length > 0 ? (
                  <details>
                    <summary>Why the record and device counts differ</summary>
                    <ul className="fleet-bulk-targets">
                      {coverage.notes.map((note, index) => (
                        <li key={index}>{note}</li>
                      ))}
                    </ul>
                  </details>
                ) : null}
              </section>
            )}
            {groupScopeRetryable ? (
              <Button variant="secondary" onClick={groupScope.reload}>
                Try again
              </Button>
            ) : null}
            <Button
              variant="ghost"
              onClick={() =>
                setSearchParameters((current) => {
                  const next = new URLSearchParams(current)
                  next.delete('group')
                  next.delete('groupId')
                  next.delete(sortedDisplayPageParam)
                  return next
                })
              }
            >
              Clear group filter
            </Button>
          </Panel>
        ) : null}

        {(loadState === 'loading' ||
          (loadState === 'ready' && awaitingOtherChannels)) &&
        displayedRows.length === 0 ? (
          <FleetLoading />
        ) : null}
        <section
          className="fleet-bulk-bar"
          aria-label={
            checkedDevices.length > 0
              ? 'Bulk actions for checked devices'
              : linuxOnly ||
                  triage ||
                  bulkResultLabel === null ||
                  !(canBulkRestart || canBulkShutdown || canBulkLostMode)
                ? undefined
                : 'Bulk MDM actions'
          }
          data-more={showMore ? 'open' : 'closed'}
        >
          {checkedDevices.length > 0 && hiddenSelection.length > 0 ? (
            <details>
              <summary>{`${hiddenSelection.length} checked ${hiddenSelection.length === 1 ? 'device' : 'devices'} outside these results`}</summary>
              <ul>
                {hiddenSelection.map(({ key, name }) => (
                  <li key={key}>{name}</li>
                ))}
              </ul>
            </details>
          ) : null}
          {checkedDevices.length > 0 && selectedRows.length === 0 ? (
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setSelectedDeviceIDs([])}
            >
              Clear selection
            </Button>
          ) : selectedRows.length > 0 ? (
            <DevicesBulkBar
              key={JSON.stringify([
                selectionReview,
                selectedRows.map((row) => [
                  row.key,
                  row.platformValue,
                  row.managementValue,
                  row.enrolmentId,
                ]),
              ])}
              rows={selectedRows}
              hiddenRows={hiddenSelection}
              hasCapability={hasCapability}
              deviceGroupScoped={deviceGroupScoped}
              tagsLocked={
                deviceResult?.readOnlyFields.includes('tags') === true
              }
              offerRename={administrativeAuthority}
              api={scopedReadAPI}
              groupsAPI={deviceGroupsAPI}
              groups={shownSecondary.groupList}
              groupDirectoryIncomplete={
                groups === null || groups.directoryTruncated
              }
              sourceGroup={scopedGroup?.group}
              mdmTargetCache={mdmTargetCache}
              onChanged={reloadAll}
              onClear={() => setSelectedDeviceIDs([])}
              onOpenOperation={(href) => void navigate(href)}
              onNotice={(notice, receiptLinks) => {
                if (currentFleetRead())
                  setBulkNotice(
                    notice === ''
                      ? null
                      : {
                          epoch: sessionScope.epoch,
                          content: (
                            <>
                              {notice} {receiptLinks}
                            </>
                          ),
                        },
                  )
              }}
            />
          ) : null}
          <FleetMDMBulkActions
            key={`${sessionScope.epoch}:${readAccess.generation}`}
            checkedRows={selectedRows}
            hiddenRows={hiddenSelection}
            resultRows={displayedRows}
            resultLabel={
              triage || linuxOnly || checkedDevices.length > 0
                ? null
                : bulkResultLabel
            }
            resultComplete={bulkResultComplete}
            groupReview={
              scopedGroup && coverage
                ? {
                    revision: scopedGroup.revision,
                    summary: coverage.summary,
                    read: deviceGroupsAPI.read,
                  }
                : null
            }
            reviewContext={selectionReview}
            permissions={{
              restart: canBulkRestart,
              shutdown: canBulkShutdown,
              lostMode: canBulkLostMode,
            }}
            api={scopedReadAPI}
            isCurrentSession={currentFleetRead}
          />
          {(selectedRows.length > 0 ||
            (!triage && !linuxOnly && bulkResultLabel !== null)) &&
          (hasCapability('device.revoke') ||
            hasCapability('device.destructive') ||
            canBulkShutdown ||
            canBulkLostMode) ? (
            <Button
              variant="secondary"
              size="sm"
              aria-expanded={showMore}
              onClick={() =>
                setMoreForSelection(showMore ? null : selectionReview)
              }
            >
              More actions
            </Button>
          ) : null}
        </section>
        {bulkNotice?.epoch !== sessionScope.epoch ? null : (
          <div className="fleet-bulk-bar__notice" role="status">
            {bulkNotice.content}
          </div>
        )}
        {loadState === 'ready' &&
        showingFleetQuery &&
        !awaitingOtherChannels &&
        !otherChannelFailed &&
        complianceNotice === '' &&
        (groupID === null || scopedGroup !== null) &&
        displayedRows.length === 0 ? (
          hiddenCount > 0 ? (
            <DataEmptyState
              kind="no-matches"
              subject="devices"
              description="All matching devices in the loaded results are hidden for MDM inactivity. Use Show hidden to see them."
              clearFiltersAction={
                <Button
                  variant="secondary"
                  onClick={() => changeShowHidden(true)}
                >
                  Show hidden
                </Button>
              }
            />
          ) : fleetSearch && hasUnreadDevicePages ? (
            <p className="fleet-muted" role="status">
              No loaded devices match this search and the current filters. Load
              more to continue the search.
            </p>
          ) : hasActiveFleetFilters || groupID !== null ? (
            <DataEmptyState
              kind="no-matches"
              subject="devices"
              description={
                fleetSearch
                  ? 'No devices match this search and the current filters. Try a different search or remove a filter.'
                  : (fleetFilters.platform !== undefined ||
                        fleetFilters.management !== undefined) &&
                      nextCursor !== null
                    ? `No currently loaded devices match this ${fleetFilters.platform === undefined ? 'management channel' : 'platform'}. Load more devices to extend the view.`
                    : moreSecondaryRows ||
                        (sortAcrossPages && hasUnreadDevicePages)
                      ? 'No currently loaded devices match these controls. Load more to extend the view.'
                      : 'No devices match these controls. Clear the filters or approve an enrolment.'
              }
              clearFiltersAction={
                <Button variant="secondary" onClick={clearFleetFilters}>
                  Clear filters
                </Button>
              }
            />
          ) : (
            <DataEmptyState
              kind="no-data"
              subject="devices"
              description={
                moreSecondaryRows || (sortAcrossPages && hasUnreadDevicePages)
                  ? 'No devices in the loaded pages. Load more to extend the view.'
                  : canAddDevice
                    ? 'No devices are enrolled yet. Add a device to start the list.'
                    : 'No devices are enrolled yet. A device appears here after an Owner approves its enrolment.'
              }
              action={
                canAddDevice ? (
                  <Button href={consoleHref('fleet-enrollment')}>
                    Add a device
                  </Button>
                ) : undefined
              }
            />
          )
        ) : null}
        {complianceNotice === '' ? null : (
          <p className="fleet-muted" role="status">
            {complianceNotice}
          </p>
        )}
        {ringLocked && visibleColumnKeys.includes('updateRing') ? (
          <p className="fleet-muted">
            Update rings are read-only because changing who can manage devices
            requires fleet-wide access.
          </p>
        ) : null}
        {activeFleetFailure !== null ? (
          <QueryBoundary
            state={
              loadState === 'partial-failed' && displayedRows.length > 0
                ? {
                    status: 'partial',
                    data: displayedRows,
                    failure: activeFleetFailure.error,
                    missing:
                      activeFleetFailure.cursor === null
                        ? 'The latest fleet rows'
                        : 'More devices',
                    retainedCount: displayedRows.length,
                    refreshing: false,
                  }
                : { status: 'error', failure: activeFleetFailure.error }
            }
            subject="fleet"
            empty={{ when: () => false, view: null }}
            onRetry={() =>
              void loadDevices(
                activeFleetFailure.cursor !== null,
                activeFleetFailure.cursor,
              )
            }
          >
            {() => deviceTable}
          </QueryBoundary>
        ) : null}
        {activeFleetFailure === null || loadState === 'failed'
          ? deviceTable
          : null}
        {(sortAcrossPages || pageCount > 1 || requestedPage > 1) &&
        visibleRows.length > 0 ? (
          <>
            {requestedPage > pageCount ? (
              <p className="fleet-muted" role="status">
                The requested page is not available in the loaded results.
              </p>
            ) : null}
            {pageCount > 1 ? (
              <nav
                aria-label="Loaded device pages"
                className="flex flex-wrap items-center gap-3"
              >
                <Button
                  variant="secondary"
                  disabled={displayPage === 1}
                  onClick={() => changeDisplayPage(displayPage - 1)}
                >
                  Previous page
                </Button>
                <span role="status">
                  {`Showing ${pageStart + 1} to ${pageStart + visibleRows.length} of ${displayedRows.length} loaded devices`}
                </span>
                <Button
                  variant="secondary"
                  disabled={displayPage === pageCount}
                  onClick={() => changeDisplayPage(displayPage + 1)}
                >
                  Next page
                </Button>
              </nav>
            ) : null}
          </>
        ) : null}
        {secondaryControls.map(({ subject, depth, pager }) => {
          const { state, readNext } = pager
          const staleNotice = sourceRowsAreStale(state) ? (
            <p className="fleet-muted" role="status">
              Showing earlier {subject} (stale). Refresh this source before
              downloading.
            </p>
          ) : null
          if (state.status === 'error' || state.status === 'partial') {
            return (
              <QueryBoundary<DeviceSourcePage<MDMFleetEnrolment | ADEDevice>>
                key={subject}
                state={state}
                subject={subject}
                empty={{ when: () => false, view: null }}
                onRetry={
                  consoleAPIErrorRetryable(state.failure) &&
                  (state.status === 'error' || !state.refreshing)
                    ? readNext
                    : undefined
                }
              >
                {() => staleNotice}
              </QueryBoundary>
            )
          }
          if (staleNotice !== null)
            return <div key={subject}>{staleNotice}</div>
          return state.status === 'ready' && state.data.nextCursor !== null ? (
            <Button
              key={subject}
              variant="secondary"
              disabled={state.refreshing}
              onClick={() => {
                rememberNextPage(depth, pager.pagesRead)
                readNext()
              }}
            >
              {state.refreshing
                ? `Loading ${subject}…`
                : `Load more ${subject}`}
            </Button>
          ) : null
        })}
        {nextCursor === null ||
        activeFleetFailure !== null ||
        !showingFleetQuery ? null : (
          <Button
            variant="secondary"
            disabled={incrementalLoading}
            onClick={() => {
              rememberNextPage('agentPages', pagesRead)
              void loadDevices(true, nextCursor)
            }}
          >
            {incrementalLoading ? 'Loading devices…' : 'Load more devices'}
          </Button>
        )}
        <div
          className="fleet-inventory__sources"
          aria-label="Inventory source notes"
        >
          {linuxOnly ||
          (fleetFilters.platform === undefined &&
            fleetFilters.management === undefined) ? null : (
            <p className="fleet-platform-filter-scope" role="status">
              {fleetFilters.platform === undefined ? 'Management' : 'Platform'}{' '}
              filtering is applied to currently loaded devices only.{' '}
              {fleetPlatformFilterScopeMessage(
                loadState,
                nextCursor,
                showingFleetQuery,
              )}
            </p>
          )}
          {fleetFilters.vulnerabilityIdentity === undefined ? null : (
            <p className="fleet-muted" role="status">
              Showing devices affected by{' '}
              {fleetFilters.vulnerabilityAdvisoryId === undefined
                ? `${fleetFilters.vulnerabilityIdentity} findings`
                : `${fleetFilters.vulnerabilityAdvisoryId} on ${fleetFilters.vulnerabilityIdentity}`}{' '}
              from the latest completed advisory assessment.
            </p>
          )}
          {agentOnly ? (
            <p className="fleet-muted" role="status">
              These filters describe agent-managed devices, so MDM-only and
              ADE-pending devices are not listed.
            </p>
          ) : null}
          {shownSecondary.notes.map((note) => (
            <p key={note} className="fleet-muted" role="status">
              {note}
            </p>
          ))}
          {sortIncomplete ? (
            <p className="fleet-muted" role="status">
              Sorting the loaded devices only. More device pages can change this
              order.
            </p>
          ) : null}
          {complianceSortIncomplete ? (
            <p className="fleet-muted" role="status">
              {shownSecondary.loaded
                ? 'Compliance sort is limited to available verdicts. Devices without a verdict sort last.'
                : 'Compliance verdicts are still loading. They can change this order.'}
            </p>
          ) : null}
          {awaitingOtherChannels ? (
            <p className="fleet-muted" role="status">
              Additional device channels are still loading.
            </p>
          ) : null}
          {enrichmentPending ||
          (targets.length > 0 && evidencePending(visiblePosture.state)) ? (
            <p className="fleet-muted" role="status">
              Compliance and group membership are still loading.
            </p>
          ) : null}
          {canShowFleetWideEvidence
            ? fleetEvidenceFailure('compliance results', postureQuery)
            : null}
          {canReadGroups
            ? fleetEvidenceFailure('group membership', groupQuery)
            : null}
          <div className="fleet-observations">
            {includesAgents && lastRead ? (
              <p className="fleet-muted">
                Agent devices last read{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: lastRead.toISOString() }}
                />
                .{' '}
                {pauseList &&
                  'Updates paused for this selection or multi-page view.'}
              </p>
            ) : null}
            {countObservation !== null ? (
              <p className="fleet-muted" role="status">
                {countObservation.response.noPolicyAssignedCount} device
                {countObservation.response.noPolicyAssignedCount === 1
                  ? ''
                  : 's'}{' '}
                with no policy assigned
                {' (agent fleet'}
                {fleetRefreshIncomplete ||
                countRead?.pending === true ||
                countRead?.failure
                  ? ', stale'
                  : ''}
                {', checked '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: countObservation.readAt }}
                />
                {')'}
              </p>
            ) : countRead?.pending === true ? (
              <p className="fleet-muted" role="status">
                Checking the fleet policy assignment count…
              </p>
            ) : null}
            {livenessEvaluation !== null && showingFleetQuery ? (
              <p className="fleet-muted">
                Liveness policy revision {livenessEvaluation.policyRevision}{' '}
                evaluated{' '}
                <Timestamp
                  value={{
                    kind: 'rfc3339',
                    value: livenessEvaluation.evaluatedAt,
                  }}
                />
                ; active devices last seen before{' '}
                <Timestamp
                  value={{
                    kind: 'rfc3339',
                    value: livenessEvaluation.staleCutoff,
                  }}
                />{' '}
                are stale.
              </p>
            ) : null}
            {checkInWindow !== undefined &&
            visibleColumnKeys.includes('lastSeenAt') &&
            displayedRows.length > 0 ? (
              <details className="fleet-muted">
                <summary className="cursor-pointer">
                  How to read check-ins
                </summary>
                <FleetCheckInLegend window={checkInWindow} />
              </details>
            ) : null}
          </div>
          {assignmentFailure !== null ? (
            <QueryBoundary
              state={{ status: 'error', failure: assignmentFailure }}
              subject="policy assignments"
              empty={{ when: () => false, view: null }}
              onRetry={
                assignmentFailures.some(
                  ([, page]) =>
                    !page.pending &&
                    page.failure !== null &&
                    consoleAPIErrorRetryable(page.failure),
                )
                  ? () => {
                      for (const [cursor, page] of assignmentFailures)
                        if (
                          page.failure !== null &&
                          consoleAPIErrorRetryable(page.failure)
                        )
                          void readAssignments(cursor)
                    }
                  : undefined
              }
            >
              {() => null}
            </QueryBoundary>
          ) : null}
          {canShowFleetWideEvidence && !triage && !linuxOnly ? (
            <MigrationWaveTotals state={waveTotalsQuery.state} />
          ) : null}
        </div>
      </div>
    </ListPage>
  )
}

function FleetLoading() {
  return <DataLoadingState label="Loading devices" rows={5} />
}

function PermissionDenied() {
  return (
    <DataErrorState
      subject="fleet access"
      unchanged="Your current role does not include permission to view the fleet."
    />
  )
}

function FleetFilters({
  views,
  filters,
  triageFilter,
  onTriageFilterChange,
  linuxOnly,
  canReadGroups,
  canBrowseGroups,
  canReadMetadata,
  canReadRing,
  canReadReleases,
  groups = [],
  scopedGroup = null,
  onApply,
}: {
  readonly views?: ReactNode
  readonly filters: FleetListFilters
  readonly triageFilter?: TriageFilter
  readonly onTriageFilterChange: (filter: TriageFilter) => void
  readonly linuxOnly: boolean
  readonly canReadGroups: boolean
  readonly canBrowseGroups: boolean
  readonly canReadMetadata: boolean
  readonly canReadRing: boolean
  readonly canReadReleases: boolean
  readonly groups?: readonly DeviceGroup[]
  readonly scopedGroup?: DeviceGroup | null
  readonly onApply: (
    update: (filters: FleetListFilters) => FleetListFilters,
    clearPreset?: boolean,
  ) => void
}) {
  const [search, setSearch] = useState(filters.search ?? '')
  const [placement, setPlacement] = useState(filters.placement ?? '')
  const searchTimer = useRef<number | null>(null)
  const placementTimer = useRef<number | null>(null)
  // A continuation can finish while a search or placement edit is waiting.
  // Commit against the current URL rather than the one at the first keystroke.
  const applyDraft = useRef(onApply)
  useLayoutEffect(() => {
    applyDraft.current = onApply
  }, [onApply])

  // The URL replaces a draft only when the draft is not still being typed and
  // does not already say the same thing, so no keystroke is dropped.
  useEffect(() => {
    if (searchTimer.current !== null) return
    setSearch((draft) => filterDraft(draft, filters.search))
  }, [filters.search])
  useEffect(() => {
    if (placementTimer.current !== null) return
    setPlacement((draft) => filterDraft(draft, filters.placement))
  }, [filters.placement])

  useEffect(
    () => () => {
      if (searchTimer.current !== null) window.clearTimeout(searchTimer.current)
      if (placementTimer.current !== null)
        window.clearTimeout(placementTimer.current)
    },
    [],
  )

  const update = <Key extends keyof FleetListFilters>(
    key: Key,
    value: FleetListFilters[Key] | undefined,
  ) => {
    consoleAction('filters.apply')
    applyDraft.current((current) => ({ ...current, [key]: value }))
  }

  const clearAll = () => {
    consoleAction('filters.clear')
    if (searchTimer.current !== null) window.clearTimeout(searchTimer.current)
    if (placementTimer.current !== null)
      window.clearTimeout(placementTimer.current)
    searchTimer.current = null
    placementTimer.current = null
    setSearch('')
    setPlacement('')
    onApply(
      (current) => ({
        ...current,
        search: undefined,
        platform: undefined,
        management: undefined,
        authorityStatus: undefined,
        liveness: undefined,
        placement: undefined,
        ring: undefined,
        agentReleaseMismatch: undefined,
        policyDeviation: undefined,
        compliance: undefined,
        retired: undefined,
        license: undefined,
        licenseUnknown: undefined,
        vulnerabilityKind: undefined,
        vulnerabilityIdentity: undefined,
        vulnerabilityAdvisoryId: undefined,
        osVersion: undefined,
        supervised: undefined,
        enrolmentType: undefined,
        user: undefined,
        group: undefined,
        tag: undefined,
        warrantyEndsWithinDays: undefined,
        leaseEndsWithinDays: undefined,
        sort: 'createdAt',
        explicitSort: undefined,
        direction: 'desc',
      }),
      true,
    )
  }

  const removeFilter = (key: FleetFilterChipKey) => {
    if (key === 'search') {
      if (searchTimer.current !== null) window.clearTimeout(searchTimer.current)
      searchTimer.current = null
      setSearch('')
    }
    if (key === 'placement') {
      if (placementTimer.current !== null)
        window.clearTimeout(placementTimer.current)
      placementTimer.current = null
      setPlacement('')
    }
    update(key, undefined)
  }

  const groupNames = new Map<string, string>()
  for (const group of groups) groupNames.set(group.id, group.name)
  if (scopedGroup !== null) groupNames.set(scopedGroup.id, scopedGroup.name)
  const groupOptions =
    filters.group !== undefined && !groupNames.has(filters.group)
      ? [...groups, { id: filters.group, name: filters.group }]
      : scopedGroup !== null && !groups.some((g) => g.id === scopedGroup.id)
        ? [...groups, scopedGroup]
        : groups

  const activeFilters: readonly FilterBarChip[] = [
    ...(triageFilter !== undefined && triageFilter !== 'all'
      ? [
          {
            key: 'preset',
            label: triageFilterLabels[triageFilter],
            onRemove: () => onTriageFilterChange('all'),
          },
        ]
      : []),
    ...fleetFilterChips(filters, groupNames).map((filter) => ({
      ...filter,
      onRemove: () => removeFilter(filter.key),
    })),
  ]

  const updateSearch = (value: string) => {
    setSearch(value)
    if (searchTimer.current !== null) window.clearTimeout(searchTimer.current)
    searchTimer.current = window.setTimeout(() => {
      searchTimer.current = null
      update('search', value.trim() || undefined)
    }, 250)
  }

  const updatePlacement = (value: string) => {
    setPlacement(value)
    if (placementTimer.current !== null)
      window.clearTimeout(placementTimer.current)
    placementTimer.current = window.setTimeout(() => {
      placementTimer.current = null
      update('placement', value.trim() || undefined)
    }, 250)
  }

  return (
    <div className="fleet-filters">
      <FilterBar
        label="Fleet list controls"
        activeFilters={activeFilters}
        onClear={clearAll}
      >
        {views}
        <label className="fleet-filters__search" htmlFor="fleet-search">
          <span className="sr-only">Search</span>
          <Icon name="search" />
          <Input
            id="fleet-search"
            title={
              triageFilter === undefined
                ? 'Name, model, serial, ID, or device details'
                : 'Device name'
            }
            type="search"
            value={search}
            onChange={(event) => updateSearch(event.target.value)}
            placeholder={triageFilter === undefined ? 'Search' : 'Device name'}
          />
        </label>
        {triageFilter === undefined ? null : (
          <label className="fleet-filters__preset">
            <span className="sr-only">Triage preset</span>
            <NativeSelect
              value={triageFilter}
              onChange={(event) => {
                const value = event.currentTarget.value
                if (isTriageFilter(value)) onTriageFilterChange(value)
              }}
            >
              {triageFilters.map((filter) => (
                <NativeSelectOption key={filter} value={filter}>
                  {filter === 'all'
                    ? 'All triage devices'
                    : triageFilterLabels[filter]}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </label>
        )}
        <details data-console-menu className="fleet-filters__more">
          <summary className={fleetDisclosureClassName}>
            <Icon name="filter" />
            Filters
            <Icon name="caret-down" />
          </summary>
          <nav
            className="fleet-filters__presets"
            aria-label="Prebuilt device views"
          >
            <Link to={consoleHref('fleet', undefined, { liveness: 'stale' })}>
              Stale devices
            </Link>
            <Link
              to={consoleHref('fleet', undefined, {
                compliance: 'policy-deviations:failing',
              })}
            >
              Policy deviations
            </Link>
            <Link to={consoleHref('fleet', undefined, { retired: 'true' })}>
              Retired devices
            </Link>
          </nav>
          <div className="fleet-filters__fields">
            <Field id="fleet-authority" label="Authority">
              <NativeSelect
                id="fleet-authority"
                value={filters.authorityStatus ?? ''}
                onChange={(event) =>
                  update(
                    'authorityStatus',
                    (event.target.value as DeviceSummary['authorityStatus']) ||
                      undefined,
                  )
                }
              >
                <NativeSelectOption value="">
                  All authority states
                </NativeSelectOption>
                <NativeSelectOption value="active">Active</NativeSelectOption>
                <NativeSelectOption value="revoked">Revoked</NativeSelectOption>
              </NativeSelect>
            </Field>
            <Field id="fleet-platform" label="Platform">
              <NativeSelect
                id="fleet-platform"
                value={filters.platform ?? ''}
                onChange={(event) =>
                  update(
                    'platform',
                    (event.target.value as DeviceListPlatform) || undefined,
                  )
                }
              >
                <NativeSelectOption value="">All platforms</NativeSelectOption>
                <NativeSelectOption value="macos">macOS</NativeSelectOption>
                <NativeSelectOption value="ios">iOS</NativeSelectOption>
                <NativeSelectOption value="ipados">iPadOS</NativeSelectOption>
                <NativeSelectOption value="tvos">tvOS</NativeSelectOption>
                <NativeSelectOption value="watchos">watchOS</NativeSelectOption>
                <NativeSelectOption value="visionos">
                  visionOS
                </NativeSelectOption>
                <NativeSelectOption value="linux">Linux</NativeSelectOption>
              </NativeSelect>
            </Field>
            {!linuxOnly || filters.management !== undefined ? (
              <Field id="fleet-management" label="Management">
                <NativeSelect
                  id="fleet-management"
                  value={filters.management ?? ''}
                  onChange={(event) =>
                    update(
                      'management',
                      (event.target.value as DeviceManagement) || undefined,
                    )
                  }
                >
                  <NativeSelectOption value="">
                    All management channels
                  </NativeSelectOption>
                  {(
                    Object.keys(deviceManagementLabels) as DeviceManagement[]
                  ).map((value) => (
                    <NativeSelectOption key={value} value={value}>
                      {deviceManagementLabels[value]}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </Field>
            ) : null}
            <Field id="fleet-liveness" label="Liveness">
              <NativeSelect
                id="fleet-liveness"
                value={filters.liveness ?? ''}
                onChange={(event) =>
                  update(
                    'liveness',
                    (event.target.value as Exclude<
                      DeviceSummary['liveness'],
                      null
                    >) || undefined,
                  )
                }
              >
                <NativeSelectOption value="">
                  All liveness states
                </NativeSelectOption>
                <NativeSelectOption value="current">Current</NativeSelectOption>
                <NativeSelectOption value="stale">Stale</NativeSelectOption>
                <NativeSelectOption value="never-seen">
                  Never seen
                </NativeSelectOption>
              </NativeSelect>
            </Field>
            <Field id="fleet-os-version" label="OS version">
              <FleetDraftInput
                id="fleet-os-version"
                applied={filters.osVersion}
                onCommit={(value) => update('osVersion', value)}
              />
            </Field>
            {!linuxOnly || filters.supervised !== undefined ? (
              <Field id="fleet-supervised" label="Supervision">
                <NativeSelect
                  id="fleet-supervised"
                  value={filters.supervised ?? ''}
                  onChange={(event) =>
                    update(
                      'supervised',
                      (event.target.value as 'true' | 'false') || undefined,
                    )
                  }
                >
                  <NativeSelectOption value="">
                    Any supervision
                  </NativeSelectOption>
                  <NativeSelectOption value="true">
                    Supervised
                  </NativeSelectOption>
                  <NativeSelectOption value="false">
                    Not supervised
                  </NativeSelectOption>
                </NativeSelect>
              </Field>
            ) : null}
            {!linuxOnly || filters.enrolmentType !== undefined ? (
              <Field id="fleet-enrolment-type" label="Enrolment type">
                <NativeSelect
                  id="fleet-enrolment-type"
                  value={filters.enrolmentType ?? ''}
                  onChange={(event) =>
                    update(
                      'enrolmentType',
                      (event.target
                        .value as FleetListFilters['enrolmentType']) ||
                        undefined,
                    )
                  }
                >
                  <NativeSelectOption value="">
                    All enrolment types
                  </NativeSelectOption>
                  {Object.entries(fleetEnrolmentTypeLabels).map(
                    ([value, label]) => (
                      <NativeSelectOption key={value} value={value}>
                        {label}
                      </NativeSelectOption>
                    ),
                  )}
                </NativeSelect>
              </Field>
            ) : null}
            {canReadGroups ? (
              <Field id="fleet-group" label="Group">
                <NativeSelect
                  id="fleet-group"
                  value={filters.group ?? ''}
                  onChange={(event) =>
                    update('group', event.target.value || undefined)
                  }
                >
                  <NativeSelectOption value="">All groups</NativeSelectOption>
                  {groupOptions.map((group) => (
                    <NativeSelectOption key={group.id} value={group.id}>
                      {group.name}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
              </Field>
            ) : null}
            {canReadMetadata ? (
              <Field id="fleet-user" label="Assigned user">
                <FleetDraftInput
                  id="fleet-user"
                  applied={filters.user}
                  onCommit={(value) => update('user', value)}
                />
              </Field>
            ) : null}
            {canReadMetadata ? (
              <>
                <Field id="fleet-tag" label="Tag">
                  <FleetDraftInput
                    id="fleet-tag"
                    applied={filters.tag}
                    onCommit={(value) => update('tag', value)}
                  />
                </Field>
                <Field id="fleet-warranty-window" label="Warranty ends">
                  <ExpiryWindowSelect
                    id="fleet-warranty-window"
                    value={filters.warrantyEndsWithinDays}
                    onChange={(value) =>
                      update('warrantyEndsWithinDays', value)
                    }
                  />
                </Field>
                <Field id="fleet-lease-window" label="Lease ends">
                  <ExpiryWindowSelect
                    id="fleet-lease-window"
                    value={filters.leaseEndsWithinDays}
                    onChange={(value) => update('leaseEndsWithinDays', value)}
                  />
                </Field>
              </>
            ) : null}
            <Field id="fleet-placement" label="Placement">
              <Input
                id="fleet-placement"
                value={placement}
                onChange={(event) => updatePlacement(event.target.value)}
              />
            </Field>
            {canReadRing && (!linuxOnly || filters.ring !== undefined) ? (
              <Field id="fleet-ring" label="Update ring">
                <NativeSelect
                  id="fleet-ring"
                  value={filters.ring ?? ''}
                  onChange={(event) =>
                    update(
                      'ring',
                      (event.target.value as DeviceUpdateRing) || undefined,
                    )
                  }
                >
                  <NativeSelectOption value="">All rings</NativeSelectOption>
                  <NativeSelectOption value="canary">Canary</NativeSelectOption>
                  <NativeSelectOption value="early">Early</NativeSelectOption>
                  <NativeSelectOption value="broad">Broad</NativeSelectOption>
                </NativeSelect>
              </Field>
            ) : null}
            {canReadReleases && (!linuxOnly || filters.agentReleaseMismatch) ? (
              <label>
                <input
                  type="checkbox"
                  checked={filters.agentReleaseMismatch === true}
                  onChange={(event) =>
                    update(
                      'agentReleaseMismatch',
                      event.target.checked ? true : undefined,
                    )
                  }
                />{' '}
                Agent release mismatch
              </label>
            ) : null}
            <label>
              <input
                type="checkbox"
                checked={filters.policyDeviation === true}
                onChange={(event) =>
                  update(
                    'policyDeviation',
                    event.target.checked ? true : undefined,
                  )
                }
              />{' '}
              Policy deviation
            </label>
            <label>
              <input
                type="checkbox"
                checked={filters.retired === true}
                onChange={(event) =>
                  update('retired', event.target.checked ? true : undefined)
                }
              />{' '}
              Retired only
            </label>
          </div>
          {canBrowseGroups ? (
            <p className="fleet-muted">
              <Link to={consoleHref('fleet-groups')}>Browse device groups</Link>{' '}
              to see the full membership of any group.
            </p>
          ) : null}
        </details>
      </FilterBar>
    </div>
  )
}

/** The text a filter input shows after the URL's value changed. */
/** A text filter that applies 250 ms after the last keystroke. */
const expiryWindowDays = ['30', '60', '90', '180'] as const

function expiryWindowLabel(days: string): string {
  return days === '1' ? '1 day' : `${days} days`
}

function ExpiryWindowSelect({
  id,
  value,
  onChange,
}: {
  readonly id: string
  readonly value: string | undefined
  readonly onChange: (value: string | undefined) => void
}) {
  const options: readonly string[] =
    value === undefined ||
    (expiryWindowDays as readonly string[]).includes(value)
      ? expiryWindowDays
      : [...expiryWindowDays, value]
  return (
    <NativeSelect
      id={id}
      value={value ?? ''}
      onChange={(event) => onChange(event.target.value || undefined)}
    >
      <NativeSelectOption value="">Any time</NativeSelectOption>
      {options.map((days) => (
        <NativeSelectOption key={days} value={days}>
          Within {expiryWindowLabel(days)}
        </NativeSelectOption>
      ))}
    </NativeSelect>
  )
}

function FleetDraftInput({
  id,
  applied,
  onCommit,
}: {
  readonly id: string
  readonly applied: string | undefined
  readonly onCommit: (value: string | undefined) => void
}) {
  const [draft, setDraft] = useState(applied ?? '')
  const timer = useRef<number | null>(null)
  useEffect(() => {
    if (timer.current !== null) return
    setDraft((current) => filterDraft(current, applied))
  }, [applied])
  useEffect(
    () => () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
    },
    [],
  )
  return (
    <Input
      id={id}
      value={draft}
      onChange={(event) => {
        const value = event.target.value
        setDraft(value)
        if (timer.current !== null) window.clearTimeout(timer.current)
        timer.current = window.setTimeout(() => {
          timer.current = null
          onCommit(value.trim() || undefined)
        }, 250)
      }}
    />
  )
}

export function filterDraft(
  draft: string,
  applied: string | undefined,
): string {
  return draft.trim() === (applied ?? '') ? draft : (applied ?? '')
}

function agentCell(
  row: AllDevicesRow,
  render: (device: DeviceSummary) => ReactNode,
  key: FleetColumnKey,
): ReactNode {
  return row.agent === null ? allDevicesCellText(row, key) : render(row.agent)
}

function DeviceCardToggle() {
  const [open, setOpen] = useState(false)
  return (
    <PublishedButton
      className="fleet-table__card-toggle sm:hidden"
      type="button"
      size="sm"
      variant="ghost"
      aria-expanded={open}
      onClick={() => setOpen((value) => !value)}
    >
      {open ? 'Hide details' : 'Show details'}{' '}
      <Icon name={open ? 'caret-up' : 'caret-down'} size={16} />
    </PublishedButton>
  )
}

function DeviceTable({
  canOpenGroup,
  fleetSearch,
  canShareReturn,
  triage,
  triageCoverage,
  matchingRows,
  rows,
  checkInWindow,
  policyAssignmentStates,
  staleAssignments,
  canReadRing,
  canManageRing,
  canSelect,
  selectedKeys,
  selectedPlatform,
  onSelectionChange,
  busy,
  visibleColumnKeys,
  sort,
  onSortChange,
  onRingChanged,
}: {
  readonly canOpenGroup: boolean
  readonly fleetSearch: string
  readonly canShareReturn: boolean
  readonly triage: boolean
  readonly triageCoverage: TriageComplianceCoverage
  readonly matchingRows: readonly AllDevicesRow[]
  readonly rows: readonly AllDevicesRow[]
  readonly checkInWindow: FleetCheckInWindow | undefined
  readonly policyAssignmentStates: ReadonlyMap<string, PolicyAssignmentState>
  readonly staleAssignments: ReadonlySet<string>
  readonly canReadRing: boolean
  readonly canManageRing: boolean
  readonly canSelect: boolean
  readonly selectedKeys: readonly string[]
  readonly selectedPlatform: DeviceListPlatform | null | undefined
  readonly onSelectionChange: (keys: readonly string[]) => void
  readonly busy: boolean
  readonly visibleColumnKeys: readonly FleetColumnKey[]
  readonly sort: TableSort<FleetSort>
  readonly onSortChange: (sort: TableSort<FleetSort>) => void
  readonly onRingChanged: () => Promise<void>
}) {
  // Render-only column keys need no value on the fleet row.
  type Row = AllDevicesRow &
    Readonly<
      Partial<
        Record<
          Exclude<FleetColumnKey | 'select' | 'status', keyof AllDevicesRow>,
          never
        >
      >
    >
  // In a mixed result make both freshness states explicit. A current-only
  // list can keep its ordinary rows compact without repeating a badge.
  const compareFreshness = matchingRows.some(
    (row) => row.agent?.facts?.status === 'stale',
  )
  const nameCounts = new Map<string, number>()
  for (const row of matchingRows) {
    const key = row.name.trim().toLocaleLowerCase()
    nameCounts.set(key, (nameCounts.get(key) ?? 0) + 1)
  }
  const hasDetails =
    !triage &&
    visibleColumnKeys.some(
      (key) =>
        key !== 'name' &&
        key !== 'lastSeenAt' &&
        key !== 'management' &&
        (key !== 'updateRing' || canReadRing),
    )
  const columnByKey: Record<FleetColumnKey, TableColumn<Row, FleetSort>> = {
    name: {
      key: 'name',
      header: fleetColumnLabels.name,
      primary: true,
      render: (row) => {
        const anchor = `fleet-row-${encodeURIComponent(row.key)}`
        const returnTo = `/devices${fleetSearch ? `?${fleetSearch}` : ''}#${anchor}`
        const record = canShareReturn ? parseDeviceRecordHref(row.href) : null
        const href =
          record === null
            ? row.href
            : deviceRecordHref(record.source, record.id, record.tab, {
                returnTo,
              })
        const logicalName = rowLogicalName(row)
        const sameName =
          (nameCounts.get(row.name.trim().toLocaleLowerCase()) ?? 0) > 1
        const recordId = row.agent?.id ?? row.mdm?.enrolmentId ?? row.ade?.id
        const serial =
          row.agent?.facts?.serialNumber ??
          row.mdm?.serialNumber ??
          row.ade?.serial
        const distinction =
          sameName && recordId ? `Record ${recordId.slice(-12)}` : ''
        const context = [
          logicalName ? `Logical name: ${logicalName}` : '',
          sameName ? serial : '',
          distinction,
        ]
          .filter(Boolean)
          .join(' · ')
        return (
          <>
            <Link
              id={anchor}
              className="fleet-table__device-link"
              to={href}
              state={{ fleetSearch, fleetReturnTo: returnTo }}
              title={row.name}
              aria-describedby={context ? `${anchor}-context` : undefined}
            >
              <span>{row.name}</span>
            </Link>
            <IdentifierMenu
              subject="Device"
              ids={[
                ...(row.agent?.id
                  ? [{ label: 'device ID', value: row.agent.id }]
                  : []),
                ...(row.mdm?.enrolmentId
                  ? [{ label: 'enrolment ID', value: row.mdm.enrolmentId }]
                  : []),
                ...(row.ade?.id
                  ? [{ label: 'ADE record ID', value: row.ade.id }]
                  : []),
              ]}
            />
            {context ? (
              <small
                className="fleet-table__identity-context"
                id={`${anchor}-context`}
              >
                {context}
              </small>
            ) : null}
            {hasDetails ? <DeviceCardToggle /> : null}
          </>
        )
      },
      sortKey: 'name',
    },
    platform: {
      key: 'platform',
      header: fleetColumnLabels.platform,
      render: (row) => allDevicesCellText(row, 'platform'),
      sortKey: 'platform',
    },
    management: {
      key: 'management',
      header: fleetColumnLabels.management,
      render: (row) =>
        row.managementValue === 'ade-pending' ? (
          <StatusWord
            status="warn"
            label={allDevicesCellText(row, 'management')}
          />
        ) : (
          allDevicesCellText(row, 'management')
        ),
    },
    compliance: {
      key: 'compliance',
      header: fleetColumnLabels.compliance,
      render: (row) => (
        <StatusWord
          status={
            row.complianceValue === 'compliant'
              ? 'ok'
              : row.complianceValue === 'non-compliant'
                ? 'fail'
                : row.complianceValue === 'stale' ||
                    row.complianceValue === 'evaluation-error'
                  ? 'warn'
                  : 'info'
          }
          warning={row.complianceValue === 'stale' ? 'age' : 'setup'}
          label={
            triage
              ? complianceCellLabel(row, triageCoverage)
              : allDevicesCellText(row, 'compliance')
          }
          quiet
        />
      ),
      sortKey: 'compliance',
    },
    facts: {
      key: 'facts',
      header: fleetColumnLabels.facts,
      render: (row) =>
        agentCell(
          row,
          (device) =>
            device.facts === null ? (
              <span className="ui-machine-value">
                {fleetDeviceFactsLabel(device.platform, device.facts)}
              </span>
            ) : (
              <span>
                <span
                  className="ui-machine-value"
                  title={fleetDeviceFactsStatusLabel(device.facts.status)}
                >
                  {fleetDeviceFactsLabel(device.platform, device.facts)}
                </span>{' '}
                {device.facts.status === 'current' ? (
                  compareFreshness ? (
                    <StatusWord
                      status="ok"
                      label={fleetDeviceFactsStatusLabel(device.facts.status)}
                      quiet
                    />
                  ) : null
                ) : (
                  <StatusWord
                    status="warn"
                    warning="age"
                    label={fleetDeviceFactsStatusLabel(device.facts.status)}
                  />
                )}
              </span>
            ),
          'facts',
        ),
      sortKey: 'osVersion',
    },
    sourceVersions: {
      key: 'sourceVersions',
      header: fleetColumnLabels.sourceVersions,
      render: (row) => (
        <span className="ui-machine-value">
          {allDevicesCellText(row, 'sourceVersions')}
        </span>
      ),
    },
    lastSeenAt: {
      key: 'lastSeenAt',
      header: fleetColumnLabels.lastSeenAt,
      render: (row) => {
        const inactivity = deviceMDMInactivity(row)
        if (triage || inactivity !== undefined)
          return (
            <>
              <span className="sr-only">
                {row.agent === null ? 'MDM check-in: ' : 'Agent activity: '}
              </span>
              {row.lastSeenValue === null ? (
                'Never'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: row.lastSeenValue }}
                />
              )}
              {inactivity === undefined ? null : (
                <small className="fleet-table__identity-context">
                  Last MDM contact:{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: inactivity.lastSeenAt }}
                  />
                </small>
              )}
            </>
          )
        if (row.mdm !== null)
          return (
            <>
              <span className="sr-only">Latest recorded MDM contact: </span>
              <Timestamp
                value={{ kind: 'rfc3339', value: row.mdm.lastSeenAt }}
              />
            </>
          )
        if (row.agent === null) return allDevicesCellText(row, 'lastSeenAt')
        return (
          <>
            {row.lastSeenValue === null ? (
              'No authoritative agent activity'
            ) : (
              <>
                {row.agent.liveness === null ? null : (
                  <span className="sr-only">
                    Latest recorded agent contact:{' '}
                  </span>
                )}
                <Timestamp
                  value={{ kind: 'rfc3339', value: row.lastSeenValue }}
                />
              </>
            )}
            {checkInWindow === undefined ? null : (
              <FleetCheckInStrip device={row.agent} window={checkInWindow} />
            )}
          </>
        )
      },
      sortKey: 'lastSeenAt',
      initialDirection: 'descending',
    },
    groups: {
      key: 'groups',
      header: fleetColumnLabels.groups,
      render: (row) =>
        row.groups === null || row.groups.length === 0 ? (
          allDevicesCellText(row, 'groups')
        ) : (
          <>
            {row.groups.map(({ id, name }, index) => (
              <Fragment key={id}>
                {index === 0 ? '' : '; '}
                {canOpenGroup ? (
                  <Link to={consoleHref('fleet-group-detail', { groupId: id })}>
                    {name}
                  </Link>
                ) : (
                  name
                )}
              </Fragment>
            ))}
            <IdentifierMenu
              subject="Group"
              ids={row.groups.map(({ id, name }) => ({
                label: name + ' group ID',
                value: id,
              }))}
            />
            {row.groupMembershipPartial ? partialGroupMembership : null}
          </>
        ),
    },
    model: {
      key: 'model',
      header: fleetColumnLabels.model,
      render: (row) => (
        <span className="ui-machine-value">
          {allDevicesCellText(row, 'model')}
        </span>
      ),
    },
    enrolmentMethod: {
      key: 'enrolmentMethod',
      header: fleetColumnLabels.enrolmentMethod,
      render: (row) => allDevicesCellText(row, 'enrolmentMethod'),
    },
    mdmEnrolment: {
      key: 'mdmEnrolment',
      header: fleetColumnLabels.mdmEnrolment,
      render: (row) => allDevicesCellText(row, 'mdmEnrolment'),
    },
    supervision: {
      key: 'supervision',
      header: fleetColumnLabels.supervision,
      render: (row) => allDevicesCellText(row, 'supervision'),
    },
    serialNumber: {
      key: 'serialNumber',
      header: fleetColumnLabels.serialNumber,
      render: (row) => (
        <span className="ui-machine-value">
          {allDevicesCellText(row, 'serialNumber')}
        </span>
      ),
    },
    liveness: {
      key: 'liveness',
      header: fleetColumnLabels.liveness,
      render: (row) =>
        agentCell(
          row,
          (device) => <DeviceLivenessBadge liveness={device.liveness} />,
          'liveness',
        ),
    },
    authorityStatus: {
      key: 'authorityStatus',
      header: fleetColumnLabels.authorityStatus,
      render: (row) =>
        agentCell(
          row,
          (device) => <DeviceAuthorityBadge status={device.authorityStatus} />,
          'authorityStatus',
        ),
    },
    policyAssignmentState: {
      key: 'policyAssignmentState',
      header: fleetColumnLabels.policyAssignmentState,
      render: (row) =>
        agentCell(
          row,
          (device) => {
            const state = policyAssignmentStates.get(device.id)
            return state === undefined ? (
              'Not reported'
            ) : (
              <>
                <PolicyAssignmentStateBadge state={state} />
                {staleAssignments.has(device.id) ? ' (stale)' : null}
              </>
            )
          },
          'policyAssignmentState',
        ),
    },
    updateRing: {
      key: 'updateRing',
      header: fleetColumnLabels.updateRing,
      render: (row) =>
        agentCell(
          row,
          (device) =>
            device.platform === 'linux' ? (
              'Not applicable'
            ) : (
              <UpdateRingControl
                key={`${device.id}:${device.updateRing ?? 'broad'}`}
                device={device as DeviceWithRing}
                canManage={canManageRing}
                onChanged={onRingChanged}
              />
            ),
          'updateRing',
        ),
    },
    createdAt: {
      key: 'createdAt',
      header: fleetColumnLabels.createdAt,
      render: (row) => {
        if (row.mdm !== null)
          return (
            <Timestamp value={{ kind: 'rfc3339', value: row.mdm.createdAt }} />
          )
        if (row.agent === null) return allDevicesCellText(row, 'createdAt')
        return (
          <Timestamp value={{ kind: 'rfc3339', value: row.agent.createdAt }} />
        )
      },
      sortKey: 'createdAt',
      initialDirection: 'descending',
    },
    placement: {
      key: 'placement',
      header: fleetColumnLabels.placement,
      render: (row) => allDevicesCellText(row, 'placement'),
      sortKey: 'placement',
    },
    assignedUser: {
      key: 'assignedUser',
      header: fleetColumnLabels.assignedUser,
      render: (row) => allDevicesCellText(row, 'assignedUser'),
    },
    assetTag: {
      key: 'assetTag',
      header: fleetColumnLabels.assetTag,
      render: (row) => allDevicesCellText(row, 'assetTag'),
    },
    department: {
      key: 'department',
      header: fleetColumnLabels.department,
      render: (row) => allDevicesCellText(row, 'department'),
    },
    location: {
      key: 'location',
      header: fleetColumnLabels.location,
      render: (row) => allDevicesCellText(row, 'location'),
    },
    approvingOwnerUserId: {
      key: 'approvingOwnerUserId',
      header: fleetColumnLabels.approvingOwnerUserId,
      render: (row) =>
        agentCell(
          row,
          (device) =>
            device.enrollmentApprovalSource === 'preauthorized' ? (
              'Pre-authorised enrolment'
            ) : (
              <IdentifierCopy
                variant="ghost"
                label="approving owner ID"
                value={device.approvingOwnerUserId!}
              />
            ),
          'approvingOwnerUserId',
        ),
    },
    retiredAt: {
      key: 'retiredAt',
      header: fleetColumnLabels.retiredAt,
      render: (row) =>
        agentCell(
          row,
          (device) =>
            device.retiredAt === null ? (
              'Not retired'
            ) : (
              <span>
                <Timestamp
                  value={{ kind: 'rfc3339', value: device.retiredAt }}
                />
                <br />
                {device.retiredByOwnerUserId === null ? (
                  'Not reported'
                ) : (
                  <IdentifierCopy
                    variant="ghost"
                    label="retiring owner ID"
                    value={device.retiredByOwnerUserId}
                  />
                )}
              </span>
            ),
          'retiredAt',
        ),
    },
    endpointUpdateVariant: {
      key: 'endpointUpdateVariant',
      header: fleetColumnLabels.endpointUpdateVariant,
      render: (row) =>
        agentCell(
          row,
          (device) => (
            <EndpointUpdateVariantBadge
              variant={device.endpointUpdateVariant}
            />
          ),
          'endpointUpdateVariant',
        ),
    },
  }
  // Keep the link to each record even if a view omits Name from its exports.
  const visibleColumns = orderedFleetColumns(['name', ...visibleColumnKeys])
    .filter((key) => canReadRing || key !== 'updateRing')
    .map((key) => columnByKey[key])
  visibleColumns.splice(1, 0, {
    key: 'status',
    header: 'Status',
    render: (row) => {
      if (row.managementValue === 'ade-pending')
        return (
          <Badge tone="warn" dot>
            Awaiting enrolment
          </Badge>
        )
      if (row.agent?.retiredAt)
        return (
          <Badge tone="neutral" dot>
            Retired
          </Badge>
        )
      if (
        row.agent?.liveness === null &&
        row.lastSeenValue === null &&
        row.agent.authorityStatus !== 'revoked'
      )
        return (
          <Badge tone="neutral" dot>
            Contact unavailable
          </Badge>
        )
      const status = triageStatus(row)
      return (
        <Badge tone={triageStatusTones[status]} dot>
          {triageStatusLabels[status]}
        </Badge>
      )
    },
  })
  if (canSelect)
    visibleColumns.unshift({
      key: 'select',
      header: <span className="sr-only">Select</span>,
      render: (row) => {
        const checked = selectedKeys.includes(row.key)
        const unavailable =
          !row.selectable ||
          row.platformValue === null ||
          (!checked &&
            (selectedKeys.length >= fleetBulkSelectionLimit ||
              (selectedPlatform !== undefined &&
                row.platformValue !== selectedPlatform)))
        return (
          <input
            type="checkbox"
            aria-label={`Select ${row.name}`}
            aria-describedby={
              (nameCounts.get(row.name.trim().toLocaleLowerCase()) ?? 0) > 1
                ? `fleet-row-${encodeURIComponent(row.key)}-context`
                : undefined
            }
            checked={checked}
            disabled={unavailable || busy}
            onChange={() =>
              onSelectionChange(
                checked
                  ? selectedKeys.filter((key) => key !== row.key)
                  : [...selectedKeys, row.key],
              )
            }
          />
        )
      },
    })
  const sortable = visibleColumns.filter(
    (column) => column.sortKey !== undefined,
  )
  return (
    <div className="fleet-table">
      <div className="fleet-table__phone-sort flex items-center gap-2 sm:hidden">
        <label className="flex min-w-0 flex-1 items-center gap-2">
          Sort<span className="sr-only"> devices</span>
          <NativeSelect
            aria-label="Sort devices"
            value={sort.key}
            onChange={(event) => {
              const column = sortable.find(
                (candidate) => candidate.sortKey === event.currentTarget.value,
              )
              if (column?.sortKey)
                onSortChange({
                  key: column.sortKey,
                  direction: column.initialDirection ?? 'ascending',
                })
            }}
          >
            {!sortable.some((column) => column.sortKey === sort.key) ? (
              <NativeSelectOption value={sort.key} disabled>
                {sort.key === 'osVersion'
                  ? 'OS version'
                  : fleetColumnLabels[sort.key]}
              </NativeSelectOption>
            ) : null}
            {sortable.map((column) => (
              <NativeSelectOption key={column.key} value={column.sortKey}>
                {column.header}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </label>
        <PublishedButton
          variant="outline"
          type="button"
          onClick={() =>
            onSortChange({
              key: sort.key,
              direction:
                sort.direction === 'ascending' ? 'descending' : 'ascending',
            })
          }
        >
          {sort.direction === 'ascending' ? 'Ascending' : 'Descending'}
        </PublishedButton>
      </div>
      <Table<Row, FleetSort>
        caption={triage ? 'Devices by follow-up priority' : 'All devices'}
        layout="cards"
        columns={visibleColumns}
        rows={rows}
        rowKey={(row) => row.key}
        sort={sort}
        busy={busy}
        onSortChange={onSortChange}
      />
    </div>
  )
}

const fleetDisclosureClassName = actionClassName({
  variant: 'outline',
  className: 'cursor-pointer whitespace-nowrap',
})

function ColumnPicker({
  visibleColumnKeys,
  canReadRing,
  saving,
  notice,
  onChange,
}: {
  readonly visibleColumnKeys: readonly FleetColumnKey[]
  readonly canReadRing: boolean
  readonly saving: boolean
  readonly notice: string
  readonly onChange: (columnKeys: readonly FleetColumnKey[]) => void
}) {
  return (
    <details
      data-console-menu
      className="fleet-column-picker"
      name="devices-toolbar-menu"
    >
      <summary className={fleetDisclosureClassName}>Columns</summary>
      <div className="fleet-column-picker__menu">
        <p className="fleet-column-picker__title">Visible columns</p>
        <p className="fleet-muted">Device names stay visible as links.</p>
        {notice !== '' ? <p role="status">{notice}</p> : null}
        {fleetColumnOrder.map((key) => {
          if (key === 'updateRing' && !canReadRing) return null
          return (
            <label key={key} className="fleet-column-picker__option">
              <input
                type="checkbox"
                checked={visibleColumnKeys.includes(key)}
                disabled={saving}
                onChange={() =>
                  onChange(toggleFleetColumn(visibleColumnKeys, key))
                }
              />
              {key === 'name' ? 'Name in CSV' : fleetColumnLabels[key]}
            </label>
          )
        })}
        <Button
          variant="ghost"
          size="sm"
          disabled={saving}
          onClick={() => onChange(defaultFleetColumnKeys)}
        >
          Reset columns
        </Button>
      </div>
    </details>
  )
}

interface SecondaryContext {
  /** False until the compliance and group reads have settled. */
  readonly loaded: boolean
  readonly compliance: ComplianceIndex | null
  readonly groups: GroupIndex | null
  readonly mdmGroups: GroupIndex | null
  readonly groupList: readonly DeviceGroup[]
  readonly notes: readonly string[]
}

interface SecondarySources extends SecondaryContext {
  readonly mdm: readonly MDMFleetEnrolment[]
  readonly ade: readonly ADEDevice[]
}

/** Data read under a capability the session no longer holds is never shown. */
export function visibleSecondarySources(
  secondary: SecondarySources,
  canReadFleet: boolean,
  canReadGroups: boolean,
): SecondarySources {
  if (!canReadFleet) return emptySecondarySources
  return canReadGroups
    ? secondary
    : {
        ...secondary,
        groups: null,
        mdmGroups: null,
        groupList: [],
        notes: secondary.notes.filter((note) => !note.startsWith('Group')),
      }
}

const emptySecondarySources: SecondarySources = {
  loaded: false,
  mdm: [],
  ade: [],
  compliance: null,
  groups: null,
  mdmGroups: null,
  groupList: [],
  notes: [],
}

const mdmRowID = (row: MDMFleetEnrolment) => row.enrolmentId
const adeRowID = (row: ADEDevice) => row.id

async function readADEPage(cursor?: string, search?: string) {
  const page = await ownerApi.ade.list(cursor, search)
  if (page.status === 'no-token')
    return { items: [], nextCursor: null, sourceUnavailable: true } as const
  return { items: page.devices, nextCursor: page.nextCursor }
}

const deviceGroupsAPI = createDeviceGroupsAPI()

function sourceRowsAreStale(
  state: ReturnType<typeof useDeviceSourcePager>['state'],
): boolean {
  return (
    (state.status === 'ready' || state.status === 'partial') &&
    state.stale === true &&
    state.data.items.length > 0
  )
}

function usePostureQuery(
  targets: 'fleet' | PostureTarget[] | null,
  scope: readonly number[],
  read: <T>(load: () => Promise<T>) => Promise<T>,
) {
  return useConsoleQuery({
    key: JSON.stringify([scope, targets]),
    load: async (signal) => {
      if (targets === null) return null
      try {
        const fleet =
          targets === 'fleet'
            ? await read(() => loadPostureFleet(signal))
            : await read(() => loadVisiblePosture(targets, signal))
        return { index: complianceIndex(fleet), complete: fleet.complete }
      } catch (error) {
        // Older deployments may not serve the optional posture channel.
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 404
        )
          return null
        throw error
      }
    },
  })
}

function freshEvidence<T>(state: QueryState<T>): T | null {
  return state.status === 'ready' && !state.refreshing ? state.data : null
}

function evidencePending<T>(state: QueryState<T>): boolean {
  return (
    state.status === 'loading' || (state.status !== 'error' && state.refreshing)
  )
}

function fleetEvidenceFailure(
  subject: string,
  {
    state,
    reload,
  }: { readonly state: QueryState<unknown>; readonly reload: () => void },
) {
  if (state.status !== 'error' && state.status !== 'partial') return null
  return (
    <QueryBoundary
      state={{ status: 'error', failure: state.failure }}
      subject={subject}
      onRetry={
        !evidencePending(state) && consoleAPIErrorRetryable(state.failure)
          ? reload
          : undefined
      }
      empty={{ when: () => false, view: null }}
    >
      {() => null}
    </QueryBoundary>
  )
}

/** Filters only an agent endpoint can satisfy; MDM-only and ADE rows drop out. */
export function fleetFiltersAreAgentOnly(filters: FleetListFilters): boolean {
  return (
    filters.platform === 'linux' ||
    filters.authorityStatus !== undefined ||
    (filters.placement?.trim() ?? '') !== '' ||
    filters.ring !== undefined ||
    filters.agentReleaseMismatch === true ||
    filters.policyDeviation === true ||
    (filters.license?.trim() ?? '') !== '' ||
    filters.licenseUnknown === true ||
    filters.vulnerabilityKind !== undefined ||
    (filters.tag?.trim() ?? '') !== '' ||
    filters.warrantyEndsWithinDays !== undefined ||
    filters.leaseEndsWithinDays !== undefined
  )
}

function UpdateRingControl({
  device,
  canManage,
  onChanged,
}: {
  readonly device: DeviceWithRing
  readonly canManage: boolean
  readonly onChanged: () => Promise<void>
}) {
  const [selected, setSelected] = useState<DeviceUpdateRing>(
    device.updateRing ?? 'broad',
  )
  const [state, setState] = useState<'idle' | 'saving' | 'failed'>('idle')

  if (!canManage)
    return device.updateRing === undefined ? (
      'Not reported'
    ) : (
      <UpdateRingBadge ring={device.updateRing} />
    )

  async function save() {
    setState('saving')
    try {
      await completeFleetRingAssignment(
        () => authClient.assignDeviceUpdateRing(device.id, selected),
        onChanged,
      )
      setState('idle')
    } catch {
      setState('failed')
    }
  }

  return (
    <div className="fleet-actions">
      <label className="visually-hidden" htmlFor={`update-ring-${device.id}`}>
        Update ring for {device.name}
      </label>
      <NativeSelect
        id={`update-ring-${device.id}`}
        value={selected}
        disabled={state === 'saving'}
        onChange={(event) =>
          setSelected(event.target.value as DeviceUpdateRing)
        }
      >
        <NativeSelectOption value="canary">Canary</NativeSelectOption>
        <NativeSelectOption value="early">Early</NativeSelectOption>
        <NativeSelectOption value="broad">Broad</NativeSelectOption>
      </NativeSelect>
      <Button
        variant="secondary"
        onClick={() => void save()}
        disabled={state === 'saving' || selected === device.updateRing}
      >
        {state === 'saving' ? 'Saving…' : 'Save ring'}
      </Button>
      {state === 'failed' ? (
        <span className="ui-text-danger" role="alert">
          The ring assignment was not saved. Retry or refresh this row.
        </span>
      ) : null}
    </div>
  )
}

export async function completeFleetRingAssignment(
  assign: () => Promise<void>,
  reloadActiveQuery: () => Promise<void>,
): Promise<void> {
  await assign()
  await reloadActiveQuery()
}

export function fleetListRequestIsCurrent(
  request: number,
  current: number,
): boolean {
  return request === current
}

export function fleetListResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

function DeviceAuthorityBadge({
  status,
}: {
  readonly status: DeviceSummary['authorityStatus']
}) {
  return (
    <StatusWord
      status={status === 'active' ? 'ok' : 'fail'}
      label={status === 'active' ? 'Active' : 'Revoked'}
      quiet
    />
  )
}

function DeviceLivenessBadge({
  liveness,
}: {
  readonly liveness: DeviceSummary['liveness']
}) {
  if (liveness === null)
    return <StatusWord status="info" label="Not applicable" />
  if (liveness === 'never-seen')
    return <StatusWord status="info" label="Never seen" />
  return (
    <StatusWord
      status={liveness === 'current' ? 'ok' : 'warn'}
      label={liveness === 'current' ? 'Current' : 'Stale'}
      warning="age"
      quiet
    />
  )
}

export function fleetFiltersFromSearchParams(
  parameters: URLSearchParams,
  canReadRing: boolean,
  canReadReleases = true,
  canReadVulnerabilities = true,
  canReadMetadata = true,
  canReadGroups = true,
): FleetListFilters {
  const sort = parameters.get('sort')
  const status = parameters.get('status')
  const platform = parameters.get('platform')
  const liveness = parameters.get('liveness')
  const ring = parameters.get('ring')
  const rawGroup = parameters.get('group') ?? parameters.get('groupId')
  return {
    ...(parameters.get('search') === null
      ? {}
      : { search: parameters.get('search') ?? undefined }),
    ...(isDeviceListPlatform(platform) ? { platform } : {}),
    ...(isDeviceManagement(parameters.get('management'))
      ? { management: parameters.get('management') as DeviceManagement }
      : {}),
    ...(status === 'active' || status === 'revoked'
      ? { authorityStatus: status }
      : {}),
    ...(liveness === 'current' ||
    liveness === 'stale' ||
    liveness === 'never-seen'
      ? { liveness }
      : {}),
    ...(parameters.get('placement') === null
      ? {}
      : { placement: parameters.get('placement') ?? undefined }),
    ...(canReadRing &&
    (ring === 'canary' || ring === 'early' || ring === 'broad')
      ? { ring }
      : {}),
    ...(canReadReleases && parameters.get('agentReleaseMismatch') === 'true'
      ? { agentReleaseMismatch: true as const }
      : {}),
    ...(parameters.get('policyDeviation') === 'true'
      ? { policyDeviation: true as const }
      : {}),
    ...(parseComplianceSelection(parameters.get('compliance')) === undefined
      ? {}
      : {
          compliance: parseComplianceSelection(parameters.get('compliance')),
        }),
    ...(parameters.get('retired') === 'true' ? { retired: true as const } : {}),
    ...(parameters.get('licenseUnknown') === 'true'
      ? { licenseUnknown: true as const }
      : parameters.get('license') === null
        ? {}
        : { license: parameters.get('license') ?? undefined }),
    ...(canReadVulnerabilities &&
    (parameters.get('vulnerabilityKind') === 'formula' ||
      parameters.get('vulnerabilityKind') === 'cask') &&
    (parameters.get('vulnerabilityIdentity')?.trim() ?? '') !== ''
      ? {
          vulnerabilityKind: parameters.get('vulnerabilityKind') as
            'formula' | 'cask',
          vulnerabilityIdentity: parameters.get('vulnerabilityIdentity') ?? '',
          ...((parameters.get('vulnerabilityAdvisoryId')?.trim() ?? '') === ''
            ? {}
            : {
                vulnerabilityAdvisoryId:
                  parameters.get('vulnerabilityAdvisoryId') ?? '',
              }),
        }
      : {}),
    ...(parameters.get('osVersion') === null
      ? {}
      : { osVersion: parameters.get('osVersion') ?? undefined }),
    ...(parameters.get('supervised') === 'true' ||
    parameters.get('supervised') === 'false'
      ? { supervised: parameters.get('supervised') as 'true' | 'false' }
      : {}),
    ...(parameters.get('enrolmentType') === 'device' ||
    parameters.get('enrolmentType') === 'user-enrollment-device'
      ? {
          enrolmentType: parameters.get('enrolmentType') as
            'device' | 'user-enrollment-device',
        }
      : {}),
    ...(canReadMetadata && parameters.get('user') !== null
      ? { user: parameters.get('user') ?? undefined }
      : {}),
    // Keep a malformed scope across other filter edits until explicitly cleared.
    ...(canReadGroups && rawGroup !== null ? { group: rawGroup } : {}),
    ...(canReadMetadata && parameters.get('tag') !== null
      ? { tag: parameters.get('tag') ?? undefined }
      : {}),
    ...(canReadMetadata && isWholeDays(parameters.get('warrantyEndsWithinDays'))
      ? {
          warrantyEndsWithinDays: parameters.get(
            'warrantyEndsWithinDays',
          ) as string,
        }
      : {}),
    ...(canReadMetadata && isWholeDays(parameters.get('leaseEndsWithinDays'))
      ? { leaseEndsWithinDays: parameters.get('leaseEndsWithinDays') as string }
      : {}),
    sort:
      sort === 'name' ||
      sort === 'placement' ||
      sort === 'lastSeenAt' ||
      sort === 'platform' ||
      sort === 'osVersion' ||
      sort === 'compliance'
        ? sort
        : 'createdAt',
    ...(sort === 'createdAt' ? { explicitSort: true as const } : {}),
    direction: parameters.get('direction') === 'asc' ? 'asc' : 'desc',
  }
}

export function fleetFiltersToSearchParams(
  filters: FleetListFilters,
  current = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  for (const key of [
    'search',
    'platform',
    'management',
    'status',
    'liveness',
    'placement',
    'ring',
    'agentReleaseMismatch',
    'policyDeviation',
    'compliance',
    'retired',
    'license',
    'licenseUnknown',
    'vulnerabilityKind',
    'vulnerabilityIdentity',
    'vulnerabilityAdvisoryId',
    'osVersion',
    'supervised',
    'enrolmentType',
    'user',
    'group',
    'groupId',
    'tag',
    'warrantyEndsWithinDays',
    'leaseEndsWithinDays',
    'sort',
    'direction',
    'cursor',
    ...sourceDepthParameters,
    sortedDisplayPageParam,
  ])
    parameters.delete(key)
  if (filters.search !== undefined && filters.search !== '')
    parameters.set('search', filters.search)
  if (filters.platform !== undefined)
    parameters.set('platform', filters.platform)
  if (filters.management !== undefined)
    parameters.set('management', filters.management)
  if (filters.authorityStatus !== undefined)
    parameters.set('status', filters.authorityStatus)
  if (filters.liveness !== undefined)
    parameters.set('liveness', filters.liveness)
  if (filters.placement !== undefined && filters.placement !== '')
    parameters.set('placement', filters.placement)
  if (filters.ring !== undefined) parameters.set('ring', filters.ring)
  if (filters.agentReleaseMismatch === true)
    parameters.set('agentReleaseMismatch', 'true')
  if (filters.policyDeviation === true)
    parameters.set('policyDeviation', 'true')
  if (filters.compliance !== undefined)
    parameters.set(
      'compliance',
      complianceSelectionParameter(filters.compliance),
    )
  if (filters.retired === true) parameters.set('retired', 'true')
  if (filters.licenseUnknown === true) parameters.set('licenseUnknown', 'true')
  else if (filters.license !== undefined && filters.license !== '')
    parameters.set('license', filters.license)
  if (
    filters.vulnerabilityKind !== undefined &&
    filters.vulnerabilityIdentity !== undefined &&
    filters.vulnerabilityIdentity !== ''
  ) {
    parameters.set('vulnerabilityKind', filters.vulnerabilityKind)
    parameters.set('vulnerabilityIdentity', filters.vulnerabilityIdentity)
    if (
      filters.vulnerabilityAdvisoryId !== undefined &&
      filters.vulnerabilityAdvisoryId !== ''
    )
      parameters.set('vulnerabilityAdvisoryId', filters.vulnerabilityAdvisoryId)
  }
  if (filters.osVersion !== undefined && filters.osVersion !== '')
    parameters.set('osVersion', filters.osVersion)
  if (filters.supervised !== undefined)
    parameters.set('supervised', filters.supervised)
  if (filters.enrolmentType !== undefined)
    parameters.set('enrolmentType', filters.enrolmentType)
  if (filters.user !== undefined && filters.user !== '')
    parameters.set('user', filters.user)
  if (filters.group !== undefined) parameters.set('group', filters.group)
  if (filters.tag !== undefined && filters.tag !== '')
    parameters.set('tag', filters.tag)
  if (filters.warrantyEndsWithinDays !== undefined)
    parameters.set('warrantyEndsWithinDays', filters.warrantyEndsWithinDays)
  if (filters.leaseEndsWithinDays !== undefined)
    parameters.set('leaseEndsWithinDays', filters.leaseEndsWithinDays)
  if (filters.sort !== 'createdAt' || filters.explicitSort === true)
    parameters.set('sort', filters.sort)
  if (filters.direction !== 'desc')
    parameters.set('direction', filters.direction)
  // Reset the display page on a filter edit, but replay each source to
  // its loaded depth if that source still has the same query.
  const preserve = (key: (typeof sourceDepthParameters)[number]) => {
    const pages = sourceDepth(current, key)
    if (pages > 1) parameters.set(key, String(pages))
  }
  if (
    current.has('agentPages') &&
    agentSourceQuery(current) === agentSourceQuery(parameters)
  )
    preserve('agentPages')
  const sameSearch = current.get('search') === parameters.get('search')
  const triage = current.get('view') === 'triage'
  if (
    (triage || sameSearch) &&
    current.get('retired') === parameters.get('retired')
  )
    preserve('mdmPages')
  if (!triage && sameSearch) preserve('adePages')
  return parameters
}

function isWholeDays(value: string | null): boolean {
  return value !== null && /^(0|[1-9][0-9]{0,8})$/.test(value)
}

function fleetFiltersToAPIParameters(
  filters: FleetListFilters,
): Readonly<Record<string, string>> {
  // Linux has one source. Other platforms still combine channels in the browser.
  return {
    ...(filters.platform === 'linux' ? { platform: filters.platform } : {}),
    ...(filters.authorityStatus === undefined
      ? {}
      : { status: filters.authorityStatus }),
    ...(filters.liveness === undefined ? {} : { liveness: filters.liveness }),
    ...(filters.placement === undefined
      ? {}
      : { placement: filters.placement }),
    ...(filters.ring === undefined ? {} : { ring: filters.ring }),
    ...(filters.agentReleaseMismatch === true
      ? { agentReleaseMismatch: 'true' }
      : {}),
    ...(filters.policyDeviation === true ? { policyDeviation: 'true' } : {}),
    retired: filters.retired === true ? 'true' : 'false',
    ...(filters.licenseUnknown === true
      ? { licenseUnknown: 'true' }
      : filters.license === undefined
        ? {}
        : { license: filters.license }),
    ...(filters.vulnerabilityKind === undefined ||
    filters.vulnerabilityIdentity === undefined
      ? {}
      : {
          vulnerabilityKind: filters.vulnerabilityKind,
          vulnerabilityIdentity: filters.vulnerabilityIdentity,
        }),
    ...(filters.vulnerabilityAdvisoryId === undefined
      ? {}
      : { vulnerabilityAdvisoryId: filters.vulnerabilityAdvisoryId }),
    ...(filters.osVersion?.trim()
      ? { osVersion: filters.osVersion.trim() }
      : {}),
    ...(filters.supervised === undefined
      ? {}
      : { supervised: filters.supervised }),
    ...(filters.enrolmentType === undefined
      ? {}
      : { enrolmentType: filters.enrolmentType }),
    ...(filters.user?.trim() ? { user: filters.user.trim() } : {}),
    ...(filters.group === undefined ||
    validateUUIDIdentifier(filters.group) !== null
      ? {}
      : { group: filters.group }),
    ...(filters.tag?.trim() ? { tag: filters.tag.trim() } : {}),
    ...(filters.warrantyEndsWithinDays === undefined
      ? {}
      : { warrantyEndsWithinDays: filters.warrantyEndsWithinDays }),
    ...(filters.leaseEndsWithinDays === undefined
      ? {}
      : { leaseEndsWithinDays: filters.leaseEndsWithinDays }),
  }
}

export function fleetPlatformFilterScopeMessage(
  loadState: LoadState,
  nextCursor: string | null,
  showingQuery: boolean,
): string {
  if (!showingQuery || loadState !== 'ready')
    return 'The current result is incomplete; retry before treating this as a complete fleet view.'
  return nextCursor === null
    ? 'All devices for the current controls are loaded.'
    : 'Load more devices to extend the loaded set.'
}

function sameLivenessEvaluation(
  left: LivenessEvaluation,
  right: LivenessEvaluation,
): boolean {
  return (
    left.policyRevision === right.policyRevision &&
    left.evaluatedAt === right.evaluatedAt &&
    left.staleCutoff === right.staleCutoff
  )
}

function mergeDevices(
  current: readonly DeviceSummary[],
  next: readonly DeviceSummary[],
): readonly DeviceSummary[] {
  const byID = new Map(current.map((device) => [device.id, device]))
  for (const device of next) byID.set(device.id, device)
  return [...byID.values()]
}
