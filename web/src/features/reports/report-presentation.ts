import { OwnerApiError } from '../../admin-api'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import type { ConsoleCapability } from '../../auth-client'
import { humanDuration } from '../../lib/timestamps'
import {
  customAttributeReportColumns,
  patcherReportColumns,
  titlePatchColumns,
  type ReportDocument,
  type ReportMetadata,
  type ReportSchedule,
  type ReportScheduleLocalTiming,
  type ReportType,
  type ReportWindow,
} from './reports-api'

export type ReportSortDirection = 'ascending' | 'descending'

export type ReportDocumentFilters = {
  readonly search: string
  readonly kind: string
  readonly sort: string
  readonly direction: ReportSortDirection
  readonly page: number
}

export type ReportDocumentPage = {
  readonly rawRows: ReportDocument['rows']
  readonly rows: readonly Record<string, string>[]
  readonly page: number
  readonly pageCount: number
  readonly total: number
}

// This is a view dimension, not a protocol or server-response limit. The
// complete, already bounded report document remains available for local search
// and sorting before the table is paged for reading.
export const reportDocumentPageSize = 25

export const reportTypeLabels: Readonly<Record<ReportType, string>> = {
  'compliance-posture': 'Compliance posture',
  'software-inventory': 'Software inventory',
  'policy-violations': 'Policy violations',
  'operation-outcomes': 'Operation outcomes',
  'endpoint-update-variants': 'Agent update variants',
  'patch-compliance': 'Patch compliance',
  'title-patch': 'Mac app patch report',
  'custom-attributes': 'Custom attributes',
}

export const reportQuestions: Readonly<Record<ReportType, string>> = {
  'compliance-posture': 'Which posture checks fail or lack usable evidence?',
  'software-inventory': 'Which package versions are devices reporting?',
  'policy-violations': 'Where does reported software differ from policy?',
  'operation-outcomes': 'Which operations succeeded or failed?',
  'endpoint-update-variants': 'Which agent update variants are devices using?',
  'patch-compliance': 'Which patch findings are overdue?',
  'title-patch': 'Which apps and Macs are behind their intended versions?',
  'custom-attributes': 'What did devices last report for each attribute?',
}

/** Summarise the loaded evidence, independently of preview filters. */
export function reportPreviewSummary(document: ReportDocument): string | null {
  const { rows, type } = document
  if (rows.length === 0) return null
  const byKind = (kind: string) => rows.filter((row) => row.kind === kind)
  switch (type) {
    case 'compliance-posture': {
      const [summary] = byKind('summary')
      return summary
        ? `Device posture recorded ${factPresentation(summary.compliant)} compliant, ${factPresentation(summary.nonCompliant)} non-compliant and ${factPresentation(summary.unknown)} unknown devices.`
        : null
    }
    case 'software-inventory': {
      const packages = new Set(
        rows.map((row) => JSON.stringify([row.packageKind, row.package])),
      ).size
      return `${packages.toLocaleString()} distinct ${packages === 1 ? 'package' : 'packages'} across the loaded version rows.`
    }
    case 'policy-violations': {
      const missing = byKind('required-absent').length
      const present = byKind('present-not-allowed').length
      if (missing === 0 && present === 0) return null
      return `Loaded device and package findings include ${missing.toLocaleString()} missing required packages and ${present.toLocaleString()} disallowed packages present.`
    }
    case 'operation-outcomes': {
      if (!document.availability.complete) return null
      const outcomes = byKind('package-outcome')
      if (outcomes.length === 0) return null
      const total = outcomes.reduce(
        (sum, row) => sum + Number(row.operationCount),
        0,
      )
      const succeeded = outcomes
        .filter((row) => row.outcome === 'succeeded')
        .reduce((sum, row) => sum + Number(row.operationCount), 0)
      return Number.isSafeInteger(total)
        ? `${succeeded.toLocaleString()} of ${total.toLocaleString()} terminal targets succeeded in the loaded package outcomes.`
        : null
    }
    case 'endpoint-update-variants':
      return `Loaded Macs on production ${rows.filter((row) => row.endpointUpdateVariant === 'production').length.toLocaleString()}. Macs on test ${rows.filter((row) => row.endpointUpdateVariant === 'test').length.toLocaleString()}.`
    case 'patch-compliance':
      return null // PatchComplianceSummary already presents the server's fleet totals.
    case 'title-patch': {
      const titles = byKind('title')
      if (titles.length === 0) return null
      const behind = titles.filter(
        (row) => Number(row.olderThanDesired) > 0,
      ).length
      return `${behind.toLocaleString()} of ${titles.length.toLocaleString()} loaded app titles have a Mac below its desired version.`
    }
    case 'custom-attributes': {
      const current = rows.filter((row) => row.state === 'current').length
      return `${current.toLocaleString()} of ${rows.length.toLocaleString()} loaded attribute records have current observations.`
    }
  }
}

const defaultPreviewColumns: Readonly<Record<ReportType, readonly string[]>> = {
  'compliance-posture': [
    'kind',
    'rule',
    'reason',
    'compliant',
    'nonCompliant',
    'unknown',
    'deviceCount',
  ],
  'software-inventory': [
    'package',
    'packageKind',
    'version',
    'deviceCount',
    'permitted',
  ],
  'policy-violations': [
    'kind',
    'package',
    'packageKind',
    'deviceID',
    'deviceCount',
  ],
  'operation-outcomes': [
    'kind',
    'package',
    'targetID',
    'outcome',
    'operationCount',
    'rate',
  ],
  'endpoint-update-variants': [
    'deviceName',
    'endpointUpdateVariant',
    'deviceID',
  ],
  'patch-compliance': [
    'kind',
    'severity',
    'groupName',
    'package',
    'openFindings',
    'overdueFindings',
  ],
  'title-patch': [
    'title',
    'latestAdmittedVersion',
    'firstAdmittedAt',
    'upstreamVersion',
    'upstreamFirstObservedAt',
    'assignedTargets',
    'olderThanDesired',
    'unknownInventory',
  ],
  'custom-attributes': [
    'deviceName',
    'attributeName',
    'value',
    'state',
    'source',
    'observedAt',
  ],
}

const previewColumnsByKind: Partial<
  Record<ReportType, Readonly<Record<string, readonly string[]>>>
> = {
  'compliance-posture': {
    summary: ['compliant', 'nonCompliant', 'unknown'],
    'non-compliant-reason': ['reason', 'deviceCount'],
    'posture-rule': [
      'rule',
      'compliant',
      'nonCompliant',
      'stale',
      'unknown',
      'excepted',
    ],
    trend: ['at', 'status', 'reportCount'],
  },
  'patch-compliance': {
    coverage: [
      'devices',
      'devicesStoppedReporting',
      'advisoryProviderState',
      'advisoryRefreshCompletedAt',
    ],
    fleet: [
      'devices',
      'openFindings',
      'overdueFindings',
      'fixedFindings',
      'insufficientEvidenceFindings',
    ],
    severity: [
      'severity',
      'deadlineDays',
      'openFindings',
      'overdueFindings',
      'fixedFindings',
    ],
    group: [
      'groupName',
      'devices',
      'affectedDevices',
      'overdueDevices',
      'insufficientEvidenceDevices',
    ],
    package: [
      'package',
      'newerVersions',
      'outdatedDevices',
      'overdueDevices',
      'daysSinceNewerVersion',
    ],
    'overdue-finding': [
      'deviceName',
      'package',
      'advisoryID',
      'severity',
      'deadlineAt',
      'daysOverdue',
    ],
  },
  'title-patch': {
    'assigned-mac': [
      'enrolmentId',
      'desiredPosition',
      'desiredVersion',
      'installedVersion',
      'inventoryState',
      'observedAt',
      'patcherProgress',
    ],
    'brew-package': [
      'package',
      'packageKind',
      'devicesInstalled',
      'outdatedDevices',
      'latestKnownVersion',
    ],
    'ios-app': [
      'app',
      'bundleId',
      'devicesInstalled',
      'outdatedDevices',
      'updateUnknownDevices',
    ],
    'ios-app-device': [
      'app',
      'bundleId',
      'enrolmentId',
      'installedVersion',
      'updateState',
      'observedAt',
    ],
  },
}

/** A compact operator view; full report and export vocabularies stay separate. */
export function reportPreviewColumns(
  document: ReportDocument,
  kind: string,
): readonly string[] {
  return visiblePatcherColumns(
    document,
    previewColumnsByKind[document.type]?.[kind] ??
      defaultPreviewColumns[document.type],
  )
}

export function reportWindowOptions(
  metadata: ReportMetadata,
): readonly { readonly value: number; readonly label: string }[] {
  const values = [
    ...new Set([
      metadata.limits.defaultWindowSeconds,
      metadata.limits.maximumWindowSeconds,
    ]),
  ]
  return values.map((value) => ({
    value,
    label:
      value === metadata.limits.defaultWindowSeconds
        ? `Default (${secondsPresentation(value)})`
        : `Maximum (${secondsPresentation(value)})`,
  }))
}

export function reportWindowFromSeconds(
  seconds: number,
  now = new Date(),
): ReportWindow {
  return {
    start: new Date(now.getTime() - seconds * 1000).toISOString(),
    end: now.toISOString(),
  }
}

export function reportRows(
  document: ReportDocument,
): readonly Record<string, string>[] {
  const columns = reportColumns(document)
  return document.rows.map((row) =>
    Object.fromEntries(
      columns.map((column) => [
        column,
        document.type === 'custom-attributes' &&
        column === 'value' &&
        row.masked === true
          ? 'Masked'
          : factPresentation(row[column]),
      ]),
    ),
  )
}

export function reportColumns(document: ReportDocument): readonly string[] {
  return visiblePatcherColumns(document, reportColumnVocabulary[document.type])
}

function visiblePatcherColumns(
  document: ReportDocument,
  columns: readonly string[],
): readonly string[] {
  if (document.type !== 'title-patch') return columns
  return document.rows.some((row) => row.assignmentPolicy === 'patcher')
    ? columns
    : columns.filter((column) => !patcherReportColumns.includes(column))
}

export function reportKinds(type: ReportType): readonly string[] {
  return reportKindVocabulary[type]
}

/**
 * The columns the table shows. A report whose record types carry different
 * fields shows only the chosen record type's fields; with no record type
 * chosen it shows every column.
 */
export function reportVisibleColumns(
  document: ReportDocument,
  kind: string,
): readonly string[] {
  const columns = reportKindColumns[document.type]?.[kind]
  return columns
    ? visiblePatcherColumns(document, columns)
    : reportColumns(document)
}

export function reportColumnLabel(column: string): string {
  return reportColumnLabels[column] ?? column
}

export function reportDocumentPage(
  document: ReportDocument,
  filters: ReportDocumentFilters,
): ReportDocumentPage {
  const columns = reportColumns(document)
  const normalizedSearch = filters.search.trim().toLocaleLowerCase()
  const kind = reportKinds(document.type).includes(filters.kind)
    ? filters.kind
    : ''
  const sort = columns.includes(filters.sort) ? filters.sort : ''
  const direction = filters.direction === 'descending' ? -1 : 1
  const filtered = reportRows(document)
    .map((row, index) => ({ row, raw: document.rows[index]! }))
    .filter(
      ({ row }) =>
        (kind === '' || row.kind === kind) &&
        (normalizedSearch === '' ||
          columns.some((column) =>
            row[column]?.toLocaleLowerCase().includes(normalizedSearch),
          )),
    )
  if (sort)
    filtered.sort(
      (left, right) =>
        direction *
        left.row[sort]!.localeCompare(right.row[sort]!, undefined, {
          numeric: true,
          sensitivity: 'base',
        }),
    )
  const pageCount = Math.max(
    1,
    Math.ceil(filtered.length / reportDocumentPageSize),
  )
  const page = Math.min(Math.max(filters.page, 0), pageCount - 1)
  const offset = page * reportDocumentPageSize
  const visible = filtered.slice(offset, offset + reportDocumentPageSize)
  return {
    rows: visible.map(({ row }) => row),
    rawRows: visible.map(({ raw }) => raw),
    page,
    pageCount,
    total: filtered.length,
  }
}

export function factPresentation(value: unknown): string {
  if (value === null || value === undefined) return '—'
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean')
    return String(value)
  if (Array.isArray(value) && value.every((item) => typeof item === 'string'))
    return value.length === 0 ? '—' : value.join(', ')
  return JSON.stringify(value)
}

export function reportErrorMessage(
  error: unknown,
  action: 'read' | 'export' | 'schedule',
): string {
  const status =
    error instanceof OwnerApiError
      ? error.status
      : error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
        ? error.cause.status
        : null
  if (status === 401)
    return 'Your session is no longer active. Sign in again before continuing.'
  if (status === 403)
    return action === 'read' || action === 'export'
      ? 'Your current session is not permitted to read reports.'
      : 'Your current session is not permitted to manage report schedules.'
  if (status === 400)
    return 'The requested report window or schedule is invalid.'
  if (status === 409)
    return 'This schedule changed before your update could be applied. Refresh it and try again.'
  if (status === 404)
    return 'The selected report or schedule is no longer available.'
  return error instanceof ConsoleAPIError
    ? `${consoleAPIErrorMessage(error)} Try again.`
    : 'The reports service is unavailable. Try again.'
}

/** The session's grant alone decides, whatever role carries it. */
export function mayManageReportSchedules(
  hasCapability: (capability: ConsoleCapability) => boolean,
): boolean {
  return hasCapability('reports.manage')
}

export function secondsPresentation(seconds: number): string {
  return humanDuration(seconds)
}

/** Weekday names in the API's order: 0 is Sunday. */
export const reportScheduleWeekdays = [
  'Sunday',
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
  'Saturday',
] as const

export function reportScheduleCadence(schedule: ReportSchedule): string {
  if (schedule.scheduleKind === 'interval')
    return secondsPresentation(schedule.cadenceSeconds)
  const at = `${schedule.localTime} (${schedule.timeZone})`
  if (schedule.scheduleKind === 'daily') return `Daily at ${at}`
  if (schedule.scheduleKind === 'monthly')
    return `Monthly on day ${schedule.localMonthDay} at ${at}`
  return `${reportScheduleWeekdays[schedule.localWeekday ?? 0]}s at ${at}`
}

/** An instant read on the schedule's own clock, or null for an unknown zone. */
export function reportRunInZone(
  instant: string,
  timeZone: string,
): string | null {
  try {
    return `${new Intl.DateTimeFormat('en-GB', {
      timeZone,
      weekday: 'short',
      day: 'numeric',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      hourCycle: 'h23',
    }).format(new Date(instant))} ${timeZone}`
  } catch {
    return null
  }
}

/** Time zones to offer: the browser's list, its own zone and any saved zone. */
export function reportTimeZones(saved?: string): readonly string[] {
  const intl = Intl as { supportedValuesOf?: (key: string) => string[] }
  return [
    ...new Set([
      'UTC',
      reportLocalTimeZone(),
      ...(saved === undefined ? [] : [saved]),
      ...(intl.supportedValuesOf?.('timeZone') ?? []),
    ]),
  ].sort((left, right) => left.localeCompare(right))
}

export function reportLocalTimeZone(): string {
  return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
}

export function sameReportTiming(
  schedule: ReportSchedule | null,
  timing: ReportScheduleLocalTiming,
): boolean {
  return (
    schedule !== null &&
    schedule.scheduleKind === timing.scheduleKind &&
    schedule.localTime === timing.localTime &&
    schedule.localWeekday === timing.localWeekday &&
    schedule.localMonthDay === timing.localMonthDay &&
    schedule.timeZone === timing.timeZone
  )
}

export function csvFilename(type: ReportType, window: ReportWindow): string {
  return `${type}-${window.start.slice(0, 10)}-to-${window.end.slice(0, 10)}.csv`
}

const reportColumnVocabulary: Readonly<Record<ReportType, readonly string[]>> =
  {
    'compliance-posture': [
      'kind',
      'rule',
      'compliant',
      'nonCompliant',
      'stale',
      'unknown',
      'excepted',
      'switchedOff',
      'reason',
      'deviceCount',
      'at',
      'status',
      'reportCount',
    ],
    'software-inventory': [
      'kind',
      'packageKind',
      'package',
      'version',
      'deviceCount',
      'permitted',
    ],
    'policy-violations': [
      'kind',
      'deviceID',
      'packageKind',
      'package',
      'deviceCount',
    ],
    'operation-outcomes': [
      'kind',
      'packageKind',
      'package',
      'targetID',
      'outcome',
      'operationCount',
      'totalOperationCount',
      'rate',
    ],
    'endpoint-update-variants': [
      'kind',
      'deviceID',
      'deviceName',
      'endpointUpdateVariant',
    ],
    'custom-attributes': customAttributeReportColumns,
    'title-patch': [
      ...new Set([
        ...titlePatchColumns.title,
        ...titlePatchColumns['brew-package'],
        ...titlePatchColumns['ios-app'],
        ...titlePatchColumns['ios-app-device'],
        ...titlePatchColumns['assigned-mac'],
      ]),
    ],
    'patch-compliance': [
      'kind',
      'severity',
      'deadlineDays',
      'groupName',
      'packageKind',
      'package',
      'deviceName',
      'deviceID',
      'advisoryID',
      'devices',
      'affectedDevices',
      'outdatedDevices',
      'fixedDevices',
      'removedDevices',
      'insufficientEvidenceDevices',
      'overdueDevices',
      'criticalDevices',
      'highDevices',
      'mediumDevices',
      'lowDevices',
      'unratedDevices',
      'openFindings',
      'overdueFindings',
      'fixedFindings',
      'removedFindings',
      'insufficientEvidenceFindings',
      'timeToPatchDenominator',
      'medianTimeToPatchSeconds',
      'p90TimeToPatchSeconds',
      'newerVersions',
      'newerVersionFirstObservedAt',
      'daysSinceNewerVersion',
      'availabilityClock',
      'installedVersions',
      'firstDetectedAt',
      'deadlineAt',
      'daysOverdue',
      'evidence',
      'groupID',
      'detectionClock',
      'advisoryRefreshCompletedAt',
      'advisoryProviderState',
      'devicesStoppedReporting',
      'stoppedReportingAfterSeconds',
    ],
  }

export { reportColumnVocabulary }

const patchPopulationColumns = [
  'affectedDevices',
  'outdatedDevices',
  'fixedDevices',
  'removedDevices',
  'insufficientEvidenceDevices',
  'overdueDevices',
  'criticalDevices',
  'highDevices',
  'mediumDevices',
  'lowDevices',
  'unratedDevices',
]
const patchFindingColumns = [
  'openFindings',
  'overdueFindings',
  'fixedFindings',
  'removedFindings',
  'insufficientEvidenceFindings',
  'timeToPatchDenominator',
  'medianTimeToPatchSeconds',
  'p90TimeToPatchSeconds',
]

const reportKindColumns: Partial<
  Record<ReportType, Readonly<Record<string, readonly string[]>>>
> = {
  'title-patch': {
    title: [
      'title',
      'latestAdmittedVersion',
      'firstAdmittedAt',
      'upstreamVersion',
      'upstreamFirstObservedAt',
      'assignedTargets',
      'eligibleMacs',
      'pinnedMatches',
      'desiredMatches',
      'olderThanDesired',
      'newerThanDesired',
      'requiredMissing',
      'incomparableToDesired',
      'unknownDesiredPosition',
      'olderThanCatalogue',
      'unknownInventory',
      'pendingDeliveries',
    ],
    'assigned-mac': [
      'title',
      'enrolmentId',
      'assignmentPolicy',
      'assignmentState',
      'ineligibleReason',
      'desiredRevisionNumber',
      'desiredVersion',
      'desiredPosition',
      'patcherClaimState',
      'patcherInstallMode',
      'patcherRelease',
      'patcherProgress',
      'patcherObservedAt',
      'patcherDetail',
      'patcherFailureReason',
      'patcherFailureDetail',
      'patcherFailedAt',
      'installedVersion',
      'inventoryState',
      'observedAt',
      'observationSource',
      'cataloguePosition',
      'daysBehindCatalogue',
      'deliveryPending',
      'commandState',
      'queuedAt',
      'lastDispatchedAt',
      'acknowledgementState',
      'acknowledgedAt',
      'confirmedInstalledAt',
    ],
    'brew-package': [
      'packageKind',
      'package',
      'devicesInstalled',
      'upToDateDevices',
      'outdatedDevices',
      'installedVersions',
      'latestKnownVersion',
    ],
    'ios-app': [
      'bundleId',
      'app',
      'devicesInstalled',
      'upToDateDevices',
      'outdatedDevices',
      'updateUnknownDevices',
      'installedVersions',
    ],
    'ios-app-device': [
      'app',
      'bundleId',
      'enrolmentId',
      'installedVersion',
      'updateState',
      'observedAt',
    ],
  },
  'patch-compliance': {
    coverage: [
      'kind',
      'devices',
      'devicesStoppedReporting',
      'stoppedReportingAfterSeconds',
      'advisoryRefreshCompletedAt',
      'advisoryProviderState',
      'detectionClock',
      'availabilityClock',
    ],
    fleet: [
      'kind',
      'devices',
      ...patchFindingColumns,
      ...patchPopulationColumns,
    ],
    severity: ['kind', 'severity', 'deadlineDays', ...patchFindingColumns],
    group: [
      'kind',
      'groupName',
      'devices',
      ...patchPopulationColumns,
      'groupID',
    ],
    package: [
      'kind',
      'packageKind',
      'package',
      'devices',
      ...patchPopulationColumns,
      'newerVersions',
      'newerVersionFirstObservedAt',
      'daysSinceNewerVersion',
      'availabilityClock',
    ],
    'overdue-finding': [
      'kind',
      'deviceName',
      'packageKind',
      'package',
      'advisoryID',
      'severity',
      'installedVersions',
      'firstDetectedAt',
      'deadlineAt',
      'daysOverdue',
      'evidence',
      'deviceID',
    ],
  },
}

const reportKindVocabulary: Readonly<Record<ReportType, readonly string[]>> = {
  'compliance-posture': [
    'summary',
    'non-compliant-reason',
    'posture-rule',
    'trend',
  ],
  'software-inventory': ['package-version'],
  'policy-violations': [
    'required-absent',
    'required-absent-aggregate',
    'present-not-allowed',
    'present-not-allowed-aggregate',
  ],
  'operation-outcomes': ['package-outcome', 'target-outcome'],
  'endpoint-update-variants': ['endpoint-update-variant'],
  'custom-attributes': ['custom-attribute'],
  'title-patch': [
    'title',
    'assigned-mac',
    'brew-package',
    'ios-app',
    'ios-app-device',
  ],
  'patch-compliance': [
    'coverage',
    'fleet',
    'severity',
    'group',
    'package',
    'overdue-finding',
  ],
}

const reportColumnLabels: Readonly<Record<string, string>> = {
  kind: 'Record type',
  attributeName: 'Attribute',
  definitionId: 'Definition ID',
  valueType: 'Value type',
  value: 'Value',
  masked: 'Masked',
  source: 'Source',
  state: 'State',
  lastAttemptAt: 'Last attempt',
  lastError: 'Last failure',
  devicesInstalled: 'Devices installed',
  app: 'App',
  updateUnknownDevices: 'Update status unknown',
  updateState: 'Update state',
  upToDateDevices: 'Up to date',
  latestKnownVersion: 'Latest known version',
  title: 'App title',
  titleId: 'Title ID',
  bundleId: 'Bundle ID',
  enrolmentId: 'Device enrolment',
  latestAdmittedVersion: 'Most recently admitted version',
  firstAdmittedAt: 'First admitted to catalogue',
  upstreamVersion: 'Upstream version',
  upstreamFirstObservedAt: 'First observed by BrewMDM',
  upstreamPublishedAt: 'Published by vendor',
  assignedTargets: 'Assigned targets',
  eligibleMacs: 'Eligible Macs',
  pinnedMatches: 'Pin matches',
  desiredMatches: 'Matches desired',
  olderThanDesired: 'Older than desired',
  newerThanDesired: 'Newer than desired',
  requiredMissing: 'Required but missing',
  incomparableToDesired: 'Incomparable to desired',
  unknownDesiredPosition: 'Unknown position against desired',
  olderThanCatalogue: 'Older than catalogue',
  unknownInventory: 'Stale or unknown inventory',
  pendingDeliveries: 'Native deliveries in progress',
  deliveryPending: 'Native delivery in progress',
  assignmentPolicy: 'Assignment policy',
  assignmentState: 'Assignment state',
  ineligibleReason: 'Not applicable reason',
  desiredRevisionId: 'Approved desired revision ID',
  desiredRevisionNumber: 'Approved desired revision',
  desiredVersion: 'Desired version',
  patcherClaimState: 'App Auto-Patch ownership claim',
  patcherInstallMode: 'App Auto-Patch mode',
  patcherRelease: 'Expected App Auto-Patch release',
  patcherProgress: 'Reported App Auto-Patch progress',
  patcherObservedAt: 'Progress observed at',
  patcherDetail: 'What to do',
  patcherFailureReason: 'App Auto-Patch failure',
  patcherFailureDetail: 'Device error',
  patcherFailedAt: 'Failed at',
  desiredPosition: 'Versus desired',
  cataloguePosition: 'Versus catalogue',
  inventoryState: 'Inventory state',
  installedVersion: 'Last reported version',
  observedAt: 'Inventory received',
  observationSource: 'Inventory source',
  daysBehindCatalogue: 'Days behind since first admission',
  attemptRevisionId: 'Latest attempt revision ID',
  commandState: 'Latest command state',
  queuedAt: 'Latest attempt queued',
  acknowledgementState: 'Mac acknowledgement',
  lastDispatchedAt: 'Last command dispatch recorded by server',
  acknowledgedAt: 'Acknowledgement recorded',
  confirmedInstalledAt: 'Desired version confirmed by inventory',
  policyDeadlineState: 'Assignment deadline evidence',
  compliant: 'Compliant',
  nonCompliant: 'Non-compliant',
  unknown: 'Unknown',
  rule: 'Posture rule',
  stale: 'Stale',
  excepted: 'Excepted',
  switchedOff: 'Switched off',
  reason: 'Reason',
  deviceCount: 'Devices',
  at: 'Recorded',
  status: 'Status',
  reportCount: 'Reports',
  packageKind: 'Package type',
  package: 'Package',
  version: 'Version',
  permitted: 'Permitted',
  deviceID: 'Device ID',
  deviceName: 'Device',
  endpointUpdateVariant: 'Agent update variant',
  targetID: 'Target ID',
  outcome: 'Outcome',
  operationCount: 'Operations',
  totalOperationCount: 'Total operations',
  rate: 'Rate',
  severity: 'Severity',
  deadlineDays: 'Deadline (days)',
  groupName: 'Group',
  groupID: 'Group ID',
  devices: 'Devices',
  affectedDevices: 'Affected',
  outdatedDevices: 'Outdated',
  fixedDevices: 'Fixed',
  removedDevices: 'Removed',
  insufficientEvidenceDevices: 'Insufficient evidence',
  overdueDevices: 'Overdue devices',
  criticalDevices: 'Critical',
  highDevices: 'High',
  mediumDevices: 'Medium',
  lowDevices: 'Low',
  unratedDevices: 'Unrated',
  openFindings: 'Open findings',
  overdueFindings: 'Overdue findings',
  fixedFindings: 'Fixed findings',
  removedFindings: 'Removed findings',
  insufficientEvidenceFindings: 'Insufficient-evidence findings',
  timeToPatchDenominator: 'Fixes measured',
  medianTimeToPatchSeconds: 'Median time to patch',
  p90TimeToPatchSeconds: '90th percentile time to patch',
  newerVersions: 'Newer version',
  newerVersionFirstObservedAt: 'Newer version first observed',
  daysSinceNewerVersion: 'Days since first observed',
  availabilityClock: 'Availability clock',
  advisoryID: 'Advisory',
  installedVersions: 'Installed versions',
  firstDetectedAt: 'First detected',
  deadlineAt: 'Deadline',
  daysOverdue: 'Days overdue',
  evidence: 'Evidence',
  detectionClock: 'Detection clock',
  advisoryRefreshCompletedAt: 'Latest advisory refresh',
  advisoryProviderState: 'Advisory provider state',
  devicesStoppedReporting: 'Devices stopped reporting',
  stoppedReportingAfterSeconds: 'Stopped reporting after',
}
