import { ConsoleAPIError } from '../../lib/console-api-error'
import { reportUnauthenticated } from '../../lib/session-signal'
import {
  parseScopedDevicePosture,
  type ScopedDevicePosture,
} from '../mdm-posture/posture-api'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export const reportTypes = [
  'compliance-posture',
  'software-inventory',
  'policy-violations',
  'operation-outcomes',
  'endpoint-update-variants',
  'patch-compliance',
  'title-patch',
  'custom-attributes',
] as const
export type ReportType = (typeof reportTypes)[number]

export interface ReportWindow {
  readonly start: string
  readonly end: string
}

export interface ReportAvailability {
  readonly complete: boolean
  readonly retentionHorizon?: string
  readonly notice: string
}

export interface ReportDocument {
  readonly type: ReportType
  readonly window: ReportWindow
  readonly generatedAt: string
  readonly availability: ReportAvailability
  readonly rows: readonly Record<string, unknown>[]
  readonly devicePosture?: ScopedDevicePosture
  /** Present only when more rows follow the ones in this document. */
  readonly nextCursor?: string
}

/** The rows of one more page after the ones already loaded. */
export function appendReportPage(
  loaded: ReportDocument,
  page: ReportDocument,
): ReportDocument {
  // A page starts after the last row sent. A very long row key can make it
  // start a little early, so a row at the join can come twice.
  const joined = new Set(
    loaded.rows.slice(-2048).map((row) => JSON.stringify(row)),
  )
  const { nextCursor: _previous, ...rest } = loaded
  return {
    ...rest,
    availability: page.availability,
    rows: [
      ...loaded.rows,
      ...page.rows.filter((row) => !joined.has(JSON.stringify(row))),
    ],
    ...(page.nextCursor === undefined ? {} : { nextCursor: page.nextCursor }),
  }
}

export type ReportRecipientDelivery = 'available' | 'unavailable'

export interface ReportScheduleRecipient {
  readonly emailIdentityId: string
  /** 'unavailable' means the contact was retired or its user lost access. */
  readonly delivery: ReportRecipientDelivery
}

/** A verified contact a schedule may select; the label is a masked address. */
export interface SelectableReportRecipient {
  readonly emailIdentityId: string
  readonly label: string
}

export const reportScheduleKinds = [
  'interval',
  'daily',
  'weekly',
  'monthly',
] as const
export type ReportScheduleKind = (typeof reportScheduleKinds)[number]

/** Weekday 0 is Sunday. A monthly recurrence uses a day from 1 to 31 instead. */
export interface ReportScheduleLocalTiming {
  readonly scheduleKind: Exclude<ReportScheduleKind, 'interval'>
  readonly localTime: string
  readonly localWeekday?: number
  readonly localMonthDay?: number
  readonly timeZone: string
}

export interface ReportSchedule {
  readonly id: string
  readonly types: readonly ReportType[]
  readonly windowSeconds: number
  readonly cadenceSeconds: number
  readonly scheduleKind: ReportScheduleKind
  readonly localTime?: string
  readonly localWeekday?: number
  readonly localMonthDay?: number
  readonly timeZone?: string
  readonly attachCsv: boolean
  readonly recipients: readonly ReportScheduleRecipient[]
  readonly nextDueAt: string
  readonly lastDigest: ReportScheduleDigest | null
  readonly createdAt: string
  readonly updatedAt: string
}

/** The latest digest's recipients by outcome. */
export interface ReportScheduleDigest {
  readonly dueAt: string
  readonly sent: number
  readonly failed: number
  /** Ineligible at dispatch: nothing was sent. */
  readonly suppressed: number
  readonly pending: number
}

export interface ReportScheduleList {
  readonly available: boolean
  readonly reason?: string
  readonly items: readonly ReportSchedule[]
  readonly nextCursor: string | null
}

export type ReportScheduleSort = 'createdAt'
export type ReportScheduleSortDirection = 'ascending' | 'descending'

export interface ReportScheduleListFilters {
  readonly search?: string
  readonly type?: ReportType
  readonly sort?: ReportScheduleSort
  readonly direction?: ReportScheduleSortDirection
  readonly cursor?: string
}

export function reportScheduleFiltersFromSearchParams(
  parameters: URLSearchParams,
): ReportScheduleListFilters {
  const type = parameters.get('scheduleType')
  const sort = parameters.get('scheduleSort')
  const direction = parameters.get('scheduleDirection')
  return {
    ...(parameters.get('scheduleSearch')
      ? { search: parameters.get('scheduleSearch') ?? undefined }
      : {}),
    ...(isSchedulableReport(type) ? { type } : {}),
    sort: sort === 'createdAt' ? sort : 'createdAt',
    direction:
      direction === 'ascending' || direction === 'descending'
        ? direction
        : 'descending',
  }
}

export function reportScheduleFiltersToSearchParams(
  filters: ReportScheduleListFilters,
  current: URLSearchParams,
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  for (const key of [
    'scheduleSearch',
    'scheduleType',
    'scheduleSort',
    'scheduleDirection',
    'cursor',
  ])
    parameters.delete(key)
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['scheduleSearch', filters.search],
    ['scheduleType', filters.type],
    ['scheduleSort', filters.sort],
    ['scheduleDirection', filters.direction],
  ]
  for (const [key, value] of entries)
    if (value !== undefined && value !== '') parameters.set(key, value)
  return parameters
}

export interface ReportScheduleRequest {
  readonly types: readonly ReportType[]
  readonly windowSeconds: number
  /** Sent for an interval schedule; local schedules omit it. */
  readonly cadenceSeconds?: number
  readonly scheduleKind?: ReportScheduleKind
  readonly localTime?: string
  readonly localWeekday?: number
  readonly localMonthDay?: number
  readonly timeZone?: string
  readonly attachCsv?: boolean
  readonly recipientEmailIdentityIds: readonly string[]
}

export interface ReportScheduleUpdateRequest extends ReportScheduleRequest {
  readonly expectedUpdatedAt: string
}

export interface ReportMetadata {
  readonly types: readonly ReportType[]
  readonly limits: {
    readonly maximumWindowSeconds: number
    readonly maximumRowsPerReport: number
    readonly maximumExportBytes: number
    readonly scheduleCadenceMinimumSeconds: number
    readonly maximumRecipientsPerSchedule: number
    readonly defaultWindowSeconds: number
    readonly defaultScheduleCadenceSeconds: number
  }
}

export interface ReportsApiClient {
  getMetadata(): Promise<ReportMetadata>
  getReport(
    type: ReportType,
    window: ReportWindow,
    titleId?: string,
    cursor?: string,
  ): Promise<ReportDocument>
  exportCSV(
    type: ReportType,
    window: ReportWindow,
    titleId?: string,
  ): Promise<Blob>
  listRecipients(): Promise<readonly SelectableReportRecipient[]>
  listSchedules(
    filters?: ReportScheduleListFilters,
  ): Promise<ReportScheduleList>
  previewNextRun(timing: ReportScheduleLocalTiming): Promise<string>
  createSchedule(
    request: ReportScheduleRequest,
    idempotencyKey?: string,
  ): Promise<ReportSchedule>
  updateSchedule(
    id: string,
    request: ReportScheduleUpdateRequest,
    idempotencyKey?: string,
  ): Promise<ReportSchedule>
  deleteSchedule(id: string, idempotencyKey?: string): Promise<void>
}

type FetchFunction = typeof fetch

export interface ReportsApiOptions {
  readonly fetch?: FetchFunction
  readonly cookies?: () => string
  readonly idempotencyKey?: () => string
  readonly onUnauthenticated?: () => void
}

export function createReportsApiClient(
  options: ReportsApiOptions = {},
): ReportsApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const newIdempotencyKey =
    options.idempotencyKey ?? (() => crypto.randomUUID())
  const onUnauthenticated = options.onUnauthenticated ?? reportUnauthenticated

  async function request(
    path: string,
    init: RequestInit = {},
  ): Promise<Response> {
    const csrfToken = readCSRFCookie(cookies())
    if (csrfToken === null) {
      onUnauthenticated()
      throw ConsoleAPIError.fromHTTPStatus(401)
    }
    const headers = new Headers(init.headers)
    headers.set('X-CSRF-Token', csrfToken)
    let response: Response
    try {
      response = await requestFetch(path, {
        ...init,
        headers,
        credentials: 'same-origin',
        redirect: 'error',
      })
    } catch (error) {
      const apiError = ConsoleAPIError.fromTransportFailure(error)
      if (apiError === null) throw error
      throw apiError
    }
    if (response.status === 401) onUnauthenticated()
    return response
  }

  async function json(
    path: string,
    init: RequestInit = {},
    expectedStatus: number | readonly number[] = 200,
  ): Promise<unknown> {
    const response = await request(path, init)
    const expected =
      typeof expectedStatus === 'number' ? [expectedStatus] : expectedStatus
    if (!expected.includes(response.status))
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  function mutation(
    method: 'POST' | 'PUT' | 'DELETE',
    path: string,
    body: unknown,
    idempotencyKey: string | undefined,
    expectedStatus: number | readonly number[],
  ): Promise<Response> {
    return request(path, {
      method,
      headers: new Headers({
        'Content-Type': 'application/json',
        'Idempotency-Key': idempotencyKey ?? newIdempotencyKey(),
      }),
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then(async (response) => {
      const expected =
        typeof expectedStatus === 'number' ? [expectedStatus] : expectedStatus
      if (!expected.includes(response.status))
        throw await ConsoleAPIError.fromHTTPResponse(response)
      return response
    })
  }

  return {
    getMetadata() {
      return json('/api/v1/reports').then(parseMetadata)
    },
    getReport(type, window, titleId, cursor) {
      return json(reportPath(type, window, 'json', titleId, cursor)).then(
        (value) => {
          const document = parseDocument(value)
          if (
            document.type !== type ||
            !sameReportInstant(document.window.start, window.start) ||
            !sameReportInstant(document.window.end, window.end) ||
            (titleId !== undefined &&
              ((cursor === undefined && document.rows[0]?.kind !== 'title') ||
                document.rows.some((row) => row.titleId !== titleId)))
          )
            invalidResponse()
          return document
        },
      )
    },
    async exportCSV(type, window, titleId) {
      const response = await request(reportPath(type, window, 'csv', titleId))
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      if (response.headers.get('Content-Type')?.toLowerCase() !== 'text/csv')
        throw ConsoleAPIError.invalidResponse()
      try {
        return await response.blob()
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
    // Every contact, paged to the end. A failed or repeated page fails the whole
    // read: a partial list is never returned.
    async listRecipients() {
      const recipients: SelectableReportRecipient[] = []
      const seen = new Set<string>()
      let path = '/api/v1/report-recipients'
      for (;;) {
        const page = parseRecipientList(await json(path))
        recipients.push(...page.items)
        if (page.nextCursor === null)
          return recipients.sort((left, right) =>
            left.label < right.label ? -1 : left.label > right.label ? 1 : 0,
          )
        if (seen.has(page.nextCursor)) invalidResponse()
        seen.add(page.nextCursor)
        path = `/api/v1/report-recipients?${new URLSearchParams({ cursor: page.nextCursor })}`
      }
    },
    listSchedules(filters = {}) {
      const parameters = new URLSearchParams()
      if (filters.search !== undefined) parameters.set('search', filters.search)
      if (filters.type !== undefined) parameters.set('type', filters.type)
      if (filters.sort !== undefined) parameters.set('sort', filters.sort)
      if (filters.direction !== undefined)
        parameters.set('direction', filters.direction)
      if (filters.cursor !== undefined) parameters.set('cursor', filters.cursor)
      const suffix = parameters.size === 0 ? '' : `?${parameters}`
      return json(`/api/v1/report-schedules${suffix}`).then(parseScheduleList)
    },
    previewNextRun(timing) {
      const parameters = new URLSearchParams({
        scheduleKind: timing.scheduleKind,
        localTime: timing.localTime,
        timeZone: timing.timeZone,
      })
      if (timing.localWeekday !== undefined)
        parameters.set('localWeekday', String(timing.localWeekday))
      if (timing.localMonthDay !== undefined)
        parameters.set('localMonthDay', String(timing.localMonthDay))
      return json(`/api/v1/report-schedules/next-run?${parameters}`).then(
        (value) => {
          const result = closedRecord(value, ['nextDueAt'])
          if (!timestamp(result.nextDueAt)) invalidResponse()
          return result.nextDueAt
        },
      )
    },
    async createSchedule(schedule, idempotencyKey) {
      const response = await mutation(
        'POST',
        '/api/v1/report-schedules',
        schedule,
        idempotencyKey,
        [200, 201],
      )
      return parseSchedule(response)
    },
    async updateSchedule(id, schedule, idempotencyKey) {
      const response = await mutation(
        'PUT',
        `/api/v1/report-schedules/${encodeURIComponent(id)}`,
        schedule,
        idempotencyKey,
        200,
      )
      return parseSchedule(response)
    },
    async deleteSchedule(id, idempotencyKey) {
      await mutation(
        'DELETE',
        `/api/v1/report-schedules/${encodeURIComponent(id)}`,
        undefined,
        idempotencyKey,
        [200, 204],
      )
    },
  }
}

async function parseSchedule(response: Response): Promise<ReportSchedule> {
  try {
    return parseScheduleValue((await response.json()) as unknown)
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}

function parseMetadata(value: unknown): ReportMetadata {
  const metadata = closedRecord(value, ['types', 'limits'])
  const limits = closedRecord(metadata.limits, [
    'maximumWindowSeconds',
    'maximumRowsPerReport',
    'maximumExportBytes',
    'scheduleCadenceMinimumSeconds',
    'maximumRecipientsPerSchedule',
    'defaultWindowSeconds',
    'defaultScheduleCadenceSeconds',
  ])
  if (
    !reportTypeArray(metadata.types) ||
    metadata.types.length === 0 ||
    new Set(metadata.types).size !== metadata.types.length
  )
    invalidResponse()
  for (const count of Object.values(limits))
    if (!positiveSafeInteger(count)) invalidResponse()
  return {
    types: metadata.types,
    limits: {
      maximumWindowSeconds: limits.maximumWindowSeconds as number,
      maximumRowsPerReport: limits.maximumRowsPerReport as number,
      maximumExportBytes: limits.maximumExportBytes as number,
      scheduleCadenceMinimumSeconds:
        limits.scheduleCadenceMinimumSeconds as number,
      maximumRecipientsPerSchedule:
        limits.maximumRecipientsPerSchedule as number,
      defaultWindowSeconds: limits.defaultWindowSeconds as number,
      defaultScheduleCadenceSeconds:
        limits.defaultScheduleCadenceSeconds as number,
    },
  }
}

function parseDocument(value: unknown): ReportDocument {
  const document = closedRecord(
    value,
    ['type', 'window', 'generatedAt', 'availability', 'rows'],
    ['devicePosture', 'nextCursor'],
  )
  if (
    !reportType(document.type) ||
    (document.devicePosture !== undefined &&
      document.type !== 'compliance-posture') ||
    !timestamp(document.generatedAt) ||
    (document.nextCursor !== undefined &&
      !nonEmptyString(document.nextCursor)) ||
    !Array.isArray(document.rows)
  )
    invalidResponse()
  const window = closedRecord(document.window, ['start', 'end'])
  if (!timestamp(window.start) || !timestamp(window.end)) invalidResponse()
  const availability = closedRecord(
    document.availability,
    ['complete', 'notice'],
    ['retentionHorizon'],
  )
  if (
    typeof availability.complete !== 'boolean' ||
    typeof availability.notice !== 'string' ||
    (availability.retentionHorizon !== undefined &&
      !timestamp(availability.retentionHorizon))
  )
    invalidResponse()
  const rows = document.rows.map((row) =>
    parseReportRow(document.type as ReportType, row),
  )
  return {
    type: document.type,
    window: { start: window.start, end: window.end },
    generatedAt: document.generatedAt,
    availability: {
      complete: availability.complete,
      notice: availability.notice,
      ...(availability.retentionHorizon === undefined
        ? {}
        : { retentionHorizon: availability.retentionHorizon }),
    },
    rows,
    ...(document.devicePosture === undefined
      ? {}
      : { devicePosture: parseScopedDevicePosture(document.devicePosture) }),
    ...(document.nextCursor === undefined
      ? {}
      : { nextCursor: document.nextCursor }),
  }
}

function parseReportRow(
  type: ReportType,
  value: unknown,
): Record<string, unknown> {
  const row = record(value)
  if (typeof row.kind !== 'string') invalidResponse()
  if (type === 'compliance-posture' && row.kind === 'summary') {
    const item = closedRecord(row, [
      'kind',
      'compliant',
      'nonCompliant',
      'unknown',
    ])
    if (
      !safeCount(item.compliant) ||
      !safeCount(item.nonCompliant) ||
      !safeCount(item.unknown)
    )
      invalidResponse()
    return { ...item }
  }
  if (type === 'compliance-posture' && row.kind === 'non-compliant-reason') {
    const item = closedRecord(row, ['kind', 'reason', 'deviceCount'])
    if (!nonEmptyString(item.reason) || !safeCount(item.deviceCount))
      invalidResponse()
    return { ...item }
  }
  if (type === 'compliance-posture' && row.kind === 'posture-rule') {
    const item = closedRecord(row, [
      'kind',
      'rule',
      'compliant',
      'nonCompliant',
      'stale',
      'unknown',
      'excepted',
      'switchedOff',
    ])
    if (
      !nonEmptyString(item.rule) ||
      !safeCount(item.compliant) ||
      !safeCount(item.nonCompliant) ||
      !safeCount(item.stale) ||
      !safeCount(item.unknown) ||
      !safeCount(item.excepted) ||
      !safeCount(item.switchedOff)
    )
      invalidResponse()
    return { ...item }
  }
  if (type === 'compliance-posture' && row.kind === 'trend') {
    const item = closedRecord(row, ['kind', 'at', 'status', 'reportCount'])
    if (
      !timestamp(item.at) ||
      (item.status !== 'compliant' && item.status !== 'non-compliant') ||
      !safeCount(item.reportCount)
    )
      invalidResponse()
    return { ...item }
  }
  if (type === 'software-inventory' && row.kind === 'package-version') {
    const item = closedRecord(row, [
      'kind',
      'packageKind',
      'package',
      'version',
      'deviceCount',
      'permitted',
    ])
    if (
      !packageKind(item.packageKind) ||
      !nonEmptyString(item.package) ||
      typeof item.version !== 'string' ||
      !safeCount(item.deviceCount) ||
      typeof item.permitted !== 'boolean'
    )
      invalidResponse()
    return { ...item }
  }
  if (
    type === 'policy-violations' &&
    (row.kind === 'required-absent' || row.kind === 'present-not-allowed')
  ) {
    const item = closedRecord(row, [
      'kind',
      'deviceID',
      'packageKind',
      'package',
    ])
    if (
      !nonEmptyString(item.deviceID) ||
      !packageKind(item.packageKind) ||
      !nonEmptyString(item.package)
    )
      invalidResponse()
    return { ...item }
  }
  if (
    type === 'policy-violations' &&
    (row.kind === 'required-absent-aggregate' ||
      row.kind === 'present-not-allowed-aggregate')
  ) {
    const item = closedRecord(row, [
      'kind',
      'packageKind',
      'package',
      'deviceCount',
    ])
    if (
      !packageKind(item.packageKind) ||
      !nonEmptyString(item.package) ||
      !safeCount(item.deviceCount)
    )
      invalidResponse()
    return { ...item }
  }
  if (type === 'operation-outcomes' && row.kind === 'package-outcome') {
    const item = closedRecord(row, [
      'kind',
      'packageKind',
      'package',
      'outcome',
      'operationCount',
      'totalOperationCount',
      'rate',
    ])
    if (
      !packageKind(item.packageKind) ||
      !nonEmptyString(item.package) ||
      !operationOutcome(item.outcome) ||
      !safeCount(item.operationCount) ||
      !positiveSafeInteger(item.totalOperationCount) ||
      !rate(item.rate)
    )
      invalidResponse()
    return { ...item }
  }
  if (type === 'operation-outcomes' && row.kind === 'target-outcome') {
    const item = closedRecord(row, [
      'kind',
      'targetID',
      'outcome',
      'operationCount',
      'totalOperationCount',
      'rate',
    ])
    if (
      !nonEmptyString(item.targetID) ||
      !operationOutcome(item.outcome) ||
      !safeCount(item.operationCount) ||
      !positiveSafeInteger(item.totalOperationCount) ||
      !rate(item.rate)
    )
      invalidResponse()
    return { ...item }
  }
  if (
    type === 'endpoint-update-variants' &&
    row.kind === 'endpoint-update-variant'
  ) {
    const item = closedRecord(row, [
      'kind',
      'deviceID',
      'deviceName',
      'endpointUpdateVariant',
    ])
    if (
      !nonEmptyString(item.deviceID) ||
      !nonEmptyString(item.deviceName) ||
      !endpointUpdateVariant(item.endpointUpdateVariant)
    )
      invalidResponse()
    return { ...item }
  }
  if (type === 'patch-compliance') return parsePatchComplianceRow(row)
  if (type === 'title-patch') return parseTitlePatchRow(row)
  if (type === 'custom-attributes') return parseCustomAttributeRow(row)
  invalidResponse()
}

export const customAttributeReportColumns = [
  'kind',
  'deviceName',
  'deviceID',
  'attributeName',
  'definitionId',
  'valueType',
  'value',
  'masked',
  'state',
  'source',
  'observedAt',
  'lastAttemptAt',
  'lastError',
] as const

function parseCustomAttributeRow(
  row: Record<string, unknown>,
): Record<string, unknown> {
  const item = closedRecord(row, customAttributeReportColumns)
  const { value, valueType, state, masked } = item
  const hasObservation = state === 'current' || state === 'stale'
  const typedValue =
    (valueType === 'string' && typeof value === 'string') ||
    (valueType === 'date-time' && timestamp(value)) ||
    (valueType === 'boolean' && typeof value === 'boolean') ||
    (valueType === 'integer' &&
      typeof value === 'number' &&
      Number.isSafeInteger(value))
  if (
    item.kind !== 'custom-attribute' ||
    !nonEmptyString(item.deviceID) ||
    !nonEmptyString(item.deviceName) ||
    !nonEmptyString(item.definitionId) ||
    !nonEmptyString(item.attributeName) ||
    !['string', 'date-time', 'boolean', 'integer'].some(
      (type) => type === valueType,
    ) ||
    (item.source !== 'agent' &&
      item.source !== 'script' &&
      !(item.source === 'unknown' && state === 'stale')) ||
    typeof masked !== 'boolean' ||
    (hasObservation
      ? !timestamp(item.observedAt) || (masked ? value !== null : !typedValue)
      : (state !== 'no-value' && state !== 'failed') ||
        masked ||
        value !== null ||
        item.observedAt !== null) ||
    (item.lastAttemptAt !== null && !timestamp(item.lastAttemptAt)) ||
    !nullableNonEmptyString(item.lastError) ||
    (state === 'failed' &&
      (item.lastError === null || item.lastAttemptAt === null))
  )
    invalidResponse()
  return { ...item }
}

const titlePatchCounts = [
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
] as const
const titlePatchCommon = ['kind', 'title', 'titleId'] as const
const titlePatchTimes = [
  'observedAt',
  'confirmedInstalledAt',
  'queuedAt',
  'acknowledgedAt',
  'lastDispatchedAt',
] as const
const titlePatchNullable = [
  'desiredRevisionId',
  'desiredVersion',
  'installedVersion',
  'ineligibleReason',
  'attemptRevisionId',
  'commandState',
  'acknowledgementState',
] as const

export const patcherReportColumns: readonly string[] = [
  'patcherClaimState',
  'patcherInstallMode',
  'patcherRelease',
  'patcherProgress',
  'patcherObservedAt',
  'patcherDetail',
  'patcherFailureReason',
  'patcherFailureDetail',
  'patcherFailedAt',
]

const assignedMacColumns = [
  ...titlePatchCommon,
  'enrolmentId',
  'assignmentPolicy',
  'assignmentState',
  'desiredRevisionNumber',
  'desiredPosition',
  'cataloguePosition',
  'inventoryState',
  'daysBehindCatalogue',
  'observationSource',
  'policyDeadlineState',
  'deliveryPending',
  ...titlePatchNullable,
  ...titlePatchTimes,
] as const

export const titlePatchColumns = {
  title: [
    ...titlePatchCommon,
    'bundleId',
    'latestAdmittedVersion',
    'firstAdmittedAt',
    'upstreamVersion',
    'upstreamFirstObservedAt',
    'upstreamPublishedAt',
    ...titlePatchCounts,
  ],
  'assigned-mac': [...assignedMacColumns, ...patcherReportColumns],
  'brew-package': [
    'kind',
    'packageKind',
    'package',
    'devicesInstalled',
    'upToDateDevices',
    'outdatedDevices',
    'installedVersions',
    'latestKnownVersion',
  ],
  'ios-app': [
    'kind',
    'bundleId',
    'app',
    'devicesInstalled',
    'upToDateDevices',
    'outdatedDevices',
    'updateUnknownDevices',
    'installedVersions',
  ],
  'ios-app-device': [
    'kind',
    'bundleId',
    'app',
    'enrolmentId',
    'installedVersion',
    'updateState',
    'observedAt',
  ],
} as const

function parseTitlePatchRow(
  row: Record<string, unknown>,
): Record<string, unknown> {
  const position = (value: unknown) =>
    [
      'unknown',
      'not-applicable',
      'required-missing',
      'incomparable',
      'older',
      'matches',
      'newer',
    ].some((allowed) => allowed === value)
  const optionalText = (value: unknown) =>
    value === null || nonEmptyString(value)
  const optionalTimestamp = (value: unknown) =>
    value === null || timestamp(value)
  if (row.kind === 'title') {
    const item = closedRecord(row, titlePatchColumns.title)
    if (
      !nonEmptyString(item.title) ||
      !nonEmptyString(item.titleId) ||
      !nonEmptyString(item.bundleId) ||
      titlePatchCounts.some((key) => !safeCount(item[key])) ||
      !optionalText(item.latestAdmittedVersion) ||
      !optionalTimestamp(item.firstAdmittedAt) ||
      !optionalText(item.upstreamVersion) ||
      !optionalTimestamp(item.upstreamFirstObservedAt) ||
      (item.upstreamFirstObservedAt === null) !==
        (item.upstreamVersion === null) ||
      !optionalTimestamp(item.upstreamPublishedAt)
    )
      invalidResponse()
    return { ...item }
  }
  if (row.kind === 'brew-package') {
    const item = closedRecord(row, titlePatchColumns['brew-package'])
    const total = item.devicesInstalled
    const outdated = item.outdatedDevices
    if (
      (item.packageKind !== 'formula' && item.packageKind !== 'cask') ||
      !nonEmptyString(item.package) ||
      !safeCount(total) ||
      !safeCount(outdated) ||
      !safeCount(item.upToDateDevices) ||
      outdated > total ||
      item.upToDateDevices !== total - outdated ||
      typeof item.installedVersions !== 'string' ||
      !nullableNonEmptyString(item.latestKnownVersion)
    )
      invalidResponse()
    return { ...item }
  }
  if (row.kind === 'ios-app') {
    const item = closedRecord(row, titlePatchColumns['ios-app'])
    const counts = [
      item.upToDateDevices,
      item.outdatedDevices,
      item.updateUnknownDevices,
    ]
    if (
      !nonEmptyString(item.bundleId) ||
      typeof item.app !== 'string' ||
      !safeCount(item.devicesInstalled) ||
      !counts.every(safeCount) ||
      counts.reduce((sum, count) => sum + (count as number), 0) !==
        item.devicesInstalled ||
      typeof item.installedVersions !== 'string'
    )
      invalidResponse()
    return { ...item }
  }
  if (row.kind === 'ios-app-device') {
    const item = closedRecord(row, titlePatchColumns['ios-app-device'])
    if (
      !nonEmptyString(item.bundleId) ||
      typeof item.app !== 'string' ||
      !nonEmptyString(item.enrolmentId) ||
      !optionalText(item.installedVersion) ||
      !['up-to-date', 'outdated', 'unknown'].some(
        (value) => value === item.updateState,
      ) ||
      !timestamp(item.observedAt)
    )
      invalidResponse()
    return { ...item }
  }
  if (row.kind !== 'assigned-mac') invalidResponse()
  const item = closedRecord(row, assignedMacColumns, patcherReportColumns)
  if (item.assignmentPolicy === 'patcher') {
    if (
      ![
        'not-started',
        'reserved',
        'active',
        'withdrawal-pending',
        'withdrawn',
      ].some((state) => state === item.patcherClaimState) ||
      !optionalText(item.patcherFailureReason ?? null) ||
      !optionalText(item.patcherFailureDetail ?? null) ||
      ((item.patcherFailedAt ?? null) !== null &&
        !timestamp(item.patcherFailedAt)) ||
      ((item.patcherClaimState === 'reserved' ||
        item.patcherClaimState === 'not-started') &&
        (item.desiredRevisionId !== null ||
          item.desiredRevisionNumber !== null ||
          item.desiredVersion !== null ||
          item.desiredPosition !== 'not-applicable' ||
          item.cataloguePosition !== 'not-applicable' ||
          item.confirmedInstalledAt !== null ||
          item.deliveryPending !== false ||
          item.attemptRevisionId !== null ||
          item.commandState !== null ||
          item.queuedAt !== null ||
          item.lastDispatchedAt !== null ||
          item.acknowledgementState !== null ||
          item.acknowledgedAt !== null)) ||
      (item.patcherInstallMode !== 'update' &&
        item.patcherInstallMode !== 'require') ||
      !nonEmptyString(item.patcherRelease) ||
      (item.patcherProgress === 'unknown'
        ? item.patcherObservedAt !== null
        : item.patcherClaimState !== 'active' ||
          item.assignmentState !== 'resolved' ||
          item.ineligibleReason !== null ||
          !timestamp(item.patcherObservedAt) ||
          ![
            'detected',
            'staged',
            'deferred',
            'attempted',
            'failed',
            'publisher-changed',
          ].some((stage) => stage === item.patcherProgress)) ||
      (item.patcherProgress === 'publisher-changed'
        ? !nonEmptyString(item.patcherDetail) ||
          item.desiredPosition === 'matches' ||
          item.cataloguePosition === 'matches'
        : item.patcherDetail !== null)
    )
      invalidResponse()
  } else if (
    patcherReportColumns.some((column) => Object.hasOwn(item, column))
  ) {
    invalidResponse()
  }
  if (
    !nonEmptyString(item.title) ||
    !nonEmptyString(item.titleId) ||
    !nonEmptyString(item.enrolmentId) ||
    !['fixed', 'follow-approved', 'fixed-and-follow-approved', 'patcher'].some(
      (value) => value === item.assignmentPolicy,
    ) ||
    !['resolved', 'conflict', 'no-approved-revision'].some(
      (value) => value === item.assignmentState,
    ) ||
    !['reported', 'absent', 'unknown', 'stale', 'incomparable'].some(
      (value) => value === item.inventoryState,
    ) ||
    !position(item.desiredPosition) ||
    !position(item.cataloguePosition) ||
    !nullableCount(item.daysBehindCatalogue) ||
    (item.desiredRevisionNumber !== null &&
      !positiveSafeInteger(item.desiredRevisionNumber)) ||
    (item.observationSource !== null &&
      item.observationSource !== 'authenticated-installed-application-list') ||
    item.policyDeadlineState !== 'unknown' ||
    typeof item.deliveryPending !== 'boolean' ||
    titlePatchNullable.some((key) => !optionalText(item[key])) ||
    titlePatchTimes.some((key) => !optionalTimestamp(item[key]))
  )
    invalidResponse()
  return { ...item }
}

const patchPopulationFields = [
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
] as const
const patchFindingFields = [
  'openFindings',
  'overdueFindings',
  'fixedFindings',
  'removedFindings',
  'insufficientEvidenceFindings',
  'timeToPatchDenominator',
] as const
const patchSeverities = ['critical', 'high', 'medium', 'low', 'unrated']

// Each patch-compliance record kind is a closed shape. Counts are whole and
// non-negative; a percentile or deadline that does not exist is null, never 0.
function parsePatchComplianceRow(
  row: Record<string, unknown>,
): Record<string, unknown> {
  const counts = (item: Record<string, unknown>, keys: readonly string[]) => {
    if (keys.some((key) => !safeCount(item[key]))) invalidResponse()
  }
  const timeToPatch = (item: Record<string, unknown>) => {
    if (
      !nullableCount(item.medianTimeToPatchSeconds) ||
      !nullableCount(item.p90TimeToPatchSeconds) ||
      (item.timeToPatchDenominator === 0) !==
        (item.medianTimeToPatchSeconds === null)
    )
      invalidResponse()
  }
  switch (row.kind) {
    case 'coverage': {
      const item = closedRecord(row, [
        'kind',
        'detectionClock',
        'availabilityClock',
        'advisoryRefreshCompletedAt',
        'advisoryProviderState',
        'devices',
        'devicesStoppedReporting',
        'stoppedReportingAfterSeconds',
      ])
      counts(item, ['devices', 'devicesStoppedReporting'])
      if (
        item.detectionClock !== 'advisory-refresh' ||
        item.availabilityClock !== 'first-observed' ||
        !(
          item.advisoryRefreshCompletedAt === null ||
          timestamp(item.advisoryRefreshCompletedAt)
        ) ||
        !(
          item.advisoryProviderState === null ||
          nonEmptyString(item.advisoryProviderState)
        ) ||
        !positiveSafeInteger(item.stoppedReportingAfterSeconds)
      )
        invalidResponse()
      return { ...item }
    }
    case 'fleet': {
      const item = closedRecord(row, [
        'kind',
        'devices',
        ...patchFindingFields,
        'medianTimeToPatchSeconds',
        'p90TimeToPatchSeconds',
        ...patchPopulationFields,
      ])
      counts(item, ['devices', ...patchFindingFields, ...patchPopulationFields])
      timeToPatch(item)
      return { ...item }
    }
    case 'severity': {
      const item = closedRecord(row, [
        'kind',
        'severity',
        'deadlineDays',
        ...patchFindingFields,
        'medianTimeToPatchSeconds',
        'p90TimeToPatchSeconds',
      ])
      counts(item, patchFindingFields)
      timeToPatch(item)
      if (
        !patchSeverities.includes(item.severity as string) ||
        (item.severity === 'unrated'
          ? item.deadlineDays !== null
          : !positiveSafeInteger(item.deadlineDays))
      )
        invalidResponse()
      return { ...item }
    }
    case 'group': {
      const item = closedRecord(row, [
        'kind',
        'groupID',
        'groupName',
        'devices',
        ...patchPopulationFields,
      ])
      counts(item, ['devices', ...patchPopulationFields])
      if (!nonEmptyString(item.groupID) || !nonEmptyString(item.groupName))
        invalidResponse()
      return { ...item }
    }
    case 'package': {
      const item = closedRecord(row, [
        'kind',
        'packageKind',
        'package',
        'devices',
        'newerVersions',
        'newerVersionFirstObservedAt',
        'daysSinceNewerVersion',
        'availabilityClock',
        ...patchPopulationFields,
      ])
      counts(item, ['devices', ...patchPopulationFields])
      if (
        !packageKind(item.packageKind) ||
        !nonEmptyString(item.package) ||
        !stringArray(item.newerVersions) ||
        !(
          item.newerVersionFirstObservedAt === null ||
          timestamp(item.newerVersionFirstObservedAt)
        ) ||
        !nullableCount(item.daysSinceNewerVersion) ||
        (item.newerVersionFirstObservedAt === null) !==
          (item.daysSinceNewerVersion === null) ||
        item.availabilityClock !== 'first-observed'
      )
        invalidResponse()
      return { ...item }
    }
    case 'overdue-finding': {
      const item = closedRecord(row, [
        'kind',
        'deviceID',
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
      ])
      const unknownDetection =
        item.evidence === 'first-detection-unknown' ||
        item.evidence === 'stopped-reporting-first-detection-unknown'
      if (
        !nonEmptyString(item.deviceID) ||
        !nonEmptyString(item.deviceName) ||
        !packageKind(item.packageKind) ||
        !nonEmptyString(item.package) ||
        !nonEmptyString(item.advisoryID) ||
        !patchSeverities.slice(0, 4).includes(item.severity as string) ||
        !stringArray(item.installedVersions) ||
        (unknownDetection
          ? item.firstDetectedAt !== null ||
            item.deadlineAt !== null ||
            item.daysOverdue !== null
          : !timestamp(item.firstDetectedAt) ||
            !timestamp(item.deadlineAt) ||
            !safeCount(item.daysOverdue) ||
            (item.evidence !== 'reporting' &&
              item.evidence !== 'stopped-reporting'))
      )
        invalidResponse()
      return { ...item }
    }
    default:
      invalidResponse()
  }
}

function parseRecipientList(value: unknown): {
  readonly items: readonly SelectableReportRecipient[]
  readonly nextCursor: string | null
} {
  const list = closedRecord(value, ['items', 'nextCursor'])
  if (!Array.isArray(list.items) || !nullableNonEmptyString(list.nextCursor))
    invalidResponse()
  const items = list.items.map((item): SelectableReportRecipient => {
    const recipient = closedRecord(item, ['emailIdentityId', 'label'])
    if (
      !nonEmptyString(recipient.emailIdentityId) ||
      !nonEmptyString(recipient.label)
    )
      invalidResponse()
    return {
      emailIdentityId: recipient.emailIdentityId,
      label: recipient.label,
    }
  })
  return { items, nextCursor: list.nextCursor }
}

function parseScheduleList(value: unknown): ReportScheduleList {
  const list = closedRecord(
    value,
    ['available', 'items', 'nextCursor'],
    ['reason'],
  )
  if (
    typeof list.available !== 'boolean' ||
    !Array.isArray(list.items) ||
    !nullableNonEmptyString(list.nextCursor) ||
    (list.reason !== undefined && typeof list.reason !== 'string')
  )
    invalidResponse()
  return {
    available: list.available,
    ...(list.reason === undefined ? {} : { reason: list.reason }),
    items: list.items.map(parseScheduleValue),
    nextCursor: list.nextCursor,
  }
}

function parseScheduleValue(value: unknown): ReportSchedule {
  const schedule = closedRecord(
    value,
    [
      'id',
      'types',
      'windowSeconds',
      'cadenceSeconds',
      'attachCsv',
      'recipients',
      'nextDueAt',
      'lastDigest',
      'createdAt',
      'updatedAt',
    ],
    ['scheduleKind', 'localTime', 'localWeekday', 'localMonthDay', 'timeZone'],
  )
  if (
    !nonEmptyString(schedule.id) ||
    !reportTypeArray(schedule.types) ||
    !schedule.types.every(isSchedulableReport) ||
    schedule.types.length === 0 ||
    new Set(schedule.types).size !== schedule.types.length ||
    !positiveSafeInteger(schedule.windowSeconds) ||
    !positiveSafeInteger(schedule.cadenceSeconds) ||
    typeof schedule.attachCsv !== 'boolean' ||
    !Array.isArray(schedule.recipients) ||
    !timestamp(schedule.nextDueAt) ||
    !timestamp(schedule.createdAt) ||
    !timestamp(schedule.updatedAt)
  )
    invalidResponse()
  const recipients = schedule.recipients.map(
    (value): ReportScheduleRecipient => {
      const recipient = closedRecord(value, ['emailIdentityId', 'delivery'])
      const delivery = recipient.delivery
      if (
        !nonEmptyString(recipient.emailIdentityId) ||
        (delivery !== 'available' && delivery !== 'unavailable')
      )
        invalidResponse()
      return { emailIdentityId: recipient.emailIdentityId, delivery }
    },
  )
  return {
    id: schedule.id,
    types: schedule.types,
    windowSeconds: schedule.windowSeconds,
    cadenceSeconds: schedule.cadenceSeconds,
    ...parseScheduleTiming(schedule),
    attachCsv: schedule.attachCsv,
    recipients,
    nextDueAt: schedule.nextDueAt,
    lastDigest:
      schedule.lastDigest === null
        ? null
        : parseScheduleDigest(schedule.lastDigest),
    createdAt: schedule.createdAt,
    updatedAt: schedule.updatedAt,
  }
}

function parseScheduleDigest(value: unknown): ReportScheduleDigest {
  const { dueAt, sent, failed, suppressed, pending } = closedRecord(value, [
    'dueAt',
    'sent',
    'failed',
    'suppressed',
    'pending',
  ])
  if (
    !timestamp(dueAt) ||
    !safeCount(sent) ||
    !safeCount(failed) ||
    !safeCount(suppressed) ||
    !safeCount(pending)
  )
    invalidResponse()
  return { dueAt, sent, failed, suppressed, pending }
}

function parseScheduleTiming(
  schedule: Record<string, unknown>,
): Pick<
  ReportSchedule,
  'scheduleKind' | 'localTime' | 'localWeekday' | 'localMonthDay' | 'timeZone'
> {
  const { localTime, localWeekday, localMonthDay, timeZone } = schedule
  const kind = schedule.scheduleKind ?? 'interval'
  if (kind === 'interval') {
    if (
      localTime !== undefined ||
      localWeekday !== undefined ||
      localMonthDay !== undefined ||
      timeZone !== undefined
    )
      invalidResponse()
    return { scheduleKind: kind }
  }
  if (
    (kind !== 'daily' && kind !== 'weekly' && kind !== 'monthly') ||
    typeof localTime !== 'string' ||
    !/^(?:[01]\d|2[0-3]):[0-5]\d$/u.test(localTime) ||
    !nonEmptyString(timeZone) ||
    (kind !== 'weekly' && localWeekday !== undefined) ||
    (kind !== 'monthly' && localMonthDay !== undefined)
  )
    invalidResponse()
  const timing = { scheduleKind: kind, localTime, timeZone } as const
  if (kind === 'weekly') {
    if (!safeCount(localWeekday) || localWeekday > 6) invalidResponse()
    return { ...timing, localWeekday }
  }
  if (kind === 'monthly') {
    if (!positiveSafeInteger(localMonthDay) || localMonthDay > 31)
      invalidResponse()
    return { ...timing, localMonthDay }
  }
  return timing
}

function closedRecord(
  value: unknown,
  required: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  const result = record(value)
  const allowed = new Set([...required, ...optional])
  if (
    Object.keys(result).some((key) => !allowed.has(key)) ||
    required.some((key) => !Object.hasOwn(result, key))
  )
    invalidResponse()
  return result
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    invalidResponse()
  return value as Record<string, unknown>
}

function reportType(value: unknown): value is ReportType {
  return typeof value === 'string' && reportTypes.includes(value as ReportType)
}
export function isSchedulableReport(value: unknown): value is ReportType {
  return (
    reportType(value) &&
    value !== 'title-patch' &&
    value !== 'custom-attributes'
  )
}
function reportTypeArray(value: unknown): value is ReportType[] {
  return Array.isArray(value) && value.every(reportType)
}
function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}
function nullableNonEmptyString(value: unknown): value is string | null {
  return value === null || nonEmptyString(value)
}
function safeCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
function nullableCount(value: unknown): value is number | null {
  return value === null || safeCount(value)
}
function stringArray(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.every((item) => nonEmptyString(item)) &&
    new Set(value).size === value.length
  )
}
function positiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}
function sameReportInstant(echoed: string, requested: string): boolean {
  if (echoed === requested) return true
  // Date.parse loses precision beyond milliseconds. Compare the remaining digits
  // separately so a different sub-millisecond instant cannot match.
  const pattern =
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.(\d+))?(?:Z|[+-]\d\d:\d\d)$/i
  const echoedMatch = pattern.exec(echoed)
  const requestedMatch = pattern.exec(requested)
  const echoedTime = Date.parse(echoed)
  return (
    echoedMatch !== null &&
    requestedMatch !== null &&
    !Number.isNaN(echoedTime) &&
    echoedTime === Date.parse(requested) &&
    (echoedMatch[1] ?? '').slice(3).replace(/0+$/, '') ===
      (requestedMatch[1] ?? '').slice(3).replace(/0+$/, '')
  )
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}
function packageKind(value: unknown): value is 'formula' | 'cask' {
  return value === 'formula' || value === 'cask'
}
function operationOutcome(value: unknown): value is string {
  return (
    value === 'succeeded' ||
    value === 'failed' ||
    value === 'cancelled' ||
    value === 'expired' ||
    value === 'target-authority-revoked'
  )
}
function endpointUpdateVariant(value: unknown): value is 'test' | 'production' {
  return value === 'test' || value === 'production'
}
function rate(value: unknown): value is number {
  return (
    typeof value === 'number' &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 1
  )
}
function invalidResponse(): never {
  throw ConsoleAPIError.invalidResponse()
}

function reportPath(
  type: ReportType,
  window: ReportWindow,
  format: 'json' | 'csv',
  titleId?: string,
  cursor?: string,
): string {
  const parameters = new URLSearchParams({
    start: window.start,
    end: window.end,
    format,
  })
  if (titleId !== undefined) parameters.set('titleId', titleId)
  if (cursor !== undefined) parameters.set('cursor', cursor)
  return `/api/v1/reports/${encodeURIComponent(type)}?${parameters}`
}
