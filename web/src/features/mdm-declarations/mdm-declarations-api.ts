import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type CollectionStatus = 'empty' | 'complete' | 'partial'
export type AssignmentOwnership = 'direct' | 'cohort' | 'all-devices'
const assignmentOwnerships: readonly unknown[] = [
  'direct',
  'cohort',
  'all-devices',
] satisfies readonly AssignmentOwnership[]
export interface MDMDeclarationAssignment {
  readonly enrolmentId: string
  readonly assignedAt: string
  // 'cohort' means a cohort owns the row: the server refuses a direct
  // unassignment (409 cohort-owned-assignment), so never offer to remove it.
  // 'all-devices' means a fleet-wide assignment owns it: the server refuses a
  // direct unassignment (409 standing-owned-assignment); exclude a group instead.
  readonly ownership: AssignmentOwnership
  readonly channel: 'device' | 'user'
  readonly observationStatus: 'reported' | 'unavailable'
  readonly lastReportAt: string | null
  readonly lastFullReportAt: string | null
  readonly manifestRecomputeFailedAt: string | null
  readonly evidenceDeviceId: string | null
  readonly deviceName: string | null
  readonly sentAt: string | null
  readonly sentRevisionId: string | null
  // What the device's latest status report says about this declaration; null
  // until the device has reported on the enrolment.
  readonly reported: MDMDeclarationReported | null
}
export interface MDMDeclarationReason {
  readonly code: string
  readonly description: string
  // The structured details dictionary the device attached to the reason, as
  // reported with secret-bearing members already masked; null when none.
  readonly details: Readonly<Record<string, unknown>> | null
}
export interface MDMDeclarationReported {
  // The server's classification against the current revision.
  readonly state: 'pending' | 'stale-token' | 'invalid' | 'inactive' | 'matched'
  // Stored revision identified by the device report, not by assignment intent.
  readonly revisionId: string | null
  readonly active: boolean | null
  readonly valid: string | null
  readonly reasons: readonly MDMDeclarationReason[]
  readonly observedAt: string | null
}
export interface MDMDeclaration {
  readonly id: string
  readonly identifier: string
  readonly class: 'configuration' | 'activation' | 'asset' | 'management'
  readonly type: string
  readonly origin: string
  readonly revisionId: string | null
  readonly configuredAt: string | null
  readonly assignmentsStatus: CollectionStatus
  readonly assignments: readonly MDMDeclarationAssignment[]
}
export interface MDMDeclarations {
  readonly status: CollectionStatus
  readonly readAt: string
  readonly items: readonly MDMDeclaration[]
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    uuid.test(value) &&
    value !== '00000000-0000-0000-0000-000000000000'
  )
}
function isTimestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d\d-\d\dT/u.test(value) &&
    Number.isFinite(Date.parse(value))
  )
}
function record(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const object = value as Record<string, unknown>
  if (
    Object.keys(object).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(object, key))
  )
    throw ConsoleAPIError.invalidResponse()
  return object
}
function status(value: unknown): value is CollectionStatus {
  return value === 'empty' || value === 'complete' || value === 'partial'
}
function text(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 255 &&
    !Array.from(value).some((character) => {
      const point = character.codePointAt(0) ?? 0
      return point < 32 || point === 127
    })
  )
}
function collection(value: unknown): value is unknown[] {
  return Array.isArray(value) && value.length <= 100
}
const reportedStates = [
  'pending',
  'stale-token',
  'invalid',
  'inactive',
  'matched',
]
function parseReported(value: unknown): MDMDeclarationReported | null {
  if (value === null) return null
  const item = record(value, [
    'state',
    'revisionId',
    'active',
    'valid',
    'reasons',
    'observedAt',
  ])
  if (
    typeof item.state !== 'string' ||
    !reportedStates.includes(item.state) ||
    (item.revisionId !== null && !isUUID(item.revisionId)) ||
    (item.active !== null && typeof item.active !== 'boolean') ||
    (item.valid !== null && typeof item.valid !== 'string') ||
    !Array.isArray(item.reasons) ||
    (item.observedAt !== null && !isTimestamp(item.observedAt))
  )
    throw ConsoleAPIError.invalidResponse()
  const reasons = item.reasons.map((reason: unknown) => {
    const parsed = record(reason, ['code', 'description', 'details'])
    if (
      typeof parsed.code !== 'string' ||
      typeof parsed.description !== 'string' ||
      (parsed.details !== null &&
        (typeof parsed.details !== 'object' || Array.isArray(parsed.details)))
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      code: parsed.code,
      description: parsed.description,
      details: parsed.details as MDMDeclarationReason['details'],
    }
  })
  return { ...(item as unknown as MDMDeclarationReported), reasons }
}
function parseAssignment(value: unknown): MDMDeclarationAssignment {
  const item = record(value, [
    'enrolmentId',
    'assignedAt',
    'ownership',
    'channel',
    'observationStatus',
    'lastReportAt',
    'lastFullReportAt',
    'manifestRecomputeFailedAt',
    'evidenceDeviceId',
    'deviceName',
    'sentAt',
    'sentRevisionId',
    'reported',
  ])
  if (
    !isUUID(item.enrolmentId) ||
    !isTimestamp(item.assignedAt) ||
    !assignmentOwnerships.includes(item.ownership) ||
    (item.channel !== 'device' && item.channel !== 'user') ||
    (item.observationStatus !== 'reported' &&
      item.observationStatus !== 'unavailable') ||
    ['lastReportAt', 'lastFullReportAt', 'manifestRecomputeFailedAt'].some(
      (key) => item[key] !== null && !isTimestamp(item[key]),
    ) ||
    (item.evidenceDeviceId !== null && !isUUID(item.evidenceDeviceId)) ||
    (item.deviceName !== null && typeof item.deviceName !== 'string') ||
    (item.sentAt !== null && !isTimestamp(item.sentAt)) ||
    (item.sentRevisionId !== null && !isUUID(item.sentRevisionId)) ||
    (item.sentAt === null) !== (item.sentRevisionId === null) ||
    (item.observationStatus === 'reported') !== (item.lastReportAt !== null)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...(item as unknown as MDMDeclarationAssignment),
    reported: parseReported(item.reported),
  }
}
function parseDeclaration(value: unknown): MDMDeclaration {
  const item = record(value, [
    'id',
    'identifier',
    'class',
    'type',
    'origin',
    'revisionId',
    'configuredAt',
    'assignmentsStatus',
    'assignments',
  ])
  if (
    !isUUID(item.id) ||
    !text(item.identifier) ||
    !text(item.type) ||
    !text(item.origin) ||
    !['configuration', 'activation', 'asset', 'management'].includes(
      String(item.class),
    ) ||
    (item.revisionId !== null && !isUUID(item.revisionId)) ||
    (item.configuredAt !== null && !isTimestamp(item.configuredAt)) ||
    (item.revisionId === null) !== (item.configuredAt === null) ||
    !status(item.assignmentsStatus) ||
    !collection(item.assignments) ||
    (item.assignmentsStatus === 'empty') !== (item.assignments.length === 0)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...item,
    assignments: item.assignments.map(parseAssignment),
  } as unknown as MDMDeclaration
}
export function parseMDMDeclarations(value: unknown): MDMDeclarations {
  const response = record(value, ['status', 'readAt', 'items'])
  if (
    !status(response.status) ||
    !isTimestamp(response.readAt) ||
    !collection(response.items) ||
    (response.status === 'empty') !== (response.items.length === 0)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    status: response.status,
    readAt: response.readAt,
    items: response.items.map(parseDeclaration),
  }
}
export function declarationEvidencePath(
  deviceId: string,
  context?: { readonly returnTo: string },
): string {
  if (!isUUID(deviceId)) throw ConsoleAPIError.invalidResponse()
  return `${deviceRecordHref('agent', deviceId, 'configuration', context)}#device-declarations-title`
}
export async function listMDMDeclarations(
  signal?: AbortSignal,
  declarationId?: string,
): Promise<MDMDeclarations> {
  if (declarationId !== undefined && !isUUID(declarationId))
    throw ConsoleAPIError.invalidResponse()
  const path =
    declarationId === undefined
      ? '/api/v1/mdm/declarations'
      : `/api/v1/mdm/declarations?declarationId=${declarationId}`
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  let response: Response
  try {
    response = await fetch(path, {
      method: 'GET',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      signal,
      headers: { 'X-CSRF-Token': csrf },
    })
  } catch (error) {
    if (signal?.aborted) throw error
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (!response.ok) throw ConsoleAPIError.fromHTTPStatus(response.status)
  try {
    return parseMDMDeclarations(await response.json())
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}

// One row of GET /api/v1/mdm/declarations/{id}/assignments: the enrolment, when
// it was assigned and who owns the row. Nothing else is served.
export interface DeclarationAssignmentRow {
  readonly enrolmentId: string
  readonly assignedAt: string
  readonly ownership: AssignmentOwnership
}
export interface DeclarationAssignmentsPage {
  readonly declarationId: string
  readonly readAt: string
  readonly items: readonly DeclarationAssignmentRow[]
  // The last enrolment id of a full page; null on the last page.
  readonly nextCursor: string | null
}
function parseAssignmentRow(value: unknown): DeclarationAssignmentRow {
  const item = record(value, ['enrolmentId', 'assignedAt', 'ownership'])
  if (
    !isUUID(item.enrolmentId) ||
    !isTimestamp(item.assignedAt) ||
    !assignmentOwnerships.includes(item.ownership)
  )
    throw ConsoleAPIError.invalidResponse()
  return item as unknown as DeclarationAssignmentRow
}
export function parseDeclarationAssignmentsPage(
  value: unknown,
): DeclarationAssignmentsPage {
  const page = record(value, ['declarationId', 'readAt', 'items', 'nextCursor'])
  if (
    !isUUID(page.declarationId) ||
    !isTimestamp(page.readAt) ||
    !Array.isArray(page.items) ||
    page.items.length > adminLimits.pageItems ||
    (page.nextCursor !== null && !isUUID(page.nextCursor))
  )
    throw ConsoleAPIError.invalidResponse()
  const items = page.items.map(parseAssignmentRow)
  // The server pages by ascending enrolment id and the cursor is the last id
  // of a full page: anything else is not a page this walk can trust.
  if (
    items.some(
      (item, index) =>
        index > 0 && items[index - 1]!.enrolmentId >= item.enrolmentId,
    ) ||
    (page.nextCursor !== null &&
      (items.length === 0 ||
        items[items.length - 1]!.enrolmentId !== page.nextCursor))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    declarationId: page.declarationId,
    readAt: page.readAt,
    items,
    nextCursor: page.nextCursor,
  }
}
export async function readDeclarationAssignments(
  declarationId: string,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<DeclarationAssignmentsPage> {
  if (!isUUID(declarationId) || (cursor !== null && !isUUID(cursor)))
    throw ConsoleAPIError.invalidResponse()
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  const query = cursor === null ? '' : `?cursor=${cursor}`
  let response: Response
  try {
    response = await fetch(
      `/api/v1/mdm/declarations/${declarationId}/assignments${query}`,
      {
        method: 'GET',
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        signal,
        headers: { 'X-CSRF-Token': csrf },
      },
    )
  } catch (error) {
    if (signal?.aborted) throw error
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (!response.ok) throw ConsoleAPIError.fromHTTPStatus(response.status)
  let page: DeclarationAssignmentsPage
  try {
    page = parseDeclarationAssignmentsPage(await response.json())
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
  if (page.declarationId !== declarationId)
    throw ConsoleAPIError.invalidResponse()
  return page
}
// Every assignment row of one declaration, paged to the end. The walk is not a
// snapshot (rows can change between pages), so a caller that writes from it
// must send only deltas. Any failed or inconsistent page fails the whole walk:
// a partial list is never returned.
export async function listDeclarationAssignments(
  declarationId: string,
  signal?: AbortSignal,
): Promise<readonly DeclarationAssignmentRow[]> {
  const rows: DeclarationAssignmentRow[] = []
  let cursor: string | null = null
  for (;;) {
    const page: DeclarationAssignmentsPage = await readDeclarationAssignments(
      declarationId,
      cursor,
      signal,
    )
    // Rows ascend across pages, so a page that starts at or before the
    // previous page's last row can never end the walk.
    const last = rows[rows.length - 1]
    if (
      last !== undefined &&
      page.items[0] !== undefined &&
      page.items[0].enrolmentId <= last.enrolmentId
    )
      throw ConsoleAPIError.invalidResponse()
    rows.push(...page.items)
    if (page.nextCursor === null) return rows
    cursor = page.nextCursor
  }
}
