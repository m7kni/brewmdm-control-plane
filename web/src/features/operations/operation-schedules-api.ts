import {
  parseSkippedTargets,
  type SkippedTarget,
} from '../../lib/skipped-targets.ts'
import { ConsoleAPIError } from '../../lib/console-api-error'
import type { CaskUpgradePolicy } from './operations-api'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type OperationScheduleState =
  'pending' | 'materialized' | 'failed' | 'cancelled' | 'expired'
export type OperationScheduleSort =
  'notBefore' | 'createdAt' | 'packageIdentity' | 'state'
export type OperationScheduleDirection = 'asc' | 'desc'

export interface OperationScheduleGroup {
  readonly groupId: string
  readonly revision: number
  readonly name: string
  readonly membershipDigest: string
  readonly skippedTargets?: readonly SkippedTarget[]
}

export interface OperationScheduleSummary {
  readonly id: string
  readonly creatorUserId: string
  readonly operation: 'install' | 'upgrade' | 'uninstall'
  readonly packageKind: 'formula' | 'cask'
  readonly packageIdentity: string
  readonly caskUpgradePolicy?: CaskUpgradePolicy
  readonly targetCount: number
  readonly group?: OperationScheduleGroup
  readonly notBefore: string
  readonly notAfter: string
  readonly state: OperationScheduleState
  readonly operationId: string | null
  /** Set in place of operationId when the schedule named too many devices for one operation. */
  readonly campaignId: string | null
  readonly terminalReason:
    | 'creator-authority-unavailable'
    | 'materialization-conflict'
    | 'window-expired'
    | 'cancelled'
    | null
  readonly createdAt: string
  readonly terminalAt: string | null
  readonly deferredByWindowId?: string
  readonly deferredByWindowName?: string
  readonly deferredUntil?: string
  readonly deferralReason?: 'window-blocked' | 'device-timezone-unavailable'
}

export interface OperationSchedule extends Omit<
  OperationScheduleSummary,
  'targetCount'
> {
  readonly endpointIds: readonly string[]
  readonly replayed: boolean
}

export interface OperationSchedulePage {
  readonly items: readonly OperationScheduleSummary[]
  readonly nextCursor: string | null
}

export interface OperationScheduleFilters {
  readonly search?: string
  readonly state?: OperationScheduleState
  readonly sort?: OperationScheduleSort
  readonly direction?: OperationScheduleDirection
  readonly cursor?: string
}

export type OperationScheduleCommandOperation =
  | {
      readonly kind:
        'homebrew-install' | 'homebrew-upgrade' | 'homebrew-uninstall'
      readonly target: {
        readonly kind: 'formula'
        readonly identity: string
      }
      readonly caskUpgradePolicy?: never
    }
  | {
      readonly kind: 'homebrew-upgrade'
      readonly target: {
        readonly kind: 'cask'
        readonly identity: string
      }
      readonly caskUpgradePolicy: CaskUpgradePolicy
    }
  | {
      readonly kind: 'homebrew-uninstall'
      readonly target: {
        readonly kind: 'cask'
        readonly identity: string
      }
      readonly caskUpgradePolicy?: never
    }

interface OperationScheduleCommandInput {
  readonly operation: OperationScheduleCommandOperation
  readonly notBefore: string
  readonly notAfter: string
}

export type CreateOperationScheduleInput = OperationScheduleCommandInput &
  (
    | {
        readonly targetEndpointIds: readonly string[]
        readonly targetGroup?: never
      }
    | {
        readonly targetEndpointIds?: never
        readonly targetGroup: {
          readonly groupId: string
          readonly revision: number
        }
      }
  )

export interface OperationSchedulesAPI {
  list(filters?: OperationScheduleFilters): Promise<OperationSchedulePage>
  read(scheduleId: string): Promise<OperationSchedule>
  create(
    input: CreateOperationScheduleInput,
    idempotencyKey: string,
  ): Promise<OperationSchedule>
  cancel(
    scheduleId: string,
    idempotencyKey?: string,
  ): Promise<OperationSchedule>
}

export function createOperationSchedulesAPI(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): OperationSchedulesAPI {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)

  async function request(
    path: string,
    method: 'GET' | 'POST',
    body?: unknown,
    idempotencyKey?: string,
  ): Promise<unknown> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers = new Headers({ 'X-CSRF-Token': csrf })
    if (method === 'POST') {
      headers.set('Content-Type', 'application/json')
      headers.set('Idempotency-Key', idempotencyKey ?? crypto.randomUUID())
    }
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        redirect: 'error',
        body: method === 'POST' ? JSON.stringify(body ?? {}) : undefined,
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure === null) throw error
      throw failure
    }
    if (
      response.status !==
      (method === 'POST' && path === '/api/v1/operation-schedules' ? 201 : 200)
    )
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return await response.json()
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  return {
    async list(filters = {}) {
      const parameters = operationScheduleFiltersToSearchParams(filters)
      if (filters.cursor !== undefined) parameters.set('cursor', filters.cursor)
      const query = parameters.toString()
      return parsePage(
        await request(
          `/api/v1/operation-schedules${query === '' ? '' : `?${query}`}`,
          'GET',
        ),
      )
    },
    async read(scheduleId) {
      return parseScheduleEnvelope(
        await request(
          `/api/v1/operation-schedules/${encodeURIComponent(scheduleId)}`,
          'GET',
        ),
        scheduleId,
      )
    },
    async create(input, idempotencyKey) {
      const schedule = parseScheduleEnvelope(
        await request(
          '/api/v1/operation-schedules',
          'POST',
          { schemaVersion: 1, ...input },
          idempotencyKey,
        ),
      )
      const expectedOperation = input.operation.kind.slice('homebrew-'.length)
      const explicitMatches =
        input.targetEndpointIds === undefined
          ? schedule.group?.groupId === input.targetGroup.groupId &&
            schedule.group.revision === input.targetGroup.revision
          : schedule.group === undefined &&
            (schedule.replayed && schedule.state !== 'pending'
              ? schedule.endpointIds.every((id) =>
                  input.targetEndpointIds?.includes(id),
                )
              : equalStrings(
                  [...schedule.endpointIds].sort(),
                  [...input.targetEndpointIds].sort(),
                ))
      if (
        schedule.operation !== expectedOperation ||
        schedule.packageKind !== input.operation.target.kind ||
        schedule.packageIdentity !== input.operation.target.identity ||
        schedule.caskUpgradePolicy !== input.operation.caskUpgradePolicy ||
        Date.parse(schedule.notBefore) !== Date.parse(input.notBefore) ||
        Date.parse(schedule.notAfter) !== Date.parse(input.notAfter) ||
        !explicitMatches
      )
        throw ConsoleAPIError.invalidResponse()
      return schedule
    },
    async cancel(scheduleId, idempotencyKey) {
      const schedule = parseScheduleEnvelope(
        await request(
          `/api/v1/operation-schedules/${encodeURIComponent(scheduleId)}/cancel`,
          'POST',
          {},
          idempotencyKey,
        ),
        scheduleId,
      )
      if (
        schedule.state !== 'cancelled' ||
        schedule.terminalReason !== 'cancelled'
      )
        throw ConsoleAPIError.invalidResponse()
      return schedule
    },
  }
}

export function operationScheduleFiltersFromSearchParams(
  parameters: URLSearchParams,
): OperationScheduleFilters {
  const state = parameters.get('scheduleState')
  const sort = parameters.get('scheduleSort')
  const direction = parameters.get('scheduleDirection')
  return {
    ...(parameters.get('scheduleSearch')
      ? { search: parameters.get('scheduleSearch') ?? undefined }
      : {}),
    ...(isState(state) ? { state } : {}),
    ...(isSort(sort) && (direction === 'asc' || direction === 'desc')
      ? { sort, direction }
      : {}),
  }
}

export function operationScheduleFiltersToSearchParams(
  filters: OperationScheduleFilters,
): URLSearchParams {
  const parameters = new URLSearchParams()
  for (const [key, value] of [
    ['search', filters.search],
    ['state', filters.state],
    ['sort', filters.sort],
    ['direction', filters.direction],
  ] as const) {
    if (value !== undefined && value !== '') parameters.set(key, value)
  }
  return parameters
}

function parsePage(value: unknown): OperationSchedulePage {
  const record = closedRecord(value, ['items', 'nextCursor'])
  if (
    !Array.isArray(record.items) ||
    (record.nextCursor !== null && typeof record.nextCursor !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    items: record.items.map(parseSummary),
    nextCursor: record.nextCursor,
  }
}

function parseScheduleEnvelope(
  value: unknown,
  expectedId?: string,
): OperationSchedule {
  const envelope = closedRecord(value, ['schedule'])
  const record = closedRecordWithOptional(
    envelope.schedule,
    [...baseKeys, 'endpointIds', 'replayed'],
    ['group', 'caskUpgradePolicy', ...deferralKeys],
  )
  if (
    !Array.isArray(record.endpointIds) ||
    (record.state === 'pending' && record.endpointIds.length === 0) ||
    !record.endpointIds.every(nonEmptyString) ||
    new Set(record.endpointIds).size !== record.endpointIds.length ||
    typeof record.replayed !== 'boolean'
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  const summary = parseBase(record, record.endpointIds.length)
  if (expectedId !== undefined && summary.id !== expectedId)
    throw ConsoleAPIError.invalidResponse()
  const { targetCount: _targetCount, ...base } = summary
  return { ...base, endpointIds: record.endpointIds, replayed: record.replayed }
}

const baseKeys = [
  'id',
  'creatorUserId',
  'operation',
  'packageKind',
  'packageIdentity',
  'notBefore',
  'notAfter',
  'state',
  'operationId',
  'campaignId',
  'terminalReason',
  'createdAt',
  'terminalAt',
] as const

function parseSummary(value: unknown): OperationScheduleSummary {
  const record = closedRecordWithOptional(
    value,
    [...baseKeys, 'targetCount'],
    ['group', 'caskUpgradePolicy', ...deferralKeys],
  )
  if (
    !Number.isSafeInteger(record.targetCount) ||
    Number(record.targetCount) < 0 ||
    (record.state === 'pending' && record.targetCount === 0)
  )
    throw ConsoleAPIError.invalidResponse()
  return parseBase(record, Number(record.targetCount))
}

function parseBase(
  record: Record<string, unknown>,
  targetCount: number,
): OperationScheduleSummary {
  if (
    ![
      record.id,
      record.creatorUserId,
      record.packageIdentity,
      record.notBefore,
      record.notAfter,
      record.createdAt,
    ].every(nonEmptyString) ||
    (record.operation !== 'install' &&
      record.operation !== 'upgrade' &&
      record.operation !== 'uninstall') ||
    (record.packageKind !== 'formula' && record.packageKind !== 'cask') ||
    !validCaskUpgradePolicy(
      record.operation,
      record.packageKind,
      record.caskUpgradePolicy,
    ) ||
    !isState(record.state) ||
    !nullableString(record.operationId) ||
    !nullableString(record.campaignId) ||
    !terminalReason(record.terminalReason) ||
    !nullableString(record.terminalAt) ||
    !validInstant(record.notBefore) ||
    !validInstant(record.notAfter) ||
    !validInstant(record.createdAt) ||
    (record.terminalAt !== null && !validInstant(record.terminalAt)) ||
    !consistentTerminalState(
      record.state,
      record.operationId,
      record.campaignId,
      record.terminalReason,
      record.terminalAt,
    )
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  const group =
    record.group === undefined ? undefined : parseGroup(record.group)
  const deferral = parseDeferral(record)
  return {
    id: record.id as string,
    creatorUserId: record.creatorUserId as string,
    operation: record.operation,
    packageKind: record.packageKind,
    packageIdentity: record.packageIdentity as string,
    ...(record.caskUpgradePolicy === undefined
      ? {}
      : { caskUpgradePolicy: record.caskUpgradePolicy }),
    targetCount,
    ...(group === undefined ? {} : { group }),
    notBefore: record.notBefore as string,
    notAfter: record.notAfter as string,
    state: record.state,
    operationId: record.operationId as string | null,
    campaignId: record.campaignId as string | null,
    terminalReason: record.terminalReason,
    createdAt: record.createdAt as string,
    terminalAt: record.terminalAt as string | null,
    ...deferral,
  }
}

function validCaskUpgradePolicy(
  operation: unknown,
  packageKind: unknown,
  policy: unknown,
): policy is CaskUpgradePolicy | undefined {
  if (operation === 'upgrade' && packageKind === 'cask')
    return policy === 'skip-self-updating' || policy === 'include-self-updating'
  return policy === undefined
}

const deferralKeys = [
  'deferredByWindowId',
  'deferredByWindowName',
  'deferredUntil',
  'deferralReason',
] as const

function parseDeferral(
  record: Record<string, unknown>,
): Pick<
  OperationScheduleSummary,
  | 'deferredByWindowId'
  | 'deferredByWindowName'
  | 'deferredUntil'
  | 'deferralReason'
> {
  const values = deferralKeys.map((key) => record[key])
  if (values.every((value) => value === undefined || value === null)) return {}
  if (
    !nonEmptyString(record.deferredByWindowId) ||
    !nonEmptyString(record.deferredByWindowName) ||
    !nonEmptyString(record.deferredUntil) ||
    !validInstant(record.deferredUntil) ||
    (record.deferralReason !== 'window-blocked' &&
      record.deferralReason !== 'device-timezone-unavailable') ||
    Date.parse(record.deferredUntil) !== Date.parse(String(record.notBefore))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    deferredByWindowId: record.deferredByWindowId,
    deferredByWindowName: record.deferredByWindowName,
    deferredUntil: record.deferredUntil,
    deferralReason: record.deferralReason,
  }
}

function parseGroup(value: unknown): OperationScheduleGroup {
  const record = closedRecord(value, [
    'groupId',
    'revision',
    'name',
    'membershipDigest',
    ...(typeof value === 'object' && value !== null && 'skippedTargets' in value
      ? ['skippedTargets']
      : []),
  ])
  parseSkippedTargets(record.skippedTargets)
  if (
    !nonEmptyString(record.groupId) ||
    !Number.isSafeInteger(record.revision) ||
    Number(record.revision) <= 0 ||
    !nonEmptyString(record.name) ||
    !nonEmptyString(record.membershipDigest)
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as OperationScheduleGroup
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  const actual = Object.keys(record).sort()
  const expected = [...keys].sort()
  if (
    actual.length !== expected.length ||
    actual.some((key, index) => key !== expected[index])
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function closedRecordWithOptional(
  value: unknown,
  requiredKeys: readonly string[],
  optionalKeys: readonly string[],
): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  const allowed = new Set([...requiredKeys, ...optionalKeys])
  if (
    Object.keys(record).some((key) => !allowed.has(key)) ||
    requiredKeys.some((key) => !(key in record))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}
function nullableString(value: unknown): value is string | null {
  return value === null || nonEmptyString(value)
}
function isState(value: unknown): value is OperationScheduleState {
  return (
    value === 'pending' ||
    value === 'materialized' ||
    value === 'failed' ||
    value === 'cancelled' ||
    value === 'expired'
  )
}
function isSort(value: unknown): value is OperationScheduleSort {
  return (
    value === 'notBefore' ||
    value === 'createdAt' ||
    value === 'packageIdentity' ||
    value === 'state'
  )
}
function terminalReason(
  value: unknown,
): value is OperationScheduleSummary['terminalReason'] {
  return (
    value === null ||
    value === 'creator-authority-unavailable' ||
    value === 'materialization-conflict' ||
    value === 'window-expired' ||
    value === 'cancelled'
  )
}
function validInstant(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value !== '' &&
    Number.isFinite(Date.parse(value))
  )
}

function consistentTerminalState(
  state: OperationScheduleState,
  operationId: unknown,
  campaignId: unknown,
  reason: unknown,
  terminalAt: unknown,
): boolean {
  if (state === 'pending')
    return (
      operationId === null &&
      campaignId === null &&
      reason === null &&
      terminalAt === null
    )
  if (state === 'materialized')
    return (
      (operationId === null
        ? nonEmptyString(campaignId)
        : nonEmptyString(operationId) && campaignId === null) &&
      reason === null &&
      nonEmptyString(terminalAt)
    )
  if (
    operationId !== null ||
    campaignId !== null ||
    !nonEmptyString(terminalAt)
  )
    return false
  if (state === 'failed')
    return (
      reason === 'creator-authority-unavailable' ||
      reason === 'materialization-conflict'
    )
  if (state === 'cancelled') return reason === 'cancelled'
  return reason === 'window-expired'
}

function equalStrings(
  left: readonly string[],
  right: readonly string[],
): boolean {
  return (
    left.length === right.length &&
    left.every((value, index) => value === right[index])
  )
}
