import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { reportUnauthenticated } from '../../lib/session-signal'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type ReleaseState = 'active' | 'halted' | 'complete'
export type EndpointUpdateVariant = 'test' | 'production'
export type RolloutRing = 'canary' | 'early' | 'broad'
export type RolloutState = 'pending' | 'active' | 'halted' | 'complete'
export type ReleaseSort = 'createdAt' | 'version'
export type SortDirection = 'asc' | 'desc'

export interface AssignmentCountsV1 {
  readonly assigned: number
  readonly staged: number
  readonly applied: number
  readonly failed: number
}

export interface FailureRatioV1 {
  readonly basisPoints: number
  readonly limitBasisPoints: number
  readonly denominator: number
}

export interface ReleaseRingSummaryV1 {
  readonly state: RolloutState
  readonly counts: AssignmentCountsV1
  readonly failureRatio: FailureRatioV1
  readonly terminalFailureCauses: readonly FailureCauseCountV1[]
  readonly lastRefusalCauses: readonly FailureCauseCountV1[]
  readonly stuckCount: number
}

export interface FailureCauseCountV1 {
  readonly cause: FailureCauseV1
  readonly count: number
}
// The Go response boundary validates both values with the generated protocol
// accessors. Keep them opaque here rather than copying the frozen vocabularies
// into a second hand-maintained TypeScript enum.
export type FailureStageV1 = string
export type FailureCauseV1 = string
export interface DeviceUpdateAssignmentV1 {
  readonly releaseId: string
  readonly version: string
  readonly ring: RolloutRing
  readonly state: 'assigned' | 'staged' | 'applied' | 'failed'
  readonly failureStage: FailureStageV1 | null
  readonly failureCause: FailureCauseV1 | null
  readonly lastRefusalStage: FailureStageV1 | null
  readonly lastRefusalCause: FailureCauseV1 | null
  readonly refusalCount: number
}

export interface ReleaseSummaryV1 {
  readonly id: string
  readonly version: string
  readonly endpointUpdateVariant: EndpointUpdateVariant
  readonly state: ReleaseState
  readonly createdAt: string
  readonly rings: {
    readonly canary: ReleaseRingSummaryV1
    readonly early: ReleaseRingSummaryV1
    readonly broad: ReleaseRingSummaryV1
  }
}

export interface ReleaseTransitionV1 {
  readonly ring: RolloutRing
  readonly fromState: RolloutState
  readonly toState: RolloutState
  readonly reason:
    'manual-promotion' | 'manual-halt' | 'automatic-failure-threshold'
  readonly actorUserId: string | null
  readonly occurredAt: string
}

export interface ReleaseDetailV1 extends ReleaseSummaryV1 {
  readonly transitionHistory: readonly ReleaseTransitionV1[]
}

export interface ReleaseMutationV1 {
  readonly id: string
  readonly version: string
  readonly endpointUpdateVariant: EndpointUpdateVariant
  readonly rings: {
    readonly canary: RolloutState
    readonly early: RolloutState
    readonly broad: RolloutState
  }
}

export interface ReleasePageV1 {
  readonly items: readonly ReleaseSummaryV1[]
  readonly nextCursor: string | null
}

export interface ReleaseListFilters {
  readonly search?: string
  readonly state?: ReleaseState
  readonly sort?: ReleaseSort
  readonly direction?: SortDirection
  readonly cursor?: string
}

export interface ReleasesApiClient {
  listReleases(
    filters?: ReleaseListFilters,
    options?: ConsoleReadOptions,
  ): Promise<ReleasePageV1>
  getRelease(
    releaseId: string,
    options?: ConsoleReadOptions,
  ): Promise<ReleaseDetailV1>
  promoteRelease(releaseId: string): Promise<ReleaseMutationV1>
  haltRelease(releaseId: string): Promise<ReleaseMutationV1>
  getDeviceUpdateAssignment(
    deviceId: string,
  ): Promise<DeviceUpdateAssignmentV1 | null>
}

export interface ReleasesApiOptions {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
  readonly onUnauthenticated?: () => void
}

export function createReleasesApiClient(
  options: ReleasesApiOptions = {},
): ReleasesApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const onUnauthenticated = options.onUnauthenticated ?? reportUnauthenticated

  async function request(
    path: string,
    method: 'GET' | 'POST',
    background?: boolean,
  ): Promise<unknown> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) {
      onUnauthenticated()
      throw ConsoleAPIError.fromHTTPStatus(401)
    }
    const headers = new Headers({
      'X-CSRF-Token': csrf,
      ...(method === 'GET' ? consolePollHeaders(background) : {}),
    })
    if (method === 'POST') headers.set('Content-Type', 'application/json')
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        redirect: 'error',
        body: method === 'POST' ? '{}' : undefined,
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure === null) throw error
      throw failure
    }
    if (response.status !== 200) {
      if (response.status === 401) onUnauthenticated()
      throw await ConsoleAPIError.fromHTTPResponse(response)
    }
    try {
      return await response.json()
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  return {
    async listReleases(filters = {}, options) {
      return parseReleasePage(
        await request(
          withReleaseFilters('/api/v1/endpoint-update/releases', filters),
          'GET',
          options?.background,
        ),
      )
    },
    async getRelease(releaseId, options) {
      const value = closedRecord(
        await request(
          `/api/v1/endpoint-update/releases/${encodeURIComponent(releaseId)}`,
          'GET',
          options?.background,
        ),
        ['release'],
      )
      const release = parseReleaseDetail(value.release)
      if (release.id !== releaseId) throw ConsoleAPIError.invalidResponse()
      return release
    },
    async promoteRelease(releaseId) {
      return parseReleaseMutation(
        await request(
          `/api/v1/endpoint-update/releases/${encodeURIComponent(releaseId)}/promote`,
          'POST',
        ),
        releaseId,
      )
    },
    async haltRelease(releaseId) {
      return parseReleaseMutation(
        await request(
          `/api/v1/endpoint-update/releases/${encodeURIComponent(releaseId)}/halt`,
          'POST',
        ),
        releaseId,
      )
    },
    async getDeviceUpdateAssignment(deviceId) {
      const envelope = closedRecord(
        await request(
          `/api/v1/devices/${encodeURIComponent(deviceId)}/endpoint-update`,
          'GET',
        ),
        ['assignment'],
      )
      return envelope.assignment === null
        ? null
        : parseDeviceUpdateAssignment(envelope.assignment)
    },
  }
}

export function releaseFiltersFromSearchParams(
  parameters: URLSearchParams,
): ReleaseListFilters {
  const state = parameters.get('state')
  const sort = parameters.get('sort')
  const direction = parameters.get('direction')
  return {
    ...(parameters.get('search')
      ? { search: parameters.get('search') ?? undefined }
      : {}),
    ...(state === 'active' || state === 'halted' || state === 'complete'
      ? { state }
      : {}),
    ...(sort === 'createdAt' || sort === 'version' ? { sort } : {}),
    ...(direction === 'asc' || direction === 'desc' ? { direction } : {}),
  }
}

export function releaseFiltersToSearchParams(
  filters: ReleaseListFilters,
): URLSearchParams {
  const parameters = new URLSearchParams()
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['search', filters.search],
    ['state', filters.state],
    ['sort', filters.sort],
    ['direction', filters.direction],
  ]
  for (const [key, value] of entries) {
    if (value !== undefined && value !== '') parameters.set(key, value)
  }
  return parameters
}

function withReleaseFilters(path: string, filters: ReleaseListFilters): string {
  const parameters = releaseFiltersToSearchParams(filters)
  if (filters.cursor !== undefined) parameters.set('cursor', filters.cursor)
  const query = parameters.toString()
  return query === '' ? path : `${path}?${query}`
}

function parseReleasePage(value: unknown): ReleasePageV1 {
  const item = closedRecord(value, ['items', 'nextCursor'])
  if (
    !Array.isArray(item.items) ||
    (item.nextCursor !== null && typeof item.nextCursor !== 'string')
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    items: item.items.map((release) => parseReleaseSummary(release)),
    nextCursor: item.nextCursor,
  }
}

function parseReleaseDetail(value: unknown): ReleaseDetailV1 {
  const item = closedRecord(value, [
    'id',
    'version',
    'endpointUpdateVariant',
    'state',
    'createdAt',
    'rings',
    'transitionHistory',
  ])
  const summary = parseReleaseSummary(item, ['transitionHistory'])
  if (!Array.isArray(item.transitionHistory))
    throw ConsoleAPIError.invalidResponse()
  return {
    ...summary,
    transitionHistory: item.transitionHistory.map(parseReleaseTransition),
  }
}

function parseReleaseMutation(
  value: unknown,
  expectedReleaseID: string,
): ReleaseMutationV1 {
  const envelope = closedRecord(value, ['release'])
  const release = closedRecord(envelope.release, [
    'id',
    'version',
    'endpointUpdateVariant',
    'rings',
  ])
  if (
    typeof release.id !== 'string' ||
    release.id === '' ||
    release.id !== expectedReleaseID ||
    typeof release.version !== 'string' ||
    release.version === '' ||
    !endpointUpdateVariant(release.endpointUpdateVariant)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  const rings = parseRolloutStates(release.rings)
  return {
    id: release.id,
    version: release.version,
    endpointUpdateVariant: release.endpointUpdateVariant,
    rings,
  }
}

function parseReleaseSummary(
  value: unknown,
  additionalKeys: readonly string[] = [],
): ReleaseSummaryV1 {
  const item = closedRecord(value, [
    'id',
    'version',
    'endpointUpdateVariant',
    'state',
    'createdAt',
    'rings',
    ...additionalKeys,
  ])
  if (
    typeof item.id !== 'string' ||
    item.id === '' ||
    typeof item.version !== 'string' ||
    item.version === '' ||
    !endpointUpdateVariant(item.endpointUpdateVariant) ||
    !releaseState(item.state) ||
    typeof item.createdAt !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  const rings = closedRecord(item.rings, ['canary', 'early', 'broad'])
  return {
    id: item.id,
    version: item.version,
    endpointUpdateVariant: item.endpointUpdateVariant,
    state: item.state,
    createdAt: item.createdAt,
    rings: {
      canary: parseRing(rings.canary),
      early: parseRing(rings.early),
      broad: parseRing(rings.broad),
    },
  }
}

function parseRing(value: unknown): ReleaseRingSummaryV1 {
  const item = closedRecord(value, [
    'state',
    'counts',
    'failureRatio',
    'terminalFailureCauses',
    'lastRefusalCauses',
    'stuckCount',
  ])
  const counts = closedRecord(item.counts, [
    'assigned',
    'staged',
    'applied',
    'failed',
  ])
  const ratio = closedRecord(item.failureRatio, [
    'basisPoints',
    'limitBasisPoints',
    'denominator',
  ])
  if (
    !rolloutState(item.state) ||
    !safeCount(counts.assigned) ||
    !safeCount(counts.staged) ||
    !safeCount(counts.applied) ||
    !safeCount(counts.failed) ||
    !safeCount(item.stuckCount) ||
    item.stuckCount > counts.assigned ||
    !safeCount(ratio.basisPoints) ||
    !safeCount(ratio.limitBasisPoints) ||
    !safeCount(ratio.denominator) ||
    ratio.denominator === 0 ||
    ratio.basisPoints > ratio.denominator
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    state: item.state,
    counts: {
      assigned: counts.assigned,
      staged: counts.staged,
      applied: counts.applied,
      failed: counts.failed,
    },
    failureRatio: {
      basisPoints: ratio.basisPoints,
      limitBasisPoints: ratio.limitBasisPoints,
      denominator: ratio.denominator,
    },
    terminalFailureCauses: parseCauseCounts(
      item.terminalFailureCauses,
      counts.failed,
    ),
    lastRefusalCauses: parseCauseCounts(
      item.lastRefusalCauses,
      item.stuckCount,
    ),
    stuckCount: item.stuckCount,
  }
}

function parseCauseCounts(
  value: unknown,
  maximum: number,
): readonly FailureCauseCountV1[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  let total = 0
  const result = value.map((entry) => {
    const item = closedRecord(entry, ['cause', 'count'])
    if (
      !failureCause(item.cause) ||
      !safeCount(item.count) ||
      item.count === 0 ||
      (total += item.count) > maximum
    )
      throw ConsoleAPIError.invalidResponse()
    return { cause: item.cause, count: item.count }
  })
  if (total !== maximum) throw ConsoleAPIError.invalidResponse()
  return result
}

function parseDeviceUpdateAssignment(value: unknown): DeviceUpdateAssignmentV1 {
  const item = closedRecord(value, [
    'releaseId',
    'version',
    'ring',
    'state',
    'failureStage',
    'failureCause',
    'lastRefusalStage',
    'lastRefusalCause',
    'refusalCount',
  ])
  if (
    typeof item.releaseId !== 'string' ||
    item.releaseId === '' ||
    typeof item.version !== 'string' ||
    item.version === '' ||
    !rolloutRing(item.ring) ||
    !['assigned', 'staged', 'applied', 'failed'].includes(
      item.state as string,
    ) ||
    !safeCount(item.refusalCount) ||
    !failurePair(item.failureStage, item.failureCause) ||
    (item.state === 'failed') !== (item.failureStage !== null) ||
    !failurePair(item.lastRefusalStage, item.lastRefusalCause)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    releaseId: item.releaseId as string,
    version: item.version as string,
    ring: item.ring as RolloutRing,
    state: item.state as DeviceUpdateAssignmentV1['state'],
    failureStage: item.failureStage as FailureStageV1 | null,
    failureCause: item.failureCause as FailureCauseV1 | null,
    lastRefusalStage: item.lastRefusalStage as FailureStageV1 | null,
    lastRefusalCause: item.lastRefusalCause as FailureCauseV1 | null,
    refusalCount: item.refusalCount as number,
  }
}
function failurePair(stage: unknown, cause: unknown): boolean {
  return (
    (stage === null && cause === null) ||
    (failureStage(stage) && failureCause(cause))
  )
}

function parseRolloutStates(value: unknown): ReleaseMutationV1['rings'] {
  const rings = closedRecord(value, ['canary', 'early', 'broad'])
  if (
    !rolloutState(rings.canary) ||
    !rolloutState(rings.early) ||
    !rolloutState(rings.broad)
  )
    throw ConsoleAPIError.invalidResponse()
  return { canary: rings.canary, early: rings.early, broad: rings.broad }
}

function parseReleaseTransition(value: unknown): ReleaseTransitionV1 {
  const item = closedRecord(value, [
    'ring',
    'fromState',
    'toState',
    'reason',
    'actorUserId',
    'occurredAt',
  ])
  if (
    !rolloutRing(item.ring) ||
    !rolloutState(item.fromState) ||
    !rolloutState(item.toState) ||
    item.fromState === item.toState ||
    !transitionReason(item.reason) ||
    (item.actorUserId !== null && typeof item.actorUserId !== 'string') ||
    typeof item.occurredAt !== 'string'
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    ring: item.ring,
    fromState: item.fromState,
    toState: item.toState,
    reason: item.reason,
    actorUserId: item.actorUserId,
    occurredAt: item.occurredAt,
  }
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  const item = record(value)
  const actual = Object.keys(item).sort()
  const expected = [...keys].sort()
  if (
    actual.length !== expected.length ||
    actual.some((key, index) => key !== expected[index])
  )
    throw ConsoleAPIError.invalidResponse()
  return item
}

function safeCount(value: unknown): value is number {
  return Number.isSafeInteger(value) && Number(value) >= 0
}
function releaseState(value: unknown): value is ReleaseState {
  return value === 'active' || value === 'halted' || value === 'complete'
}
function endpointUpdateVariant(value: unknown): value is EndpointUpdateVariant {
  return value === 'test' || value === 'production'
}
function rolloutRing(value: unknown): value is RolloutRing {
  return value === 'canary' || value === 'early' || value === 'broad'
}
function rolloutState(value: unknown): value is RolloutState {
  return (
    value === 'pending' ||
    value === 'active' ||
    value === 'halted' ||
    value === 'complete'
  )
}
function transitionReason(
  value: unknown,
): value is ReleaseTransitionV1['reason'] {
  return (
    value === 'manual-promotion' ||
    value === 'manual-halt' ||
    value === 'automatic-failure-threshold'
  )
}
function failureCause(value: unknown): value is FailureCauseV1 {
  return typeof value === 'string' && value !== ''
}
function failureStage(value: unknown): value is FailureStageV1 {
  return typeof value === 'string' && value !== ''
}
