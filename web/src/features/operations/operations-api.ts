import { complianceOutcomes } from '../../lib/homebrew-outcomes'
import {
  parseSkippedTargets,
  type SkippedTarget,
} from '../../lib/skipped-targets.ts'
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { reportUnauthenticated } from '../../lib/session-signal'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { parseLeftOut, type LeftOutMac } from '../../lib/left-out-macs'

export type OperationKind =
  'homebrew-install' | 'homebrew-upgrade' | 'homebrew-uninstall'
export type PackageKind = 'formula' | 'cask'
export type CaskUpgradePolicy = 'skip-self-updating' | 'include-self-updating'
export type OperationState = 'active' | 'cancelled' | 'terminal'
export type OperationTargetState =
  | 'queued'
  | 'offered'
  | 'acknowledged'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancelled'
  | 'expired'
  | 'target-authority-revoked'
export type TerminalDisposition =
  | 'succeeded'
  | 'failed'
  | 'authority-revoked'
  | 'requester-ended'
  | 'authority-revoked-postcondition-unavailable'
  | 'cancelled'
  | 'expired'
  | 'attempts-exhausted'
  | 'policy-changed'
  | 'policy-unavailable'
export type OutputDisposition = 'not-captured' | 'captured' | 'truncated'
export type OperationListSort = 'createdAt' | 'packageIdentity'
export type OperationTargetListSort = 'endpointId'
export type OperationSortDirection = 'asc' | 'desc'

export interface FormulaPackageReferenceV1 {
  readonly kind: 'formula'
  readonly identity: string
}

export interface CaskPackageReferenceV1 {
  readonly kind: 'cask'
  readonly identity: string
}

export type HomebrewPackageReferenceV1 =
  FormulaPackageReferenceV1 | CaskPackageReferenceV1

export interface FormulaOperationV1 {
  readonly kind: OperationKind
  readonly target: FormulaPackageReferenceV1
}

export interface CaskUninstallOperationV1 {
  readonly kind: 'homebrew-uninstall'
  readonly target: CaskPackageReferenceV1
}

export interface CaskUpgradeOperationV1 {
  readonly kind: 'homebrew-upgrade'
  readonly target: CaskPackageReferenceV1
  readonly caskUpgradePolicy: CaskUpgradePolicy
}

export type HomebrewOperationV1 =
  FormulaOperationV1 | CaskUpgradeOperationV1 | CaskUninstallOperationV1

export interface ExplicitOperationCreationRequestV1 {
  readonly schemaVersion: 1
  readonly operation: HomebrewOperationV1
  readonly targetEndpointIds: readonly string[]
}

export interface GroupOperationCreationRequestV1 {
  readonly schemaVersion: 1
  readonly operation: HomebrewOperationV1
  readonly targetGroup: { readonly groupId: string; readonly revision: number }
}

export type OperationCreationRequestV1 =
  ExplicitOperationCreationRequestV1 | GroupOperationCreationRequestV1

export interface OperationTargetCountsV1 {
  readonly queued: number
  readonly offered: number
  readonly acknowledged: number
  readonly running: number
  readonly succeeded: number
  readonly failed: number
  readonly cancelled: number
  readonly expired: number
  readonly targetAuthorityRevoked: number
}

export interface OperationOutputManifestV1 {
  readonly disposition: OutputDisposition
  readonly chunkCount: number
  readonly redactedBytes: number
  readonly truncated: boolean
  readonly digest: string
}

export type OperationOutputCategoryV1 =
  | 'progress-download'
  | 'progress-install'
  | 'progress-upgrade'
  | 'progress-uninstall'
  | 'progress-pour'
  | 'progress-link'
  | 'progress-cleanup'
  | 'failure-package-unavailable'
  | 'failure-not-installed'
  | 'failure-already-installed'
  | 'failure-dependency'
  | 'failure-download'
  | 'failure-checksum'
  | 'failure-permission'
  | 'failure-network'
  | 'failure-generic'
  | 'failure-missing-bottle'
  | 'warning'
  | 'unrecognised'

export type OperationOutputTerminationV1 =
  | 'succeeded'
  | 'exited-nonzero'
  | 'terminated'
  | 'timed-out'
  | 'cancelled'
  | 'io-failed'

export interface OperationOutputSummaryV1 {
  readonly stdoutCategories: readonly OperationOutputCategoryV1[]
  readonly stderrCategories: readonly OperationOutputCategoryV1[]
  readonly termination: OperationOutputTerminationV1
}

type OperationTransitionSource =
  'queue-record' | 'agent-acknowledgement' | 'terminal-record'

export interface OperationTransitionEvidenceV1<
  Source extends OperationTransitionSource = OperationTransitionSource,
> {
  readonly at: number
  readonly source: Source
}

export interface FailureCause {
  readonly platform: 'linux' | 'macos'
  readonly outcome: string
  readonly policyUnchanged: boolean
}
export interface FailureGroup extends FailureCause {
  readonly count: number
}

export interface OperationTargetV1 {
  readonly failureCause?: FailureCause
  readonly endpointName?: string
  readonly endpointId: string
  readonly state: OperationTargetState
  readonly attemptCount: number
  readonly initialQueueEvidence?: OperationTransitionEvidenceV1<'queue-record'>
  readonly acceptanceEvidence?: OperationTransitionEvidenceV1<'agent-acknowledgement'>
  readonly terminalEvidence?: OperationTransitionEvidenceV1<'terminal-record'>
  readonly offerBlockReason?: 'missing-bottle' | 'policy-unavailable'
  readonly terminalDisposition: TerminalDisposition | null
  readonly outputManifest: OperationOutputManifestV1 | null
  readonly outputSummary: OperationOutputSummaryV1 | null
}

export type OperationCreatorV1 =
  | { readonly kind: 'console-user'; readonly userId: string }
  | {
      readonly kind: 'device-self-service'
      readonly deviceId: string
      readonly localUser: {
        readonly kind: 'local-macos-user'
        readonly uid: number
        readonly auditSessionId: number
      }
    }

export interface OperationSummaryV1 {
  readonly schemaVersion: 1
  readonly operationId: string
  readonly operation: HomebrewOperationV1
  readonly createdAt: number
  readonly creator: OperationCreatorV1
  readonly targetSnapshotDigest: string
  readonly targetGroup?: {
    readonly groupId: string
    readonly revision: number
    readonly name: string
    readonly membershipDigest: string
    readonly skippedTargets?: readonly SkippedTarget[]
  }
  readonly campaign?: {
    readonly campaignId: string
    readonly stageNumber: number
    readonly batchNumber: number
  }
  readonly state: OperationState
  readonly targetCounts: OperationTargetCountsV1
}

export interface OperationDetailV1 extends OperationSummaryV1 {
  readonly failureGroups?: readonly FailureGroup[]
  readonly targets: readonly OperationTargetV1[]
  readonly nextCursor: string | null
  /** Only on creation: requested Macs the server left out. */
  readonly leftOut?: readonly LeftOutMac[]
}

export interface ClosedTap {
  readonly operationId: string
  readonly endpointId: string
  readonly tapName: string
  readonly reason: 'requester-ended'
}

export interface OperationListV1 {
  readonly closedTaps?: readonly ClosedTap[]
  readonly schemaVersion: 1
  readonly items: readonly OperationSummaryV1[]
  readonly nextCursor: string | null
}

export interface OperationListFilters {
  readonly state?: OperationState | 'completed-with-failures'
  readonly completedBy?: string
  readonly endpointId?: string
  readonly from?: string
  readonly to?: string
  readonly search?: string
  readonly sort?: OperationListSort
  readonly direction?: OperationSortDirection
  readonly cursor?: string
}

export interface OperationTargetListFilters {
  readonly search?: string
  readonly state?: OperationTargetV1['state']
  readonly terminalDisposition?: TerminalDisposition
  readonly sort?: OperationTargetListSort
  readonly direction?: OperationSortDirection
  readonly cursor?: string
}

export function operationTargetFiltersFromSearchParams(
  parameters: URLSearchParams,
): OperationTargetListFilters {
  const state = parameters.get('state')
  const terminalDisposition = parameters.get('terminalDisposition')
  const direction = parameters.get('direction')
  const search = parameters.get('search')?.trim()
  return {
    ...(search ? { search } : {}),
    ...(isTargetState(state) ? { state } : {}),
    ...(isTerminalDisposition(terminalDisposition)
      ? { terminalDisposition }
      : {}),
    sort: 'endpointId',
    direction: direction === 'desc' ? 'desc' : 'asc',
  }
}

export function operationTargetFiltersToSearchParams(
  filters: OperationTargetListFilters,
): URLSearchParams {
  const parameters = new URLSearchParams()
  for (const [key, value] of [
    ['search', filters.search],
    ['state', filters.state],
    ['terminalDisposition', filters.terminalDisposition],
    ['sort', filters.sort],
    ['direction', filters.direction],
  ] as const)
    if (value !== undefined && value !== '') parameters.set(key, value)
  return parameters
}

export interface OperationDetailViewV1 {
  readonly operation: OperationDetailV1
}

export interface OperationCreateResultV1 extends OperationDetailViewV1 {}

export type CampaignSummary = Pick<
  CampaignV1,
  'campaignId' | 'operation' | 'state' | 'createdAt'
> & {
  readonly currentStage: number
  readonly stageCount: number
}

export interface OperationsApiClient {
  listCampaigns(
    cursor?: string,
    options?: ConsoleReadOptions,
  ): Promise<{ items: CampaignSummary[]; nextCursor: string | null }>
  listOperations(
    filters?: OperationListFilters | string,
    options?: ConsoleReadOptions,
  ): Promise<OperationListV1>
  getOperation(
    operationId: string,
    filters?: OperationTargetListFilters,
    options?: ConsoleReadOptions,
  ): Promise<OperationDetailV1>
  createOperation(
    request: OperationCreationRequestV1,
    idempotencyKey?: string,
  ): Promise<OperationDetailV1>
  cancelOperation(
    operationId: string,
    idempotencyKey?: string,
  ): Promise<OperationDetailV1>
  getCampaign(
    campaignId: string,
    options?: ConsoleReadOptions,
  ): Promise<CampaignV1>
  createCampaign(
    request: CampaignCreationRequestV1,
    idempotencyKey?: string,
  ): Promise<CampaignV1>
  cancelCampaign(
    campaignId: string,
    idempotencyKey?: string,
  ): Promise<CampaignV1>
  stopRemainingCampaignBatches(
    campaignId: string,
    idempotencyKey?: string,
  ): Promise<CampaignV1>
}

export type CampaignState =
  | 'active'
  | 'awaiting-promotion'
  | 'halted'
  | 'stopping'
  | 'completed'
  | 'cancelled'

export interface CampaignTargetV1 {
  readonly endpointId: string
  readonly ordinal: number
  readonly stageNumber: number
}

/** One action sent to more devices than one operation can name. */
export interface CampaignV1 {
  readonly schemaVersion: 1
  readonly campaignId: string
  readonly state: CampaignState
  readonly operation: HomebrewOperationV1
  readonly targetTotal: number
  readonly targets: readonly CampaignTargetV1[]
  /** One operation for each batch of devices; they hold the device outcomes. */
  readonly children: readonly {
    readonly operationId: string
    readonly stageNumber: number
    readonly batchNumber: number
    readonly state: OperationState
    readonly targetCounts: OperationTargetCountsV1
  }[]
  readonly targetCounts: OperationTargetCountsV1 & { readonly pending: number }
  readonly targetGroup?: NonNullable<OperationSummaryV1['targetGroup']>
  readonly createdAt: number
  readonly updatedAt: number
  readonly leftOut?: readonly LeftOutMac[]
}

export type CampaignCreationRequestV1 = OperationCreationRequestV1 & {
  readonly cumulativeStageBasisPoints: readonly number[]
}

type FetchFunction = typeof fetch

export interface OperationsApiOptions {
  readonly fetch?: FetchFunction
  readonly cookies?: () => string
  readonly idempotencyKey?: () => string
  readonly onUnauthenticated?: () => void
}

interface RequestOptions {
  readonly background?: boolean
  readonly method?: 'GET' | 'POST'
  readonly body?: unknown
  readonly idempotencyKey?: string
  readonly expectedStatus?: number
}

const httpUnauthorized = 401

export function createOperationsApiClient(
  options: OperationsApiOptions = {},
): OperationsApiClient {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const idempotencyKey = options.idempotencyKey ?? (() => crypto.randomUUID())
  const onUnauthenticated = options.onUnauthenticated ?? reportUnauthenticated

  async function request<T>(
    path: string,
    requestOptions: RequestOptions = {},
  ): Promise<T> {
    const csrfToken = readCSRFCookie(cookies())
    if (csrfToken === null) {
      onUnauthenticated()
      throw ConsoleAPIError.fromHTTPStatus(httpUnauthorized)
    }

    const method = requestOptions.method ?? 'GET'
    const headers = new Headers({
      'X-CSRF-Token': csrfToken,
      ...(method === 'GET'
        ? consolePollHeaders(requestOptions.background)
        : {}),
    })
    if (method === 'POST') {
      headers.set('Content-Type', 'application/json')
      headers.set(
        'Idempotency-Key',
        requestOptions.idempotencyKey ?? idempotencyKey(),
      )
    }

    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        redirect: 'error',
        body:
          method === 'POST' ? JSON.stringify(requestOptions.body) : undefined,
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure === null) throw error
      throw failure
    }
    if (response.status !== (requestOptions.expectedStatus ?? 200)) {
      if (response.status === httpUnauthorized) onUnauthenticated()
      throw await ConsoleAPIError.fromHTTPResponse(response)
    }
    try {
      return (await response.json()) as T
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  return {
    async listOperations(filters, options) {
      return parseOperationList(
        await request<unknown>(
          withOperationFilters('/api/v1/operations', filters),
          { method: 'GET', background: options?.background === true },
        ),
      )
    },
    async getOperation(operationId, filters, options) {
      return parseOperationDetailView(
        await request<unknown>(
          withOperationFilters(
            `/api/v1/operations/${encodeURIComponent(operationId)}`,
            filters,
          ),
          { method: 'GET', background: options?.background === true },
        ),
        operationId,
      )
    },
    async createOperation(creation, requestIdempotencyKey) {
      return parseOperationDetailView(
        await request<unknown>('/api/v1/operations', {
          method: 'POST',
          body: creation,
          idempotencyKey: requestIdempotencyKey,
          expectedStatus: 201,
        }),
      )
    },
    async cancelOperation(operationId, requestIdempotencyKey) {
      return parseOperationDetailView(
        await request<unknown>(
          `/api/v1/operations/${encodeURIComponent(operationId)}/cancel`,
          {
            method: 'POST',
            body: {},
            idempotencyKey: requestIdempotencyKey,
          },
        ),
        operationId,
      )
    },
    async listCampaigns(cursor, options) {
      const path =
        '/api/v1/operation-campaigns' +
        (cursor ? '?cursor=' + encodeURIComponent(cursor) : '')
      const page = closedObject(
        await request<unknown>(path, {
          method: 'GET',
          background: options?.background,
        }),
        ['items', 'nextCursor'],
      )
      if (
        !Array.isArray(page.items) ||
        (page.nextCursor !== null && !canonicalUUID(page.nextCursor))
      )
        throw ConsoleAPIError.invalidResponse()
      const items = page.items.map((raw: unknown) => {
        const item = closedObject(raw, [
          'campaignId',
          'operation',
          'state',
          'createdAt',
          'currentStage',
          'stageCount',
        ])
        if (
          !canonicalUUID(item.campaignId) ||
          !isCampaignState(item.state) ||
          !safeCount(item.createdAt) ||
          !safeCount(item.currentStage) ||
          item.currentStage < 1 ||
          !safeCount(item.stageCount) ||
          item.stageCount < item.currentStage
        )
          throw ConsoleAPIError.invalidResponse()
        return {
          campaignId: item.campaignId,
          operation: parseHomebrewOperation(item.operation),
          state: item.state,
          createdAt: item.createdAt,
          currentStage: item.currentStage,
          stageCount: item.stageCount,
        }
      })
      if (
        page.nextCursor !== null &&
        (items.at(-1)?.campaignId !== page.nextCursor ||
          page.nextCursor === cursor)
      )
        throw ConsoleAPIError.invalidResponse()
      return { items, nextCursor: page.nextCursor }
    },
    async getCampaign(campaignId, options) {
      return parseCampaign(
        await request<unknown>(
          `/api/v1/operation-campaigns/${encodeURIComponent(campaignId)}`,
          { method: 'GET', background: options?.background === true },
        ),
        campaignId,
      )
    },
    async createCampaign(creation, requestIdempotencyKey) {
      return parseCampaign(
        await request<unknown>('/api/v1/operation-campaigns', {
          method: 'POST',
          body: creation,
          idempotencyKey: requestIdempotencyKey,
          expectedStatus: 201,
        }),
      )
    },
    async cancelCampaign(campaignId, requestIdempotencyKey) {
      return parseCampaign(
        await request<unknown>(
          `/api/v1/operation-campaigns/${encodeURIComponent(campaignId)}/cancel`,
          {
            method: 'POST',
            body: {},
            idempotencyKey: requestIdempotencyKey,
          },
        ),
        campaignId,
      )
    },
    async stopRemainingCampaignBatches(campaignId, requestIdempotencyKey) {
      return parseCampaign(
        await request<unknown>(
          `/api/v1/operation-campaigns/${encodeURIComponent(campaignId)}/stop-remaining`,
          {
            method: 'POST',
            body: {},
            idempotencyKey: requestIdempotencyKey,
          },
        ),
        campaignId,
      )
    },
  }
}

function parseCampaign(
  value: unknown,
  expectedCampaignId?: string,
): CampaignV1 {
  const root = closedObject(value, ['campaign'])
  const item = closedObject(
    root.campaign,
    [
      'schemaVersion',
      'campaignId',
      'state',
      'operation',
      'currentStage',
      'stages',
      'targets',
      'children',
      'targetCounts',
      'createdAt',
      'updatedAt',
    ],
    ['targetGroup', 'leftOut'],
  )
  const { pending, ...counts } = record(item.targetCounts)
  if (
    item.schemaVersion !== 1 ||
    !canonicalUUID(item.campaignId) ||
    (expectedCampaignId !== undefined &&
      item.campaignId !== expectedCampaignId) ||
    !isCampaignState(item.state) ||
    !Array.isArray(item.targets) ||
    !Array.isArray(item.children) ||
    !safeCount(pending) ||
    !safeCount(item.createdAt) ||
    !safeCount(item.updatedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  const children = item.children.map((raw: unknown) => {
    const child = closedObject(raw, [
      'stageNumber',
      'batchNumber',
      'operationId',
      'state',
      'targetCounts',
    ])
    if (
      !canonicalUUID(child.operationId) ||
      !positiveSafeCount(child.stageNumber) ||
      !positiveSafeCount(child.batchNumber) ||
      !isOperationState(child.state)
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      operationId: child.operationId,
      stageNumber: child.stageNumber,
      batchNumber: child.batchNumber,
      state: child.state,
      targetCounts: parseTargetCounts(child.targetCounts),
    }
  })
  const targets: CampaignTargetV1[] = []
  for (const raw of item.targets) {
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
      throw ConsoleAPIError.invalidResponse()
    const entry = raw as Record<string, unknown>
    if (entry.endpointId === undefined) continue
    if (
      !canonicalUUID(entry.endpointId) ||
      !safeCount(entry.ordinal) ||
      !positiveSafeCount(entry.stageNumber)
    )
      throw ConsoleAPIError.invalidResponse()
    targets.push({
      endpointId: entry.endpointId,
      ordinal: entry.ordinal,
      stageNumber: entry.stageNumber,
    })
  }
  return {
    schemaVersion: 1,
    campaignId: item.campaignId,
    state: item.state,
    operation: parseHomebrewOperation(item.operation),
    targetTotal: item.targets.length,
    targets,
    children,
    targetCounts: { ...parseTargetCounts(counts), pending },
    ...(item.targetGroup === undefined
      ? {}
      : { targetGroup: parseOperationTargetGroup(item.targetGroup) }),
    createdAt: item.createdAt,
    updatedAt: item.updatedAt,
    ...(item.leftOut === undefined
      ? {}
      : { leftOut: parseLeftOut(item.leftOut) }),
  }
}

function isCampaignState(value: unknown): value is CampaignState {
  return (
    value === 'active' ||
    value === 'awaiting-promotion' ||
    value === 'halted' ||
    value === 'stopping' ||
    value === 'completed' ||
    value === 'cancelled'
  )
}

export function operationListFiltersFromSearchParams(
  parameters: URLSearchParams,
): OperationListFilters {
  const state = parameters.get('state')
  const sort = parameters.get('sort')
  const direction = parameters.get('direction')
  return {
    ...(state === 'active' ||
    state === 'cancelled' ||
    state === 'terminal' ||
    state === 'completed-with-failures'
      ? { state }
      : {}),
    ...(state === 'completed-with-failures' && parameters.get('completedBy')
      ? { completedBy: parameters.get('completedBy') ?? undefined }
      : {}),
    ...(parameters.get('endpointId')
      ? { endpointId: parameters.get('endpointId') ?? undefined }
      : {}),
    ...(parameters.get('from')
      ? { from: parameters.get('from') ?? undefined }
      : {}),
    ...(parameters.get('to') ? { to: parameters.get('to') ?? undefined } : {}),
    ...(parameters.get('search')
      ? { search: parameters.get('search') ?? undefined }
      : {}),
    ...(sort === 'createdAt' || sort === 'packageIdentity'
      ? { sort }
      : { sort: 'createdAt' }),
    ...(direction === 'asc' || direction === 'desc'
      ? { direction }
      : { direction: 'desc' }),
  }
}

export function operationListFiltersToSearchParams(
  filters: OperationListFilters,
): URLSearchParams {
  const parameters = new URLSearchParams()
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['state', filters.state],
    ['endpointId', filters.endpointId],
    [
      'completedBy',
      filters.state === 'completed-with-failures'
        ? filters.completedBy
        : undefined,
    ],
    ['from', filters.from],
    ['to', filters.to],
    ['search', filters.search],
    ['sort', filters.sort],
    ['direction', filters.direction],
  ]
  for (const [key, value] of entries) {
    if (value !== undefined && value !== '') parameters.set(key, value)
  }
  return parameters
}

export function withOperationFilters(
  path: string,
  filters:
    OperationListFilters | OperationTargetListFilters | string | undefined,
): string {
  const value = typeof filters === 'string' ? { cursor: filters } : filters
  if (value === undefined) return path
  const list = 'endpointId' in value || 'from' in value || 'to' in value
  const encoded = [
    ['state', value.state],
    ['completedBy', 'completedBy' in value ? value.completedBy : undefined],
    [
      'endpointId',
      list && 'endpointId' in value ? value.endpointId : undefined,
    ],
    ['from', list && 'from' in value ? value.from : undefined],
    ['to', list && 'to' in value ? value.to : undefined],
    ['search', 'search' in value ? value.search : undefined],
    ['sort', value.sort],
    ['direction', value.direction],
    [
      'terminalDisposition',
      'terminalDisposition' in value ? value.terminalDisposition : undefined,
    ],
    ['cursor', value.cursor],
  ]
    .flatMap(([key, item]) =>
      item === undefined ? [] : `${key}=${encodeURIComponent(item)}`,
    )
    .join('&')
  return encoded === '' ? path : `${path}?${encoded}`
}

function isTargetState(value: string | null): value is OperationTargetState {
  return (
    value === 'queued' ||
    value === 'offered' ||
    value === 'acknowledged' ||
    value === 'running' ||
    value === 'succeeded' ||
    value === 'failed' ||
    value === 'cancelled' ||
    value === 'expired' ||
    value === 'target-authority-revoked'
  )
}

function isTerminalDisposition(
  value: string | null,
): value is TerminalDisposition {
  return (
    value === 'succeeded' ||
    value === 'failed' ||
    value === 'authority-revoked' ||
    value === 'requester-ended' ||
    value === 'authority-revoked-postcondition-unavailable' ||
    value === 'cancelled' ||
    value === 'expired' ||
    value === 'attempts-exhausted' ||
    value === 'policy-changed' ||
    value === 'policy-unavailable'
  )
}

function parseClosedTap(value: unknown): ClosedTap {
  const tap = closedObject(value, [
    'operationId',
    'endpointId',
    'tapName',
    'reason',
  ])
  if (
    !canonicalUUID(tap.operationId) ||
    !canonicalUUID(tap.endpointId) ||
    !nonEmptyString(tap.tapName) ||
    tap.reason !== 'requester-ended'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    operationId: tap.operationId,
    endpointId: tap.endpointId,
    tapName: tap.tapName,
    reason: tap.reason,
  }
}

function parseOperationList(value: unknown): OperationListV1 {
  const keys = ['schemaVersion', 'items', 'nextCursor']
  if ('closedTaps' in record(value)) keys.push('closedTaps')
  const list = closedObject(value, keys)
  if (
    !Array.isArray(list.items) ||
    !nullableString(list.nextCursor) ||
    list.schemaVersion !== 1 ||
    (list.closedTaps !== undefined && !Array.isArray(list.closedTaps))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    schemaVersion: 1,
    items: list.items.map((item) => parseOperationSummary(item)),
    nextCursor: list.nextCursor,
    ...(list.closedTaps && { closedTaps: list.closedTaps.map(parseClosedTap) }),
  }
}

function parseOperationDetailView(
  value: unknown,
  expectedOperationId?: string,
): OperationDetailV1 {
  const root = closedObject(value, ['operation'])
  const rootOperation = record(root.operation)
  const operation = closedObject(root.operation, [
    'schemaVersion',
    'operationId',
    'operation',
    'createdAt',
    'creator',
    'targetSnapshotDigest',
    ...(rootOperation.targetGroup === undefined ? [] : ['targetGroup']),
    ...(rootOperation.campaign === undefined ? [] : ['campaign']),
    'state',
    'targetCounts',
    'targets',
    'nextCursor',
    ...(rootOperation.leftOut === undefined ? [] : ['leftOut']),
    ...(rootOperation.failureGroups === undefined ? [] : ['failureGroups']),
  ])
  if (
    !Array.isArray(operation.targets) ||
    !nullableString(operation.nextCursor)
  )
    throw ConsoleAPIError.invalidResponse()
  const parsed = {
    ...parseOperationSummary(operation, [
      'targets',
      'nextCursor',
      ...(rootOperation.leftOut === undefined ? [] : ['leftOut']),
      ...(rootOperation.failureGroups === undefined ? [] : ['failureGroups']),
    ]),
    targets: operation.targets.map(parseOperationTarget),
    ...(operation.failureGroups === undefined
      ? {}
      : { failureGroups: parseFailureGroups(operation.failureGroups) }),
    nextCursor: operation.nextCursor,
    ...(rootOperation.leftOut === undefined
      ? {}
      : { leftOut: parseLeftOut(rootOperation.leftOut) }),
  }
  if (
    (expectedOperationId !== undefined &&
      parsed.operationId !== expectedOperationId) ||
    (parsed.failureGroups !== undefined &&
      parsed.failureGroups.reduce((sum, group) => sum + group.count, 0) !==
        parsed.targetCounts.failed)
  )
    throw ConsoleAPIError.invalidResponse()
  return parsed
}

function parseOperationSummary(
  value: unknown,
  additionalKeys: readonly string[] = [],
): OperationSummaryV1 {
  const candidate = record(value)
  const item = closedObject(value, [
    'schemaVersion',
    'operationId',
    'operation',
    'createdAt',
    'creator',
    'targetSnapshotDigest',
    ...(candidate.targetGroup === undefined ? [] : ['targetGroup']),
    ...(candidate.campaign === undefined ? [] : ['campaign']),
    'state',
    'targetCounts',
    ...additionalKeys,
  ])
  if (
    item.schemaVersion !== 1 ||
    !nonEmptyString(item.operationId) ||
    !safeCount(item.createdAt) ||
    !nonEmptyString(item.targetSnapshotDigest) ||
    !isOperationState(item.state)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  const targetGroup =
    item.targetGroup === undefined
      ? undefined
      : parseOperationTargetGroup(item.targetGroup)
  const campaign =
    item.campaign === undefined
      ? undefined
      : parseOperationCampaign(item.campaign)
  return {
    schemaVersion: 1,
    operationId: item.operationId,
    operation: parseHomebrewOperation(item.operation),
    createdAt: item.createdAt,
    creator: parseOperationCreator(item.creator),
    targetSnapshotDigest: item.targetSnapshotDigest,
    ...(targetGroup === undefined ? {} : { targetGroup }),
    ...(campaign === undefined ? {} : { campaign }),
    state: item.state,
    targetCounts: parseTargetCounts(item.targetCounts),
  }
}

function parseOperationCampaign(value: unknown): {
  readonly campaignId: string
  readonly stageNumber: number
  readonly batchNumber: number
} {
  const campaign = closedObject(value, [
    'campaignId',
    'stageNumber',
    'batchNumber',
  ])
  if (
    !canonicalUUID(campaign.campaignId) ||
    !positiveSafeCount(campaign.stageNumber) ||
    !positiveSafeCount(campaign.batchNumber)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    campaignId: campaign.campaignId,
    stageNumber: campaign.stageNumber,
    batchNumber: campaign.batchNumber,
  }
}

function parseOperationTargetGroup(value: unknown): {
  readonly groupId: string
  readonly revision: number
  readonly name: string
  readonly membershipDigest: string
  readonly skippedTargets?: readonly SkippedTarget[]
} {
  const group = closedObject(
    value,
    ['groupId', 'revision', 'name', 'membershipDigest'],
    ['skippedTargets'],
  )
  const skippedTargets = parseSkippedTargets(group.skippedTargets)
  if (
    !nonEmptyString(group.groupId) ||
    !safeCount(group.revision) ||
    group.revision < 1 ||
    !nonEmptyString(group.name) ||
    !nonEmptyString(group.membershipDigest)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    groupId: group.groupId,
    revision: group.revision,
    name: group.name,
    membershipDigest: group.membershipDigest,
    ...(skippedTargets === undefined ? {} : { skippedTargets }),
  }
}

function parseHomebrewOperation(value: unknown): HomebrewOperationV1 {
  const candidate = record(value)
  const item =
    candidate.caskUpgradePolicy === undefined
      ? closedObject(value, ['kind', 'target'])
      : closedObject(value, ['kind', 'target', 'caskUpgradePolicy'])
  const target = closedObject(item.target, ['kind', 'identity'])
  if (
    !isOperationKind(item.kind) ||
    !isPackageKind(target.kind) ||
    !nonEmptyString(target.identity)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  if (target.kind === 'cask' && item.kind === 'homebrew-upgrade') {
    if (
      item.caskUpgradePolicy !== 'skip-self-updating' &&
      item.caskUpgradePolicy !== 'include-self-updating'
    ) {
      throw ConsoleAPIError.invalidResponse()
    }
    return {
      kind: item.kind,
      target: { kind: target.kind, identity: target.identity },
      caskUpgradePolicy: item.caskUpgradePolicy,
    }
  }
  if (item.caskUpgradePolicy !== undefined)
    throw ConsoleAPIError.invalidResponse()
  if (target.kind === 'cask' && item.kind !== 'homebrew-uninstall')
    throw ConsoleAPIError.invalidResponse()
  if (target.kind === 'formula') {
    return {
      kind: item.kind,
      target: { kind: target.kind, identity: target.identity },
    }
  }
  if (item.kind !== 'homebrew-uninstall')
    throw ConsoleAPIError.invalidResponse()
  return {
    kind: 'homebrew-uninstall',
    target: { kind: target.kind, identity: target.identity },
  }
}

function parseOperationCreator(value: unknown): OperationCreatorV1 {
  const candidate = record(value)
  const item =
    candidate.kind === 'console-user'
      ? closedObject(value, ['kind', 'userId'])
      : closedObject(value, ['kind', 'deviceId', 'localUser'])
  if (item.kind === 'console-user' && nonEmptyString(item.userId))
    return { kind: 'console-user', userId: item.userId }
  if (item.kind !== 'device-self-service' || !nonEmptyString(item.deviceId))
    throw ConsoleAPIError.invalidResponse()
  const localUser = closedObject(item.localUser, [
    'kind',
    'uid',
    'auditSessionId',
  ])
  if (
    localUser.kind !== 'local-macos-user' ||
    !safeCount(localUser.uid) ||
    !safeCount(localUser.auditSessionId)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    kind: 'device-self-service',
    deviceId: item.deviceId,
    localUser: {
      kind: 'local-macos-user',
      uid: localUser.uid,
      auditSessionId: localUser.auditSessionId,
    },
  }
}

function parseTargetCounts(value: unknown): OperationTargetCountsV1 {
  const keys = [
    'queued',
    'offered',
    'acknowledged',
    'running',
    'succeeded',
    'failed',
    'cancelled',
    'expired',
    'targetAuthorityRevoked',
  ] as const
  const item = closedObject(value, keys)
  for (const key of keys)
    if (!safeCount(item[key])) throw ConsoleAPIError.invalidResponse()
  return Object.fromEntries(
    keys.map((key) => [key, item[key]]),
  ) as unknown as OperationTargetCountsV1
}

function parseFailureCause(value: unknown, group = false): FailureCause {
  const item = closedObject(value, [
    'outcome',
    'platform',
    'policyUnchanged',
    ...(group ? ['count'] : []),
  ])
  if (
    (item.platform !== 'linux' && item.platform !== 'macos') ||
    typeof item.outcome !== 'string' ||
    (!complianceOutcomes.some((outcome) => outcome === item.outcome) &&
      !isTerminalDisposition(item.outcome) &&
      ![
        'target-authority-changed',
        'policy-refresh-unavailable',
        'authoritative-state-unavailable',
        'mirror-admission-refused',
        'mirror-admission-unavailable',
        'report-construction-or-reservation-unavailable',
      ].includes(item.outcome)) ||
    typeof item.policyUnchanged !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    platform: item.platform,
    outcome: item.outcome,
    policyUnchanged: item.policyUnchanged,
  }
}

function parseFailureGroups(value: unknown): FailureGroup[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value.map((group) => {
    const { count } = record(group)
    if (!positiveSafeCount(count)) throw ConsoleAPIError.invalidResponse()
    return { ...parseFailureCause(group, true), count }
  })
}

function parseOperationTarget(value: unknown): OperationTargetV1 {
  const item = closedObject(
    value,
    [
      'endpointId',
      'state',
      'attemptCount',
      'terminalDisposition',
      'outputManifest',
      'outputSummary',
    ],
    [
      'endpointName',
      'initialQueueEvidence',
      'acceptanceEvidence',
      'terminalEvidence',
      'offerBlockReason',
      'failureCause',
    ],
  )
  if (
    !nonEmptyString(item.endpointId) ||
    (item.endpointName !== undefined && !nonEmptyString(item.endpointName)) ||
    typeof item.state !== 'string' ||
    !isTargetState(item.state) ||
    !safeCount(item.attemptCount) ||
    (item.failureCause !== undefined && item.state !== 'failed') ||
    (item.offerBlockReason !== undefined &&
      ((item.offerBlockReason !== 'missing-bottle' &&
        item.offerBlockReason !== 'policy-unavailable') ||
        !['queued', 'offered', 'acknowledged'].includes(item.state))) ||
    (item.terminalDisposition !== null &&
      (typeof item.terminalDisposition !== 'string' ||
        !isTerminalDisposition(item.terminalDisposition)))
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    endpointId: item.endpointId,
    ...(item.endpointName === undefined
      ? {}
      : { endpointName: item.endpointName }),
    state: item.state,
    attemptCount: item.attemptCount,
    ...(item.failureCause === undefined
      ? {}
      : { failureCause: parseFailureCause(item.failureCause) }),
    ...('initialQueueEvidence' in item && {
      initialQueueEvidence: parseTransitionEvidence(
        item.initialQueueEvidence,
        'queue-record',
      ),
    }),
    ...('acceptanceEvidence' in item && {
      acceptanceEvidence: parseTransitionEvidence(
        item.acceptanceEvidence,
        'agent-acknowledgement',
      ),
    }),
    ...('terminalEvidence' in item && {
      terminalEvidence: parseTransitionEvidence(
        item.terminalEvidence,
        'terminal-record',
      ),
    }),
    ...(item.offerBlockReason !== undefined && {
      offerBlockReason: item.offerBlockReason,
    }),
    terminalDisposition: item.terminalDisposition,
    outputManifest:
      item.outputManifest === null
        ? null
        : parseOutputManifest(item.outputManifest),
    outputSummary:
      item.outputSummary === null
        ? null
        : parseOutputSummary(item.outputSummary),
  }
}

function parseTransitionEvidence<Source extends OperationTransitionSource>(
  value: unknown,
  source: Source,
): OperationTransitionEvidenceV1<Source> {
  const item = closedObject(value, ['at', 'source'])
  if (!safeCount(item.at) || item.source !== source)
    throw ConsoleAPIError.invalidResponse()
  return { at: item.at, source }
}

function parseOutputManifest(value: unknown): OperationOutputManifestV1 {
  const item = closedObject(value, [
    'disposition',
    'chunkCount',
    'redactedBytes',
    'truncated',
    'digest',
  ])
  if (
    !isOutputDisposition(item.disposition) ||
    !safeCount(item.chunkCount) ||
    !safeCount(item.redactedBytes) ||
    typeof item.truncated !== 'boolean' ||
    !nonEmptyString(item.digest)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    disposition: item.disposition,
    chunkCount: item.chunkCount,
    redactedBytes: item.redactedBytes,
    truncated: item.truncated,
    digest: item.digest,
  }
}

function parseOutputSummary(value: unknown): OperationOutputSummaryV1 {
  const item = closedObject(value, [
    'stdoutCategories',
    'stderrCategories',
    'termination',
  ])
  if (
    !Array.isArray(item.stdoutCategories) ||
    !item.stdoutCategories.every(isOutputCategory) ||
    !Array.isArray(item.stderrCategories) ||
    !item.stderrCategories.every(isOutputCategory) ||
    !isOutputTermination(item.termination)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    stdoutCategories: item.stdoutCategories,
    stderrCategories: item.stderrCategories,
    termination: item.termination,
  }
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}

function closedObject(
  value: unknown,
  keys: readonly string[],
  optionalKeys: readonly string[] = [],
): Record<string, unknown> {
  const item = record(value)
  const actual = Object.keys(item)
  if (
    keys.some((key) => !actual.includes(key)) ||
    actual.some((key) => !keys.includes(key) && !optionalKeys.includes(key))
  )
    throw ConsoleAPIError.invalidResponse()
  return item
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}
export function canonicalUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
  )
}
function safeCount(value: unknown): value is number {
  return Number.isSafeInteger(value) && Number(value) >= 0
}
function positiveSafeCount(value: unknown): value is number {
  return safeCount(value) && value > 0
}
function isOperationKind(value: unknown): value is OperationKind {
  return (
    value === 'homebrew-install' ||
    value === 'homebrew-upgrade' ||
    value === 'homebrew-uninstall'
  )
}
function isPackageKind(value: unknown): value is PackageKind {
  return value === 'formula' || value === 'cask'
}
function isOperationState(value: unknown): value is OperationState {
  return value === 'active' || value === 'cancelled' || value === 'terminal'
}
function isOutputDisposition(value: unknown): value is OutputDisposition {
  return (
    value === 'not-captured' || value === 'captured' || value === 'truncated'
  )
}
function isOutputCategory(value: unknown): value is OperationOutputCategoryV1 {
  return (
    typeof value === 'string' &&
    [
      'progress-download',
      'progress-install',
      'progress-upgrade',
      'progress-uninstall',
      'progress-pour',
      'progress-link',
      'progress-cleanup',
      'failure-package-unavailable',
      'failure-not-installed',
      'failure-already-installed',
      'failure-dependency',
      'failure-download',
      'failure-checksum',
      'failure-permission',
      'failure-network',
      'failure-generic',
      'failure-missing-bottle',
      'warning',
      'unrecognised',
    ].includes(value)
  )
}
function isOutputTermination(
  value: unknown,
): value is OperationOutputTerminationV1 {
  return (
    value === 'succeeded' ||
    value === 'exited-nonzero' ||
    value === 'terminated' ||
    value === 'timed-out' ||
    value === 'cancelled' ||
    value === 'io-failed'
  )
}
