import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll.ts'
import {
  parsePresentation,
  type CataloguePresentation,
} from '../mdm-package-catalogue/package-catalogue-api'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { reportUnauthenticated } from '../../lib/session-signal'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type CataloguePackageKind = 'formula' | 'cask'
export type CatalogueRequestState =
  'pending' | 'approved' | 'rejected' | 'withdrawn'
export type CatalogueSort =
  'displayName' | 'identity' | 'kind' | 'availableVersion'
export type RequestSort = 'createdAt' | 'identity'
export type SortDirection = 'asc' | 'desc'

export interface GlobalPopularity {
  readonly metric: 'formula-install-on-request' | 'cask-install'
  readonly windowDays: 30
  readonly installs30Days: number
}

export interface CatalogueEntry {
  readonly presentation?: CataloguePresentation
  readonly identity: string
  readonly kind: CataloguePackageKind
  readonly displayName: string
  readonly description: string | null
  readonly homepage: string | null
  readonly availableVersion: string | null
  readonly globalPopularity: GlobalPopularity | null
  readonly required: boolean
  readonly selfInstallable: boolean
  readonly selfInstallUnavailableReason: string | null
}

export type CatalogueRequestCreator =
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

export interface CatalogueRequest {
  readonly requestId: string
  readonly kind: CataloguePackageKind
  readonly identity: string
  readonly globalPopularity: GlobalPopularity | null
  readonly creator: CatalogueRequestCreator
  readonly justification: string
  readonly state: CatalogueRequestState
  readonly createdAt: number
  readonly stateChangedAt: number
  readonly stateChangedByUserId: string | null
  readonly rejectionReason: string | null
  readonly proposedPolicyRevisionId: string | null
  readonly activatedPolicyRevision: number | null
}

export interface CataloguePolicyProposal {
  readonly proposalId: string
  readonly requestId: string
  readonly kind: CataloguePackageKind
  readonly identity: string
  readonly status:
    'awaiting-activation' | 'stale-base' | 'active' | 'superseded'
  readonly baseRevision: number
  readonly activatedPolicyRevision: number | null
  readonly proposedAt: number
  readonly payload: Readonly<Record<string, unknown>>
}

export interface CatalogueRequestLimits {
  readonly justificationUtf8BytesMaximum: number
  readonly rejectionReasonUtf8BytesMaximum: number
}

export interface CatalogueRequestList {
  readonly items: readonly CatalogueRequest[]
  readonly nextCursor: string | null
  readonly limits: CatalogueRequestLimits
}

export interface CatalogueList {
  readonly items: readonly CatalogueEntry[]
  readonly nextCursor: string | null
}

export interface CatalogueListQuery {
  readonly search?: string
  readonly kind?: CataloguePackageKind
  readonly required?: boolean
  readonly selfInstallable?: boolean
  readonly sort?: CatalogueSort
  readonly direction?: SortDirection
  readonly cursor?: string
}

export interface CatalogueRequestListQuery {
  readonly search?: string
  readonly state?: CatalogueRequestState | 'approved-awaiting-activation'
  readonly kind?: CataloguePackageKind
  readonly creatorKind?: CatalogueRequestCreator['kind']
  readonly sort?: RequestSort
  readonly direction?: SortDirection
  readonly cursor?: string
}

export function requestQueriesFromSearchParams(parameters: URLSearchParams): {
  readonly catalogue: CatalogueListQuery
  readonly requests: CatalogueRequestListQuery
} {
  const catalogueKind = parameters.get('catalogueKind')
  const catalogueSort = parameters.get('catalogueSort')
  const catalogueDirection = parameters.get('catalogueDirection')
  const requestState = parameters.get('requestState')
  const requestKind = parameters.get('requestKind')
  const requestCreatorKind = parameters.get('requestCreatorKind')
  const requestSort = parameters.get('requestSort')
  const requestDirection = parameters.get('requestDirection')
  return {
    catalogue: {
      ...(parameters.get('catalogueSearch')
        ? { search: parameters.get('catalogueSearch') ?? undefined }
        : {}),
      ...(catalogueKind === 'formula' || catalogueKind === 'cask'
        ? { kind: catalogueKind }
        : {}),
      ...(parameters.get('catalogueRequired') === 'true' ||
      parameters.get('catalogueRequired') === 'false'
        ? { required: parameters.get('catalogueRequired') === 'true' }
        : {}),
      ...(parameters.get('catalogueSelfInstallable') === 'true' ||
      parameters.get('catalogueSelfInstallable') === 'false'
        ? {
            selfInstallable:
              parameters.get('catalogueSelfInstallable') === 'true',
          }
        : {}),
      sort:
        catalogueSort === 'displayName' ||
        catalogueSort === 'identity' ||
        catalogueSort === 'kind' ||
        catalogueSort === 'availableVersion'
          ? catalogueSort
          : 'displayName',
      direction:
        catalogueDirection === 'asc' || catalogueDirection === 'desc'
          ? catalogueDirection
          : 'asc',
    },
    requests: {
      ...(parameters.get('requestSearch')
        ? { search: parameters.get('requestSearch') ?? undefined }
        : {}),
      ...(requestState === 'pending' ||
      requestState === 'approved' ||
      requestState === 'approved-awaiting-activation' ||
      requestState === 'rejected' ||
      requestState === 'withdrawn'
        ? { state: requestState }
        : {}),
      ...(requestKind === 'formula' || requestKind === 'cask'
        ? { kind: requestKind }
        : {}),
      ...(requestCreatorKind === 'console-user' ||
      requestCreatorKind === 'device-self-service'
        ? { creatorKind: requestCreatorKind }
        : {}),
      sort:
        requestSort === 'createdAt' || requestSort === 'identity'
          ? requestSort
          : 'createdAt',
      direction:
        requestDirection === 'asc' || requestDirection === 'desc'
          ? requestDirection
          : 'desc',
    },
  }
}

export function requestQueriesToSearchParams(queries: {
  readonly catalogue: CatalogueListQuery
  readonly requests: CatalogueRequestListQuery
}): URLSearchParams {
  const parameters = new URLSearchParams()
  const entries: readonly (readonly [string, string | undefined])[] = [
    ['catalogueSearch', queries.catalogue.search],
    ['catalogueKind', queries.catalogue.kind],
    [
      'catalogueRequired',
      queries.catalogue.required === undefined
        ? undefined
        : String(queries.catalogue.required),
    ],
    [
      'catalogueSelfInstallable',
      queries.catalogue.selfInstallable === undefined
        ? undefined
        : String(queries.catalogue.selfInstallable),
    ],
    ['catalogueSort', queries.catalogue.sort],
    ['catalogueDirection', queries.catalogue.direction],
    ['requestSearch', queries.requests.search],
    ['requestState', queries.requests.state],
    ['requestKind', queries.requests.kind],
    ['requestCreatorKind', queries.requests.creatorKind],
    ['requestSort', queries.requests.sort],
    ['requestDirection', queries.requests.direction],
  ]
  for (const [key, value] of entries)
    if (value !== undefined && value !== '') parameters.set(key, value)
  return parameters
}

export interface CatalogueRequestCreate {
  readonly kind: CataloguePackageKind
  readonly identity: string
  readonly justification: string
}

export interface CatalogueRequestsApiClient {
  setPresentation(
    entry: CatalogueEntry,
    value: CataloguePresentation,
  ): Promise<CataloguePresentation>
  listCatalogue(query?: CatalogueListQuery): Promise<CatalogueList>
  listRequests(
    query?: CatalogueRequestListQuery,
    options?: ConsoleReadOptions,
  ): Promise<CatalogueRequestList>
  getPolicyProposal(
    proposalId: string,
    signal?: AbortSignal,
  ): Promise<CataloguePolicyProposal>
  createRequest(
    request: CatalogueRequestCreate,
    idempotencyKey?: string,
  ): Promise<CatalogueRequest>
  approveRequest(
    requestId: string,
    idempotencyKey?: string,
    activateAgainstRevision?: number,
  ): Promise<CatalogueRequest>
  rebaseRequest(
    requestId: string,
    idempotencyKey?: string,
  ): Promise<CatalogueRequest>
  rejectRequest(
    requestId: string,
    rejectionReason: string,
    idempotencyKey?: string,
  ): Promise<CatalogueRequest>
  withdrawRequest(requestId: string, idempotencyKey?: string): Promise<void>
}

type FetchFunction = typeof fetch

export interface CatalogueRequestsApiOptions {
  readonly fetch?: FetchFunction
  readonly cookies?: () => string
  readonly idempotencyKey?: () => string
  readonly onUnauthenticated?: () => void
}

export function createCatalogueRequestsApiClient(
  options: CatalogueRequestsApiOptions = {},
): CatalogueRequestsApiClient {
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
        method: init.method ?? 'GET',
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

  async function json<T>(
    path: string,
    init: RequestInit = {},
    expectedStatus: number | readonly number[] = 200,
  ): Promise<T> {
    const response = await request(path, init)
    const expected =
      typeof expectedStatus === 'number' ? [expectedStatus] : expectedStatus
    if (!expected.includes(response.status))
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as T
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }

  function mutation<T>(
    path: string,
    body: unknown,
    idempotencyKey: string | undefined,
    expectedStatus: number | readonly number[] = 200,
  ): Promise<T> {
    return json<T>(
      path,
      {
        method: 'POST',
        headers: new Headers({
          'Content-Type': 'application/json',
          'Idempotency-Key': idempotencyKey ?? newIdempotencyKey(),
        }),
        body: JSON.stringify(body),
      },
      expectedStatus,
    )
  }

  return {
    async setPresentation({ kind, identity }, value) {
      return parsePresentation(
        await json('/api/v1/catalogue/presentation', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ ...value, kind, identity }),
        }),
      )
    },
    listCatalogue(query = {}) {
      return json<unknown>(listPath('/api/v1/catalogue', query)).then(
        parseCatalogueList,
      )
    },
    listRequests(query = {}, options) {
      return json<unknown>(listPath('/api/v1/catalogue/requests', query), {
        headers: consolePollHeaders(options?.background),
      }).then(parseRequestList)
    },
    async getPolicyProposal(proposalId, signal) {
      const response = await json<unknown>(
        `/api/v1/catalogue/requests/proposals/${encodeURIComponent(proposalId)}`,
        { signal },
      )
      return parsePolicyProposal(response, proposalId)
    },
    createRequest(requestBody, idempotencyKey) {
      return mutation<unknown>(
        '/api/v1/catalogue/requests',
        requestBody,
        idempotencyKey,
        [200, 201],
      ).then(parseRequest)
    },
    async approveRequest(requestId, idempotencyKey, activateAgainstRevision) {
      const request = parseRequest(
        await mutation<unknown>(
          requestPath(requestId, 'approve'),
          { activateAgainstRevision },
          idempotencyKey,
        ),
      )
      if (
        activateAgainstRevision !== undefined &&
        request.activatedPolicyRevision === null
      )
        invalidResponse()
      return request
    },
    rebaseRequest(requestId, idempotencyKey) {
      return mutation<unknown>(
        requestPath(requestId, 'rebase'),
        {},
        idempotencyKey,
      ).then(parseRequest)
    },
    rejectRequest(requestId, rejectionReason, idempotencyKey) {
      return mutation<unknown>(
        requestPath(requestId, 'reject'),
        { rejectionReason },
        idempotencyKey,
      ).then(parseRequest)
    },
    async withdrawRequest(requestId, idempotencyKey) {
      const response = await request(requestPath(requestId, 'withdraw'), {
        method: 'POST',
        headers: new Headers({
          'Content-Type': 'application/json',
          'Idempotency-Key': idempotencyKey ?? newIdempotencyKey(),
        }),
        body: JSON.stringify({}),
        credentials: 'same-origin',
        redirect: 'error',
      })
      if (![200, 204].includes(response.status))
        throw await ConsoleAPIError.fromHTTPResponse(response)
    },
  }
}

function listPath(path: string, query: object): string {
  const values = new URLSearchParams()
  for (const [key, value] of Object.entries(query) as [
    string,
    string | boolean | undefined,
  ][]) {
    if (value !== undefined && value !== '') values.set(key, String(value))
  }
  const encoded = values.toString()
  return encoded === '' ? path : `${path}?${encoded}`
}

function requestPath(
  requestId: string,
  action: 'approve' | 'rebase' | 'reject' | 'withdraw',
): string {
  return `/api/v1/catalogue/requests/${encodeURIComponent(requestId)}/${action}`
}

function parseCatalogueList(value: unknown): CatalogueList {
  const root = closedRecord(value, ['items', 'nextCursor'])
  if (!Array.isArray(root.items) || !nullableString(root.nextCursor))
    invalidResponse()
  return {
    items: root.items.map(parseCatalogueEntry),
    nextCursor: root.nextCursor,
  }
}

function parseRequestList(value: unknown): CatalogueRequestList {
  const root = closedRecord(value, ['items', 'nextCursor', 'limits'])
  if (!Array.isArray(root.items) || !nullableString(root.nextCursor))
    invalidResponse()
  const limits = closedRecord(root.limits, [
    'justificationUtf8BytesMaximum',
    'rejectionReasonUtf8BytesMaximum',
  ])
  if (
    !positiveInteger(limits.justificationUtf8BytesMaximum) ||
    !positiveInteger(limits.rejectionReasonUtf8BytesMaximum)
  )
    invalidResponse()
  return {
    items: root.items.map(parseRequest),
    nextCursor: root.nextCursor,
    limits: {
      justificationUtf8BytesMaximum: limits.justificationUtf8BytesMaximum,
      rejectionReasonUtf8BytesMaximum: limits.rejectionReasonUtf8BytesMaximum,
    },
  }
}

function parseCatalogueEntry(value: unknown): CatalogueEntry {
  const entry = closedRecord(value, [
    ...(Object.hasOwn(record(value), 'presentation') ? ['presentation'] : []),
    'identity',
    'kind',
    'displayName',
    'description',
    'homepage',
    'availableVersion',
    'globalPopularity',
    'required',
    'selfInstallable',
    'selfInstallUnavailableReason',
  ])
  if (
    !nonEmptyString(entry.identity) ||
    !packageKind(entry.kind) ||
    !nonEmptyString(entry.displayName) ||
    !nullableString(entry.description) ||
    !nullableString(entry.homepage) ||
    !nullableString(entry.availableVersion) ||
    !nullableGlobalPopularity(entry.globalPopularity) ||
    typeof entry.required !== 'boolean' ||
    typeof entry.selfInstallable !== 'boolean' ||
    !nullableString(entry.selfInstallUnavailableReason) ||
    (entry.selfInstallable && entry.selfInstallUnavailableReason !== null) ||
    (!entry.selfInstallable &&
      !nonEmptyString(entry.selfInstallUnavailableReason))
  )
    invalidResponse()
  return {
    identity: entry.identity,
    kind: entry.kind,
    displayName: entry.displayName,
    description: entry.description,
    ...(Object.hasOwn(entry, 'presentation')
      ? { presentation: parsePresentation(entry.presentation) }
      : {}),
    homepage: entry.homepage,
    availableVersion: entry.availableVersion,
    globalPopularity: entry.globalPopularity,
    required: entry.required,
    selfInstallable: entry.selfInstallable,
    selfInstallUnavailableReason: entry.selfInstallUnavailableReason,
  }
}

function parsePolicyProposal(
  value: unknown,
  proposalId: string,
): CataloguePolicyProposal {
  const proposal = closedRecord(value, [
    'proposalId',
    'requestId',
    'kind',
    'identity',
    'status',
    'baseRevision',
    'activatedPolicyRevision',
    'proposedAt',
    'payload',
  ])
  if (
    proposal.proposalId !== proposalId ||
    !nonEmptyString(proposal.requestId) ||
    !packageKind(proposal.kind) ||
    !nonEmptyString(proposal.identity) ||
    (proposal.status !== 'awaiting-activation' &&
      proposal.status !== 'stale-base' &&
      proposal.status !== 'active' &&
      proposal.status !== 'superseded') ||
    !positiveInteger(proposal.baseRevision) ||
    !(
      proposal.activatedPolicyRevision === null ||
      positiveInteger(proposal.activatedPolicyRevision)
    ) ||
    (proposal.status === 'active' || proposal.status === 'superseded') !==
      (proposal.activatedPolicyRevision !== null) ||
    !nonNegativeInteger(proposal.proposedAt)
  )
    invalidResponse()
  return {
    proposalId,
    requestId: proposal.requestId,
    kind: proposal.kind,
    identity: proposal.identity,
    status: proposal.status,
    baseRevision: proposal.baseRevision,
    activatedPolicyRevision: proposal.activatedPolicyRevision,
    proposedAt: proposal.proposedAt,
    payload: record(proposal.payload),
  }
}

function parseRequest(value: unknown): CatalogueRequest {
  const request = closedRecord(value, [
    'requestId',
    'kind',
    'identity',
    'globalPopularity',
    'creator',
    'justification',
    'state',
    'createdAt',
    'stateChangedAt',
    'stateChangedByUserId',
    'rejectionReason',
    'proposedPolicyRevisionId',
    'activatedPolicyRevision',
  ])
  if (
    !nonEmptyString(request.requestId) ||
    !packageKind(request.kind) ||
    !nonEmptyString(request.identity) ||
    !nullableGlobalPopularity(request.globalPopularity) ||
    !nonEmptyString(request.justification) ||
    !requestState(request.state) ||
    !nonNegativeInteger(request.createdAt) ||
    !nonNegativeInteger(request.stateChangedAt) ||
    request.stateChangedAt < request.createdAt ||
    !nullableString(request.stateChangedByUserId) ||
    !nullableString(request.rejectionReason) ||
    !nullableString(request.proposedPolicyRevisionId) ||
    (request.activatedPolicyRevision !== null &&
      (request.state !== 'approved' ||
        !positiveInteger(request.activatedPolicyRevision)))
  )
    invalidResponse()
  const creator = parseCreator(request.creator)
  if (
    (request.state === 'pending' || request.state === 'withdrawn') &&
    (request.stateChangedByUserId !== null ||
      request.rejectionReason !== null ||
      request.proposedPolicyRevisionId !== null)
  )
    invalidResponse()
  if (
    request.state === 'approved' &&
    (!nonEmptyString(request.stateChangedByUserId) ||
      request.rejectionReason !== null ||
      !nonEmptyString(request.proposedPolicyRevisionId))
  )
    invalidResponse()
  if (
    request.state === 'rejected' &&
    (!nonEmptyString(request.stateChangedByUserId) ||
      !nonEmptyString(request.rejectionReason) ||
      request.proposedPolicyRevisionId !== null)
  )
    invalidResponse()
  return {
    requestId: request.requestId,
    kind: request.kind,
    identity: request.identity,
    globalPopularity: request.globalPopularity,
    creator,
    justification: request.justification,
    state: request.state,
    createdAt: request.createdAt,
    stateChangedAt: request.stateChangedAt,
    stateChangedByUserId: request.stateChangedByUserId,
    rejectionReason: request.rejectionReason,
    proposedPolicyRevisionId: request.proposedPolicyRevisionId,
    activatedPolicyRevision: request.activatedPolicyRevision,
  }
}

function parseCreator(value: unknown): CatalogueRequestCreator {
  const creator = record(value)
  if (creator.kind === 'console-user') {
    const consoleUser = closedRecord(value, ['kind', 'userId'])
    if (!nonEmptyString(consoleUser.userId)) invalidResponse()
    return { kind: 'console-user', userId: consoleUser.userId }
  }
  const deviceUser = closedRecord(value, ['kind', 'deviceId', 'localUser'])
  const localUser = closedRecord(deviceUser.localUser, [
    'kind',
    'uid',
    'auditSessionId',
  ])
  if (
    deviceUser.kind !== 'device-self-service' ||
    !nonEmptyString(deviceUser.deviceId) ||
    localUser.kind !== 'local-macos-user' ||
    !nonNegativeInteger(localUser.uid) ||
    !nonNegativeInteger(localUser.auditSessionId)
  )
    invalidResponse()
  return {
    kind: 'device-self-service',
    deviceId: deviceUser.deviceId,
    localUser: {
      kind: 'local-macos-user',
      uid: localUser.uid,
      auditSessionId: localUser.auditSessionId,
    },
  }
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  const result = record(value)
  if (
    Object.keys(result).length !== keys.length ||
    keys.some((key) => !(key in result))
  )
    invalidResponse()
  return result
}

function record(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    invalidResponse()
  return value as Record<string, unknown>
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}
function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}
function nullableGlobalPopularity(
  value: unknown,
): value is GlobalPopularity | null {
  if (value === null) return true
  if (typeof value !== 'object' || Array.isArray(value)) return false
  const popularity = value as Record<string, unknown>
  return (
    Object.keys(popularity).length === 3 &&
    'metric' in popularity &&
    'windowDays' in popularity &&
    'installs30Days' in popularity &&
    (popularity.metric === 'formula-install-on-request' ||
      popularity.metric === 'cask-install') &&
    popularity.windowDays === 30 &&
    nonNegativeInteger(popularity.installs30Days)
  )
}
function packageKind(value: unknown): value is CataloguePackageKind {
  return value === 'formula' || value === 'cask'
}
function requestState(value: unknown): value is CatalogueRequestState {
  return (
    value === 'pending' ||
    value === 'approved' ||
    value === 'rejected' ||
    value === 'withdrawn'
  )
}
function nonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
function positiveInteger(value: unknown): value is number {
  return nonNegativeInteger(value) && value > 0
}
function invalidResponse(): never {
  throw ConsoleAPIError.invalidResponse()
}
