import type { ConsoleReadOptions } from '../../lib/console-poll.ts'
// Strict client for managed-package self-service (issue 1573): an Owner's offers
// of a catalogue item to a device group, and the requests Macs made for them.
import { versionPolicies, type VersionPolicy } from './package-catalogue-api.ts'
import {
  isCorrelationAuthor,
  type CorrelationAuthor,
} from './correlation-author.ts'

export const approvals = ['required', 'not-required'] as const
export type Approval = (typeof approvals)[number]

// queued and awaiting-confirmation never read as installed; confirmed means an
// inventory answer after the Mac's acknowledgement reported the expected version.
export const requestStates = [
  'awaiting-approval',
  'awaiting-inventory',
  'queued',
  'awaiting-confirmation',
  'confirmed',
  'failed',
  'rejected',
] as const
export type SelfServiceState = (typeof requestStates)[number]
export const failureReasons = [
  'install-refused',
  'delivery-lost',
  'not-verified',
  're-enrolled',
  'offer-withdrawn',
  'preinstall-script-failed',
  'not-sent',
  'postinstall-script-failed',
] as const
// These ended the request before a delivery existed.
const unsentReasons: ReadonlySet<string | null> = new Set([
  'offer-withdrawn',
  'preinstall-script-failed',
  'not-sent',
])
export type FailureReason = (typeof failureReasons)[number]
// Why nothing is delivered yet: the Mac has no fresh inventory answer, or it has
// answered since and the next submission decides.
export const waitingReasons = ['awaiting-inventory', 'ask-again'] as const
// A queued request whose package goes only after its pre-install script.
const awaitingScript = 'awaiting-script'
export type WaitingReason =
  (typeof waitingReasons)[number] | typeof awaitingScript

export interface OfferInput {
  readonly groupId: string
  readonly versionPolicy: VersionPolicy
  readonly revisionId?: string
  readonly approval: Approval
  readonly systemViewEnrolmentId?: string
  readonly refreshSystemView?: boolean
}

export interface SystemViewOfferEvidence {
  readonly enrolmentId: string | null
  readonly available: boolean
  readonly packageState: string | null
  readonly packageObservedAt: string | null
  readonly observedAppVersion: string | null
  readonly appObservedAt: string | null
}

export interface SelfServiceOffer {
  readonly id: string
  readonly source: 'signed-package'
  readonly itemId: string
  readonly groupId: string
  readonly versionPolicy: VersionPolicy
  readonly revisionId: string | null
  readonly approval: Approval
  readonly createdAt: string
  readonly createdByUserId: string
  readonly withdrawnAt: string | null
  readonly withdrawnByUserId: string | null
  readonly systemView?: SystemViewOfferEvidence
}

export interface SelfServiceRequest {
  readonly id: string
  readonly source: 'signed-package'
  readonly itemId: string
  readonly itemDisplayName: string
  readonly offerId: string
  readonly revisionId: string
  readonly targetVersion: string
  readonly deviceId: string
  readonly deviceDisplayName: string | null
  readonly enrolmentId: string
  readonly correlationAuthor?: CorrelationAuthor
  readonly localUid: number
  readonly approval: Approval
  readonly requestedAt: string
  readonly state: SelfServiceState
  readonly stateAt: string
  readonly reason: string | null
  readonly decidedByUserId: string | null
  readonly deliveryId: string | null
}

const systemViewTargetEligibilities = [
  'eligible',
  'unsupported-target',
  'supervision-unconfirmed',
  'system-view-unsupported',
  'declaration-unavailable',
] as const

const systemViewManagementApps = [
  'not-configured',
  'not-reported',
  'installed',
] as const

export interface SystemViewReadiness {
  readonly targetEligibility: (typeof systemViewTargetEligibilities)[number]
  readonly managementApp: (typeof systemViewManagementApps)[number]
}

export interface SelfServicePage<T> {
  readonly items: readonly T[]
  readonly truncated: boolean
}

// Requests awaiting approval come first, so following nextCursor reaches every
// one an Owner still has to decide.
export interface SelfServiceRequestPage {
  readonly items: readonly SelfServiceRequest[]
  readonly nextCursor: string | null
}

// A licensed App Store app one Mac asked for. The optional group assignment is
// the approval, so a request has none of its own.
export const storeRequestStates = [
  'awaiting-licence',
  'on-hold',
  'queued',
  'awaiting-confirmation',
  'confirmed',
  'failed',
] as const
export type StoreRequestState = (typeof storeRequestStates)[number]

export interface StoreRequest {
  readonly id: string
  readonly source: 'licensed-store'
  readonly itemId: string
  readonly itemDisplayName: string
  readonly appStoreId: string
  readonly offerId: string
  readonly deviceId: string
  readonly deviceDisplayName: string | null
  readonly enrolmentId: string
  readonly localUid: number
  readonly requestedAt: string
  readonly state: StoreRequestState
  readonly stateAt: string
  readonly reason: string | null
}

export type SelfServiceRequestStateFilter = 'awaiting-approval' | 'other'

export interface SelfServiceRequestFilter {
  readonly search?: string
  readonly state?: SelfServiceRequestStateFilter
}

export interface StoreRequestFilter {
  readonly search?: string
}

export interface StoreRequestPage {
  readonly items: readonly StoreRequest[]
  readonly nextCursor: string | null
}

export interface SelfServiceTransport {
  readonly read: (
    path: string,
    signal?: AbortSignal,
    options?: ConsoleReadOptions,
  ) => Promise<unknown>
  readonly submit: (
    path: string,
    body: unknown,
    statuses: readonly number[],
  ) => Promise<unknown>
}

const requestsPath = '/api/v1/mdm/self-service/requests'
const storeRequestsPath = '/api/v1/mdm/self-service/store-requests'

/** One Mac's requests, named by its agent device or by its MDM enrolment. */
export type SelfServiceRequestScope =
  { readonly deviceId: string } | { readonly enrolmentId: string }

export function createSelfServiceAPI(transport: SelfServiceTransport) {
  const offersPath = (item: string) =>
    `/api/v1/mdm/package-catalogue/items/${encodeURIComponent(uuid(item))}/self-service-offers`
  const decide = async (
    id: string,
    action: 'approval' | 'rejection',
    body: unknown,
  ) => {
    const request = parseSelfServiceRequest(
      await transport.submit(
        `${requestsPath}/${encodeURIComponent(uuid(id))}/${action}`,
        body,
        [200],
      ),
    )
    if (request.id !== id) fail()
    return request
  }
  const readPage = async <T>(
    path: string,
    cursor: string | undefined,
    mac: SelfServiceRequestScope | undefined,
    parse: (item: unknown) => T,
    options?: ConsoleReadOptions,
    filter?: SelfServiceRequestFilter,
  ): Promise<{
    readonly items: readonly T[]
    readonly nextCursor: string | null
  }> => {
    const search = filter?.search?.trim()
    const query = [
      ...Object.entries(mac ?? {}).map(
        ([name, id]) => `${name}=${encodeURIComponent(uuid(id))}`,
      ),
      ...(filter?.state === undefined
        ? []
        : [`state=${encodeURIComponent(filter.state)}`]),
      ...(search === undefined || search === ''
        ? []
        : [`search=${encodeURIComponent(search)}`]),
      ...(cursor === undefined ? [] : [`cursor=${encodeURIComponent(cursor)}`]),
    ].join('&')
    const r = exact(
      await transport.read(
        query === '' ? path : `${path}?${query}`,
        undefined,
        options,
      ),
      ['items', 'nextCursor'],
    )
    const nextCursor = maybe(r.nextCursor, text)
    // A page that continues to itself would never end.
    if (
      !Array.isArray(r.items) ||
      (nextCursor !== null && nextCursor === cursor)
    )
      fail()
    return { items: r.items.map((item) => parse(item)), nextCursor }
  }
  return {
    async readOffers(item: string): Promise<SelfServicePage<SelfServiceOffer>> {
      return parseOffers(
        exact(await transport.read(offersPath(item)), ['items', 'truncated']),
        item,
      )
    },
    async readSystemViewReadiness(
      item: string,
      enrolment: string,
      signal: AbortSignal,
    ): Promise<SystemViewReadiness> {
      if (!isSystemViewEnrolmentId(enrolment)) fail()
      const offers = exact(
        await transport.read(
          `${offersPath(item)}?systemViewEnrolmentId=${encodeURIComponent(enrolment)}`,
          signal,
        ),
        ['items', 'truncated', 'systemViewReadiness'],
      )
      parseOffers(offers, item)
      const readiness = exact(offers.systemViewReadiness, [
        'targetEligibility',
        'managementApp',
      ])
      return {
        targetEligibility: one(
          readiness.targetEligibility,
          systemViewTargetEligibilities,
        ),
        managementApp: one(readiness.managementApp, systemViewManagementApps),
      }
    },
    async offer(item: string, input: OfferInput): Promise<SelfServiceOffer> {
      const offer = parseSelfServiceOffer(
        await transport.submit(offersPath(item), input, [200, 201]),
      )
      if (
        offer.itemId !== item ||
        offer.groupId !== input.groupId ||
        offer.approval !== input.approval ||
        offer.versionPolicy !== input.versionPolicy ||
        offer.withdrawnAt !== null
      )
        fail()
      return offer
    },
    async withdraw(item: string, id: string): Promise<SelfServiceOffer> {
      const offer = parseSelfServiceOffer(
        await transport.submit(
          `${offersPath(item)}/${encodeURIComponent(uuid(id))}/withdrawal`,
          {},
          [200],
        ),
      )
      if (offer.id !== id || offer.withdrawnAt === null) fail()
      return offer
    },
    async readRequests(
      cursor?: string,
      mac?: SelfServiceRequestScope,
      options?: ConsoleReadOptions,
      filter?: SelfServiceRequestFilter,
    ): Promise<SelfServiceRequestPage> {
      return readPage(
        requestsPath,
        cursor,
        mac,
        (item) => parseSelfServiceRequest(item, true),
        options,
        filter,
      )
    },
    async readStoreRequests(
      cursor?: string,
      mac?: SelfServiceRequestScope,
      options?: ConsoleReadOptions,
      filter?: StoreRequestFilter,
    ): Promise<StoreRequestPage> {
      return readPage(
        storeRequestsPath,
        cursor,
        mac,
        parseStoreRequest,
        options,
        filter,
      )
    },
    approve: (id: string) => decide(id, 'approval', {}),
    reject: (id: string, reason: string) => decide(id, 'rejection', { reason }),
  }
}

export type SelfServiceAPI = ReturnType<typeof createSelfServiceAPI>

function fail(): never {
  throw new Error('invalid self-service response')
}
function exact(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    fail()
  const record = value as Record<string, unknown>
  if (
    keys.some((key) => !Object.hasOwn(record, key)) ||
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    )
  )
    fail()
  return record
}
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/

export function isSystemViewEnrolmentId(value: string): boolean {
  return (
    value !== '00000000-0000-0000-0000-000000000000' && uuidPattern.test(value)
  )
}

function uuid(value: unknown): string {
  return typeof value === 'string' && uuidPattern.test(value) ? value : fail()
}
function time(value: unknown): string {
  return typeof value === 'string' &&
    value.includes('T') &&
    Number.isFinite(Date.parse(value))
    ? value
    : fail()
}
function text(value: unknown): string {
  return typeof value === 'string' && value !== '' ? value : fail()
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  return choices.includes(value as T) ? (value as T) : fail()
}
function maybe<T>(value: unknown, parse: (value: unknown) => T): T | null {
  return value === null ? null : parse(value)
}
function parseOffers(
  r: Record<string, unknown>,
  item: string,
): SelfServicePage<SelfServiceOffer> {
  if (!Array.isArray(r.items) || typeof r.truncated !== 'boolean') fail()
  const items = r.items.map(parseSelfServiceOffer)
  if (items.some((offer) => offer.itemId !== item)) fail()
  return { items, truncated: r.truncated }
}

export function parseSelfServiceOffer(value: unknown): SelfServiceOffer {
  const r = exact(
    value,
    [
      'id',
      'source',
      'itemId',
      'groupId',
      'versionPolicy',
      'revisionId',
      'approval',
      'createdAt',
      'createdByUserId',
      'withdrawnAt',
      'withdrawnByUserId',
    ],
    ['systemView'],
  )
  const systemView =
    r.systemView === undefined
      ? undefined
      : parseSystemViewEvidence(r.systemView)
  const offer: SelfServiceOffer = {
    id: uuid(r.id),
    source: one(r.source, ['signed-package'] as const),
    itemId: uuid(r.itemId),
    groupId: uuid(r.groupId),
    versionPolicy: one(r.versionPolicy, versionPolicies),
    revisionId: maybe(r.revisionId, uuid),
    approval: one(r.approval, approvals),
    createdAt: time(r.createdAt),
    createdByUserId: uuid(r.createdByUserId),
    withdrawnAt: maybe(r.withdrawnAt, time),
    withdrawnByUserId: maybe(r.withdrawnByUserId, uuid),
    ...(systemView === undefined ? {} : { systemView }),
  }
  if (
    (offer.versionPolicy === 'fixed') !== (offer.revisionId !== null) ||
    (offer.approval === 'not-required' && offer.versionPolicy !== 'fixed') ||
    (offer.withdrawnAt === null) !== (offer.withdrawnByUserId === null) ||
    (systemView !== undefined &&
      (offer.approval !== 'not-required' ||
        (offer.withdrawnAt !== null && systemView.available)))
  )
    fail()
  return offer
}

function parseSystemViewEvidence(value: unknown): SystemViewOfferEvidence {
  const r = exact(value, [
    'enrolmentId',
    'available',
    'packageState',
    'packageObservedAt',
    'observedAppVersion',
    'appObservedAt',
  ])
  if (typeof r.available !== 'boolean') fail()
  const evidence = {
    enrolmentId: maybe(r.enrolmentId, uuid),
    available: r.available,
    packageState: maybe(r.packageState, text),
    packageObservedAt: maybe(r.packageObservedAt, time),
    observedAppVersion: maybe(r.observedAppVersion, text),
    appObservedAt: maybe(r.appObservedAt, time),
  }
  if (
    (evidence.available && evidence.enrolmentId === null) ||
    (!evidence.available && evidence.packageState !== null) ||
    (evidence.packageState === null) !==
      (evidence.packageObservedAt === null) ||
    (evidence.observedAppVersion === null) !==
      (evidence.appObservedAt === null) ||
    (evidence.observedAppVersion !== null &&
      evidence.packageState !== 'installed')
  )
    fail()
  return evidence
}

export function parseSelfServiceRequest(
  value: unknown,
  allowAuthor = false,
): SelfServiceRequest {
  const r = exact(
    value,
    [
      'id',
      'source',
      'itemId',
      'itemDisplayName',
      'offerId',
      'revisionId',
      'targetVersion',
      'deviceId',
      'deviceDisplayName',
      'enrolmentId',
      'localUid',
      'approval',
      'requestedAt',
      'state',
      'stateAt',
      'reason',
      'decidedByUserId',
      'deliveryId',
    ],
    allowAuthor ? ['correlationAuthor'] : [],
  )
  const state = one(r.state, requestStates)
  const correlationAuthor = r.correlationAuthor
  if (
    correlationAuthor !== undefined &&
    (state !== 'awaiting-approval' || !isCorrelationAuthor(correlationAuthor))
  )
    fail()
  const reason = maybe(r.reason, text)
  const deliveryId = maybe(r.deliveryId, uuid)
  const approval = one(r.approval, approvals)
  const waitsForScript = state === 'queued' && reason === awaitingScript
  // The facts must agree. A withdrawal before queueing ends an undecided
  // request without a delivery, and so does a pre-install script that does not
  // pass. Other failures describe an existing delivery. A queued request has one
  // too, unless it says that it waits for its pre-install script.
  if (
    (state === 'awaiting-approval'
      ? reason !== null && reason !== 'awaiting-inventory'
      : (state === 'failed' ||
          state === 'rejected' ||
          state === 'awaiting-inventory' ||
          waitsForScript) !==
        (reason !== null)) ||
    (state === 'failed' && !failureReasons.includes(reason as FailureReason)) ||
    (state === 'awaiting-inventory' &&
      (approval !== 'not-required' ||
        !waitingReasons.some((known) => known === reason))) ||
    (state === 'awaiting-approval' ||
      state === 'awaiting-inventory' ||
      state === 'rejected' ||
      waitsForScript ||
      (state === 'failed' && unsentReasons.has(reason))) !==
      (deliveryId === null) ||
    typeof r.localUid !== 'number' ||
    !Number.isSafeInteger(r.localUid) ||
    r.localUid <= 0
  )
    fail()
  return {
    id: uuid(r.id),
    source: one(r.source, ['signed-package'] as const),
    itemId: uuid(r.itemId),
    itemDisplayName: text(r.itemDisplayName),
    offerId: uuid(r.offerId),
    revisionId: uuid(r.revisionId),
    targetVersion: text(r.targetVersion),
    deviceId: uuid(r.deviceId),
    deviceDisplayName: maybe(r.deviceDisplayName, text),
    enrolmentId: uuid(r.enrolmentId),
    ...(correlationAuthor === undefined ? {} : { correlationAuthor }),
    localUid: r.localUid as number,
    approval,
    requestedAt: time(r.requestedAt),
    state,
    stateAt: time(r.stateAt),
    reason,
    decidedByUserId: maybe(r.decidedByUserId, uuid),
    deliveryId,
  }
}

export function parseStoreRequest(value: unknown): StoreRequest {
  const r = exact(value, [
    'id',
    'source',
    'itemId',
    'itemDisplayName',
    'appStoreId',
    'offerId',
    'deviceId',
    'deviceDisplayName',
    'enrolmentId',
    'localUid',
    'requestedAt',
    'state',
    'stateAt',
    'reason',
  ])
  const state = one(r.state, storeRequestStates)
  const reason = maybe(r.reason, text)
  if (
    ((state === 'on-hold' || state === 'failed') && reason === null) ||
    typeof r.localUid !== 'number' ||
    !Number.isSafeInteger(r.localUid) ||
    r.localUid <= 0
  )
    fail()
  return {
    id: uuid(r.id),
    source: one(r.source, ['licensed-store'] as const),
    itemId: uuid(r.itemId),
    itemDisplayName: text(r.itemDisplayName),
    appStoreId: text(r.appStoreId),
    offerId: uuid(r.offerId),
    deviceId: uuid(r.deviceId),
    deviceDisplayName: maybe(r.deviceDisplayName, text),
    enrolmentId: uuid(r.enrolmentId),
    localUid: r.localUid as number,
    requestedAt: time(r.requestedAt),
    state,
    stateAt: time(r.stateAt),
    reason,
  }
}
