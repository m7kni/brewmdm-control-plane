import { ConsoleAPIError } from '../../lib/console-api-error.ts'

// Strict client for signed package delivery (#1131): the generic
// POST /api/v1/mdm/applications contract and the per-enrolment read of its
// deliveries. Queued, acknowledged and verified are separate facts; nothing in
// this client turns an acknowledgement into installation.

export interface PackageDeliveryRequest {
  readonly enrolmentId: string
  readonly packageUrl: string
  readonly sha256: string
  readonly size: number
  readonly chunkSize: number
  readonly chunkSHA256s: readonly string[]
  readonly bundleIdentifier: string
  readonly expectedVersion: string
}

export interface CatalogueInstallRequest {
  readonly enrolmentId: string
  readonly revisionId?: string
}

export interface PackageDeliveryReceipt {
  readonly id: string
  readonly commandUuid: string
  readonly manifestUrl: string
  readonly bundleIdentifier: string
  readonly expectedVersion: string
  // waiting-for-script: nothing was sent, so there is no command or manifest yet.
  readonly state: 'pending' | 'waiting-for-script'
  readonly requestedAt: string
}

export const agentDeliveryRoutes = ['declaration', 'command'] as const
export const agentDeliveryStates = ['declared', 'pending', 'held'] as const

export interface AgentDeliveryReceipt {
  readonly id: string
  readonly route: (typeof agentDeliveryRoutes)[number]
  readonly commandUuid: string | null
  readonly declarationId: string | null
  readonly manifestUrl: string
  readonly bundleIdentifier: string
  readonly expectedVersion: string
  readonly state: (typeof agentDeliveryStates)[number]
  readonly requestedAt: string
}

export const queuedCommandStates = [
  'queued',
  'sent',
  'answered',
  'failed',
  'parked',
  'cancelled',
  'requester-ended',
  'unknown',
] as const
export const acknowledgementStates = [
  'awaiting',
  'acknowledged',
  'refused',
] as const
export const verificationStates = [
  'not-started',
  'checking',
  'installed',
  'not-verified',
] as const

export interface PackageDeliveryStatus {
  readonly id: string
  readonly purpose: 'application' | 'agent'
  readonly bundleIdentifier: string
  readonly expectedVersion: string
  readonly packageSha256: string
  readonly packageSize: number
  readonly requestedByUserId: string | null
  readonly queued: {
    readonly at: string
    readonly command: (typeof queuedCommandStates)[number]
  }
  readonly acknowledgement: {
    readonly state: (typeof acknowledgementStates)[number]
    readonly at: string | null
    readonly deviceStatus: string | null
  }
  readonly verification: {
    readonly state: (typeof verificationStates)[number]
    readonly at: string | null
    readonly deadline: string | null
    readonly attempts: number
    readonly observedVersion: string | null
    readonly observedAt: string | null
  }
}

export interface PackageDeliveries {
  readonly enrolmentId: string
  readonly items: readonly PackageDeliveryStatus[]
  readonly truncated: boolean
}

export interface PackageDeliveryTransport {
  readonly read: (path: string) => Promise<unknown>
  readonly submit: (
    path: string,
    body: PackageDeliveryRequest | CatalogueInstallRequest,
    idempotencyKey: string,
  ) => Promise<unknown>
}

export function createPackageDeliveryAPI(transport: PackageDeliveryTransport) {
  return {
    async list(enrolmentId: string): Promise<PackageDeliveries> {
      if (!isUUID(enrolmentId)) return fail()
      return parsePackageDeliveries(
        await transport.read(
          `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/applications`,
        ),
        enrolmentId,
      )
    },
    // The caller owns the key: one per operator submission, reused on retry.
    async deliver(
      request: PackageDeliveryRequest,
      idempotencyKey: string,
    ): Promise<PackageDeliveryReceipt> {
      if (!isUUID(request.enrolmentId) || idempotencyKey.length < 16)
        return fail()
      return parsePackageDeliveryReceipt(
        await transport.submit(
          '/api/v1/mdm/applications',
          request,
          idempotencyKey,
        ),
        request,
      )
    },
    // Explicit agent, preparation or Homebrew delivery through the agent route.
    async deliverAgent(
      request: PackageDeliveryRequest,
      idempotencyKey: string,
    ): Promise<AgentDeliveryReceipt> {
      if (!isUUID(request.enrolmentId) || idempotencyKey.length < 16)
        return fail()
      return parseAgentDeliveryReceipt(
        await transport.submit(
          '/api/v1/mdm/applications/agent',
          request,
          idempotencyKey,
        ),
        request,
      )
    },
    async installCatalogue(
      itemId: string,
      request: CatalogueInstallRequest,
      idempotencyKey: string,
    ): Promise<PackageDeliveryReceipt> {
      if (
        !isUUID(itemId) ||
        !isUUID(request.enrolmentId) ||
        (request.revisionId !== undefined && !isUUID(request.revisionId)) ||
        idempotencyKey.length < 16
      )
        return fail()
      return parsePackageDeliveryReceipt(
        await transport.submit(
          `/api/v1/mdm/package-catalogue/items/${itemId}/install`,
          request,
          idempotencyKey,
        ),
      )
    },
  }
}
export type PackageDeliveryAPI = ReturnType<typeof createPackageDeliveryAPI>

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    fail()
  return record
}
function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
  )
}
function isTime(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
      value,
    ) &&
    Number.isFinite(Date.parse(value))
  )
}
function nullableTime(value: unknown): string | null {
  if (value === null) return null
  return isTime(value) ? value : fail()
}
function text(value: unknown): string {
  return typeof value === 'string' && value !== '' ? value : fail()
}
function nullableText(value: unknown): string | null {
  return value === null ? null : text(value)
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  return choices.includes(value as T) ? (value as T) : fail()
}

export function parsePackageDeliveryReceipt(
  value: unknown,
  request?: PackageDeliveryRequest,
): PackageDeliveryReceipt {
  const r = exact(value, [
    'id',
    'commandUuid',
    'manifestUrl',
    'bundleIdentifier',
    'expectedVersion',
    'state',
    'requestedAt',
  ])
  const waiting = request === undefined && r.state === 'waiting-for-script'
  if (
    !isUUID(r.id) ||
    (waiting
      ? r.commandUuid !== '' || r.manifestUrl !== ''
      : !isUUID(r.commandUuid) ||
        typeof r.manifestUrl !== 'string' ||
        !r.manifestUrl.startsWith('https://') ||
        r.state !== 'pending') ||
    typeof r.bundleIdentifier !== 'string' ||
    r.bundleIdentifier === '' ||
    typeof r.expectedVersion !== 'string' ||
    r.expectedVersion === '' ||
    (request !== undefined &&
      (r.bundleIdentifier !== request.bundleIdentifier ||
        r.expectedVersion !== request.expectedVersion)) ||
    !isTime(r.requestedAt)
  )
    fail()
  return r as unknown as PackageDeliveryReceipt
}

export function parseAgentDeliveryReceipt(
  value: unknown,
  request?: PackageDeliveryRequest,
): AgentDeliveryReceipt {
  const r = exact(value, [
    'id',
    'route',
    'commandUuid',
    'declarationId',
    'manifestUrl',
    'bundleIdentifier',
    'expectedVersion',
    'state',
    'requestedAt',
  ])
  const route = one(r.route, agentDeliveryRoutes)
  const state = one(r.state, agentDeliveryStates)
  if (
    !isUUID(r.id) ||
    typeof r.manifestUrl !== 'string' ||
    !r.manifestUrl.startsWith('https://') ||
    typeof r.bundleIdentifier !== 'string' ||
    r.bundleIdentifier === '' ||
    typeof r.expectedVersion !== 'string' ||
    r.expectedVersion === '' ||
    (request !== undefined &&
      (r.bundleIdentifier !== request.bundleIdentifier ||
        r.expectedVersion !== request.expectedVersion)) ||
    !isTime(r.requestedAt)
  )
    fail()
  const commandOk =
    route === 'command' &&
    state === 'pending' &&
    isUUID(r.commandUuid) &&
    r.declarationId === null
  const declaredOk =
    route === 'declaration' &&
    state === 'declared' &&
    r.commandUuid === null &&
    isUUID(r.declarationId)
  const heldOk =
    route === 'declaration' &&
    state === 'held' &&
    r.commandUuid === null &&
    r.declarationId === null
  if (!commandOk && !declaredOk && !heldOk) fail()
  return {
    id: r.id as string,
    route,
    commandUuid: r.commandUuid as string | null,
    declarationId: r.declarationId as string | null,
    manifestUrl: r.manifestUrl as string,
    bundleIdentifier: r.bundleIdentifier as string,
    expectedVersion: r.expectedVersion as string,
    state,
    requestedAt: r.requestedAt as string,
  }
}

function parseStatus(value: unknown): PackageDeliveryStatus {
  const d = exact(value, [
    'id',
    'purpose',
    'bundleIdentifier',
    'expectedVersion',
    'packageSha256',
    'packageSize',
    'requestedByUserId',
    'queued',
    'acknowledgement',
    'verification',
  ])
  const queued = exact(d.queued, ['at', 'command'])
  const ack = exact(d.acknowledgement, ['state', 'at', 'deviceStatus'])
  const verify = exact(d.verification, [
    'state',
    'at',
    'deadline',
    'attempts',
    'observedVersion',
    'observedAt',
  ])
  if (
    !isUUID(d.id) ||
    typeof d.packageSha256 !== 'string' ||
    !/^[0-9a-f]{64}$/.test(d.packageSha256) ||
    typeof d.packageSize !== 'number' ||
    !Number.isSafeInteger(d.packageSize) ||
    d.packageSize < 1 ||
    (d.requestedByUserId !== null && !isUUID(d.requestedByUserId)) ||
    !isTime(queued.at) ||
    typeof verify.attempts !== 'number' ||
    !Number.isInteger(verify.attempts) ||
    verify.attempts < 0 ||
    verify.attempts > 3
  )
    fail()
  const status: PackageDeliveryStatus = {
    id: d.id as string,
    purpose: one(d.purpose, ['application', 'agent'] as const),
    bundleIdentifier: text(d.bundleIdentifier),
    expectedVersion: text(d.expectedVersion),
    packageSha256: d.packageSha256 as string,
    packageSize: d.packageSize as number,
    requestedByUserId: d.requestedByUserId as string | null,
    queued: {
      at: queued.at as string,
      command: one(queued.command, queuedCommandStates),
    },
    acknowledgement: {
      state: one(ack.state, acknowledgementStates),
      at: nullableTime(ack.at),
      deviceStatus: nullableText(ack.deviceStatus),
    },
    verification: {
      state: one(verify.state, verificationStates),
      at: nullableTime(verify.at),
      deadline: nullableTime(verify.deadline),
      attempts: verify.attempts as number,
      observedVersion: nullableText(verify.observedVersion),
      observedAt: nullableTime(verify.observedAt),
    },
  }
  // The three facts must agree: an acknowledged time exactly when the Mac
  // acknowledged, and no verification before an acknowledgement.
  if (
    (status.acknowledgement.state === 'acknowledged') !==
      (status.acknowledgement.at !== null) ||
    (status.verification.state !== 'not-started' &&
      status.acknowledgement.state !== 'acknowledged') ||
    (status.verification.state === 'installed' ||
      status.verification.state === 'not-verified') !==
      (status.verification.at !== null)
  )
    fail()
  return status
}

// parsePackageDeliveryStatus is the one strict reader of a delivery's queued,
// acknowledged and verified facts; the package catalogue reuses it.
export function parsePackageDeliveryStatus(
  value: unknown,
): PackageDeliveryStatus {
  return parseStatus(value)
}

export function parsePackageDeliveries(
  value: unknown,
  enrolmentId: string,
): PackageDeliveries {
  const list = exact(value, ['enrolmentId', 'items', 'truncated'])
  if (
    list.enrolmentId !== enrolmentId ||
    !Array.isArray(list.items) ||
    typeof list.truncated !== 'boolean'
  )
    fail()
  return {
    enrolmentId,
    items: list.items.map(parseStatus),
    truncated: list.truncated,
  }
}
