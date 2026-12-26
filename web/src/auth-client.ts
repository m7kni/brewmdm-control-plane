import { bindProtectedRelayProof } from './auth/protected-relay-proof.ts'
import { readCSRFCookie } from './lib/csrf-cookie.ts'

/** Built-in role wire values, not session permissions. */
export const humanRoles = Object.freeze({
  Owner: 'owner',
  Admin: 'admin',
  Operator: 'operator',
  Auditor: 'auditor',
} as const)
export type HumanRole = (typeof humanRoles)[keyof typeof humanRoles]
export type SessionRole = HumanRole | 'custom'
export type AssignmentScope =
  | { readonly kind: 'fleet' }
  | { readonly kind: 'groups'; readonly deviceGroupIds: readonly string[] }
type RoleReference =
  | { readonly role: HumanRole; readonly customRoleId?: never }
  | { readonly customRoleId: string; readonly role?: never }
export type RoleChoice = RoleReference & { readonly scope: AssignmentScope }
export type SessionAssignment = RoleReference & {
  readonly id: string
  readonly limited: boolean
  readonly capabilities: readonly ConsoleCapability[]
}

function isSessionAssignment(value: unknown): value is SessionAssignment {
  if (
    !isRecord(value) ||
    !isUUID(value.id) ||
    typeof value.limited !== 'boolean' ||
    !Array.isArray(value.capabilities) ||
    !value.capabilities.every(isConsoleCapability) ||
    new Set(value.capabilities).size !== value.capabilities.length ||
    Object.keys(value).length !== 4
  )
    return false
  return (
    isUUID(value.customRoleId) ||
    (isHumanRole(value.role) &&
      (!value.limited || !isAdministrativeRole(value.role)))
  )
}
export type RoleAssignment = RoleChoice & {
  readonly id: string
  readonly source: 'local' | 'scim' | 'jit' | 'emergency' | null
}

export function isAssignmentScope(value: unknown): value is AssignmentScope {
  if (!isRecord(value)) return false
  if (value.kind === 'fleet') return Object.keys(value).length === 1
  const ids = value.deviceGroupIds
  return (
    value.kind === 'groups' &&
    Object.keys(value).length === 2 &&
    Array.isArray(ids) &&
    ids.every(isUUID) &&
    new Set(ids).size === ids.length
  )
}

export function isRoleChoice(value: unknown): value is RoleChoice {
  if (
    !isRecord(value) ||
    !isAssignmentScope(value.scope) ||
    Object.keys(value).length !== 2
  )
    return false
  return (
    isUUID(value.customRoleId) ||
    (isHumanRole(value.role) &&
      (!isAdministrativeRole(value.role) || value.scope.kind === 'fleet'))
  )
}

export function isRoleAssignment(value: unknown): value is RoleAssignment {
  if (!isRecord(value)) return false
  const { id, source, ...choice } = value
  return (
    isUUID(id) &&
    isRoleChoice(choice) &&
    (source === null ||
      source === 'local' ||
      source === 'jit' ||
      (source === 'scim' && choice.role !== humanRoles.Owner) ||
      (source === 'emergency' && choice.role === humanRoles.Owner))
  )
}
export type DeviceUpdateRing = 'canary' | 'early' | 'broad'

/** True for built-in Owner and Admin presets, never custom roles. */
export function isAdministrativeRole(role: SessionRole | null): boolean {
  return role === humanRoles.Owner || role === humanRoles.Admin
}

export const capabilityKeys = [
  'fleet.read',
  'vulnerabilities.read',
  'fleet.metadata.read',
  'fleet.metadata.manage',
  'fleet.metadata.redact',
  'device-groups.read',
  'device-groups.manage',
  'fleet.ring.read',
  'fleet.ring.manage',
  'endpoint.update.read',
  'endpoint.update.manage',
  'device.approve',
  'mdm.ade.manage',
  'mdm.lost-mode.manage',
  'mdm.location.read',
  'mdm.remote-operations',
  'mdm.enrolment-links.manage',
  'device.destructive',
  'device.commands.cancel',
  'device-secrets.reveal',
  'device.revoke',
  'operations.read',
  'operations.create',
  'operations.cancel',
  'software.manage',
  'policy.read',
  'policy.activate',
  'access.read',
  'access.mutate',
  'governance.read',
  'governance.mutate',
  'catalogue.requests.read',
  'catalogue.requests.manage',
  'reports.read',
  'reports.manage',
  'brew-configuration.read',
  'brew-configuration.manage',
  'commands.read',
  'commands.run',
  'custom-attributes.read',
  'custom-attributes.manage',
  'endpoint-secrets.manage',
  'conformance.read',
  'diagnostics.manage',
  'vetted-commands.run',
  'audit.read',
  'vetted-commands.manage',
  'scripts.manage',
  'scripts.run',
  'notifications.manage',
  'brewfiles.manage',
  'fleet-config:export',
  'fleet-config:plan',
  'fleet-config:apply',
  'audit.export',
  'sbom.export',
  'sbom.verifier-metadata.export',
  'identity.manage',
  'remediation.manage',
] as const

export type ConsoleCapability = (typeof capabilityKeys)[number]

// Why an anonymous session view's presented session ended on its own (#1567).
export type SessionEndReason = 'idle-timeout' | 'absolute-lifetime'

export function isSessionEndReason(value: unknown): value is SessionEndReason {
  return value === 'idle-timeout' || value === 'absolute-lifetime'
}

export interface SessionView {
  readonly authenticated: boolean
  readonly userId: string | null
  readonly displayName: string | null
  readonly role: SessionRole | null
  readonly assignments?: readonly SessionAssignment[]
  readonly capabilities: readonly ConsoleCapability[]
  readonly scope: 'general' | null
  // Server-issued: true exactly when the session holds the Owner role. Owner-only
  // console actions read this, never the role name, so a custom role is judged
  // by capability.
  readonly ownerAuthority: boolean
  readonly idleExpiresAt: string | null
  readonly absoluteExpiresAt: string | null
  // Server-issued: true only on an OIDC-only authenticated session when the
  // device data erasure route is served and the session holds a built-in Owner
  // or Admin preset (never a custom role).
  readonly deviceDataErasureAuthority?: true
  readonly appleMDMDisabled?: true
  readonly linuxEnrolmentDisabled?: true
  // A display hint from the protected writer, not an authorization grant.
  readonly protectedRelayWriteEligible?: true
  // Present and true only when this session's role assignment is scoped to
  // device groups (#2927). The console hides fleet-wide navigation on this
  // flag; the server enforces the boundary on every request.
  readonly deviceGroupScoped?: true
  // Present only on an anonymous view whose presented session ended on its
  // own: an idle timeout or the absolute lifetime (#1567).
  readonly endReason?: SessionEndReason
}

export interface EnrollmentDecision {
  readonly claimId: string
  readonly status: 'approved' | 'rejected'
}

export type AuthFailureKind =
  | 'invalid'
  | 'unauthenticated'
  | 'forbidden'
  | 'conflict'
  | 'limited'
  | 'unavailable'

export class AuthClientError extends Error {
  readonly kind: AuthFailureKind
  readonly status: number | null

  constructor(kind: AuthFailureKind, status: number | null = null) {
    super(kind)
    this.name = 'AuthClientError'
    this.kind = kind
    this.status = status
  }
}

export interface AuthClient {
  getSession(): Promise<SessionView>
  refreshSession(): Promise<SessionView>
  logout(): Promise<void>
  startOIDC(): void
  decideEnrollmentClaim(
    claimId: string,
    decision: 'approve' | 'reject',
    operationIdempotencyKey: string,
    pairing?: { readerSelection: string } | { withdrawOccurrence: string },
  ): Promise<EnrollmentDecision>
  revokeDevice(deviceId: string, operationIdempotencyKey: string): Promise<void>
  assignDeviceUpdateRing(
    deviceId: string,
    ring: DeviceUpdateRing,
  ): Promise<void>
}

type FetchFunction = typeof fetch

export interface AuthClientOptions {
  readonly fetch?: FetchFunction
  readonly cookies?: () => string
  readonly bindSearchReads?: boolean
  readonly navigate?: (path: string) => void
}

const searchSessionProofs = new WeakMap<
  object,
  (headers?: Headers) => boolean
>()

/** Check the proof used to read this exact session view without returning it. */
export function searchSessionProofMatches(session: object, headers?: Headers) {
  return searchSessionProofs.get(session)?.(headers) === true
}

export function createAuthClient(options: AuthClientOptions = {}): AuthClient {
  const requestFetch = options.fetch ?? fetch
  const cookies =
    options.cookies ??
    (() => (typeof document === 'undefined' ? '' : document.cookie))
  const navigate = options.navigate ?? ((path) => window.location.assign(path))
  async function json<T>(
    path: string,
    init: RequestInit,
    expectedStatus: number | readonly number[],
    parse: (value: unknown) => T,
  ): Promise<T> {
    let response: Response
    try {
      response = await requestFetch(path, {
        ...init,
        credentials: 'same-origin',
        redirect: 'error',
      })
    } catch {
      throw new AuthClientError('unavailable')
    }
    const statuses =
      typeof expectedStatus === 'number' ? [expectedStatus] : expectedStatus
    if (!statuses.includes(response.status)) {
      throw new AuthClientError(
        classifyStatus(response.status),
        response.status,
      )
    }
    if (response.headers.get('Content-Type') !== 'application/json') {
      throw new AuthClientError('unavailable', response.status)
    }
    try {
      return parse(await response.json())
    } catch {
      throw new AuthClientError('unavailable', response.status)
    }
  }

  function bindSessionProofs(session: SessionView, csrf: string | null) {
    if (options.bindSearchReads && session.authenticated && csrf !== null) {
      // Keep search proof in request authentication, never in the view or a
      // serialised key. Only this server-verified view can use the binding.
      searchSessionProofs.set(
        session,
        (requestHeaders) =>
          readCSRFCookie(cookies()) === csrf &&
          (requestHeaders === undefined ||
            requestHeaders.get('X-CSRF-Token') === csrf),
      )
    }
    return bindProtectedRelayProof(session, csrf)
  }

  async function mutation<T>(
    path: string,
    body: unknown,
    parse: (value: unknown, csrf: string | null) => T,
    expectedStatus: number | readonly number[] = 200,
    operationIdempotencyKey: string | null = null,
  ): Promise<T> {
    const headers = new Headers({ 'Content-Type': 'application/json' })
    const csrf = readCSRFCookie(cookies())
    if (csrf !== null) {
      headers.set('X-CSRF-Token', csrf)
    }
    if (operationIdempotencyKey !== null) {
      headers.set('Idempotency-Key', operationIdempotencyKey)
    }
    const sentProof = headers.get('X-CSRF-Token')
    return json<T>(
      path,
      { method: 'POST', headers, body: JSON.stringify(body) },
      expectedStatus,
      (value) => parse(value, sentProof),
    )
  }

  async function emptyMutation(
    path: string,
    method: 'PUT',
    body: unknown,
    expectedStatus: number,
  ): Promise<void> {
    const headers = new Headers({ 'Content-Type': 'application/json' })
    const csrf = readCSRFCookie(cookies())
    if (csrf !== null) {
      headers.set('X-CSRF-Token', csrf)
    }
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        headers,
        body: JSON.stringify(body),
        credentials: 'same-origin',
        redirect: 'error',
      })
    } catch {
      throw new AuthClientError('unavailable')
    }
    if (response.status !== expectedStatus) {
      throw new AuthClientError(
        classifyStatus(response.status),
        response.status,
      )
    }
    if (response.headers.has('Content-Type')) {
      throw new AuthClientError('unavailable', response.status)
    }
    if (response.body === null) return
    // Browsers can expose an empty 204 as a stream. Check the bytes without decoding.
    let empty: boolean
    try {
      empty = (await response.arrayBuffer()).byteLength === 0
    } catch {
      empty = false
    }
    if (!empty) {
      throw new AuthClientError('unavailable', response.status)
    }
  }

  return {
    getSession() {
      const headers = new Headers()
      const csrf = readCSRFCookie(cookies())
      if (csrf !== null) headers.set('X-CSRF-Token', csrf)
      const sentProof = headers.get('X-CSRF-Token')
      return json<SessionView>(
        '/api/v1/session',
        options.bindSearchReads ? { headers, cache: 'no-store' } : { headers },
        200,
        (value) => bindSessionProofs(parseSessionView(value), sentProof),
      )
    },
    refreshSession() {
      return mutation('/api/v1/session/refresh', {}, (value, csrf) =>
        bindSessionProofs(parseSessionEnvelope(value).session, csrf),
      )
    },
    async logout() {
      await mutation('/api/v1/session/logout', {}, (value) =>
        parseStatus(value, 'logged-out'),
      )
    },
    startOIDC() {
      navigate('/api/v1/auth/oidc/start')
    },
    decideEnrollmentClaim(claimId, decision, operationIdempotencyKey, pairing) {
      return mutation<EnrollmentDecision>(
        `/api/v1/device-enrollment/claims/${encodeURIComponent(claimId)}/${decision}`,
        pairing ?? {},
        (value) => parseEnrollmentDecision(value, claimId, decision),
        200,
        operationIdempotencyKey,
      )
    },
    async revokeDevice(deviceId, operationIdempotencyKey) {
      await mutation(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`,
        {},
        (value) => parseDeviceRevocation(value, deviceId),
        200,
        operationIdempotencyKey,
      )
    },
    async assignDeviceUpdateRing(deviceId, ring) {
      await emptyMutation(
        `/api/v1/devices/${encodeURIComponent(deviceId)}/update-ring`,
        'PUT',
        { ring },
        204,
      )
    },
  }
}

function parseSessionEnvelope(value: unknown): {
  readonly session: SessionView
} {
  const record = exactRecord(value, ['session'])
  return { session: parseSessionView(record.session) }
}

const sessionMembers = [
  'absoluteExpiresAt',
  'authenticated',
  'capabilities',
  'displayName',
  'idleExpiresAt',
  'ownerAuthority',
  'role',
  'scope',
  'userId',
]

function parseSessionView(value: unknown): SessionView {
  const members = [...sessionMembers]
  if (isRecord(value) && Object.hasOwn(value, 'assignments'))
    members.push('assignments')
  if (isRecord(value) && Object.hasOwn(value, 'endReason'))
    members.push('endReason')
  if (isRecord(value) && Object.hasOwn(value, 'deviceDataErasureAuthority'))
    members.push('deviceDataErasureAuthority')
  if (isRecord(value) && Object.hasOwn(value, 'protectedRelayWriteEligible'))
    members.push('protectedRelayWriteEligible')
  if (isRecord(value) && Object.hasOwn(value, 'deviceGroupScoped'))
    members.push('deviceGroupScoped')
  const availability = ['appleMDMDisabled', 'linuxEnrolmentDisabled'] as const
  const unavailable = availability.filter(
    (key) => isRecord(value) && Object.hasOwn(value, key),
  )
  const record = exactRecord(value, [...members, ...unavailable])
  if (
    unavailable.some(
      (key) => record.authenticated !== true || record[key] !== true,
    )
  )
    throw new Error('invalid session feature availability')
  const hasEndReason = Object.hasOwn(record, 'endReason')
  const hasDeviceErasureAuthority = Object.hasOwn(
    record,
    'deviceDataErasureAuthority',
  )
  const hasRelayEligibility = Object.hasOwn(
    record,
    'protectedRelayWriteEligible',
  )
  const hasDeviceGroupScope = Object.hasOwn(record, 'deviceGroupScoped')
  if (
    hasDeviceErasureAuthority &&
    (record.authenticated !== true ||
      record.deviceDataErasureAuthority !== true)
  ) {
    throw new Error('invalid device data erasure authority')
  }
  if (
    hasRelayEligibility &&
    (record.authenticated !== true ||
      record.protectedRelayWriteEligible !== true)
  ) {
    throw new Error('invalid protected relay writer eligibility')
  }
  if (
    hasDeviceGroupScope &&
    (record.authenticated !== true ||
      record.deviceGroupScoped !== true ||
      record.ownerAuthority === true)
  ) {
    throw new Error('invalid device group scope')
  }
  if (
    hasEndReason &&
    (record.authenticated !== false || !isSessionEndReason(record.endReason))
  ) {
    throw new Error('invalid session end reason')
  }
  if (
    typeof record.authenticated !== 'boolean' ||
    typeof record.ownerAuthority !== 'boolean'
  ) {
    throw new Error('invalid session view')
  }
  const assignments = record.assignments
  const capabilities = parseCapabilities(record.capabilities)
  if (assignments !== undefined) {
    if (
      !Array.isArray(assignments) ||
      !assignments.every(isSessionAssignment) ||
      assignments.length > 0 !== record.authenticated ||
      new Set(assignments.map((a) => a.id)).size !== assignments.length ||
      new Set(assignments.map((a) => a.role ?? a.customRoleId)).size !==
        assignments.length ||
      (record.authenticated &&
        (!assignments.some((a) => (a.role ?? 'custom') === record.role) ||
          assignments.some((a) => a.role === humanRoles.Owner) !==
            record.ownerAuthority ||
          assignments.every((a) => a.limited) !== hasDeviceGroupScope))
    )
      throw new Error('invalid session assignments')
    const union = new Set(assignments.flatMap((a) => a.capabilities))
    if (
      union.size !== capabilities.length ||
      !capabilities.every((cap) => union.has(cap))
    )
      throw new Error('invalid session capability projection')
  }
  if (!record.authenticated) {
    if (
      record.userId !== null ||
      record.displayName !== null ||
      record.role !== null ||
      record.scope !== null ||
      record.ownerAuthority === true ||
      capabilities.length !== 0 ||
      record.idleExpiresAt !== null ||
      record.absoluteExpiresAt !== null
    ) {
      throw new Error('invalid anonymous session view')
    }
    return {
      authenticated: false,
      userId: null,
      displayName: null,
      role: null,
      capabilities,
      scope: null,
      ownerAuthority: false,
      idleExpiresAt: null,
      absoluteExpiresAt: null,
      ...(hasEndReason && isSessionEndReason(record.endReason)
        ? { endReason: record.endReason }
        : {}),
    }
  }
  if (
    !isUUID(record.userId) ||
    (record.displayName !== null && typeof record.displayName !== 'string') ||
    !(isHumanRole(record.role) || record.role === 'custom') ||
    record.scope !== 'general' ||
    !isTimestamp(record.idleExpiresAt) ||
    !isTimestamp(record.absoluteExpiresAt) ||
    Date.parse(record.idleExpiresAt) > Date.parse(record.absoluteExpiresAt)
  ) {
    throw new Error('invalid authenticated session view')
  }
  return {
    authenticated: true,
    userId: record.userId,
    displayName: record.displayName,
    role: record.role,
    ...(assignments === undefined ? {} : { assignments }),
    capabilities,
    scope: 'general',
    ownerAuthority: record.ownerAuthority,
    idleExpiresAt: record.idleExpiresAt,
    absoluteExpiresAt: record.absoluteExpiresAt,
    ...(hasDeviceErasureAuthority
      ? { deviceDataErasureAuthority: true as const }
      : {}),
    ...(hasRelayEligibility
      ? { protectedRelayWriteEligible: true as const }
      : {}),
    ...(hasDeviceGroupScope ? { deviceGroupScoped: true as const } : {}),
    ...(record.appleMDMDisabled === true
      ? { appleMDMDisabled: true as const }
      : {}),
    ...(record.linuxEnrolmentDisabled === true
      ? { linuxEnrolmentDisabled: true as const }
      : {}),
  }
}

function parseCapabilities(value: unknown): readonly ConsoleCapability[] {
  if (!Array.isArray(value) || !value.every(isConsoleCapability)) {
    throw new Error('invalid session capabilities')
  }
  if (new Set(value).size !== value.length) {
    throw new Error('duplicate session capabilities')
  }
  return value
}

function parseEnrollmentDecision(
  value: unknown,
  expectedClaimId: string,
  expectedDecision: 'approve' | 'reject',
): EnrollmentDecision {
  const record = exactRecord(value, ['claimId', 'status'])
  const expectedStatus =
    expectedDecision === 'approve' ? 'approved' : 'rejected'
  if (
    !isUUID(record.claimId) ||
    record.claimId !== expectedClaimId ||
    record.status !== expectedStatus
  ) {
    throw new Error('invalid enrollment decision')
  }
  return { claimId: record.claimId, status: expectedStatus }
}

function parseDeviceRevocation(value: unknown, expectedDeviceId: string): void {
  const record = exactRecord(value, [
    'messageType',
    'protocolVersion',
    'receipt',
  ])
  const receipt = exactRecord(record.receipt, [
    'authorityVersion',
    'committedAt',
    'deviceId',
    'generation',
    'oldKeyId',
    'publicState',
    'schemaVersion',
  ])
  if (
    record.messageType !== 'device-revocation-result' ||
    record.protocolVersion !== 1 ||
    receipt.schemaVersion !== 1 ||
    !isUUID(receipt.deviceId) ||
    receipt.deviceId !== expectedDeviceId ||
    !isUUID(receipt.oldKeyId) ||
    !isPositiveSafeInteger(receipt.generation) ||
    !isPositiveSafeInteger(receipt.authorityVersion) ||
    !isPositiveSafeInteger(receipt.committedAt) ||
    receipt.publicState !== 'revoked'
  ) {
    throw new Error('invalid device revocation')
  }
}

function parseStatus(value: unknown, expected: string): void {
  const record = exactRecord(value, ['status'])
  if (record.status !== expected) throw new Error('invalid status')
}

function exactRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (!isRecord(value)) throw new Error('invalid object')
  const actual = Object.keys(value).sort()
  const expected = [...keys].sort()
  if (
    actual.length !== expected.length ||
    actual.some((key, index) => key !== expected[index])
  ) {
    throw new Error('invalid object members')
  }
  return value
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function isUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value !== '00000000-0000-0000-0000-000000000000' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}

function isTimestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(value) &&
    Number.isFinite(Date.parse(value))
  )
}

export function isHumanRole(value: unknown): value is HumanRole {
  return (
    value === humanRoles.Owner ||
    value === humanRoles.Admin ||
    value === humanRoles.Operator ||
    value === humanRoles.Auditor
  )
}

function isConsoleCapability(value: unknown): value is ConsoleCapability {
  return (
    typeof value === 'string' &&
    (capabilityKeys as readonly string[]).includes(value)
  )
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

function classifyStatus(status: number): AuthFailureKind {
  if (status === 400) return 'invalid'
  if (status === 401) return 'unauthenticated'
  if (status === 403) return 'forbidden'
  if (status === 409) return 'conflict'
  if (status === 429) return 'limited'
  return 'unavailable'
}
