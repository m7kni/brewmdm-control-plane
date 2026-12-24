import { ConsoleAPIError } from '../../lib/console-api-error.ts'

type Sync<Status extends string = 'current' | 'stale' | 'unknown'> = {
  status: Status
  startedAt: string | null
  completedAt: string | null
}
const refusalCauses = [
  'request-cancelled',
  'minimum-os-version-unavailable',
  'minimum-os-update-not-supported',
  'minimum-os-update-device-unavailable',
  'minimum-os-catalogue-unavailable',
  'minimum-os-no-eligible-release',
  'minimum-os-update-required',
  'minimum-os-check-unavailable',
  'minimum-os-assignment-unavailable',
  'platform-sso-continuation-invalid',
  'platform-sso-continuation-refused',
  'platform-sso-challenge-outstanding',
  'platform-sso-assignment-changed',
  'platform-sso-unavailable',
  'push-inputs-invalid',
  'push-custody-changed',
  'push-certificate-not-current',
  'identifier-generation-failed',
  'issuer-dependencies-invalid',
  'issuer-signer-missing',
  'issuer-configuration-invalid',
  'issuer-push-certificate-invalid',
  'issuer-signing-chain-invalid',
  'issuer-not-ready',
  'assignment-input-invalid',
  'device-not-assigned',
  'assignment-profile-invalid',
  'assignment-platform-mismatch',
  'device-platform-unknown',
  'profile-not-defined',
  'profile-platform-mismatch',
  'profile-configuration-invalid',
  'profile-generation-failed',
  'profile-verification-failed',
  'issuance-record-changed',
  'dependency-unavailable',
  'bridge-precondition',
  'bridge-recheck',
  'bridge-resources-changed',
  'bridge-schema-unavailable',
  'bridge-assignment-unproven',
  'bridge-assignment-evidence-missing',
  'bridge-lock-unavailable',
  'bridge-candidates-changed',
  'bridge-device-retired',
  'bridge-expired',
  'bridge-pending-unresolved',
  'bridge-state-unavailable',
  'bridge-lifecycle-mismatch',
  'bridge-operation-duplicate',
] as const
function lastRefusal(value: unknown) {
  const r = exact(value, ['stage', 'cause', 'refusedAt'])
  return {
    stage: one(r.stage, [
      'enroll',
      'scep',
      'authenticate',
      'activate',
    ] as const),
    cause: one(r.cause, refusalCauses),
    refusedAt: time(r.refusedAt),
  }
}
export type ADEDevice = {
  lastRefusal?: ReturnType<typeof lastRefusal>
  id: string
  serial: string
  model: string | null
  profileStatus: 'empty' | 'assigned' | 'pushed' | 'removed' | null
  profileUuid: string | null
  profileName?: string
  signIn?: {
    state: string
    reason: string | null
    user: string | null
    startedAt: string
    signedInAt: string | null
  }
  assignedByDefault?: boolean
  assignedDate: string | null
  migrationDeadline: string | null
  lastSyncOp: { type: 'added' | 'modified' | 'deleted'; date: string } | null
  assignmentState: 'assigned' | 'no-longer-assigned' | 'unknown'
  enrollment: {
    state:
      | 'unknown'
      | 'pending'
      | 'active'
      | 'history'
      | 'conflict'
      | 'stale'
      | 'unproven'
    active: {
      enrolmentId: string
      activatedAt: string
      agent: {
        status: 'verified' | 'high' | 'uncorrelated' | 'conflict'
        deviceId: string | null
      }
    } | null
    pending: {
      state: 'reserved' | 'authenticated'
      reservedAt: string
      deadline: string
    } | null
    history: {
      state: 'expired' | 'superseded' | 'checked-out' | 'retired'
      at: string
      enrolmentId: string | null
    }[]
  }
}
type Snapshot = { status: 'observed' | 'no-token'; asOf: string; sync: Sync }
export type ADEPage = Snapshot & {
  devices: ADEDevice[]
  nextCursor: string | null
}
export type ADEFilters = {
  serial: string
  assignment: string
  profile: string
  enrolment: string
  model: string
}
export type ADEFilteredPage = ADEPage & { fleetNoProfileCount: number | null }
export type ADEDetail = Snapshot & { device: ADEDevice | null }

const tokenExpiryWindows = ['60d', '30d', '14d', '7d', 'expired'] as const
const betaCatalogueStatuses = [
  'available',
  'empty',
  'disabled',
  'unavailable',
] as const
export type ADEBetaCatalogue = {
  readonly status: (typeof betaCatalogueStatuses)[number]
  readonly observedAt: string | null
  readonly lastAttemptAt: string | null
  readonly programmes: readonly {
    readonly os: string
    readonly title: string
  }[]
}
export type ADETokenSync = Sync<'current' | 'stale' | 'unavailable'>
export type ADETokenStatus = {
  readonly asOf: string
  readonly token: {
    readonly serverName: string
    readonly expiresAt: string
    readonly expiryWindow: (typeof tokenExpiryWindows)[number] | null
    readonly sync?: ADETokenSync
  } | null
  readonly betaCatalogue?: ADEBetaCatalogue
}
const refusalReasons = [
  'os-version-unavailable',
  'update-not-supported',
  'update-device-id-unavailable',
  'catalogue-unavailable',
  'no-eligible-release',
  'software-update-required',
] as const
export type ADEMinimumOSRefusal = {
  reason: (typeof refusalReasons)[number]
  receivedAt: string
  minimumOS: string
  observedOS: string | null
  targetOS: string | null
}
export type ADEMinimumOSRefusals = {
  configuredMinimumOS: string
  refusals: ADEMinimumOSRefusal[]
}
export type ADEReadTransport = (path: string) => Promise<unknown>

type OnboardingPost = (
  path: string,
  body: unknown,
  empty: boolean,
  recover: boolean,
) => Promise<unknown>

function flag(value: unknown) {
  return typeof value === 'boolean' ? value : fail()
}

function parseStart(value: unknown) {
  const r = exact(value, [
    'sessionId',
    'mode',
    'certificatePem',
    'baseVersion',
    'inventoryStale',
    'priorKeyIncident',
  ])
  return {
    sessionId: uuid(r.sessionId),
    mode: one(r.mode, ['initial', 'renew', 'adopt-instance-key', 'rotate-key']),
    certificatePem: str(r.certificatePem),
    baseVersion: nullable(r.baseVersion, uuid),
    inventoryStale: flag(r.inventoryStale),
    priorKeyIncident: nullable(r.priorKeyIncident, str),
  }
}

function parseCandidate(value: unknown) {
  const r = exact(value, [
    'candidateId',
    'deadline',
    'serverUUID',
    'serverName',
    'expiresAt',
    'accountHint',
    'accountHintChanged',
  ])
  return {
    candidateId: uuid(r.candidateId),
    deadline: time(r.deadline),
    serverUUID: str(r.serverUUID),
    serverName: str(r.serverName),
    expiresAt: time(r.expiresAt),
    accountHint: str(r.accountHint),
    accountHintChanged: flag(r.accountHintChanged),
  }
}

function onboardingAPI(read: ADEReadTransport, post: OnboardingPost) {
  const path = '/api/v1/mdm/ade/onboarding'
  return {
    async status() {
      const r = exact(await read(path), [
        'state',
        'activeVersion',
        'serverUUID',
        'serverName',
        'expiresAt',
        'accountHint',
        'pending',
        'candidate',
        'renewalRequired',
        'keyRotationRequired',
        'inventoryStale',
      ])
      const state = one(r.state, [
        'not-configured',
        'conversion-required',
        'custody-inconsistent',
        'pending',
        'configured',
        'expired',
        'provider-rejected',
      ])
      const pending = nullable(r.pending, parseStart)
      const candidate = nullable(r.candidate, parseCandidate)
      if (
        (state === 'pending') !== (pending !== null) ||
        (candidate && !pending)
      )
        fail()
      return {
        state,
        pending,
        candidate,
        activeVersion: nullable(r.activeVersion, uuid),
        serverUUID: nullable(r.serverUUID, str),
        serverName: nullable(r.serverName, str),
        expiresAt: nullable(r.expiresAt, time),
        accountHint: nullable(r.accountHint, str),
        renewalRequired: flag(r.renewalRequired),
        keyRotationRequired: flag(r.keyRotationRequired),
        inventoryStale: flag(r.inventoryStale),
      }
    },
    async start(mode: 'initial' | 'renew' | 'adopt-instance-key') {
      return parseStart(await post(`${path}/start`, { mode }, false, false))
    },
    async recover() {
      return parseStart(await post(`${path}/recover`, {}, false, true))
    },
    async validate(id: string, p7m: string) {
      return parseCandidate(
        await post(`${path}/${uuid(id)}/validate`, { p7m }, false, false),
      )
    },
    async activate(
      id: string,
      candidate: ReturnType<typeof parseCandidate>,
      acknowledgeAccountHintChange: boolean,
    ) {
      await post(
        `${path}/${uuid(id)}/activate`,
        {
          candidateId: candidate.candidateId,
          expectedServerUUID: candidate.serverUUID,
          acknowledgeAccountHintChange,
        },
        true,
        false,
      )
    },
    async abandon(start: ReturnType<typeof parseStart>) {
      await post(
        `${path}/${uuid(start.sessionId)}/abandon`,
        {
          expectedBaseVersion: start.baseVersion,
          acknowledgePortalMayHaveChanged: true,
        },
        true,
        false,
      )
    },
  }
}
export type ADEOnboardingAPI = ReturnType<typeof onboardingAPI>

// The root supplies the existing Owner transport. No auth or fetch implementation here.
export function createADEAPI(
  read: ADEReadTransport,
  postManualSync?: (path: string) => Promise<void>,
  postChoice?: (path: string, body: Record<string, string>) => Promise<void>,
  postOnboarding?: OnboardingPost,
) {
  return {
    onboarding: postOnboarding
      ? onboardingAPI(read, postOnboarding)
      : undefined,
    async setBetaChoice(
      serialNumber: string,
      operatingSystem: string,
      policyMode: string,
      programme: string,
      minimum?: { readonly osVersion: string; readonly buildVersion: string },
    ) {
      if (!postChoice) throw new Error('Beta choices are unavailable')
      return postChoice('/api/v1/mdm/beta-choice', {
        serialNumber,
        operatingSystem,
        policyMode,
        programme,
        ...(minimum
          ? {
              minimumOSVersion: minimum.osVersion,
              minimumBuildVersion: minimum.buildVersion,
            }
          : {}),
      })
    },
    manualSync: postManualSync
      ? () => postManualSync('/api/v1/mdm/ade-device-sync')
      : undefined,
    async tokenStatus() {
      return parseADETokenStatus(await read('/api/v1/mdm/ade/token-status'))
    },
    async list(cursor?: string, search?: string) {
      const parameters = new URLSearchParams()
      if (cursor) parameters.set('cursor', cursor)
      if (search) parameters.set('search', search)
      const query = parameters.toString()
      return parseADEPage(
        await read('/api/v1/mdm/ade-devices' + (query ? `?${query}` : '')),
      )
    },
    async filteredList(cursor: string | undefined, filters: ADEFilters) {
      const parameters = new URLSearchParams({ view: 'filtered' })
      if (cursor) parameters.set('cursor', cursor)
      for (const key of [
        'serial',
        'assignment',
        'profile',
        'enrolment',
        'model',
      ] as const) {
        const value = key === 'serial' ? filters.serial.trim() : filters[key]
        if (value) parameters.set(key, value)
      }
      const value = exact(await read(`/api/v1/mdm/ade-devices?${parameters}`), [
        'status',
        'asOf',
        'sync',
        'devices',
        'nextCursor',
        'fleetNoProfileCount',
      ])
      const { fleetNoProfileCount, ...snapshot } = value
      const page = parseADEPage(snapshot)
      if (page.status === 'no-token') {
        if (fleetNoProfileCount !== null) return fail()
        return { ...page, fleetNoProfileCount: null }
      }
      if (
        typeof fleetNoProfileCount !== 'number' ||
        !Number.isSafeInteger(fleetNoProfileCount) ||
        fleetNoProfileCount < 0
      )
        return fail()
      return { ...page, fleetNoProfileCount }
    },
    async minimumOSRefusals() {
      return parseMinimumOSRefusals(
        await read('/api/v1/mdm/ade/minimum-os-refusals'),
      )
    },
    async detail(id: string) {
      const result = parseADEDetail(
        await read(`/api/v1/mdm/ade-devices/${encodeURIComponent(id)}`),
      )
      if (result.device !== null && result.device.id !== id) fail()
      return result
    },
    async forDevice(id: string) {
      return linked(await read(`/api/v1/devices/${encodeURIComponent(id)}/ade`))
    },
    async forEnrolment(id: string) {
      return linked(
        await read(`/api/v1/mdm/enrolments/${encodeURIComponent(id)}/ade`),
      )
    },
  }
}
export type ADEAPI = ReturnType<typeof createADEAPI>
function parseADETokenStatus(value: unknown): ADETokenStatus {
  const status = exact(value, ['asOf', 'token'], ['betaCatalogue'])
  return {
    asOf: time(status.asOf),
    token: nullable(status.token, (value) => {
      const token = exact(
        value,
        ['serverName', 'expiresAt', 'expiryWindow'],
        ['sync'],
      )
      const serverName = str(token.serverName)
      if (serverName === '') fail()
      return {
        serverName,
        expiresAt: time(token.expiresAt),
        expiryWindow: nullable(token.expiryWindow, (window) =>
          one(window, tokenExpiryWindows),
        ),
        ...(token.sync === undefined
          ? {}
          : {
              sync: parseSync(token.sync, ['current', 'stale', 'unavailable']),
            }),
      }
    }),
    ...(status.betaCatalogue === undefined
      ? {}
      : { betaCatalogue: parseBetaCatalogue(status.betaCatalogue) }),
  }
}

function parseBetaCatalogue(value: unknown): ADEBetaCatalogue {
  const catalogue = exact(value, [
    'status',
    'observedAt',
    'lastAttemptAt',
    'programmes',
  ])
  return {
    status: one(catalogue.status, betaCatalogueStatuses),
    observedAt: nullable(catalogue.observedAt, time),
    lastAttemptAt: nullable(catalogue.lastAttemptAt, time),
    programmes: array(catalogue.programmes, (value) => {
      const programme = exact(value, ['os', 'title'])
      return { os: str(programme.os), title: str(programme.title) }
    }),
  }
}

function linked(value: unknown) {
  const page = parseADEPage(value)
  if (page.nextCursor !== null) fail()
  return page
}
function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: string[],
  optional: string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    ) ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    fail()
  return record
}
function str(value: unknown): string {
  if (typeof value !== 'string') return fail()
  return value
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  if (!choices.includes(value as T)) return fail()
  return value as T
}
function nullable<T>(value: unknown, parse: (v: unknown) => T): T | null {
  return value === null ? null : parse(value)
}
function time(value: unknown): string {
  const s = str(value)
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
      s,
    ) ||
    !Number.isFinite(Date.parse(s))
  )
    fail()
  return s
}
function macOSVersion(value: unknown): string {
  const s = str(value)
  // Same canonical dotted version syntax as the refusal store. Never display
  // arbitrary strings in version cells.
  if (!/^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$/.test(s)) fail()
  return s
}
function parseMinimumOSRefusals(value: unknown): ADEMinimumOSRefusals {
  const r = exact(value, ['configuredMinimumOS', 'refusals'])
  const refusals = array(r.refusals, (value) => {
    const row = exact(value, [
      'reason',
      'receivedAt',
      'minimumOS',
      'observedOS',
      'targetOS',
    ])
    return {
      reason: one(row.reason, refusalReasons),
      receivedAt: time(row.receivedAt),
      minimumOS: macOSVersion(row.minimumOS),
      observedOS: nullable(row.observedOS, macOSVersion),
      targetOS: nullable(row.targetOS, macOSVersion),
    }
  })
  if (new Set(refusals.map((row) => row.reason)).size !== refusals.length)
    fail()
  return { configuredMinimumOS: macOSVersion(r.configuredMinimumOS), refusals }
}
function uuid(value: unknown): string {
  const s = str(value)
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(s))
    fail()
  return s
}
function selector(value: unknown): string {
  const s = str(value)
  try {
    const serial = atob(s.replace(/-/g, '+').replace(/_/g, '/'))
    if (!/^[!-~]+$/.test(serial) || recordID(serial) !== s) fail()
  } catch {
    fail()
  }
  return s
}
function recordID(serial: string) {
  return btoa(serial).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}
function array<T>(value: unknown, parse: (v: unknown) => T): T[] {
  if (!Array.isArray(value)) return fail()
  return value.map(parse)
}
function device(value: unknown): ADEDevice {
  const r = exact(
    value,
    [
      'id',
      'serial',
      'model',
      'profileStatus',
      'profileUuid',
      'assignedDate',
      'migrationDeadline',
      'lastSyncOp',
      'assignmentState',
      'enrollment',
    ],
    ['assignedByDefault', 'lastRefusal', 'signIn', 'profileName'],
  )
  const signIn =
    r.signIn === undefined
      ? undefined
      : exact(r.signIn, ['state', 'reason', 'user', 'startedAt', 'signedInAt'])
  const assignedByDefault = r.assignedByDefault
  if (
    Object.hasOwn(r, 'assignedByDefault') &&
    typeof assignedByDefault !== 'boolean'
  )
    fail()
  const id = selector(r.id),
    serial = str(r.serial)
  if (!/^[!-~]+$/.test(serial) || recordID(serial) !== id) fail()
  const e = exact(r.enrollment, ['state', 'active', 'pending', 'history'])
  const active = nullable(e.active, (v) => {
    const a = exact(v, ['enrolmentId', 'activatedAt', 'agent'])
    const g = exact(a.agent, ['status', 'deviceId'])
    const status = one(g.status, [
      'verified',
      'high',
      'uncorrelated',
      'conflict',
    ] as const)
    const deviceId = nullable(g.deviceId, uuid)
    if ((status === 'verified' || status === 'high') !== (deviceId !== null))
      fail()
    return {
      enrolmentId: uuid(a.enrolmentId),
      activatedAt: time(a.activatedAt),
      agent: { status, deviceId },
    }
  })
  const pending = nullable(e.pending, (v) => {
    const p = exact(v, ['state', 'reservedAt', 'deadline'])
    return {
      state: one(p.state, ['reserved', 'authenticated'] as const),
      reservedAt: time(p.reservedAt),
      deadline: time(p.deadline),
    }
  })
  const state = one(e.state, [
    'unknown',
    'pending',
    'active',
    'history',
    'conflict',
    'stale',
    'unproven',
  ] as const)
  if (
    (state === 'active') !== (active !== null) ||
    (state === 'pending' && pending === null) ||
    (pending !== null && state !== 'active' && state !== 'pending')
  )
    fail()
  return {
    id,
    serial,
    model: nullable(r.model, str),
    profileStatus: nullable(r.profileStatus, (v) =>
      one(v, ['empty', 'assigned', 'pushed', 'removed'] as const),
    ),
    profileUuid: nullable(r.profileUuid, str),
    ...(r.profileName === undefined ? {} : { profileName: str(r.profileName) }),
    ...(Object.hasOwn(r, 'lastRefusal')
      ? { lastRefusal: lastRefusal(r.lastRefusal) }
      : {}),
    ...(signIn
      ? {
          signIn: {
            state: one(signIn.state, [
              'started',
              'authenticated',
              'issued',
              'failed',
              'abandoned',
            ]),
            user: nullable(signIn.user, str),
            reason: nullable(signIn.reason, str),
            startedAt: time(signIn.startedAt),
            signedInAt: nullable(signIn.signedInAt, time),
          },
        }
      : {}),
    ...(typeof assignedByDefault === 'boolean' ? { assignedByDefault } : {}),
    assignedDate: nullable(r.assignedDate, time),
    migrationDeadline: nullable(r.migrationDeadline, time),
    lastSyncOp: nullable(r.lastSyncOp, (v) => {
      const o = exact(v, ['type', 'date'])
      return {
        type: one(o.type, ['added', 'modified', 'deleted'] as const),
        date: time(o.date),
      }
    }),
    assignmentState: one(r.assignmentState, [
      'assigned',
      'no-longer-assigned',
      'unknown',
    ] as const),
    enrollment: {
      state,
      active,
      pending,
      history: array(e.history, (v) => {
        const h = exact(v, ['state', 'at', 'enrolmentId'])
        return {
          state: one(h.state, [
            'expired',
            'superseded',
            'checked-out',
            'retired',
          ] as const),
          at: time(h.at),
          enrolmentId: nullable(h.enrolmentId, uuid),
        }
      }),
    },
  }
}
function parseSync<Status extends string>(
  value: unknown,
  statuses: readonly Status[],
): Sync<Status> {
  const sync = exact(value, ['status', 'startedAt', 'completedAt'])
  return {
    status: one(sync.status, statuses),
    startedAt: nullable(sync.startedAt, time),
    completedAt: nullable(sync.completedAt, time),
  }
}
function snapshot(r: Record<string, unknown>): Snapshot {
  const result: Snapshot = {
    status: one(r.status, ['observed', 'no-token'] as const),
    asOf: time(r.asOf),
    sync: parseSync(r.sync, ['current', 'stale', 'unknown']),
  }
  if (
    result.status === 'no-token' &&
    (result.sync.status !== 'unknown' ||
      result.sync.startedAt !== null ||
      result.sync.completedAt !== null)
  )
    fail()
  return result
}
export function parseADEPage(value: unknown): ADEPage {
  const r = exact(value, ['status', 'asOf', 'sync', 'devices', 'nextCursor'])
  const base = snapshot(r)
  const devices = array(r.devices, device),
    nextCursor = nullable(r.nextCursor, selector)
  if (
    (base.status === 'no-token' &&
      (devices.length !== 0 || nextCursor !== null)) ||
    new Set(devices.map((d) => d.id)).size !== devices.length ||
    (nextCursor !== null && devices.at(-1)?.id !== nextCursor)
  )
    fail()
  return { ...base, devices, nextCursor }
}
export function parseADEDetail(value: unknown): ADEDetail {
  const r = exact(value, ['status', 'asOf', 'sync', 'device'])
  const base = snapshot(r)
  const d = nullable(r.device, device)
  if ((base.status === 'no-token') !== (d === null)) fail()
  return { ...base, device: d }
}
