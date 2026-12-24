import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import cohortLimits from '../../../../api/cohort-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  parsePreview,
  previewPage,
  type DeadlineExtension,
  type Preview,
} from '../mdm-cohorts/cohort-api'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type Role = 'laptop' | 'server' | 'ios'
export type Scope = Role | `${string}-${string}-${string}-${string}-${string}`
export type MajorUpgrades = 'exclude' | 'include'
export type ResolutionState =
  'resolved' | 'held' | 'retained' | 'pending' | 'grouped' | 'unresolved'

export interface Intent {
  delayDays: number
  deadlineTime: string
  majorUpgrades: MajorUpgrades
}
export interface ResolvedUpdate {
  productVersion: string
  builds: string[]
  targetBuildVersion: string | null
  postingDate: string
  anchorDate: string
  delayDays: number
  releaseAgeDays: number
  deadline: string
}
export interface Hold {
  version: string
  beforeDeadline: string
  afterDeadline: string
}
export interface Resolution {
  state: ResolutionState
  reason: string
  effective: ResolvedUpdate | null
  candidate: ResolvedUpdate | null
  hold: Hold | null
  acknowledged: Hold | null
}
export interface Group {
  key: string
  hardware: string[]
  deviceIds: string[]
  aheadDeviceIds: string[]
  holdReason: '' | 'group-prior-unpersisted'
  // provisional: not stored yet, so the deadline is counted from today and
  // moves until the cohorts are resolved, which stores and fixes it.
  provisional: boolean
  resolution: Resolution
}
export interface HeldDevice {
  deviceId: string
  hardware: string
  reason:
    | 'update-ineligible'
    | 'hardware-unknown'
    | 'os-version-unknown'
    | 'hardware-unlisted'
    | 'target-lowered'
  detail: string
}
// StoredGroup is the persisted resolution of one hardware group: its accepted
// target (which pins its deadline), the hold it waits on, the extension last
// acknowledged, and whether no device is in it now.
export interface StoredGroup {
  key: string
  hardware: string[]
  accepted: ResolvedUpdate
  resolvedAt: string
  hold: Hold | null
  acknowledged: Hold | null
  vacatedAt: string | null
}
export interface Cohort {
  role: Scope
  groupPriority?: number
  groupName?: string
  intent: Intent | null
  intentRevision: number
  intentSetAt: string | null
  resolutionRevision: number
  accepted: ResolvedUpdate | null
  preview: Resolution | null
  groups: Group[]
  heldDevices: HeldDevice[]
  storedGroups: StoredGroup[]
  error: string
}
export interface Catalogue {
  state: 'current' | 'unknown' | 'unavailable'
  fetchedAt: string | null
  lastErrorCode: string | null
}
export interface View {
  asOf: string
  catalogue: Catalogue
  complete: boolean
  roles: Cohort[]
  maximumDelayDays: number
  reasonUtf8Bytes: number
  majorUpgrades: MajorUpgrades[]
}
// ResolveOutcome is whether the server committed a cohort's re-resolution. Each
// cohort is its own transaction, so one call can commit one cohort and refuse
// another.
export type ResolveOutcome = 'committed' | 'refused'
export interface ResolvedCohort {
  role: Scope
  outcome: ResolveOutcome
  intent: Intent
  resolution: Resolution
  groups: Group[]
  heldDevices: HeldDevice[]
  error: string
}
export interface ResolveResult {
  asOf: string
  catalogue: Catalogue
  roles: ResolvedCohort[]
}
export interface Acknowledgement extends Hold {
  reason: string
}
export interface ResolveInput {
  acknowledgements: Partial<Record<Scope, Acknowledgement | null>>
}

export const roles: readonly Role[] = ['laptop', 'server', 'ios']
export const roleLabels: Readonly<Record<Role, string>> = {
  laptop: 'Laptops',
  server: 'Servers',
  ios: 'iPhone and iPad',
}
export function scopeLabel(scope: Scope, groupName?: string): string {
  return scope === 'laptop' || scope === 'server' || scope === 'ios'
    ? roleLabels[scope]
    : (groupName ?? `Device group ${scope}`)
}
const groupIDPattern = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/u
const states: readonly string[] = [
  'resolved',
  'held',
  'retained',
  'pending',
  'grouped',
  'unresolved',
]
const heldReasons: readonly string[] = [
  'update-ineligible',
  'hardware-unknown',
  'os-version-unknown',
  'hardware-unlisted',
  'target-lowered',
]
const modes: readonly string[] = ['exclude', 'include']
const catalogueStates: readonly string[] = ['current', 'unknown', 'unavailable']
const deadlineTimePattern = /^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$/u
const localDeadlinePattern =
  /^\d{4}-\d{2}-\d{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$/u
const versionPattern = /^\d{1,4}(\.\d{1,4}){0,2}$/u
const datePattern = /^\d{4}-\d{2}-\d{2}$/u

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
// exact rejects a non-object and any member outside the documented set, so a
// new server field cannot be silently ignored by a console that never saw it.
function exact(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  const present = Object.keys(record)
  if (
    !present.every((key) => keys.includes(key) || optional.includes(key)) ||
    !keys.every((key) => Object.hasOwn(record, key))
  )
    return fail()
  return record
}
function text(value: unknown, pattern?: RegExp): value is string {
  return (
    typeof value === 'string' &&
    value.length <= cohortLimits.reasonUtf8Bytes &&
    (pattern === undefined || pattern.test(value))
  )
}
function timestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
function whole(
  value: unknown,
  maximum = Number.MAX_SAFE_INTEGER,
): value is number {
  return (
    Number.isSafeInteger(value) &&
    (value as number) >= 0 &&
    (value as number) <= maximum
  )
}
function nullable<T>(value: unknown, parse: (value: unknown) => T): T | null {
  return value === null ? null : parse(value)
}

export function parseIntent(value: unknown): Intent {
  const v = exact(value, ['delayDays', 'deadlineTime', 'majorUpgrades'])
  if (
    !whole(v.delayDays, adminLimits.softwareUpdateLatestMaximumDelayDays) ||
    !text(v.deadlineTime, deadlineTimePattern) ||
    !modes.includes(v.majorUpgrades as string)
  )
    return fail()
  return v as unknown as Intent
}
export function parseResolvedUpdate(value: unknown): ResolvedUpdate {
  const v = exact(value, [
    'productVersion',
    'builds',
    'targetBuildVersion',
    'postingDate',
    'anchorDate',
    'delayDays',
    'releaseAgeDays',
    'deadline',
  ])
  if (
    !text(v.productVersion, versionPattern) ||
    !Array.isArray(v.builds) ||
    !v.builds.every((build) => text(build)) ||
    !(v.targetBuildVersion === null || text(v.targetBuildVersion)) ||
    !text(v.postingDate, datePattern) ||
    !text(v.anchorDate, datePattern) ||
    !whole(v.delayDays) ||
    !Number.isSafeInteger(v.releaseAgeDays) ||
    !text(v.deadline, localDeadlinePattern)
  )
    return fail()
  return v as unknown as ResolvedUpdate
}
export function parseHold(value: unknown): Hold {
  const v = exact(value, ['version', 'beforeDeadline', 'afterDeadline'])
  if (
    !text(v.version, versionPattern) ||
    !text(v.beforeDeadline, localDeadlinePattern) ||
    !text(v.afterDeadline, localDeadlinePattern)
  )
    return fail()
  return v as unknown as Hold
}
export function parseResolution(value: unknown): Resolution {
  const v = exact(value, [
    'state',
    'reason',
    'effective',
    'candidate',
    'hold',
    'acknowledged',
  ])
  if (!states.includes(v.state as string) || !text(v.reason)) return fail()
  const resolution = {
    state: v.state as ResolutionState,
    reason: v.reason,
    effective: nullable(v.effective, parseResolvedUpdate),
    candidate: nullable(v.candidate, parseResolvedUpdate),
    hold: nullable(v.hold, parseHold),
    acknowledged: nullable(v.acknowledged, parseHold),
  }
  // A hold is what makes a state held, and a held cohort keeps its prior. A
  // grouped cohort has no single enforcement: its groups carry them.
  if (
    (resolution.state === 'grouped' && resolution.effective !== null) ||
    (resolution.state === 'held') !==
      (resolution.hold !== null && resolution.acknowledged === null) ||
    (resolution.state === 'held' && resolution.effective === null) ||
    (resolution.state === 'resolved' && resolution.effective === null)
  )
    return fail()
  return resolution
}
export function parseGroup(value: unknown): Group {
  const v = exact(value, [
    'key',
    'hardware',
    'deviceIds',
    'aheadDeviceIds',
    'holdReason',
    'provisional',
    'resolution',
  ])
  if (
    !text(v.key, versionPattern) ||
    !Array.isArray(v.hardware) ||
    !v.hardware.every((item) => text(item)) ||
    !Array.isArray(v.deviceIds) ||
    !v.deviceIds.every((item) => text(item)) ||
    !Array.isArray(v.aheadDeviceIds) ||
    !v.aheadDeviceIds.every((item) => text(item)) ||
    !['', 'group-prior-unpersisted'].includes(v.holdReason as string) ||
    typeof v.provisional !== 'boolean'
  )
    return fail()
  const resolution = parseResolution(v.resolution)
  // A held group has no enforcement; an enforced group has no hold reason.
  if (
    (v.holdReason !== '') !==
      (resolution.state === 'unresolved' &&
        resolution.effective === null &&
        resolution.candidate === null) ||
    // Only a resolved group with no hold reason can be provisional.
    (v.provisional && (v.holdReason !== '' || resolution.state !== 'resolved'))
  )
    return fail()
  return {
    key: v.key,
    hardware: v.hardware as string[],
    deviceIds: v.deviceIds as string[],
    aheadDeviceIds: v.aheadDeviceIds as string[],
    holdReason: v.holdReason as Group['holdReason'],
    provisional: v.provisional,
    resolution,
  }
}
export function parseHeldDevice(value: unknown): HeldDevice {
  const v = exact(value, ['deviceId', 'hardware', 'reason', 'detail'])
  if (
    !text(v.deviceId) ||
    !text(v.hardware) ||
    !heldReasons.includes(v.reason as string) ||
    !text(v.detail)
  )
    return fail()
  return v as unknown as HeldDevice
}
export function parseStoredGroup(value: unknown): StoredGroup {
  const v = exact(value, [
    'key',
    'hardware',
    'accepted',
    'resolvedAt',
    'hold',
    'acknowledged',
    'vacatedAt',
  ])
  if (
    !text(v.key, versionPattern) ||
    !Array.isArray(v.hardware) ||
    !v.hardware.every((item) => text(item)) ||
    !timestamp(v.resolvedAt) ||
    !(v.vacatedAt === null || timestamp(v.vacatedAt))
  )
    return fail()
  const stored: StoredGroup = {
    key: v.key,
    hardware: v.hardware as string[],
    accepted: parseResolvedUpdate(v.accepted),
    resolvedAt: v.resolvedAt,
    hold: nullable(v.hold, parseHold),
    acknowledged: nullable(v.acknowledged, parseHold),
    vacatedAt: v.vacatedAt as string | null,
  }
  // A held group waits on an extension of its own accepted deadline, and a
  // group with devices covers some hardware.
  if (
    (stored.hold !== null &&
      (stored.hold.version !== stored.key ||
        stored.hold.beforeDeadline !== stored.accepted.deadline)) ||
    (stored.vacatedAt === null && stored.hardware.length === 0)
  )
    return fail()
  return stored
}
function list<T>(value: unknown, parse: (value: unknown) => T): T[] {
  return Array.isArray(value) ? value.map(parse) : fail()
}
export function parseCatalogue(value: unknown): Catalogue {
  const v = exact(value, ['state', 'fetchedAt', 'lastErrorCode'])
  if (
    !catalogueStates.includes(v.state as string) ||
    !(v.fetchedAt === null || timestamp(v.fetchedAt)) ||
    !(v.lastErrorCode === null || text(v.lastErrorCode))
  )
    return fail()
  return v as unknown as Catalogue
}
function parseScope(value: unknown): Scope {
  if (value === 'laptop' || value === 'server' || value === 'ios') return value
  if (
    text(value, groupIDPattern) &&
    value !== '00000000-0000-0000-0000-000000000000'
  )
    return value as Scope
  return fail()
}
export function parseCohort(value: unknown): Cohort {
  const v = exact(
    value,
    [
      'role',
      'intent',
      'intentRevision',
      'intentSetAt',
      'resolutionRevision',
      'accepted',
      'preview',
      'groups',
      'heldDevices',
      'storedGroups',
      'error',
    ],
    ['groupPriority', 'groupName'],
  )
  const scope = parseScope(v.role)
  const isGroup = !roles.some((role) => role === scope)
  if (
    isGroup !== whole(v.groupPriority) ||
    (!isGroup && Object.hasOwn(v, 'groupPriority')) ||
    (Object.hasOwn(v, 'groupName') && (!isGroup || !text(v.groupName, /\S/u)))
  )
    return fail()
  const cohort: Cohort = {
    role: scope,
    ...(whole(v.groupPriority) ? { groupPriority: v.groupPriority } : {}),
    ...(text(v.groupName) ? { groupName: v.groupName } : {}),
    intent: nullable(v.intent, parseIntent),
    intentRevision: whole(v.intentRevision) ? v.intentRevision : fail(),
    intentSetAt:
      v.intentSetAt === null || timestamp(v.intentSetAt)
        ? (v.intentSetAt as string | null)
        : fail(),
    resolutionRevision: whole(v.resolutionRevision)
      ? v.resolutionRevision
      : fail(),
    accepted: nullable(v.accepted, parseResolvedUpdate),
    preview: nullable(v.preview, parseResolution),
    groups: list(v.groups, parseGroup),
    heldDevices: list(v.heldDevices, parseHeldDevice),
    storedGroups: list(v.storedGroups, parseStoredGroup),
    error: text(v.error) ? v.error : fail(),
  }
  // No intent means no revision, no set time, no target, no preview and nothing
  // stored.
  if (
    (cohort.intent === null) !== (cohort.intentRevision === 0) ||
    (cohort.intent === null) !== (cohort.intentSetAt === null) ||
    (cohort.intent === null &&
      (cohort.accepted !== null ||
        cohort.preview !== null ||
        cohort.groups.length > 0 ||
        cohort.heldDevices.length > 0 ||
        cohort.storedGroups.length > 0))
  )
    return fail()
  return cohort
}
export function parseView(value: unknown): View {
  const v = exact(value, [
    'schemaVersion',
    'asOf',
    'catalogue',
    'complete',
    'roles',
    'maximumDelayDays',
    'reasonUtf8Bytes',
    'majorUpgrades',
  ])
  if (
    v.schemaVersion !== 1 ||
    !timestamp(v.asOf) ||
    typeof v.complete !== 'boolean' ||
    !Array.isArray(v.roles) ||
    v.maximumDelayDays !== adminLimits.softwareUpdateLatestMaximumDelayDays ||
    v.reasonUtf8Bytes !== cohortLimits.reasonUtf8Bytes ||
    !Array.isArray(v.majorUpgrades) ||
    v.majorUpgrades.join() !== modes.join()
  )
    return fail()
  const cohorts = v.roles.map(parseCohort)
  if (
    !roles.every((role, index) => cohorts[index]?.role === role) ||
    new Set(cohorts.map((cohort) => cohort.role)).size !== cohorts.length
  )
    return fail()
  return {
    asOf: v.asOf,
    catalogue: parseCatalogue(v.catalogue),
    complete: v.complete,
    roles: cohorts,
    maximumDelayDays: v.maximumDelayDays,
    reasonUtf8Bytes: v.reasonUtf8Bytes,
    majorUpgrades: v.majorUpgrades as MajorUpgrades[],
  }
}
export function parseSetResponse(value: unknown): Cohort {
  const v = exact(value, ['schemaVersion', 'cohort'])
  if (v.schemaVersion !== 1) return fail()
  return parseCohort(v.cohort)
}
export function parseResolveResult(value: unknown): ResolveResult {
  const v = exact(value, ['schemaVersion', 'asOf', 'catalogue', 'roles'])
  if (v.schemaVersion !== 1 || !timestamp(v.asOf) || !Array.isArray(v.roles))
    return fail()
  return {
    asOf: v.asOf,
    catalogue: parseCatalogue(v.catalogue),
    roles: v.roles.map((item) => {
      const r = exact(item, [
        'role',
        'outcome',
        'intent',
        'resolution',
        'groups',
        'heldDevices',
        'error',
      ])
      // A refused cohort carries its reason; a committed one carries none.
      if (
        !text(r.error) ||
        (r.outcome !== 'committed' && r.outcome !== 'refused') ||
        (r.outcome === 'refused') !== (r.error !== '')
      )
        return fail()
      return {
        role: parseScope(r.role),
        outcome: r.outcome,
        intent: parseIntent(r.intent),
        resolution: parseResolution(r.resolution),
        groups: list(r.groups, parseGroup),
        heldDevices: list(r.heldDevices, parseHeldDevice),
        error: r.error,
      }
    }),
  }
}

export interface BootstrapCounts {
  notRequired: number
  escrowed: number
  missing: number
  unknown: number
}
export interface MobileUpdateStatus {
  id: string
  name: string
  version: string | null
  observedAt: string | null
  installState: string | null
  installObservedAt: string | null
  targets: string[]
  applicability: string
  refusal: string
  needsDeclarativeEnablement?: true
}
export interface BootstrapPreview {
  asOf: string
  complete: boolean
  roles: { role: string; deviceCount: number; bootstrap: BootstrapCounts }[]
  mobileDevices: MobileUpdateStatus[]
}

function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  return value as Record<string, unknown>
}

function mobileStatus(item: unknown): MobileUpdateStatus | null {
  const d = record(item)
  if (d.role !== 'ios') return null
  const os = record(d.os)
  const install = d.installState === undefined ? null : record(d.installState)
  const applicability = record(d.applicability)
  if (
    !text(d.id) ||
    !text(d.name) ||
    !(os.version === null || text(os.version)) ||
    !(d.osObservedAt === undefined || timestamp(d.osObservedAt)) ||
    !(d.updateRefusal === undefined || text(d.updateRefusal)) ||
    (d.needsDeclarativeEnablement !== undefined &&
      (d.needsDeclarativeEnablement !== true ||
        !text(d.updateRefusal) ||
        !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(d.id))) ||
    !text(applicability.state) ||
    !Array.isArray(d.targets) ||
    (install !== null &&
      (!text(install.value) || !timestamp(install.observedAt)))
  )
    return fail()
  return {
    id: d.id,
    name: d.name,
    version: os.version,
    observedAt: d.osObservedAt ?? null,
    installState: install === null ? null : (install.value as string),
    installObservedAt: install === null ? null : (install.observedAt as string),
    targets: d.targets.map((target) => {
      const version = record(target).targetOSVersion
      return text(version) ? version : fail()
    }),
    applicability: applicability.state,
    refusal: d.updateRefusal ?? '',
    ...(d.needsDeclarativeEnablement === true
      ? { needsDeclarativeEnablement: true }
      : {}),
  }
}

export function parseBootstrapPreview(value: unknown): BootstrapPreview {
  const v = exact(value, [
    'asOf',
    'complete',
    'catalogue',
    'policies',
    'roles',
    'devices',
    'latest',
  ])
  if (
    !timestamp(v.asOf) ||
    typeof v.complete !== 'boolean' ||
    !Array.isArray(v.roles) ||
    !Array.isArray(v.devices)
  )
    return fail()
  const parsed = v.roles.map((item) => {
    const r = exact(item, [
      'role',
      'deviceCount',
      'delayDays',
      'delayUnspecified',
      'delayUnknown',
      'delayPerClass',
      'delayNotApplicable',
      'deadlines',
      'enforcementConflicts',
      'notificationsEnabled',
      'notificationsSuppressed',
      'notificationsUnspecified',
      'notificationsUnknown',
      'bootstrap',
    ])
    const b = exact(r.bootstrap, [
      'notRequired',
      'escrowed',
      'missing',
      'unknown',
    ])
    if (
      !text(r.role) ||
      !whole(r.deviceCount) ||
      !whole(b.notRequired) ||
      !whole(b.escrowed) ||
      !whole(b.missing) ||
      !whole(b.unknown) ||
      b.notRequired + b.escrowed + b.missing + b.unknown !==
        (r.role === 'ios' ? 0 : r.deviceCount)
    )
      return fail()
    return {
      role: r.role,
      deviceCount: r.deviceCount,
      bootstrap: {
        notRequired: b.notRequired,
        escrowed: b.escrowed,
        missing: b.missing,
        unknown: b.unknown,
      },
    }
  })
  if (
    !['laptop', 'server'].every(
      (role) => parsed.filter((item) => item.role === role).length === 1,
    )
  )
    return fail()
  return {
    asOf: v.asOf,
    complete: v.complete,
    roles: parsed,
    mobileDevices: v.devices
      .map(mobileStatus)
      .filter((device) => device !== null),
  }
}

// holdsEqual compares the exact version and deadline pair an acknowledgement
// would accept.
export function holdsEqual(a: Hold | null, b: Hold | null): boolean {
  return (
    a !== null &&
    b !== null &&
    a.version === b.version &&
    a.beforeDeadline === b.beforeDeadline &&
    a.afterDeadline === b.afterDeadline
  )
}

const path = '/api/v1/mdm/update-latest'

async function request<T>(
  method: 'GET' | 'PUT' | 'POST',
  suffix: string,
  parse: (value: unknown) => T,
  body?: unknown,
  requestPath = path,
  idempotency = method === 'POST',
): Promise<T> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  let response: Response
  try {
    response = await fetch(`${requestPath}${suffix}`, {
      method,
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: {
        'X-CSRF-Token': csrf,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        // Re-resolution requires a key, but set and prepare refuse one.
        ...(idempotency ? { 'Idempotency-Key': crypto.randomUUID() } : {}),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
  } catch (error) {
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const raw = await response.text()
  if (new TextEncoder().encode(raw).length > adminLimits.responseBytes)
    return fail()
  let parsed: unknown
  try {
    parsed = JSON.parse(raw) as unknown
  } catch {
    return fail()
  }
  return parse(parsed)
}

export async function loadBootstrapReadiness(): Promise<BootstrapPreview | null> {
  try {
    const preview = await request(
      'GET',
      '',
      parseBootstrapPreview,
      undefined,
      '/api/v1/mdm/cohorts/update-preview',
    )
    return preview.complete ? preview : null
  } catch {
    return null
  }
}

export const loadView = () => request('GET', '', parseView)
export const setIntent = (
  role: Scope,
  intent: Intent,
  expectedRevision: number,
  groupPriority?: number,
) =>
  request('PUT', `/${encodeURIComponent(role)}`, parseSetResponse, {
    ...intent,
    expectedRevision,
    groupPriority,
  })
export const resolveAll = (input: ResolveInput) =>
  request('POST', '/resolutions', parseResolveResult, input)

export interface MobilePublicationPreview extends Preview {
  deadlineChallenge: {
    fingerprint: string
    extensions: DeadlineExtension[]
  } | null
}

const nonzeroUUID =
  /^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

function exactLocalDeadline(value: unknown): value is string {
  if (!text(value, localDeadlinePattern) || value.startsWith('0000-'))
    return false
  const utc = new Date(`${value}Z`)
  return Number.isFinite(utc.valueOf()) && utc.toISOString() === `${value}.000Z`
}

function parseMobileChallenge(
  raw: Record<string, unknown>,
): MobilePublicationPreview['deadlineChallenge'] {
  const extensions = raw.deadlineExtensions
  const fingerprint = raw.deadlineMutationFingerprint
  if (extensions === undefined && fingerprint === undefined) return null
  if (
    !Array.isArray(extensions) ||
    extensions.length === 0 ||
    extensions.length > cohortLimits.targets * cohortLimits.workloads ||
    !text(fingerprint, /^[0-9a-f]{64}$/u)
  )
    return fail()
  const seen = new Set<string>()
  return {
    fingerprint,
    extensions: extensions.map((value): DeadlineExtension => {
      const { enrolmentId, version, beforeDeadline, afterDeadline } = exact(
        value,
        ['enrolmentId', 'version', 'beforeDeadline', 'afterDeadline'],
      )
      if (
        !text(enrolmentId, nonzeroUUID) ||
        !text(version, versionPattern) ||
        version.endsWith('.0') ||
        !exactLocalDeadline(beforeDeadline) ||
        !exactLocalDeadline(afterDeadline) ||
        afterDeadline <= beforeDeadline
      )
        return fail()
      const key = `${enrolmentId}/${version}/${beforeDeadline}/${afterDeadline}`
      if (seen.has(key)) return fail()
      seen.add(key)
      return { enrolmentId, version, beforeDeadline, afterDeadline }
    }),
  }
}

// Counts alone cannot distinguish a deadline hold from an unrelated conflict.
// Read only this stored preview and require every conflict to be its own exact
// deadline hold. The publisher rechecks the transcript and authority on write.
async function mobileDeadlineOnly(
  preview: Preview,
  workloadId: string,
  extensions: readonly DeadlineExtension[],
): Promise<boolean> {
  if (preview.counts.unknown !== 0) return false
  const held = new Set(extensions.map(({ enrolmentId }) => enrolmentId))
  if (held.size !== preview.counts.conflicting) return false
  const seen = new Set<string>()
  let cursor = ''
  do {
    const page = await previewPage(preview.id, cursor)
    if (
      page.total !== preview.total ||
      Date.parse(page.asOf) !== Date.parse(preview.asOf) ||
      page.items.length === 0 ||
      seen.size + page.items.length > preview.total
    )
      return false
    for (const item of page.items) {
      if (
        item.workloadId !== workloadId ||
        item.kind !== 'update-policy' ||
        seen.has(item.deviceId) ||
        item.class === 'unknown'
      )
        return false
      seen.add(item.deviceId)
      if (item.class !== 'conflicting') continue
      const codes = item.reasons.map(({ code }) => code)
      if (
        !held.delete(item.enrolmentId) ||
        !codes.includes('update-deadline-extended') ||
        codes.some(
          (code) =>
            code.includes('conflict') ||
            code.includes('withheld') ||
            code === 'update-deadline-unverifiable',
        )
      )
        return false
    }
    cursor = page.nextCursor
  } while (cursor !== '' && seen.size < preview.total)
  return cursor === '' && seen.size === preview.total && held.size === 0
}

export async function prepareMobilePublication(
  groupKey: string,
): Promise<MobilePublicationPreview> {
  const prepared = await request(
    'POST',
    `/ios/groups/${encodeURIComponent(groupKey)}/publications`,
    (value) => {
      const publication = record(value)
      if (
        publication.schemaVersion !== 1 ||
        publication.role !== 'ios' ||
        publication.groupKey !== groupKey
      )
        return fail()
      parseResolvedUpdate(publication.target)
      const preview = parsePreview(publication.preview)
      const deadlineChallenge = parseMobileChallenge(
        record(publication.preview),
      )
      if (
        deadlineChallenge !== null &&
        (!text(preview.id, nonzeroUUID) ||
          !text(publication.workloadId, nonzeroUUID))
      )
        return fail()
      return { preview, deadlineChallenge, workloadId: publication.workloadId }
    },
    {},
    path,
    false,
  )
  const { preview, deadlineChallenge } = prepared
  if (deadlineChallenge === null) return { ...preview, deadlineChallenge: null }
  if (
    preview.publishable ||
    typeof prepared.workloadId !== 'string' ||
    !(await mobileDeadlineOnly(
      preview,
      prepared.workloadId,
      deadlineChallenge.extensions,
    ))
  )
    return { ...preview, publishable: false, deadlineChallenge: null }
  return { ...preview, deadlineChallenge }
}
