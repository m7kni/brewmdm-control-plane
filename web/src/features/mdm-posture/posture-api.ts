import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import managedScriptLimits from '../../../../api/managed-script-limits.v1.json' with { type: 'json' }
import postureLimits from '../../../../api/posture-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  isDeclarationFocusKey,
  isDeclarationIdentifier,
  isDeclarationObservedAt,
} from '../../lib/ddm-declaration-evidence'
import {
  parseFleetTrendRead,
  type FleetTrendRead,
} from '../dashboard/fleet-trends-api'
import { readCSRFCookie } from '../../lib/csrf-cookie'

// evaluation-error: BrewMDM could not read the device's inputs, so there is
// no verdict. It is never compliant.
export type State =
  'compliant' | 'non-compliant' | 'stale' | 'unknown' | 'evaluation-error'
export type RuleState =
  State | 'excepted' | 'not-applicable' | 'switched-off' | 'unsupported'
export type Reason =
  | 'satisfied'
  | 'value-mismatch'
  | 'grace-period'
  | 'fact-stale'
  | 'fact-missing'
  | 'fact-invalid'
  | 'fact-not-collected'
  | 'source-conflict'
  | 'excepted'
  | 'device-offline'
  | 'never-seen'
  | 'not-applicable'
  | 'switched-off'
  | 'reference-missing'
  | 'evaluation-failed'
export type Source =
  | 'mdm-security-info'
  | 'ddm-status'
  | 'mdm-os-observation'
  | 'mdm-installed-applications'
  | 'agent-check-in'
  | 'agent-policy-application'
  | 'advisory-findings'
  | 'homebrew-inventory'
  | 'mdm-device-information'
  | 'agent-device-facts'
  | 'agent-custom-attribute'
export type ExceptionState = 'active' | 'expired' | 'revoked'
export type ExceptionScope = 'device' | 'cohort'
// The exception a rule honoured. A cohort exception names its device group.
export interface ExceptionRef {
  id: string
  expiresAt: string
  scope: ExceptionScope
  groupId: string | null
}

export interface Rule {
  id: string
  name?: string
  fact: string
  expect: 'true'
  collected: boolean
  switchedOff: boolean
  authoredOnly?: true
}
export interface Policy {
  id: string
  platform: string
  version: number
  rules: Rule[]
}
export interface Evidence {
  source: Source
  observedAt: string
  ageSeconds: number
  expiresAt?: string
  osVersion?: string
  restrictedApp?: { bundleId: string; name?: string }
  observed: boolean | null
}
export interface OSVersionBounds {
  minimumOSVersion?: string
  maximumOSVersion?: string
}
export interface RuleResult extends OSVersionBounds {
  ruleId: string
  fact: string
  expected: 'true'
  state: RuleState
  reason: Reason
  evidence: Evidence[]
  exception: ExceptionRef | null
  catalogueMinimumOSVersion?: string
  graceEndsAt?: string
  // The check policies that require this rule for the device, each once.
  // Empty means the platform default requires it.
  sources: string[]
}
// A compliance check policy, with the revision a verdict was evaluated under.
export interface AppliedPolicy {
  id: string
  name: string
  revision: number
}
export interface Verdict {
  state: State
  reason: Reason
  policyId: string
  policyVersion: number
  evaluatedAt: string
  lastSeenAt: string | null
  rules: RuleResult[]
  // Empty means the platform default (every check) applied.
  appliedPolicies: AppliedPolicy[]
}
export type RemediationStatus =
  'pending' | 'retrying' | 'exhausted' | 'answered' | 'expired'

export interface RemediationEpisode {
  readonly episodeId: string
  readonly policyId: string
  readonly policyName: string
  readonly policyRevision: number
  readonly scriptId: string
  readonly scriptRevision: number
  readonly attempts: number
  readonly retryCap: number
  readonly status: RemediationStatus
  readonly startedAt: string
  readonly lastAttemptAt: string
  readonly lastOutcome?: string
  readonly lastExitCode?: number
}

export interface Device {
  deviceName?: string | null
  logicalName?: string | null
  modelName?: string | null
  serialNumber?: string | null
  enrolmentId: string
  deviceId: string | null
  platform: string
  modelFamily: string | null
  osVersion: string | null
  verdict: Verdict
  remediationStatus?: RemediationStatus
}
export interface Counts {
  compliant: number
  nonCompliant: number
  stale: number
  unknown: number
  evaluationError: number
}
export interface Bounds {
  factMaxAgeSeconds: number
  offlineNonCompliantSeconds: number
  exceptionMaximumSeconds: number
}
// One platform's Owner-set update delay (iOS and iPadOS, or macOS). delayDays
// is null while none is set: that platform's OS currency then has no reference
// and no delay is assumed.
export interface UpdateDelay {
  delayDays: number | null
  changedBy: string | null
  changedAt: string | null
  maximumDays: number
}
export type IOSUpdateDelay = UpdateDelay
export type MacOSUpdateDelay = UpdateDelay
export interface Fleet extends Bounds {
  dailyHistory?: FleetTrendRead
  asOf: string
  complete: boolean
  counts: Counts
  policies: Policy[]
  iosUpdateDelay: IOSUpdateDelay
  macosUpdateDelay: MacOSUpdateDelay
  devices: Device[]
  cohortExceptions: CohortExceptionRecord[]
}
export interface ExceptionRecord {
  id: string
  policyId: string
  ruleId: string
  grantedBy: string
  grantedAt: string
  expiresAt: string
  revokedBy: string | null
  revokedAt: string | null
  state: ExceptionState
}
// A cohort exception sets one rule of one policy aside for every member of a
// static device group's revision pinned at grant. groupName is the group's
// current name. groupChanged: the group has a later revision (or a dynamic
// rule), so the exception covers no device until an Owner re-grants it.
export interface CohortExceptionRecord {
  id: string
  groupId: string
  groupName: string
  groupRevision: number
  groupChanged: boolean
  policyId: string
  ruleId: string
  grantedBy: string
  grantedAt: string
  expiresAt: string
  revokedBy: string | null
  revokedAt: string | null
  state: ExceptionState
}
export interface RuleSwitch {
  policyId: string
  ruleId: string
  switchedOff: boolean
  changedBy: string
  changedAt: string
}
export interface InvalidDeclaration {
  readonly class: 'activation' | 'configuration' | 'asset' | 'management'
  readonly identifier: string
  readonly observedAt: string
  readonly focusKey: string
}

export type CommandLineToolsEvidence = { readonly collectedAt: string } & (
  | { readonly state: 'installed'; readonly version: string | null }
  | { readonly state: 'not-installed'; readonly version: null }
)

export interface DeviceView extends Bounds {
  asOf: string
  device: Device
  policy: Policy
  exceptions: ExceptionRecord[]
  invalidDeclaration?: InvalidDeclaration
  commandLineTools?: CommandLineToolsEvidence
  remediations?: readonly RemediationEpisode[]
}

const states: readonly string[] = [
  'compliant',
  'non-compliant',
  'stale',
  'unknown',
  'evaluation-error',
]
const ruleStates: readonly string[] = [
  ...states,
  'excepted',
  'not-applicable',
  'switched-off',
  'unsupported',
]
const reasons: readonly string[] = [
  'satisfied',
  'value-mismatch',
  'grace-period',
  'fact-stale',
  'fact-missing',
  'fact-invalid',
  'fact-not-collected',
  'source-conflict',
  'excepted',
  'device-offline',
  'never-seen',
  'not-applicable',
  'switched-off',
  'reference-missing',
  'evaluation-failed',
]
const sources: readonly string[] = [
  'mdm-security-info',
  'mdm-device-information',
  'agent-device-facts',
  'agent-custom-attribute',
  'ddm-status',
  'mdm-os-observation',
  'mdm-installed-applications',
  'agent-check-in',
  'agent-policy-application',
  'advisory-findings',
  'homebrew-inventory',
]
const exceptionStates: readonly string[] = ['active', 'expired', 'revoked']
const remediationStatuses: readonly string[] = [
  'pending',
  'retrying',
  'exhausted',
  'answered',
  'expired',
]
const identifierPattern = /^[a-z][a-z0-9-]{0,62}$/u
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
const expiryPattern = /^\d{4}-\d{2}-\d{2}T([01]\d|2[0-3]):[0-5]\d:[0-5]\dZ$/u

export function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
// exact rejects a non-object and any member outside the documented set, so a
// new server field cannot be silently ignored by a console that never saw it.
export function exact(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  const present = Object.keys(record)
  if (
    !keys.every((key) => Object.hasOwn(record, key)) ||
    present.some((key) => !keys.includes(key) && !optional.includes(key))
  )
    return fail()
  return record
}
export function timestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
export function whole(value: unknown): value is number {
  return Number.isSafeInteger(value) && (value as number) >= 0
}
export function identifier(value: unknown): value is string {
  return typeof value === 'string' && identifierPattern.test(value)
}
export function uuid(value: unknown): value is string {
  return typeof value === 'string' && uuidPattern.test(value)
}
function optionalText(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}
export function list<T>(value: unknown, parse: (value: unknown) => T): T[] {
  return Array.isArray(value) ? value.map(parse) : fail()
}

export function parseRule(value: unknown): Rule {
  const v = exact(
    value,
    ['id', 'fact', 'expect', 'collected', 'switchedOff'],
    ['name', 'authoredOnly'],
  )
  if (
    !identifier(v.id) ||
    !identifier(v.fact) ||
    (Object.hasOwn(v, 'name') &&
      (typeof v.name !== 'string' || v.name === '')) ||
    v.expect !== 'true' ||
    typeof v.collected !== 'boolean' ||
    typeof v.switchedOff !== 'boolean' ||
    (v.authoredOnly !== undefined && v.authoredOnly !== true)
  )
    return fail()
  return v as unknown as Rule
}
export function parsePolicy(value: unknown): Policy {
  const v = exact(value, ['id', 'platform', 'version', 'rules'])
  if (
    !identifier(v.id) ||
    !identifier(v.platform) ||
    !whole(v.version) ||
    v.version < 1
  )
    return fail()
  return {
    id: v.id,
    platform: v.platform,
    version: v.version,
    rules: list(v.rules, parseRule),
  }
}
export const osVersionBoundKeys = [
  'minimumOSVersion',
  'maximumOSVersion',
] as const
const bundleIDPattern = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/u

export function isBundleID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.trim() === value &&
    bundleIDPattern.test(value)
  )
}

const osVersionPattern = /^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$/u

export function isOSVersion(value: unknown): value is string {
  return typeof value === 'string' && osVersionPattern.test(value)
}

export function parseOSVersionBounds(
  value: Record<string, unknown>,
  selected: boolean,
): OSVersionBounds {
  const { minimumOSVersion, maximumOSVersion } = value
  if (minimumOSVersion === undefined && maximumOSVersion === undefined)
    return {}
  if (!selected || !isOSVersion(minimumOSVersion)) return fail()
  if (maximumOSVersion === undefined) return { minimumOSVersion }
  if (!isOSVersion(maximumOSVersion)) return fail()
  return { minimumOSVersion, maximumOSVersion }
}

export function parseEvidence(value: unknown): Evidence {
  const v = exact(
    value,
    ['source', 'observedAt', 'ageSeconds', 'observed'],
    ['expiresAt', 'osVersion', 'restrictedApp'],
  )
  if (
    !sources.includes(v.source as string) ||
    !timestamp(v.observedAt) ||
    !whole(v.ageSeconds) ||
    (v.expiresAt !== undefined && !timestamp(v.expiresAt)) ||
    (v.osVersion !== undefined &&
      (v.source !== 'mdm-os-observation' ||
        !isOSVersion(v.osVersion) ||
        v.observed === null)) ||
    !(v.observed === null || typeof v.observed === 'boolean')
  )
    return fail()
  if (v.restrictedApp !== undefined) {
    const app = exact(v.restrictedApp, ['bundleId'], ['name'])
    if (
      v.source !== 'mdm-installed-applications' ||
      v.observed !== false ||
      !isBundleID(app.bundleId) ||
      (app.name !== undefined && typeof app.name !== 'string')
    )
      return fail()
  }
  return v as unknown as Evidence
}
export interface ScopedPostureRule {
  ruleId: string
  state: RuleState
  reason: Reason
  evidence: Evidence[]
  sources: string[]
  exceptionExpiresAt?: string
}

export interface ScopedPostureDevice {
  enrolmentId: string
  deviceId: string | null
  platform: string
  policyId: string
  policyVersion: number
  state: State
  reason: Reason
  checkPolicies: AppliedPolicy[]
  rules: ScopedPostureRule[]
}

export interface ScopedDevicePosture {
  complete: boolean
  devices: ScopedPostureDevice[]
}

export function parseScopedDevicePosture(value: unknown): ScopedDevicePosture {
  const snapshot = exact(value, ['complete', 'devices'])
  if (typeof snapshot.complete !== 'boolean') return fail()
  const devices = list(snapshot.devices, (value): ScopedPostureDevice => {
    const v = exact(value, [
      'enrolmentId',
      'deviceId',
      'platform',
      'policyId',
      'policyVersion',
      'state',
      'reason',
      'checkPolicies',
      'rules',
    ])
    if (
      !(uuid(v.enrolmentId) || (v.enrolmentId === '' && uuid(v.deviceId))) ||
      !(v.deviceId === null || uuid(v.deviceId)) ||
      !identifier(v.platform) ||
      !identifier(v.policyId) ||
      !whole(v.policyVersion) ||
      v.policyVersion < 1 ||
      !states.includes(v.state as string) ||
      !reasons.includes(v.reason as string)
    )
      return fail()
    const checkPolicies = list(v.checkPolicies, parseAppliedPolicy)
    return {
      enrolmentId: v.enrolmentId,
      deviceId: v.deviceId,
      platform: v.platform,
      policyId: v.policyId,
      policyVersion: v.policyVersion,
      state: v.state as State,
      reason: v.reason as Reason,
      checkPolicies,
      rules: list(v.rules, (value): ScopedPostureRule => {
        const keys = ['ruleId', 'state', 'reason', 'evidence', 'sources']
        if (
          value !== null &&
          typeof value === 'object' &&
          Object.hasOwn(value, 'exceptionExpiresAt')
        )
          keys.push('exceptionExpiresAt')
        const rule = exact(value, keys)
        if (
          !identifier(rule.ruleId) ||
          !ruleStates.includes(rule.state as string) ||
          !reasons.includes(rule.reason as string) ||
          (rule.state === 'unsupported') !==
            (rule.reason === 'fact-not-collected') ||
          (rule.exceptionExpiresAt !== undefined &&
            !timestamp(rule.exceptionExpiresAt))
        )
          return fail()
        return {
          ruleId: rule.ruleId,
          state: rule.state as RuleState,
          reason: rule.reason as Reason,
          evidence: list(rule.evidence, parseEvidence),
          sources: refs(rule.sources, checkPolicies).map((policy) => policy.id),
          ...(rule.exceptionExpiresAt === undefined
            ? {}
            : { exceptionExpiresAt: rule.exceptionExpiresAt }),
        }
      }),
    }
  })
  return { complete: snapshot.complete, devices }
}

// refs resolves indexes into the response's checkPolicies table; an index
// outside it is a malformed response.
function refs(
  value: unknown,
  table: readonly AppliedPolicy[],
): AppliedPolicy[] {
  return list(value, (item) => {
    if (!whole(item) || item >= table.length) return fail()
    return table[item]!
  })
}
function parseExceptionRef(value: unknown): ExceptionRef {
  const e = exact(value, ['id', 'expiresAt', 'scope', 'groupId'])
  if (
    !uuid(e.id) ||
    !timestamp(e.expiresAt) ||
    // A cohort exception names its group; a device exception names none.
    !(
      (e.scope === 'device' && e.groupId === null) ||
      (e.scope === 'cohort' && uuid(e.groupId))
    )
  )
    return fail()
  return {
    id: e.id,
    expiresAt: e.expiresAt,
    scope: e.scope as ExceptionScope,
    groupId: e.groupId as string | null,
  }
}
// ruleResult checks the members both reads send and how they travel together.
function ruleResult(
  v: Record<string, unknown>,
  exception: ExceptionRef | null,
  rest: Pick<RuleResult, 'fact' | 'evidence' | 'sources'>,
): RuleResult {
  if (
    !identifier(v.ruleId) ||
    !ruleStates.includes(v.state as string) ||
    !reasons.includes(v.reason as string)
  )
    return fail()
  // An excepted rule names its exception; no other state carries one.
  if ((v.state === 'excepted') !== (exception !== null)) return fail()
  // A rule that does not apply says so as its reason, and nothing else does.
  if ((v.state === 'not-applicable') !== (v.reason === 'not-applicable'))
    return fail()
  // A rule switched off by the Owner says so as its reason, and nothing else.
  if ((v.state === 'switched-off') !== (v.reason === 'switched-off'))
    return fail()
  if ((v.state === 'unsupported') !== (v.reason === 'fact-not-collected'))
    return fail()
  // A rule that could not be evaluated says so, and nothing else does.
  if ((v.state === 'evaluation-error') !== (v.reason === 'evaluation-failed'))
    return fail()
  if (v.reason === 'grace-period' && v.state !== 'unknown') return fail()
  return {
    ruleId: v.ruleId,
    fact: rest.fact,
    expected: 'true',
    state: v.state as RuleState,
    reason: v.reason as Reason,
    evidence: rest.evidence,
    exception,
    sources: rest.sources,
  }
}
export function parseRuleResult(
  value: unknown,
  table: readonly AppliedPolicy[] = [],
): RuleResult {
  const v = exact(
    value,
    [
      'ruleId',
      'fact',
      'expected',
      'state',
      'reason',
      'evidence',
      'exception',
      'sources',
    ],
    [...osVersionBoundKeys, 'catalogueMinimumOSVersion', 'graceEndsAt'],
  )
  if (!identifier(v.fact) || v.expected !== 'true') return fail()
  const bounds = parseOSVersionBounds(v, v.ruleId === 'os-current')
  const floor = v.catalogueMinimumOSVersion
  const deadline = v.graceEndsAt
  if (
    v.reason === 'grace-period' ? !timestamp(deadline) : deadline !== undefined
  )
    return fail()
  if (
    floor !== undefined &&
    (bounds.minimumOSVersion === undefined || !isOSVersion(floor))
  )
    return fail()
  return {
    ...ruleResult(
      v,
      v.exception === null ? null : parseExceptionRef(v.exception),
      {
        fact: v.fact,
        evidence: list(v.evidence, parseEvidence),
        sources: refs(v.sources, table).map((policy) => policy.id),
      },
    ),
    ...bounds,
    ...(floor === undefined ? {} : { catalogueMinimumOSVersion: floor }),
    ...(timestamp(deadline) ? { graceEndsAt: deadline } : {}),
  }
}
// The fleet read leaves out of each device what the rest of its response
// gives; these fill it back in, so a fleet device is a Device like any other.
interface FleetTables {
  readonly asOf: string
  readonly policies: readonly Policy[]
  readonly checkPolicies: readonly AppliedPolicy[]
  readonly exceptions: readonly ExceptionRef[]
}
function parseFleetEvidence(value: unknown, asOf: string): Evidence {
  const v = exact(value, ['source', 'observedAt', 'observed'])
  if (!timestamp(v.observedAt)) return fail()
  const elapsed = Date.parse(asOf) - Date.parse(v.observedAt)
  return parseEvidence({
    ...v,
    ageSeconds: Math.max(0, Math.floor(elapsed / 1000)),
  })
}
// A fleet rule result names its exception, by index, only when it has one. The
// check policies behind a rule are on the device read alone.
function parseFleetRuleResult(
  value: unknown,
  policy: Policy,
  tables: FleetTables,
): RuleResult {
  const excepted =
    value !== null &&
    typeof value === 'object' &&
    Object.hasOwn(value, 'exception')
  const v = exact(value, [
    'ruleId',
    'state',
    'reason',
    'evidence',
    ...(excepted ? ['exception'] : []),
  ])
  const rule = policy.rules.find((candidate) => candidate.id === v.ruleId)
  if (rule === undefined) return fail()
  if (
    excepted &&
    (!whole(v.exception) || v.exception >= tables.exceptions.length)
  )
    return fail()
  return ruleResult(
    v,
    excepted ? tables.exceptions[v.exception as number]! : null,
    {
      fact: rule.fact,
      evidence: list(v.evidence, (item) =>
        parseFleetEvidence(item, tables.asOf),
      ),
      sources: [],
    },
  )
}
export function parseAppliedPolicy(value: unknown): AppliedPolicy {
  const v = exact(value, ['id', 'name', 'revision'])
  if (
    !uuid(v.id) ||
    typeof v.name !== 'string' ||
    v.name === '' ||
    !whole(v.revision) ||
    v.revision < 1
  )
    return fail()
  return { id: v.id, name: v.name, revision: v.revision }
}
// verdict checks the members both reads send.
function verdict(
  v: Record<string, unknown>,
  rest: Pick<Verdict, 'policyVersion' | 'evaluatedAt' | 'rules'>,
  table: readonly AppliedPolicy[],
): Verdict {
  if (
    !states.includes(v.state as string) ||
    !reasons.includes(v.reason as string) ||
    !identifier(v.policyId) ||
    !(v.lastSeenAt === null || timestamp(v.lastSeenAt)) ||
    // A device with no verdict never carries another state's reason.
    (v.state === 'evaluation-error' && v.reason !== 'evaluation-failed')
  )
    return fail()
  return {
    state: v.state as State,
    reason: v.reason as Reason,
    policyId: v.policyId,
    policyVersion: rest.policyVersion,
    evaluatedAt: rest.evaluatedAt,
    lastSeenAt: v.lastSeenAt as string | null,
    rules: rest.rules,
    appliedPolicies: refs(v.appliedPolicies, table),
  }
}
export function parseVerdict(
  value: unknown,
  table: readonly AppliedPolicy[] = [],
): Verdict {
  const v = exact(value, [
    'state',
    'reason',
    'policyId',
    'policyVersion',
    'evaluatedAt',
    'lastSeenAt',
    'rules',
    'appliedPolicies',
  ])
  if (!whole(v.policyVersion) || !timestamp(v.evaluatedAt)) return fail()
  return verdict(
    v,
    {
      policyVersion: v.policyVersion,
      evaluatedAt: v.evaluatedAt,
      rules: list(v.rules, (rule) => parseRuleResult(rule, table)),
    },
    table,
  )
}
function parseFleetVerdict(value: unknown, tables: FleetTables): Verdict {
  const v = exact(value, [
    'state',
    'reason',
    'policyId',
    'lastSeenAt',
    'rules',
    'appliedPolicies',
  ])
  const policy = tables.policies.find(
    (candidate) => candidate.id === v.policyId,
  )
  if (policy === undefined) return fail()
  return verdict(
    v,
    {
      policyVersion: policy.version,
      evaluatedAt: tables.asOf,
      rules: list(v.rules, (rule) =>
        parseFleetRuleResult(rule, policy, tables),
      ),
    },
    tables.checkPolicies,
  )
}
export function parseDevice(
  value: unknown,
  table: readonly AppliedPolicy[] = [],
): Device {
  return device(value, (item) => parseVerdict(item, table))
}
function device(
  value: unknown,
  readVerdict: (value: unknown) => Verdict,
): Device {
  const v = exact(
    value,
    [
      'enrolmentId',
      'deviceId',
      'platform',
      'modelFamily',
      'osVersion',
      'verdict',
    ],
    [
      'deviceName',
      'logicalName',
      'modelName',
      'serialNumber',
      'remediationStatus',
    ],
  )
  if (
    !(uuid(v.enrolmentId) || (v.enrolmentId === '' && uuid(v.deviceId))) ||
    !(v.deviceId === null || uuid(v.deviceId)) ||
    !identifier(v.platform) ||
    [v.deviceName, v.logicalName, v.modelName, v.serialNumber].some(
      (value) => value !== undefined && !optionalText(value),
    ) ||
    (v.remediationStatus !== undefined &&
      !remediationStatuses.includes(v.remediationStatus as string)) ||
    !optionalText(v.modelFamily) ||
    !optionalText(v.osVersion)
  )
    return fail()
  return {
    enrolmentId: v.enrolmentId,
    deviceId: v.deviceId as string | null,
    platform: v.platform,
    ...('deviceName' in v ? { deviceName: v.deviceName as string | null } : {}),
    ...('logicalName' in v
      ? { logicalName: v.logicalName as string | null }
      : {}),
    ...('modelName' in v ? { modelName: v.modelName as string | null } : {}),
    ...('serialNumber' in v
      ? { serialNumber: v.serialNumber as string | null }
      : {}),
    ...(v.remediationStatus === undefined
      ? {}
      : { remediationStatus: v.remediationStatus as RemediationStatus }),
    modelFamily: v.modelFamily as string | null,
    osVersion: v.osVersion as string | null,
    verdict: readVerdict(v.verdict),
  }
}
function parseBounds(v: Record<string, unknown>): Bounds {
  if (
    !whole(v.factMaxAgeSeconds) ||
    !whole(v.offlineNonCompliantSeconds) ||
    !whole(v.exceptionMaximumSeconds) ||
    v.factMaxAgeSeconds < 1 ||
    v.exceptionMaximumSeconds < 1
  )
    return fail()
  return {
    factMaxAgeSeconds: v.factMaxAgeSeconds,
    offlineNonCompliantSeconds: v.offlineNonCompliantSeconds,
    exceptionMaximumSeconds: v.exceptionMaximumSeconds,
  }
}
const boundKeys = [
  'factMaxAgeSeconds',
  'offlineNonCompliantSeconds',
  'exceptionMaximumSeconds',
] as const
export function parseUpdateDelay(value: unknown): UpdateDelay {
  const v = exact(value, ['delayDays', 'changedBy', 'changedAt', 'maximumDays'])
  if (
    !whole(v.maximumDays) ||
    v.maximumDays < 1 ||
    !(
      v.delayDays === null ||
      (whole(v.delayDays) && v.delayDays <= v.maximumDays)
    ) ||
    !(v.changedBy === null || uuid(v.changedBy)) ||
    !(v.changedAt === null || timestamp(v.changedAt)) ||
    // Who and when travel together, and a delay always has both.
    (v.changedBy === null) !== (v.changedAt === null) ||
    (v.delayDays !== null && v.changedBy === null)
  )
    return fail()
  return {
    delayDays: v.delayDays as number | null,
    changedBy: v.changedBy as string | null,
    changedAt: v.changedAt as string | null,
    maximumDays: v.maximumDays,
  }
}
export const parseIOSUpdateDelay = parseUpdateDelay
export const parseMacOSUpdateDelay = parseUpdateDelay
function parseUpdateDelayResponse(
  value: unknown,
  key: 'iosUpdateDelay' | 'macosUpdateDelay',
): UpdateDelay {
  const v = exact(value, ['schemaVersion', key])
  if (v.schemaVersion !== 1) return fail()
  const setting = parseUpdateDelay(v[key])
  // The response to a set always carries the delay it set.
  if (setting.delayDays === null) return fail()
  return setting
}
export function parseIOSUpdateDelayResponse(value: unknown): IOSUpdateDelay {
  return parseUpdateDelayResponse(value, 'iosUpdateDelay')
}
export function parseMacOSUpdateDelayResponse(
  value: unknown,
): MacOSUpdateDelay {
  return parseUpdateDelayResponse(value, 'macosUpdateDelay')
}
// One page of the fleet read. counts cover the whole fleet and come only with
// the first page.
type FleetPage = Omit<Fleet, 'counts'> & {
  counts: Counts | null
  nextCursor: string | null
}
const countDevices = (devices: readonly Device[]): Counts => {
  const tally = (state: State) =>
    devices.filter((device) => device.verdict.state === state).length
  return {
    compliant: tally('compliant'),
    nonCompliant: tally('non-compliant'),
    stale: tally('stale'),
    unknown: tally('unknown'),
    evaluationError: tally('evaluation-error'),
  }
}
export function parseFleet(value: unknown): Fleet {
  const { counts, nextCursor, ...page } = parseFleetPage(value)
  return counts === null || nextCursor !== null ? fail() : { ...page, counts }
}
function parseFleetPage(value: unknown): FleetPage {
  const v = exact(
    value,
    [
      'schemaVersion',
      'asOf',
      'complete',
      'nextCursor',
      'counts',
      'policies',
      'checkPolicies',
      'iosUpdateDelay',
      'macosUpdateDelay',
      'devices',
      'exceptions',
      'cohortExceptions',
      ...boundKeys,
    ],
    ['dailyHistory'],
  )
  if (
    v.schemaVersion !== 1 ||
    !timestamp(v.asOf) ||
    typeof v.complete !== 'boolean' ||
    (v.nextCursor !== null && typeof v.nextCursor !== 'string')
  )
    return fail()
  const tables: FleetTables = {
    asOf: v.asOf,
    policies: list(v.policies, parsePolicy),
    checkPolicies: list(v.checkPolicies, parseAppliedPolicy),
    exceptions: list(v.exceptions, parseExceptionRef),
  }
  const devices = list(v.devices, (item) =>
    device(item, (value) => parseFleetVerdict(value, tables)),
  )
  // The counts are disjoint and cover the listed devices, and exactly those
  // when no page follows.
  let counts: Counts | null = null
  if (v.counts !== null) {
    const listed = countDevices(devices)
    const states = Object.keys(listed) as (keyof Counts)[]
    const c = exact(v.counts, states)
    for (const state of states) {
      const total = c[state]
      if (
        !whole(total) ||
        (v.nextCursor === null
          ? total !== listed[state]
          : total < listed[state])
      )
        return fail()
    }
    counts = c as unknown as Counts
  }
  return {
    asOf: v.asOf,
    complete: v.complete,
    nextCursor: v.nextCursor,
    counts,
    policies: [...tables.policies],
    iosUpdateDelay: parseIOSUpdateDelay(v.iosUpdateDelay),
    macosUpdateDelay: parseMacOSUpdateDelay(v.macosUpdateDelay),
    devices,
    cohortExceptions: list(v.cohortExceptions, parseCohortExceptionRecord),
    ...(v.dailyHistory === undefined
      ? {}
      : {
          dailyHistory: parseFleetTrendRead(v.dailyHistory, ['posture']),
        }),
    ...parseBounds(v),
  }
}
export function parseExceptionRecord(value: unknown): ExceptionRecord {
  const v = exact(value, [
    'id',
    'policyId',
    'ruleId',
    'grantedBy',
    'grantedAt',
    'expiresAt',
    'revokedBy',
    'revokedAt',
    'state',
  ])
  if (
    !uuid(v.id) ||
    !identifier(v.policyId) ||
    !identifier(v.ruleId) ||
    !uuid(v.grantedBy) ||
    !timestamp(v.grantedAt) ||
    !timestamp(v.expiresAt) ||
    !(v.revokedBy === null || uuid(v.revokedBy)) ||
    !(v.revokedAt === null || timestamp(v.revokedAt)) ||
    !exceptionStates.includes(v.state as string) ||
    (v.revokedAt === null) !== (v.revokedBy === null) ||
    (v.state === 'revoked') !== (v.revokedAt !== null)
  )
    return fail()
  return v as unknown as ExceptionRecord
}
export function parseCohortExceptionRecord(
  value: unknown,
): CohortExceptionRecord {
  const v = exact(value, [
    'id',
    'groupId',
    'groupName',
    'groupRevision',
    'groupChanged',
    'policyId',
    'ruleId',
    'grantedBy',
    'grantedAt',
    'expiresAt',
    'revokedBy',
    'revokedAt',
    'state',
  ])
  if (
    !uuid(v.id) ||
    !uuid(v.groupId) ||
    typeof v.groupName !== 'string' ||
    !whole(v.groupRevision) ||
    v.groupRevision < 1 ||
    typeof v.groupChanged !== 'boolean' ||
    !identifier(v.policyId) ||
    !identifier(v.ruleId) ||
    !uuid(v.grantedBy) ||
    !timestamp(v.grantedAt) ||
    !timestamp(v.expiresAt) ||
    !(v.revokedBy === null || uuid(v.revokedBy)) ||
    !(v.revokedAt === null || timestamp(v.revokedAt)) ||
    !exceptionStates.includes(v.state as string) ||
    (v.revokedAt === null) !== (v.revokedBy === null) ||
    (v.state === 'revoked') !== (v.revokedAt !== null)
  )
    return fail()
  return v as unknown as CohortExceptionRecord
}
export function parseCohortExceptionResponse(
  value: unknown,
): CohortExceptionRecord {
  const v = exact(value, ['schemaVersion', 'exception'])
  if (v.schemaVersion !== 1) return fail()
  return parseCohortExceptionRecord(v.exception)
}
function parseCommandLineTools(
  value: unknown,
  asOf: string,
  bounds: Bounds,
): CommandLineToolsEvidence {
  const { state, version, collectedAt } = exact(value, [
    'state',
    'version',
    'collectedAt',
  ])
  if (!timestamp(collectedAt) || !collectedAt.endsWith('Z')) return fail()
  const age = Date.parse(asOf) - Date.parse(collectedAt)
  if (age < 0 || age > bounds.factMaxAgeSeconds * 1_000) return fail()
  if (state === 'not-installed' && version === null)
    return { state, version, collectedAt }
  if (
    state === 'installed' &&
    (version === null ||
      (typeof version === 'string' &&
        /^[0-9]+(?:\.[0-9]+)*(?![\s\S])/u.test(version)))
  )
    return { state, version, collectedAt }
  return fail()
}

function parseRemediationEpisode(value: unknown): RemediationEpisode {
  const v = exact(
    value,
    [
      'episodeId',
      'policyId',
      'policyName',
      'policyRevision',
      'scriptId',
      'scriptRevision',
      'attempts',
      'retryCap',
      'status',
      'startedAt',
      'lastAttemptAt',
    ],
    ['lastOutcome', 'lastExitCode'],
  )
  if (
    !uuid(v.episodeId) ||
    !uuid(v.policyId) ||
    typeof v.policyName !== 'string' ||
    v.policyName === '' ||
    !whole(v.policyRevision) ||
    v.policyRevision < 1 ||
    !uuid(v.scriptId) ||
    !whole(v.scriptRevision) ||
    v.scriptRevision < 1 ||
    !whole(v.retryCap) ||
    v.retryCap > managedScriptLimits.retryCountMaximum ||
    !whole(v.attempts) ||
    v.attempts < 1 ||
    v.attempts > v.retryCap + 1 ||
    !remediationStatuses.includes(v.status as string) ||
    !timestamp(v.startedAt) ||
    !timestamp(v.lastAttemptAt) ||
    (v.lastOutcome !== undefined &&
      (typeof v.lastOutcome !== 'string' || v.lastOutcome === '')) ||
    (v.lastExitCode !== undefined && !Number.isSafeInteger(v.lastExitCode))
  )
    return fail()
  return {
    episodeId: v.episodeId,
    policyId: v.policyId,
    policyName: v.policyName,
    policyRevision: v.policyRevision,
    scriptId: v.scriptId,
    scriptRevision: v.scriptRevision,
    attempts: v.attempts,
    retryCap: v.retryCap,
    status: v.status as RemediationStatus,
    startedAt: v.startedAt,
    lastAttemptAt: v.lastAttemptAt,
    ...(v.lastOutcome === undefined
      ? {}
      : { lastOutcome: v.lastOutcome as string }),
    ...(v.lastExitCode === undefined
      ? {}
      : { lastExitCode: v.lastExitCode as number }),
  }
}

export function parseDeviceView(value: unknown): DeviceView {
  const v = exact(
    value,
    [
      'schemaVersion',
      'asOf',
      'device',
      'policy',
      'exceptions',
      'checkPolicies',
      ...boundKeys,
    ],
    ['invalidDeclaration', 'commandLineTools', 'remediations'],
  )
  if (v.schemaVersion !== 1 || !timestamp(v.asOf)) return fail()
  const checkPolicies = list(v.checkPolicies, parseAppliedPolicy)
  const device = parseDevice(v.device, checkPolicies)
  const bounds = parseBounds(v)
  let commandLineTools: CommandLineToolsEvidence | undefined
  if (Object.hasOwn(v, 'commandLineTools')) {
    if (device.platform !== 'macos' || device.deviceId === null) return fail()
    commandLineTools = parseCommandLineTools(v.commandLineTools, v.asOf, bounds)
  }
  let remediations: RemediationEpisode[] | undefined
  if (Object.hasOwn(v, 'remediations')) {
    if (device.platform !== 'macos' || device.deviceId === null) return fail()
    remediations = list(v.remediations, parseRemediationEpisode)
  }
  let invalidDeclaration: InvalidDeclaration | undefined
  if (Object.hasOwn(v, 'invalidDeclaration')) {
    const item = exact(v.invalidDeclaration, [
      'class',
      'identifier',
      'observedAt',
      'focusKey',
    ])
    if (
      device.enrolmentId === '' ||
      (item.class !== 'activation' &&
        item.class !== 'configuration' &&
        item.class !== 'asset' &&
        item.class !== 'management') ||
      !isDeclarationIdentifier(item.identifier) ||
      !isDeclarationObservedAt(item.observedAt) ||
      !isDeclarationFocusKey(item.focusKey)
    )
      return fail()
    invalidDeclaration = {
      class: item.class,
      identifier: item.identifier,
      observedAt: item.observedAt,
      focusKey: item.focusKey,
    }
  }
  return {
    asOf: v.asOf,
    device,
    policy: parsePolicy(v.policy),
    exceptions: list(v.exceptions, parseExceptionRecord),
    ...(invalidDeclaration === undefined ? {} : { invalidDeclaration }),
    ...(commandLineTools === undefined ? {} : { commandLineTools }),
    ...(remediations === undefined ? {} : { remediations }),
    ...bounds,
  }
}
export function parseRuleSwitchResponse(value: unknown): RuleSwitch {
  const v = exact(value, ['schemaVersion', 'switch'])
  if (v.schemaVersion !== 1) return fail()
  const s = exact(v.switch, [
    'policyId',
    'ruleId',
    'switchedOff',
    'changedBy',
    'changedAt',
  ])
  if (
    !identifier(s.policyId) ||
    !identifier(s.ruleId) ||
    typeof s.switchedOff !== 'boolean' ||
    !uuid(s.changedBy) ||
    !timestamp(s.changedAt)
  )
    return fail()
  return s as unknown as RuleSwitch
}
export function parseExceptionResponse(value: unknown): ExceptionRecord {
  const v = exact(value, ['schemaVersion', 'exception'])
  if (v.schemaVersion !== 1) return fail()
  return parseExceptionRecord(v.exception)
}

// expiryFor turns a calendar date into the end of that day in UTC, the only
// expiry form the server accepts. A malformed date is refused here.
export function expiryFor(date: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}$/u.test(date)) return null
  const expiry = `${date}T23:59:59Z`
  return expiryPattern.test(expiry) && Number.isFinite(Date.parse(expiry))
    ? expiry
    : null
}

const devicesPath = '/api/v1/posture/devices'
const iosUpdateDelayPath = '/api/v1/posture/ios-update-delay'
const macosUpdateDelayPath = '/api/v1/posture/macos-update-delay'
const policiesPath = '/api/v1/posture/policies'
const cohortExceptionsPath = '/api/v1/posture/cohort-exceptions'

export async function request<T>(
  method: 'GET' | 'POST',
  path: string,
  parse: (value: unknown) => T,
  body?: unknown,
): Promise<T> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  let response: Response
  try {
    response = await fetch(path, {
      method,
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      // Grants, revocations, switches and the update delays refuse an
      // Idempotency-Key: a repeat is a 409.
      headers: {
        'X-CSRF-Token': csrf,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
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

// Counts and asOf belong to the same server snapshot. A device may join,
// leave or change state between that read and a later page.
export function loadFleet(signal?: AbortSignal): Promise<Fleet> {
  return readFleetPages(new URLSearchParams(), signal)
}

export const posturePageSize = adminLimits.pageItems

export async function loadPosturePage(previous?: {
  cursor: string
  first: Fleet
}) {
  const cursor = previous?.cursor
  const page = await request(
    'GET',
    cursor === undefined
      ? devicesPath
      : devicesPath + '?' + new URLSearchParams({ cursor }),
    parseFleetPage,
  )
  if (
    cursor !== undefined &&
    page.nextCursor !== null &&
    page.nextCursor <= cursor
  )
    return fail()
  const counts = previous?.first.counts ?? page.counts
  if (counts === null) return fail()
  const { nextCursor, ...data } = page
  return {
    fleet:
      previous === undefined
        ? { ...data, counts }
        : { ...previous.first, devices: data.devices },
    nextCursor,
  }
}

export type PostureTarget = ['deviceId' | 'enrolmentId', string]

// A normal Devices view joins one agent page and one MDM page. Keep
// subsequent batches within the same URL budget as those first two pages.
export async function loadVisiblePosture(
  targets: readonly PostureTarget[],
  signal?: AbortSignal,
) {
  const batch = Math.min(adminLimits.pageItems * 2, postureLimits.fleetDevices)
  // A compliance overview can span several directory pages. The sets
  // are independent, but follow a shortened response's own cursor in order.
  const reads: Promise<Fleet>[] = []
  for (let start = 0; start < targets.length; start += batch) {
    signal?.throwIfAborted()
    reads.push(
      readFleetPages(
        new URLSearchParams(targets.slice(start, start + batch)),
        signal,
      ),
    )
  }
  const devices = new Map<string, Device>()
  for (const page of await Promise.all(reads)) {
    if (!page.complete) return fail()
    for (const device of page.devices) devices.set(device.enrolmentId, device)
  }
  return { devices: [...devices.values()], complete: true }
}

// The first page owns fleet-wide counts, history and policies. Only the
// detailed verdicts for the bounded compliance roster need further reads.
export async function loadCompliancePosture(roster: Promise<PostureTarget[]>) {
  const { fleet, nextCursor } = await loadPosturePage()
  if (nextCursor === null) return fleet
  const selected = await loadVisiblePosture(await roster)
  return { ...fleet, ...selected }
}

async function readFleetPages(
  params: URLSearchParams,
  signal?: AbortSignal,
): Promise<Fleet> {
  const path = () =>
    params.size === 0 ? devicesPath : `${devicesPath}?${params}`
  const first = await request('GET', path(), parseFleetPage)
  if (first.counts === null) return fail()
  const { nextCursor, ...fleet } = first
  if (nextCursor === null) return { ...fleet, counts: first.counts }
  const devices = [...first.devices]
  let { complete } = first
  let cursor: string | null = nextCursor
  while (cursor !== null) {
    signal?.throwIfAborted()
    params.set('cursor', cursor)
    const page: FleetPage = await request('GET', path(), parseFleetPage)
    // A cursor that does not advance would read the same page forever.
    if (page.nextCursor !== null && page.nextCursor <= cursor) return fail()
    devices.push(...page.devices)
    complete = page.complete
    cursor = page.nextCursor
  }
  return { ...fleet, complete, devices, counts: first.counts }
}
export const loadDevice = (enrolmentId: string) =>
  request('GET', `${devicesPath}/${enrolmentId}`, parseDeviceView)
export const grantException = (
  enrolmentId: string,
  ruleId: string,
  expiresAt: string,
) =>
  request(
    'POST',
    `${devicesPath}/${enrolmentId}/exceptions`,
    parseExceptionResponse,
    { ruleId, expiresAt },
  )
export const revokeException = (enrolmentId: string, exceptionId: string) =>
  request(
    'POST',
    `${devicesPath}/${enrolmentId}/exceptions/${exceptionId}/revoke`,
    parseExceptionResponse,
    {},
  )
export interface CohortPreview {
  schemaVersion: 1
  groupId: string
  groupRevision: number
  memberCount: number
}
export function parseCohortPreview(value: unknown): CohortPreview {
  const v = exact(value, [
    'schemaVersion',
    'groupId',
    'groupRevision',
    'memberCount',
  ])
  if (
    v.schemaVersion !== 1 ||
    !uuid(v.groupId) ||
    !whole(v.groupRevision) ||
    v.groupRevision < 1 ||
    !whole(v.memberCount)
  )
    throw new Error('Invalid cohort preview')
  return v as unknown as CohortPreview
}
export const previewCohortException = (groupId: string) =>
  request(
    'GET',
    `${cohortExceptionsPath}/preview/${groupId}`,
    parseCohortPreview,
  )

// grantCohortException sets one rule of one policy aside for every member of
// one device group until expiresAt.
export const grantCohortException = (
  groupId: string,
  groupRevision: number,
  policyId: string,
  ruleId: string,
  expiresAt: string,
) =>
  request('POST', cohortExceptionsPath, parseCohortExceptionResponse, {
    groupId,
    groupRevision,
    policyId,
    ruleId,
    expiresAt,
  })
export const revokeCohortException = (exceptionId: string) =>
  request(
    'POST',
    `${cohortExceptionsPath}/${exceptionId}/revoke`,
    parseCohortExceptionResponse,
    {},
  )
// setRuleSwitch switches one rule off (or back on) across its whole policy.
export const setRuleSwitch = (
  policyId: string,
  ruleId: string,
  switchedOff: boolean,
) =>
  request(
    'POST',
    `${policiesPath}/${policyId}/rules/${ruleId}/switch`,
    parseRuleSwitchResponse,
    { switchedOff },
  )
// setIOSUpdateDelay sets the iOS and iPadOS update delay in whole days.
export const setIOSUpdateDelay = (delayDays: number) =>
  request('POST', iosUpdateDelayPath, parseIOSUpdateDelayResponse, {
    delayDays,
  })
// setMacOSUpdateDelay sets the macOS update delay in whole days.
export const setMacOSUpdateDelay = (delayDays: number) =>
  request('POST', macosUpdateDelayPath, parseMacOSUpdateDelayResponse, {
    delayDays,
  })
