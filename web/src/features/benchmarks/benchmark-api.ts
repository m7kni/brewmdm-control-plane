import {
  exact,
  fail,
  identifier,
  list,
  parseAppliedPolicy,
  parseRuleResult,
  request,
  timestamp,
  uuid,
  whole,
  type AppliedPolicy,
  type RuleResult,
  type RuleState,
} from '../mdm-posture/posture-api'
import { ruleStateLabels } from '../mdm-posture/presentation'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type Disposition = 'enforceable' | 'check-only' | 'unsupported'

export interface BenchmarkSummary {
  title: string
  revision: string
  release: string
  baseline: { id: string; os: string; version: string }
  counts: { enforceable: number; checkOnly: number; unsupported: number }
}
export interface BenchmarkImport {
  id: string
  baselineId: string
  version: number
  revision: string
  checkPolicyId: string
  checkPolicyName: string
  checkPolicyRetired: boolean
  // The policy revision the import made, and the one the policy is at now.
  checkPolicyRevision: number
  checkPolicyCurrentRevision: number
  importedBy: string
  importedAt: string
}
// A shipped release the server does not offer, with the code that says why.
export interface RefusedRelease {
  name: string
  code: string
}
export interface BenchmarkCatalogueRelease extends BenchmarkSummary {
  latestImportVersion: number
  hasLiveImport: boolean
}
export interface BenchmarkCatalogue {
  releases: BenchmarkCatalogueRelease[]
  refusedReleases: RefusedRelease[]
  imports: BenchmarkImport[]
  nextCursor: string | null
}
export interface FilePin {
  path: string
  blob: string
}
export interface BenchmarkSource {
  project: string
  repository: string
  release: string
  commit: string
  baseline: FilePin
  licence: { id: string; url: string; file: FilePin }
  credits: FilePin
}
export interface PostureBinding {
  policyId: string
  policyVersion: number
  ruleId: string
  fact: string
}
export interface BenchmarkConfiguration {
  family: string
  schema: string
  payloadType: string
  keys: { path: string; boolean: boolean }[]
}
export interface BenchmarkRule {
  id: string
  path: string
  disposition: Disposition
  reason: string
  configuration: BenchmarkConfiguration | null
  posture: PostureBinding | null
  missing: string | null
}
export interface BenchmarkDetail extends BenchmarkSummary {
  shipped: boolean
  source: BenchmarkSource
  attribution: string
  rules: BenchmarkRule[]
}
export interface FleetRule {
  id: string
  states: Partial<Record<RuleState, number>>
  unavailable: number
  // Macs on another macOS version than the reviewed one.
  notApplicable: number
}
export interface BenchmarkFleet {
  revision: string
  asOf: string
  macs: number
  rules: FleetRule[]
}
export type EvidenceKind =
  'verdict' | 'unavailable' | 'not-applicable' | 'coverage-gap'
export interface DeviceRule {
  id: string
  disposition: Disposition
  evidence: EvidenceKind
  unavailable: string | null
  result: RuleResult | null
}
export interface BenchmarkDevice {
  revision: string
  enrolmentId: string
  asOf: string
  checkPolicies: AppliedPolicy[]
  rules: DeviceRule[]
}

const identityPattern = /^sha256:[0-9a-f]{64}$/u
const dispositions: readonly string[] = [
  'enforceable',
  'check-only',
  'unsupported',
]
const evidenceKinds: readonly string[] = [
  'verdict',
  'unavailable',
  'not-applicable',
  'coverage-gap',
]

function text(value: unknown): string {
  return typeof value === 'string' && value !== '' ? value : fail()
}
function flag(value: unknown): boolean {
  return typeof value === 'boolean' ? value : fail()
}
function count(value: unknown): number {
  return whole(value) ? value : fail()
}
function positive(value: unknown): number {
  return whole(value) && value >= 1 ? value : fail()
}
function identity(value: unknown): string {
  return typeof value === 'string' && identityPattern.test(value)
    ? value
    : fail()
}
function id(value: unknown): string {
  return uuid(value) ? value : fail()
}
function time(value: unknown): string {
  return timestamp(value) ? value : fail()
}
function disposition(value: unknown): Disposition {
  return dispositions.includes(value as string)
    ? (value as Disposition)
    : fail()
}
function pin(value: unknown): FilePin {
  const v = exact(value, ['path', 'blob'])
  return { path: text(v.path), blob: text(v.blob) }
}

const summaryKeys = ['title', 'revision', 'release', 'baseline', 'counts']
function summaryFrom(v: Record<string, unknown>): BenchmarkSummary {
  const baseline = exact(v.baseline, ['id', 'os', 'version'])
  const counts = exact(v.counts, ['enforceable', 'checkOnly', 'unsupported'])
  return {
    title: text(v.title),
    revision: identity(v.revision),
    release: text(v.release),
    baseline: {
      id: text(baseline.id),
      os: text(baseline.os),
      version: text(baseline.version),
    },
    counts: {
      enforceable: count(counts.enforceable),
      checkOnly: count(counts.checkOnly),
      unsupported: count(counts.unsupported),
    },
  }
}
export function parseImport(value: unknown): BenchmarkImport {
  const v = exact(value, [
    'id',
    'baselineId',
    'version',
    'revision',
    'checkPolicyId',
    'checkPolicyName',
    'checkPolicyRetired',
    'checkPolicyRevision',
    'checkPolicyCurrentRevision',
    'importedBy',
    'importedAt',
  ])
  return {
    id: id(v.id),
    baselineId: text(v.baselineId),
    version: positive(v.version),
    revision: identity(v.revision),
    checkPolicyId: id(v.checkPolicyId),
    checkPolicyName: text(v.checkPolicyName),
    checkPolicyRetired: flag(v.checkPolicyRetired),
    checkPolicyRevision: positive(v.checkPolicyRevision),
    checkPolicyCurrentRevision: positive(v.checkPolicyCurrentRevision),
    importedBy: id(v.importedBy),
    importedAt: time(v.importedAt),
  }
}
export function parseCatalogue(value: unknown): BenchmarkCatalogue {
  const v = exact(value, [
    'schemaVersion',
    'releases',
    'refusedReleases',
    'imports',
    'nextCursor',
  ])
  if (v.schemaVersion !== 1) return fail()
  return {
    releases: list(v.releases, (item) => {
      const release = exact(item, [
        ...summaryKeys,
        'latestImportVersion',
        'hasLiveImport',
      ])
      return {
        ...summaryFrom(release),
        latestImportVersion: count(release.latestImportVersion),
        hasLiveImport: flag(release.hasLiveImport),
      }
    }),
    refusedReleases: list(v.refusedReleases, (item) => {
      const refused = exact(item, ['name', 'code'])
      return { name: text(refused.name), code: text(refused.code) }
    }),
    imports: list(v.imports, parseImport),
    nextCursor: v.nextCursor === null ? null : text(v.nextCursor),
  }
}
function parseBinding(value: unknown): PostureBinding {
  const v = exact(value, ['policyId', 'policyVersion', 'ruleId', 'fact'])
  if (!identifier(v.policyId) || !identifier(v.ruleId) || !identifier(v.fact))
    return fail()
  return {
    policyId: v.policyId,
    policyVersion: positive(v.policyVersion),
    ruleId: v.ruleId,
    fact: v.fact,
  }
}
function parseConfiguration(value: unknown): BenchmarkConfiguration {
  const v = exact(value, ['family', 'schema', 'payloadType', 'keys', 'target'])
  exact(v.target, [
    'os',
    'osVersion',
    'channel',
    'enrollment',
    'scope',
    'supervised',
  ])
  return {
    family: text(v.family),
    schema: text(v.schema),
    payloadType: text(v.payloadType),
    keys: list(v.keys, (item) => {
      const key = exact(item, ['path', 'boolean'])
      return { path: text(key.path), boolean: flag(key.boolean) }
    }),
  }
}
// A rule's outputs must be the ones its disposition allows: a rule that claims
// a check or a setting it does not carry is drift, never shown as covered.
export function parseBenchmarkRule(value: unknown): BenchmarkRule {
  const v = exact(value, [
    'id',
    'path',
    'blob',
    'checkId',
    'disposition',
    'reason',
    'configuration',
    'posture',
    'missing',
  ])
  if (v.checkId !== null) text(v.checkId)
  text(v.blob)
  const rule: BenchmarkRule = {
    id: text(v.id),
    path: text(v.path),
    disposition: disposition(v.disposition),
    reason: text(v.reason),
    configuration:
      v.configuration === null ? null : parseConfiguration(v.configuration),
    posture: v.posture === null ? null : parseBinding(v.posture),
    missing: v.missing === null ? null : text(v.missing),
  }
  if (
    (rule.posture !== null) !== (rule.disposition !== 'unsupported') ||
    (rule.configuration !== null) !== (rule.disposition === 'enforceable') ||
    (rule.missing !== null) !== (rule.disposition === 'unsupported')
  )
    return fail()
  return rule
}
export function parseDetail(value: unknown): BenchmarkDetail {
  const outer = exact(value, ['schemaVersion', 'benchmark'])
  if (outer.schemaVersion !== 1) return fail()
  const v = exact(outer.benchmark, [
    ...summaryKeys,
    'shipped',
    'source',
    'attribution',
    'scope',
    'rules',
  ])
  const source = exact(v.source, [
    'project',
    'repository',
    'release',
    'commit',
    'baseline',
    'licence',
    'credits',
  ])
  const licence = exact(source.licence, ['id', 'url', 'file'])
  exact(v.scope, ['kind', 'name'])
  return {
    ...summaryFrom(v),
    shipped: flag(v.shipped),
    source: {
      project: text(source.project),
      repository: text(source.repository),
      release: text(source.release),
      commit: text(source.commit),
      baseline: pin(source.baseline),
      licence: {
        id: text(licence.id),
        url: text(licence.url),
        file: pin(licence.file),
      },
      credits: pin(source.credits),
    },
    attribution: text(v.attribution),
    rules: list(v.rules, parseBenchmarkRule),
  }
}
export function parseFleetReport(value: unknown): BenchmarkFleet {
  const v = exact(value, ['schemaVersion', 'revision', 'asOf', 'macs', 'rules'])
  if (v.schemaVersion !== 1) return fail()
  return {
    revision: identity(v.revision),
    asOf: time(v.asOf),
    macs: count(v.macs),
    rules: list(v.rules, (item) => {
      const rule = exact(item, ['id', 'states', 'unavailable', 'notApplicable'])
      if (rule.states === null || typeof rule.states !== 'object') return fail()
      const states: Partial<Record<RuleState, number>> = {}
      for (const [state, total] of Object.entries(rule.states)) {
        if (!Object.hasOwn(ruleStateLabels, state)) return fail()
        states[state as RuleState] = count(total)
      }
      return {
        id: text(rule.id),
        states,
        unavailable: count(rule.unavailable),
        notApplicable: count(rule.notApplicable),
      }
    }),
  }
}
export function parseDeviceReport(value: unknown): BenchmarkDevice {
  const v = exact(value, [
    'schemaVersion',
    'revision',
    'enrolmentId',
    'rules',
    'asOf',
    'checkPolicies',
  ])
  if (v.schemaVersion !== 1) return fail()
  const checkPolicies = list(v.checkPolicies, parseAppliedPolicy)
  return {
    revision: identity(v.revision),
    enrolmentId: id(v.enrolmentId),
    asOf: time(v.asOf),
    checkPolicies,
    rules: list(v.rules, (item) => {
      const unavailable =
        item !== null &&
        typeof item === 'object' &&
        Object.hasOwn(item, 'unavailable')
      const rule = exact(item, [
        'id',
        'disposition',
        'reason',
        'posture',
        'evidence',
        'result',
        ...(unavailable ? ['unavailable'] : []),
      ])
      if (!evidenceKinds.includes(rule.evidence as string)) return fail()
      const evidence = rule.evidence as EvidenceKind
      if (rule.posture !== null) parseBinding(rule.posture)
      const result =
        rule.result === null
          ? null
          : parseRuleResult(rule.result, checkPolicies)
      // Only a verdict carries a result, and only a missing one says why.
      if (
        (result !== null) !== (evidence === 'verdict') ||
        unavailable !== (evidence === 'unavailable')
      )
        return fail()
      return {
        id: text(rule.id),
        disposition: disposition(rule.disposition),
        evidence,
        unavailable: unavailable ? text(rule.unavailable) : null,
        result,
      }
    }),
  }
}
export function parseImportResponse(value: unknown): BenchmarkImport {
  const v = exact(value, ['schemaVersion', 'import'])
  if (v.schemaVersion !== 1) return fail()
  return parseImport(v.import)
}

const basePath = '/api/v1/posture/benchmarks'
const revisionPath = (revision: string) =>
  `${basePath}/revisions/${identity(revision).slice('sha256:'.length)}`

export const loadCatalogue = (cursor: string | null = null) =>
  request(
    'GET',
    cursor === null
      ? basePath
      : `${basePath}?${new URLSearchParams({ cursor })}`,
    parseCatalogue,
  )
export const loadDetail = (revision: string) =>
  request('GET', revisionPath(revision), parseDetail)
export const loadFleetReport = (revision: string) =>
  request('GET', `${revisionPath(revision)}/fleet`, parseFleetReport)
export const loadDeviceReport = (revision: string, enrolmentId: string) =>
  request(
    'GET',
    `${revisionPath(revision)}/devices/${id(enrolmentId)}`,
    parseDeviceReport,
  )
export const importBenchmark = (revision: string, checkPolicyName: string) =>
  request('POST', `${basePath}/imports`, parseImportResponse, {
    revision,
    checkPolicyName,
  })

// The rendered configuration profile, for the existing group assignment.
export async function loadConfiguration(revision: string): Promise<Uint8Array> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  let response: Response
  try {
    response = await fetch(`${revisionPath(revision)}/configuration`, {
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: { 'X-CSRF-Token': csrf },
    })
  } catch (error) {
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (
    response.headers.get('Content-Type') !== 'application/x-apple-aspen-config'
  )
    return fail()
  return new Uint8Array(await response.arrayBuffer())
}
