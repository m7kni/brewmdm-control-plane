import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface EffectivePolicySource {
  readonly policyRevision: number
  readonly selector: 'fleet' | 'device' | 'group'
  readonly group: { readonly id: string; readonly name: string } | null
  readonly brewfiles: readonly { readonly id: string; readonly name: string }[]
}

export interface EffectivePolicyEntry {
  readonly path: string
  readonly value: unknown
  readonly source: EffectivePolicySource
}

/** A term of the baseline that the device's platform does not take. */
export interface EffectivePolicyOmission {
  readonly path: string
  readonly value: unknown
  readonly reason: 'platform-unsupported'
}

export interface EffectivePolicyTapTrust {
  readonly supported: boolean
  readonly unsupportedReason: TapTrustUnsupportedReason | null
  readonly delivered: boolean
  readonly taps: readonly {
    readonly identity: string
    readonly remote: string
    readonly sources: readonly TapTrustSource[]
    readonly brewfiles: EffectivePolicySource['brewfiles']
  }[]
  readonly refused: readonly {
    readonly identity: string
    readonly reason: TapTrustRefusal
  }[]
  readonly report: {
    readonly state: 'verified' | 'unavailable'
    readonly observedAt: string
    readonly receivedAt: string
    readonly appliedTaps: readonly string[] | null
  } | null
}

const tapTrustUnsupportedReasons = [
  'agent-not-ready',
  'mac-not-proven',
  'pairing-withdrawn',
  'token-contested',
  'enrolment-changed',
  'link-not-verified',
] as const
export type TapTrustUnsupportedReason =
  (typeof tapTrustUnsupportedReasons)[number]

const tapTrustSources = ['allowed-policy', 'delivered-brewfile'] as const
export type TapTrustSource = (typeof tapTrustSources)[number]

const tapTrustRefusals = [
  'remote-absent',
  'remote-unreadable',
  'remote-not-public',
  'remote-conflict',
  'limit-reached',
] as const
export type TapTrustRefusal = (typeof tapTrustRefusals)[number]

export interface EffectivePolicyExplanation {
  readonly deviceId: string
  readonly baselineRevision: number
  readonly effectiveRevision: number | null
  readonly lastAcknowledgedAt: string | null
  readonly source: EffectivePolicySource
  readonly entries: readonly EffectivePolicyEntry[]
  readonly omitted: readonly EffectivePolicyOmission[]
  readonly tapTrust: EffectivePolicyTapTrust
}

export function createEffectivePolicyApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  return {
    async explain(deviceId: string): Promise<EffectivePolicyExplanation> {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await request(
          `/api/v1/devices/${encodeURIComponent(deviceId)}/effective-policy`,
          {
            headers: { 'X-CSRF-Token': csrf },
            credentials: 'same-origin',
            redirect: 'error',
          },
        )
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      try {
        return parseEffectivePolicyExplanation(await response.json())
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
    },
  }
}

export function parseEffectivePolicyExplanation(
  value: unknown,
): EffectivePolicyExplanation {
  // The server leaves `omitted` out when the device takes the whole baseline.
  const sparse = typeof value === 'object' && value !== null
  const explanation = closedRecord(value, [
    ...(sparse && 'omitted' in value ? ['omitted'] : []),
    'deviceId',
    'baselineRevision',
    'effectiveRevision',
    'lastAcknowledgedAt',
    'source',
    'entries',
    'tapTrust',
  ])
  if (
    explanation === null ||
    !canonicalUUID(explanation.deviceId) ||
    !positive(explanation.baselineRevision) ||
    !nullablePositive(explanation.effectiveRevision) ||
    !nullableTimestamp(explanation.lastAcknowledgedAt) ||
    !Array.isArray(explanation.entries) ||
    !(explanation.omitted === undefined || Array.isArray(explanation.omitted))
  )
    throw ConsoleAPIError.invalidResponse()
  const entries = explanation.entries.map(parseEffectivePolicyEntry)
  if (new Set(entries.map((entry) => entry.path)).size !== entries.length)
    throw ConsoleAPIError.invalidResponse()
  return {
    deviceId: explanation.deviceId,
    baselineRevision: explanation.baselineRevision,
    effectiveRevision: explanation.effectiveRevision,
    lastAcknowledgedAt: explanation.lastAcknowledgedAt,
    source: parseEffectivePolicySource(explanation.source),
    entries,
    omitted: (explanation.omitted ?? []).map(parseOmission),
    tapTrust: parseTapTrust(explanation.tapTrust),
  }
}

function parseTapTrust(value: unknown): EffectivePolicyTapTrust {
  const trust = closedRecord(value, [
    'supported',
    'unsupportedReason',
    'delivered',
    'taps',
    'refused',
    'report',
  ])
  if (
    trust === null ||
    typeof trust.supported !== 'boolean' ||
    typeof trust.delivered !== 'boolean' ||
    !Array.isArray(trust.taps) ||
    !Array.isArray(trust.refused)
  )
    throw ConsoleAPIError.invalidResponse()
  const unsupportedReason =
    tapTrustUnsupportedReasons.find(
      (known) => known === trust.unsupportedReason,
    ) ?? null
  if (
    unsupportedReason !== trust.unsupportedReason ||
    trust.supported !== (unsupportedReason === null)
  )
    throw ConsoleAPIError.invalidResponse()
  const taps = trust.taps.map(parseTrustedTap)
  const refused = trust.refused.map(parseRefusedTap)
  const identities = [...taps, ...refused].map((tap) => tap.identity)
  if (new Set(identities).size !== identities.length)
    throw ConsoleAPIError.invalidResponse()
  return {
    supported: trust.supported,
    unsupportedReason,
    delivered: trust.delivered,
    taps,
    refused,
    report: parseTapTrustReport(trust.report),
  }
}

function parseTrustedTap(
  value: unknown,
): EffectivePolicyTapTrust['taps'][number] {
  const tap = closedRecord(value, [
    'identity',
    'remote',
    'sources',
    'brewfiles',
  ])
  if (
    tap === null ||
    !nonEmptyString(tap.identity) ||
    !nonEmptyString(tap.remote) ||
    !tap.remote.startsWith('https://') ||
    !Array.isArray(tap.sources) ||
    tap.sources.length === 0 ||
    !tap.sources.every(
      (source): source is TapTrustSource =>
        tapTrustSources.find((known) => known === source) !== undefined,
    ) ||
    !Array.isArray(tap.brewfiles)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    identity: tap.identity,
    remote: tap.remote,
    sources: tap.sources,
    brewfiles: tap.brewfiles.map(parseEffectivePolicyBrewfile),
  }
}

function parseRefusedTap(
  value: unknown,
): EffectivePolicyTapTrust['refused'][number] {
  const tap = closedRecord(value, ['identity', 'reason'])
  const reason = tapTrustRefusals.find((known) => known === tap?.reason)
  if (tap === null || !nonEmptyString(tap.identity) || reason === undefined)
    throw ConsoleAPIError.invalidResponse()
  return { identity: tap.identity, reason }
}

function parseTapTrustReport(
  value: unknown,
): EffectivePolicyTapTrust['report'] {
  if (value === null) return null
  const report = closedRecord(value, [
    'state',
    'observedAt',
    'receivedAt',
    'appliedTaps',
  ])
  if (
    report === null ||
    (report.state !== 'verified' && report.state !== 'unavailable') ||
    !timestamp(report.observedAt) ||
    !timestamp(report.receivedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  const applied = report.appliedTaps
  if (
    applied !== null &&
    !(Array.isArray(applied) && applied.every(nonEmptyString))
  )
    throw ConsoleAPIError.invalidResponse()
  if ((report.state === 'verified') !== (applied !== null))
    throw ConsoleAPIError.invalidResponse()
  return {
    state: report.state,
    observedAt: report.observedAt,
    receivedAt: report.receivedAt,
    appliedTaps: applied,
  }
}

function parseEffectivePolicyEntry(value: unknown): EffectivePolicyEntry {
  const entry = closedRecord(value, ['path', 'value', 'source'])
  if (entry === null || !nonEmptyString(entry.path))
    throw ConsoleAPIError.invalidResponse()
  return {
    path: entry.path,
    value: entry.value,
    source: parseEffectivePolicySource(entry.source),
  }
}

function parseOmission(value: unknown): EffectivePolicyOmission {
  const omission = closedRecord(value, ['path', 'value', 'reason'])
  if (
    omission === null ||
    !nonEmptyString(omission.path) ||
    omission.reason !== 'platform-unsupported'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    path: omission.path,
    value: omission.value,
    reason: omission.reason,
  }
}

function parseEffectivePolicySource(value: unknown): EffectivePolicySource {
  const source = closedRecord(value, [
    'policyRevision',
    'selector',
    'group',
    'brewfiles',
  ])
  if (
    source === null ||
    !positive(source.policyRevision) ||
    !selector(source.selector) ||
    !Array.isArray(source.brewfiles)
  )
    throw ConsoleAPIError.invalidResponse()
  const brewfiles = source.brewfiles.map(parseEffectivePolicyBrewfile)
  if (
    new Set(brewfiles.map((brewfile) => brewfile.id)).size !== brewfiles.length
  )
    throw ConsoleAPIError.invalidResponse()
  const group = parseEffectivePolicyGroup(source.group)
  if ((source.selector === 'group') !== (group !== null))
    throw ConsoleAPIError.invalidResponse()
  return {
    policyRevision: source.policyRevision,
    selector: source.selector,
    group,
    brewfiles,
  }
}

function parseEffectivePolicyGroup(
  value: unknown,
): EffectivePolicySource['group'] {
  if (value === null) return null
  const group = closedRecord(value, ['id', 'name'])
  if (group === null || !canonicalUUID(group.id) || !nonEmptyString(group.name))
    throw ConsoleAPIError.invalidResponse()
  return { id: group.id, name: group.name }
}

function parseEffectivePolicyBrewfile(
  value: unknown,
): EffectivePolicySource['brewfiles'][number] {
  const brewfile = closedRecord(value, ['id', 'name'])
  if (
    brewfile === null ||
    !canonicalUUID(brewfile.id) ||
    !nonEmptyString(brewfile.name)
  )
    throw ConsoleAPIError.invalidResponse()
  return { id: brewfile.id, name: brewfile.name }
}

function positive(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}
function nullablePositive(value: unknown): value is number | null {
  return value === null || positive(value)
}
function nullableTimestamp(value: unknown): value is string | null {
  return value === null || timestamp(value)
}
function timestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.test(
      value,
    ) &&
    Number.isFinite(Date.parse(value))
  )
}

function canonicalUUID(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}

function selector(value: unknown): value is EffectivePolicySource['selector'] {
  return value === 'fleet' || value === 'device' || value === 'group'
}

function nonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}

function closedRecord(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return null
  const actual = Object.keys(value).sort()
  const expected = [...keys].sort()
  return actual.length === expected.length &&
    actual.every((key, index) => key === expected[index])
    ? (value as Record<string, unknown>)
    : null
}
