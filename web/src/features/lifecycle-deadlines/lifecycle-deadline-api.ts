import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type LifecycleDeadlineStatus = 'supported' | 'unknown'
export interface LifecycleDeadlineDevice {
  readonly id: string
  readonly name: string
  readonly architecture: string
}
export interface LifecycleDeadlinePackage {
  readonly kind: 'cask'
  readonly identity: string
}
export interface LifecycleDeadline {
  readonly id:
    'macos-x86_64-tier-3' | 'macos-x86_64-removal' | 'unsigned-cask-removal'
  readonly title: string
  readonly deadlineMonth: string
  readonly status: LifecycleDeadlineStatus
  readonly summary: string
  readonly affectedDevices: readonly LifecycleDeadlineDevice[]
  readonly unknownDevices: readonly LifecycleDeadlineDevice[]
  readonly affectedPackages: readonly LifecycleDeadlinePackage[]
  readonly unknownPackages: readonly LifecycleDeadlinePackage[]
  readonly truncated: boolean
}
export type HomebrewPrefixObservationState =
  'present' | 'absent' | 'undetermined'
export interface HomebrewPrefixObservations {
  readonly optHomebrew: HomebrewPrefixObservationState
  readonly usrLocal: HomebrewPrefixObservationState
}
export interface PrefixDriftObservation {
  readonly observationId: string
  readonly collectedAt: string
  readonly acceptedAt: string
  readonly freshness: 'current' | 'stale' | 'future'
  readonly homebrewPrefixObservations?: HomebrewPrefixObservations
}
export interface PrefixDriftDevice {
  readonly id: string
  readonly name: string
  readonly observation: PrefixDriftObservation | null
}
// status names the classifier's capability, never a fleet-wide clean result.
export interface PrefixDrift {
  readonly status: 'supported'
  readonly summary: string
  readonly evaluatedAt: string
  readonly staleCutoff: string
  readonly policyRevision: number
  readonly affectedDevices: readonly PrefixDriftDevice[]
  readonly unknownDevices: readonly PrefixDriftDevice[]
  readonly truncated: boolean
}
export interface LifecycleDeadlineReport {
  readonly deadlines: readonly LifecycleDeadline[]
  readonly prefixDrift: PrefixDrift
}

export function createLifecycleDeadlineApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  return {
    async report(): Promise<LifecycleDeadlineReport> {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await request(
          '/api/v1/inventory/homebrew/lifecycle-deadlines',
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
        return parseLifecycleDeadlineReport((await response.json()) as unknown)
      } catch (error) {
        if (error instanceof ConsoleAPIError) throw error
        throw ConsoleAPIError.invalidResponse()
      }
    },
  }
}

export function parseLifecycleDeadlineReport(
  value: unknown,
): LifecycleDeadlineReport {
  if (
    !record(value) ||
    !Array.isArray(value.deadlines) ||
    !record(value.prefixDrift)
  )
    throw ConsoleAPIError.invalidResponse()
  if (value.deadlines.length !== 3) throw ConsoleAPIError.invalidResponse()
  const prefixDrift = parsePrefixDrift(value.prefixDrift)
  const deadlines = value.deadlines.map(parseDeadline)
  const ids = deadlines.map((item) => item.id).sort()
  if (
    ids.join(',') !==
    'macos-x86_64-removal,macos-x86_64-tier-3,unsigned-cask-removal'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    deadlines: deadlines.sort((left, right) =>
      left.deadlineMonth.localeCompare(right.deadlineMonth),
    ),
    prefixDrift,
  }
}

const prefixDriftKeys = [
  'status',
  'summary',
  'evaluatedAt',
  'staleCutoff',
  'policyRevision',
  'affectedDevices',
  'unknownDevices',
  'truncated',
]
function parsePrefixDrift(value: unknown): PrefixDrift {
  if (
    !exactKeys(value, prefixDriftKeys) ||
    value.status !== 'supported' ||
    !text(value.summary) ||
    !timestamp(value.evaluatedAt) ||
    !timestamp(value.staleCutoff) ||
    Date.parse(value.staleCutoff) >= Date.parse(value.evaluatedAt) ||
    !Number.isSafeInteger(value.policyRevision) ||
    (value.policyRevision as number) < 1 ||
    !Array.isArray(value.affectedDevices) ||
    !Array.isArray(value.unknownDevices) ||
    typeof value.truncated !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  const affectedDevices = value.affectedDevices.map(parsePrefixDriftDevice)
  const unknownDevices = value.unknownDevices.map(parsePrefixDriftDevice)
  // An affected row is exactly a current report of both prefixes present; any
  // other affected row is structurally inconsistent and refused.
  if (
    affectedDevices.some(
      (device) =>
        device.observation === null ||
        device.observation.freshness !== 'current' ||
        device.observation.homebrewPrefixObservations?.optHomebrew !==
          'present' ||
        device.observation.homebrewPrefixObservations.usrLocal !== 'present',
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    status: 'supported',
    summary: value.summary,
    evaluatedAt: value.evaluatedAt,
    staleCutoff: value.staleCutoff,
    policyRevision: value.policyRevision as number,
    affectedDevices,
    unknownDevices,
    truncated: value.truncated,
  }
}
function parsePrefixDriftDevice(value: unknown): PrefixDriftDevice {
  if (
    !exactKeys(value, ['id', 'name', 'observation']) ||
    !uuid(value.id) ||
    !text(value.name)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    id: value.id,
    name: value.name,
    observation:
      value.observation === null
        ? null
        : parsePrefixDriftObservation(value.observation),
  }
}
function parsePrefixDriftObservation(value: unknown): PrefixDriftObservation {
  const required = ['observationId', 'collectedAt', 'acceptedAt', 'freshness']
  const withPair = record(value) && 'homebrewPrefixObservations' in value
  if (
    !exactKeys(
      value,
      withPair ? [...required, 'homebrewPrefixObservations'] : required,
    ) ||
    !uuid(value.observationId) ||
    !timestamp(value.collectedAt) ||
    !timestamp(value.acceptedAt) ||
    !['current', 'stale', 'future'].includes(String(value.freshness))
  )
    throw ConsoleAPIError.invalidResponse()
  const observation = {
    observationId: value.observationId,
    collectedAt: value.collectedAt,
    acceptedAt: value.acceptedAt,
    freshness: value.freshness as PrefixDriftObservation['freshness'],
  }
  if (!withPair) return observation
  const pair = value.homebrewPrefixObservations
  if (
    !exactKeys(pair, ['optHomebrew', 'usrLocal']) ||
    !prefixState(pair.optHomebrew) ||
    !prefixState(pair.usrLocal)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...observation,
    homebrewPrefixObservations: {
      optHomebrew: pair.optHomebrew,
      usrLocal: pair.usrLocal,
    },
  }
}
function prefixState(value: unknown): value is HomebrewPrefixObservationState {
  return value === 'present' || value === 'absent' || value === 'undetermined'
}
function exactKeys(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  return (
    record(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  )
}
function timestamp(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-][0-9]{2}:[0-9]{2})$/.test(
      value,
    ) &&
    !Number.isNaN(Date.parse(value))
  )
}

function parseDeadline(value: unknown): LifecycleDeadline {
  if (
    !record(value) ||
    ![
      'macos-x86_64-tier-3',
      'macos-x86_64-removal',
      'unsigned-cask-removal',
    ].includes(String(value.id)) ||
    !text(value.title) ||
    !month(value.deadlineMonth) ||
    !['supported', 'unknown'].includes(String(value.status)) ||
    !text(value.summary) ||
    !Array.isArray(value.affectedDevices) ||
    !Array.isArray(value.unknownDevices) ||
    !Array.isArray(value.affectedPackages) ||
    !Array.isArray(value.unknownPackages) ||
    typeof value.truncated !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...(value as unknown as LifecycleDeadline),
    affectedDevices: value.affectedDevices.map(parseDevice),
    unknownDevices: value.unknownDevices.map(parseDevice),
    affectedPackages: value.affectedPackages.map(parsePackage),
    unknownPackages: value.unknownPackages.map(parsePackage),
  }
}
function parseDevice(value: unknown): LifecycleDeadlineDevice {
  if (
    !record(value) ||
    !uuid(value.id) ||
    !text(value.name) ||
    typeof value.architecture !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return value as unknown as LifecycleDeadlineDevice
}
function parsePackage(value: unknown): LifecycleDeadlinePackage {
  if (!record(value) || value.kind !== 'cask' || !text(value.identity))
    throw ConsoleAPIError.invalidResponse()
  return value as unknown as LifecycleDeadlinePackage
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
function text(value: unknown): value is string {
  return typeof value === 'string' && value !== ''
}
function month(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9]{4}-(0[1-9]|1[0-2])$/.test(value)
}
function uuid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      value,
    )
  )
}
