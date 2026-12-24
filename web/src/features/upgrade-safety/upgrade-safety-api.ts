import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/session-elevation'

export const upgradeSafetyStates = {
  evaluating: 'Evaluating',
  'deferred-blocking-process': 'Deferred by a blocking app',
  'deferred-quiet-hours': 'Deferred during quiet hours',
  'notification-grace': 'Waiting after notification',
  ready: 'Ready',
  'detection-unavailable': 'Blocking-app detection unavailable',
  'deadline-blocked-detection-unavailable':
    'Deadline reached; blocking-app detection unavailable',
  'deadline-forced': 'Deadline reached; wait ended',
  started: 'Start reported',
  'superseded-policy-changed': 'Superseded by a policy change',
  'cancelled-requirement-removed': 'Requirement removed',
  'superseded-operation-invalidated': 'Offer no longer valid',
} as const

export const upgradeDeadlineDispositions = {
  'not-reached': 'Not reached when reported',
  'blocked-detection-unavailable': 'Blocked when deadline was reached',
  forced: 'Wait ended at deadline',
} as const

export const blockingProcessEvidenceLabels = {
  present: 'Blocking app reported',
  'detection-unavailable': 'Unknown - detection unavailable',
  'not-known': 'Unknown from this report',
} as const

export interface UpgradeDeferral {
  readonly deferralId: string
  readonly deviceId: string
  readonly deviceName: string
  readonly packageKind: 'formula' | 'cask'
  readonly packageIdentity: string
  readonly targetVersion: string
  readonly state: keyof typeof upgradeSafetyStates
  readonly deadlineAt: string | null
  readonly deadlineDisposition: keyof typeof upgradeDeadlineDispositions
  readonly deferralCount: number
  readonly blockingProcessEvidence: keyof typeof blockingProcessEvidenceLabels
  readonly offerLeaseElapsed: boolean | null
  readonly acceptedAt: string
}

export interface UpgradeDeferralPage {
  readonly items: readonly UpgradeDeferral[]
  readonly truncated: boolean
  readonly asOf: string
}

export function createUpgradeSafetyApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  return {
    async deferrals(signal?: AbortSignal): Promise<UpgradeDeferralPage> {
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      let response: Response
      try {
        response = await request('/api/v1/policy/upgrade-deferrals', {
          method: 'GET',
          headers: { 'X-CSRF-Token': csrf },
          credentials: 'same-origin',
          redirect: 'error',
          signal,
        })
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      let value: unknown
      try {
        value = await response.json()
      } catch {
        throw ConsoleAPIError.invalidResponse()
      }
      if (
        !exactKeys(value, ['items', 'truncated', 'asOf']) ||
        !Array.isArray(value.items) ||
        typeof value.truncated !== 'boolean' ||
        !timestamp(value.asOf)
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        items: value.items.map(parseItem),
        truncated: value.truncated,
        asOf: value.asOf,
      }
    },
  }
}

const itemKeys = [
  'deferralId',
  'deviceId',
  'deviceName',
  'packageKind',
  'packageIdentity',
  'targetVersion',
  'state',
  'deadlineAt',
  'deadlineDisposition',
  'deferralCount',
  'blockingProcessEvidence',
  'offerLeaseElapsed',
  'acceptedAt',
] as const satisfies readonly (keyof UpgradeDeferral)[]

function parseItem(value: unknown): UpgradeDeferral {
  if (!exactKeys(value, itemKeys)) throw ConsoleAPIError.invalidResponse()
  const {
    deferralId,
    deviceId,
    deviceName,
    packageKind,
    packageIdentity,
    targetVersion,
    state,
    deadlineAt,
    deadlineDisposition,
    deferralCount,
    blockingProcessEvidence,
    offerLeaseElapsed,
    acceptedAt,
  } = value
  if (
    !uuid(deferralId) ||
    !uuid(deviceId) ||
    !text(deviceName) ||
    (packageKind !== 'formula' && packageKind !== 'cask') ||
    !text(packageIdentity) ||
    !text(targetVersion) ||
    !knownKey(state, upgradeSafetyStates) ||
    !knownKey(deadlineDisposition, upgradeDeadlineDispositions) ||
    !knownKey(blockingProcessEvidence, blockingProcessEvidenceLabels) ||
    (offerLeaseElapsed !== null && typeof offerLeaseElapsed !== 'boolean') ||
    !timestamp(acceptedAt) ||
    typeof deferralCount !== 'number' ||
    !Number.isSafeInteger(deferralCount) ||
    deferralCount < 0 ||
    (deadlineAt !== null && !timestamp(deadlineAt)) ||
    (deadlineAt === null &&
      (deadlineDisposition !== 'not-reached' ||
        state === 'deadline-forced' ||
        state === 'deadline-blocked-detection-unavailable'))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    deferralId,
    deviceId,
    deviceName,
    packageKind,
    packageIdentity,
    targetVersion,
    state,
    deadlineAt,
    deadlineDisposition,
    deferralCount,
    blockingProcessEvidence,
    offerLeaseElapsed,
    acceptedAt,
  }
}

function exactKeys(
  value: unknown,
  keys: readonly string[],
): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).length === keys.length &&
    keys.every((key) => Object.hasOwn(value, key))
  )
}

function knownKey<T extends object>(
  value: unknown,
  choices: T,
): value is keyof T {
  return typeof value === 'string' && Object.hasOwn(choices, value)
}

function uuid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}

function text(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0
}

function timestamp(value: unknown): value is string {
  if (
    typeof value !== 'string' ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(value)
  )
    return false
  const parsed = new Date(value)
  return (
    Number.isFinite(parsed.getTime()) &&
    parsed.toISOString().slice(0, 19) === value.slice(0, 19)
  )
}
