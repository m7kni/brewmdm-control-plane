import limits from '../../../api/admin-api-limits.v1.json' with { type: 'json' }
import {
  parseControlPlaneNodes,
  type ControlPlaneNodes,
} from '../features/system/nodes-api'
import { ConsoleAPIError } from '../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../lib/console-poll'
import { reportUnauthenticated } from '../lib/session-signal'
import { readCSRFCookie } from '../lib/csrf-cookie'
import { exactKeys } from '../lib/wire-json'

export interface EmergencyAccessEvent {
  readonly eventId: string
  readonly kind: 'sign-in' | 'confirmation'
  readonly occurredAt: string
}

export interface EmergencyAccessRead {
  readonly events: readonly EmergencyAccessEvent[]
  readonly hasMore: boolean
}

const emergencyAccessPath = '/api/v1/audit-events/emergency'

/** The exact retained emergency-use events awaiting acknowledgement. */
export async function getEmergencyAccessEvents(
  options?: ConsoleReadOptions,
): Promise<EmergencyAccessRead> {
  const response = await fetch(emergencyAccessPath, {
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: {
      Accept: 'application/json',
      'X-CSRF-Token': csrf(),
      ...consolePollHeaders(options?.background),
    },
  })
  if (!response.ok) throw await failedRead(response)
  const page: unknown = await response.json()
  if (
    !exactKeys(page, ['events', 'hasMore']) ||
    !Array.isArray(page.events) ||
    page.events.length > limits.pageItems ||
    typeof page.hasMore !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  const events = page.events.map((value): EmergencyAccessEvent => {
    const item: unknown = value
    if (
      !exactKeys(item, ['eventId', 'kind', 'occurredAt']) ||
      typeof item.eventId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(
        item.eventId,
      ) ||
      seen.has(item.eventId) ||
      (item.kind !== 'sign-in' && item.kind !== 'confirmation') ||
      typeof item.occurredAt !== 'string' ||
      !Number.isFinite(Date.parse(item.occurredAt))
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(item.eventId)
    return {
      eventId: item.eventId,
      kind: item.kind,
      occurredAt: item.occurredAt,
    }
  })
  return { events, hasMore: page.hasMore }
}

export async function acknowledgeEmergencyAccessEvent(eventId: string) {
  const response = await fetch(
    `${emergencyAccessPath}/${encodeURIComponent(eventId)}/acknowledge`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: { 'X-CSRF-Token': csrf() },
    },
  )
  if (response.status !== 204) throw await failedRead(response)
}

export interface AdvisoryProviderHealth {
  readonly provider: 'osv' | 'nvd' | 'epss' | 'kev'
  readonly status: 'healthy' | 'failing' | 'stale' | 'disabled'
  readonly lastAttemptAt: string | null
  readonly lastSuccessAt: string | null
  readonly advisoriesSeen: number
  readonly remedyPath: string
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) {
    reportUnauthenticated()
    throw ConsoleAPIError.fromHTTPStatus(401)
  }
  return value
}

// These two reads are the shell's heartbeat: they run for every signed-in user,
// so a refused one tells the session owner to re-read the session.
async function failedRead(response: Response): Promise<ConsoleAPIError> {
  if (response.status === 401) reportUnauthenticated()
  return ConsoleAPIError.fromHTTPResponse(response)
}

export async function getAdvisoryProviderHealth(
  options?: ConsoleReadOptions,
): Promise<readonly AdvisoryProviderHealth[]> {
  const response = await fetch('/api/v1/advisory/health', {
    credentials: 'same-origin',
    redirect: 'error',
    headers: {
      Accept: 'application/json',
      'X-CSRF-Token': csrf(),
      ...consolePollHeaders(options?.background),
    },
  })
  if (!response.ok) throw await failedRead(response)
  const value: unknown = await response.json()
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const items = (value as Record<string, unknown>).items
  if (!Array.isArray(items) || items.some((item) => !isProviderHealth(item)))
    throw ConsoleAPIError.invalidResponse()
  return items
}

/** The node registry, read for the conditions that stop scheduled work. */
export async function getControlPlaneNodes(
  options?: ConsoleReadOptions,
): Promise<ControlPlaneNodes> {
  const response = await fetch('/api/v1/system/nodes', {
    credentials: 'same-origin',
    redirect: 'error',
    headers: {
      Accept: 'application/json',
      'X-CSRF-Token': csrf(),
      ...consolePollHeaders(options?.background),
    },
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return parseControlPlaneNodes(await response.json())
}

function isProviderHealth(value: unknown): value is AdvisoryProviderHealth {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return false
  const record = value as Record<string, unknown>
  return (
    Object.keys(record).length === 6 &&
    (record.provider === 'osv' ||
      record.provider === 'nvd' ||
      record.provider === 'epss' ||
      record.provider === 'kev') &&
    (record.status === 'healthy' ||
      record.status === 'failing' ||
      record.status === 'stale' ||
      record.status === 'disabled') &&
    (record.lastAttemptAt === null ||
      typeof record.lastAttemptAt === 'string') &&
    (record.lastSuccessAt === null ||
      typeof record.lastSuccessAt === 'string') &&
    typeof record.advisoriesSeen === 'number' &&
    Number.isSafeInteger(record.advisoriesSeen) &&
    record.advisoriesSeen >= 0 &&
    record.remedyPath === '/software/vulnerabilities'
  )
}

export interface CredentialAlarm {
  readonly kind:
    | 'push-certificate'
    | 'ade-token'
    | 'tls-chain'
    | 'apple-business-api'
    | 'apps-and-books-token'
  readonly expiresAt: string
  readonly window: '60d' | '30d' | '14d' | '7d' | 'expired'
  readonly recordedAt: string
}

export interface CredentialAlarmRead {
  readonly asOf: string
  readonly alarms: readonly CredentialAlarm[]
}

// Owner read of the current instance credential expiry alarms. It needs a
// live session, not a fresh one, so the banner keeps it for the whole session.
export async function getCredentialAlarms(
  options?: ConsoleReadOptions,
): Promise<CredentialAlarmRead> {
  const response = await fetch('/api/v1/mdm/credential-alarms', {
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: {
      Accept: 'application/json',
      'X-CSRF-Token': csrf(),
      ...consolePollHeaders(options?.background),
    },
  })
  if (!response.ok) throw await failedRead(response)
  return parseCredentialAlarmRead(await response.json())
}

const credentialAlarmKinds = new Set([
  'push-certificate',
  'ade-token',
  'tls-chain',
  'apple-business-api',
  'apps-and-books-token',
])
const credentialAlarmWindows = new Set(['60d', '30d', '14d', '7d', 'expired'])

function instant(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?Z$/u.test(value) &&
    Number.isFinite(Date.parse(value))
  )
}

export function parseCredentialAlarmRead(value: unknown): CredentialAlarmRead {
  if (!exactKeys(value, ['asOf', 'alarms']))
    throw ConsoleAPIError.invalidResponse()
  const record = value
  const alarms = record.alarms
  if (
    !instant(record.asOf) ||
    !Array.isArray(alarms) ||
    alarms.length > credentialAlarmKinds.size
  )
    throw ConsoleAPIError.invalidResponse()
  const kinds = new Set<string>()
  for (const alarm of alarms) {
    if (!exactKeys(alarm, ['kind', 'expiresAt', 'window', 'recordedAt']))
      throw ConsoleAPIError.invalidResponse()
    const item = alarm
    if (
      typeof item.kind !== 'string' ||
      !credentialAlarmKinds.has(item.kind) ||
      kinds.has(item.kind) ||
      typeof item.window !== 'string' ||
      !credentialAlarmWindows.has(item.window) ||
      !instant(item.expiresAt) ||
      !instant(item.recordedAt)
    )
      throw ConsoleAPIError.invalidResponse()
    kinds.add(item.kind)
  }
  return {
    asOf: record.asOf,
    alarms: alarms as readonly CredentialAlarm[],
  }
}
