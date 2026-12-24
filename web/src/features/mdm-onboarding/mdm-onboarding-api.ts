import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}
function headers(): Record<string, string> {
  return {
    'Content-Type': 'application/json',
    'X-CSRF-Token': csrf(),
    Origin: window.location.origin,
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
  }
}
export interface PushOnboardingStart {
  readonly id: string
  readonly signedRequest: string
}

const canonicalUUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u

function parseStart(value: unknown): PushOnboardingStart {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== 2 ||
    typeof record.id !== 'string' ||
    !canonicalUUID.test(record.id) ||
    typeof record.signedRequest !== 'string' ||
    record.signedRequest.length === 0 ||
    record.signedRequest.length > 65_536
  )
    throw ConsoleAPIError.invalidResponse()
  return { id: record.id, signedRequest: record.signedRequest }
}

export interface PushOnboardingStatus {
  readonly readAt: string
  readonly certificate: null | {
    readonly status: 'active' | 'expired'
    readonly topic: string
    readonly expiresAt: string
    readonly accountHint: string | null
  }
  readonly pending: boolean
  readonly readiness?: PushSetupReadiness
}

const readinessKeys = [
  'assetOriginConfigured',
  'hostedAssetKeyLoaded',
  'scepAuthorityReady',
  'signingCredentialAvailable',
  'pushCredentialReady',
] as const

type PushSetupReadiness = Readonly<
  Record<(typeof readinessKeys)[number], boolean>
>

function exactRecord(value: unknown, keys: string[]): Record<string, unknown> {
  if (
    value === null ||
    typeof value !== 'object' ||
    Array.isArray(value) ||
    Object.keys(value).length !== keys.length ||
    !keys.every((key) => Object.hasOwn(value, key))
  )
    throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}

// Preserve sub-millisecond ordering: PostgreSQL observations have microseconds,
// which Date.parse alone would truncate at the expiry boundary.
function statusTime(value: unknown): string {
  if (typeof value !== 'string') throw ConsoleAPIError.invalidResponse()
  const match =
    /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/u.exec(value)
  if (!match || value.startsWith('0000-'))
    throw ConsoleAPIError.invalidResponse()
  const seconds = match[1]!
  const date = new Date(`${seconds}.000Z`)
  if (
    !Number.isFinite(date.getTime()) ||
    date.toISOString().slice(0, 19) !== seconds
  )
    throw ConsoleAPIError.invalidResponse()
  const ordered = seconds + (match[2] ?? '').padEnd(9, '0')
  if (ordered === '0001-01-01T00:00:00000000000')
    throw ConsoleAPIError.invalidResponse()
  return ordered
}

function parseStatus(value: unknown): PushOnboardingStatus {
  const keys = ['readAt', 'certificate', 'pending']
  if (
    value !== null &&
    typeof value === 'object' &&
    Object.hasOwn(value, 'readiness')
  )
    keys.push('readiness')
  const record = exactRecord(value, keys)
  let readiness: PushSetupReadiness | undefined
  if (keys.includes('readiness')) {
    const checks = exactRecord(record.readiness, [...readinessKeys])
    if (!readinessKeys.every((key) => typeof checks[key] === 'boolean'))
      throw ConsoleAPIError.invalidResponse()
    readiness = checks as PushSetupReadiness
  }
  const setup = readiness === undefined ? {} : { readiness }
  const readAt = statusTime(record.readAt)
  if (typeof record.pending !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  if (record.certificate === null)
    return {
      readAt: record.readAt as string,
      certificate: null,
      pending: record.pending,
      ...setup,
    }
  const certificate = exactRecord(record.certificate, [
    'status',
    'topic',
    'expiresAt',
    'accountHint',
  ])
  const expiresAt = statusTime(certificate.expiresAt)
  if (
    (certificate.status !== 'active' && certificate.status !== 'expired') ||
    (certificate.status === 'active') !== expiresAt > readAt ||
    typeof certificate.topic !== 'string' ||
    !certificate.topic.startsWith('com.apple.mgmt.') ||
    (certificate.accountHint !== null &&
      (typeof certificate.accountHint !== 'string' ||
        new TextEncoder().encode(certificate.accountHint).length === 0 ||
        new TextEncoder().encode(certificate.accountHint).length > 256 ||
        Array.from(certificate.accountHint).some((character) => {
          const code = character.codePointAt(0)!
          return code <= 0x1f || (code >= 0x7f && code <= 0x9f)
        })))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    readAt: record.readAt as string,
    certificate: {
      status: certificate.status,
      topic: certificate.topic,
      expiresAt: certificate.expiresAt as string,
      accountHint: certificate.accountHint as string | null,
    },
    pending: record.pending,
    ...setup,
  }
}

export async function getPushOnboardingStatus(
  signal?: AbortSignal,
): Promise<PushOnboardingStatus> {
  const response = await fetch('/api/v1/mdm/onboarding/status', {
    method: 'GET',
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: { 'X-CSRF-Token': csrf() },
    signal,
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 200) throw ConsoleAPIError.invalidResponse()
  return parseStatus(await response.json())
}

export async function startPushOnboarding(
  idempotencyKey: string,
): Promise<PushOnboardingStart> {
  const response = await fetch('/api/v1/mdm/onboarding/start', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: { ...headers(), 'Idempotency-Key': idempotencyKey },
    body: '{}',
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return parseStart(await response.json())
}
export async function importPushCertificate(
  id: string,
  certificateDER: Uint8Array,
  accountHint: string,
): Promise<void> {
  const certificate = btoa(
    Array.from(certificateDER, (byte) => String.fromCharCode(byte)).join(''),
  )
  const response = await fetch(
    `/api/v1/mdm/onboarding/${encodeURIComponent(id)}/certificate`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: headers(),
      body: JSON.stringify({ certificate, accountHint }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 204) throw ConsoleAPIError.invalidResponse()
}

export async function recoverPushOnboarding(): Promise<PushOnboardingStart> {
  const response = await fetch('/api/v1/mdm/onboarding/recover', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    headers: headers(),
    body: '{}',
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return parseStart(await response.json())
}
