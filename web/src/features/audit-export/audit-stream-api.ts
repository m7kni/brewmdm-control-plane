import type { ConsoleReadOptions } from '../../lib/console-poll'

// The continuous audit log destination (#1572): GET/PUT/DELETE
// /api/v1/audit-events/stream and POST .../pause and .../resume. The secret is
// sent once on save and is never part of a response.

export type AuditStreamKind = 'https' | 'syslog-tls'
export type AuditStreamState = 'active' | 'paused'

export const auditStreamFailureCodes = [
  'unreachable',
  'timeout',
  'tls',
  'rejected',
  'unsafe-destination',
  'secret-unavailable',
  'too-large',
  'server-error',
  'refused',
] as const
export type AuditStreamFailureCode = (typeof auditStreamFailureCodes)[number]

export interface AuditStreamGap {
  readonly from: string
  readonly to: string
  readonly detectedAt: string
  readonly reported: boolean
  readonly skippedEvents: readonly string[]
}

export interface AuditStream {
  readonly kind: AuditStreamKind
  /** The destination host (and port). The endpoint path is write-only. */
  readonly host: string
  readonly hasPath: boolean
  readonly hasSecret: boolean
  readonly state: AuditStreamState
  readonly lastDeliveredEventId: string | null
  readonly lastDeliveredAt: string | null
  readonly lastFailureAt: string | null
  readonly lastFailureCode: AuditStreamFailureCode | null
  readonly consecutiveFailures: number
  readonly nextAttemptAt: string
  readonly pendingEvents: number
  readonly lagSeconds: number
  readonly gap: AuditStreamGap | null
  readonly updatedAt: string
}

export interface AuditStreamInput {
  readonly kind: AuditStreamKind
  readonly endpoint: string
  /** Empty keeps the stored secret. */
  readonly secret: string
}

const failureWords: Readonly<Record<AuditStreamFailureCode, string>> = {
  unreachable: 'The destination could not be reached.',
  timeout: 'The destination did not answer in time.',
  tls: 'The destination certificate was not trusted.',
  rejected: 'The destination refused the events.',
  'unsafe-destination':
    'The destination resolves to an address the server will not contact.',
  'secret-unavailable': 'The stored secret could not be opened.',
  'too-large': 'The destination refused a batch as too large.',
  'server-error':
    'The destination answered with a server error or a rate limit.',
  refused: 'The destination refused the content of an event.',
}

export function auditStreamFailureText(code: AuditStreamFailureCode): string {
  return failureWords[code]
}

export function auditStreamLagText(seconds: number, pending: number): string {
  if (pending === 0) return 'Caught up'
  const text =
    seconds >= 3600
      ? `${Math.floor(seconds / 3600)} h`
      : seconds >= 60
        ? `${Math.floor(seconds / 60)} min`
        : `${seconds} s`
  return `${pending.toLocaleString('en-GB')}${pending >= 10_000 ? '+' : ''} events behind, oldest ${text} old`
}

export interface AuditStreamApiClient {
  /** Resolves null when no destination is configured. */
  read(
    signal?: AbortSignal,
    options?: ConsoleReadOptions,
  ): Promise<AuditStream | null>
  save(input: AuditStreamInput): Promise<AuditStream>
  pause(): Promise<AuditStream>
  resume(): Promise<AuditStream>
  remove(): Promise<void>
}

const path = '/api/v1/audit-events/stream'

/**
 * The transport the shared owner API client (createOwnerApiClient in
 * admin-api.ts) supplies: its CSRF header, same-origin credentials and error
 * handling, and any step-up the client performs in place, apply to every call
 * here. The stream never signs a request on its own.
 */
export interface AuditStreamTransport {
  /** Resolves null when no destination is configured (404). */
  read(
    path: string,
    signal?: AbortSignal,
    options?: ConsoleReadOptions,
  ): Promise<AuditStream | null>
  send(
    method: 'PUT' | 'POST',
    path: string,
    body?: unknown,
  ): Promise<AuditStream>
  remove(path: string): Promise<void>
}

export function createAuditStreamAPI(
  transport: AuditStreamTransport,
): AuditStreamApiClient {
  return {
    read: (signal, options) => transport.read(path, signal, options),
    save: (input) =>
      transport.send('PUT', path, {
        kind: input.kind,
        endpoint: input.endpoint.trim(),
        secret: input.secret,
      }),
    pause: () => transport.send('POST', path + '/pause'),
    resume: () => transport.send('POST', path + '/resume'),
    remove: () => transport.remove(path),
  }
}

const viewKeys = [
  'kind',
  'host',
  'hasPath',
  'hasSecret',
  'state',
  'lastDeliveredEventId',
  'lastDeliveredAt',
  'lastFailureAt',
  'lastFailureCode',
  'consecutiveFailures',
  'nextAttemptAt',
  'pendingEvents',
  'lagSeconds',
  'gap',
  'updatedAt',
]

export function parseAuditStream(value: unknown): AuditStream {
  if (!closedRecord(value, viewKeys)) throw new Error('invalid audit stream')
  const date = (item: unknown): item is string =>
    typeof item === 'string' && !Number.isNaN(Date.parse(item))
  const nullableDate = (item: unknown): item is string | null =>
    item === null || date(item)
  const count = (item: unknown): item is number =>
    typeof item === 'number' && Number.isSafeInteger(item) && item >= 0
  if (
    (value.kind !== 'https' && value.kind !== 'syslog-tls') ||
    typeof value.host !== 'string' ||
    typeof value.hasPath !== 'boolean' ||
    typeof value.hasSecret !== 'boolean' ||
    (value.state !== 'active' && value.state !== 'paused') ||
    !(
      value.lastDeliveredEventId === null ||
      typeof value.lastDeliveredEventId === 'string'
    ) ||
    !nullableDate(value.lastDeliveredAt) ||
    !nullableDate(value.lastFailureAt) ||
    !(
      value.lastFailureCode === null ||
      (auditStreamFailureCodes as readonly unknown[]).includes(
        value.lastFailureCode,
      )
    ) ||
    !count(value.consecutiveFailures) ||
    !date(value.nextAttemptAt) ||
    !count(value.pendingEvents) ||
    !count(value.lagSeconds) ||
    !date(value.updatedAt)
  )
    throw new Error('invalid audit stream')
  let gap: AuditStreamGap | null = null
  if (value.gap !== null) {
    if (
      !closedRecord(value.gap, [
        'from',
        'to',
        'detectedAt',
        'reported',
        'skippedEvents',
      ]) ||
      !Array.isArray(value.gap.skippedEvents) ||
      value.gap.skippedEvents.some((id) => typeof id !== 'string') ||
      !date(value.gap.from) ||
      !date(value.gap.to) ||
      !date(value.gap.detectedAt) ||
      typeof value.gap.reported !== 'boolean'
    )
      throw new Error('invalid audit stream gap')
    gap = {
      from: value.gap.from,
      to: value.gap.to,
      detectedAt: value.gap.detectedAt,
      reported: value.gap.reported,
      skippedEvents: value.gap.skippedEvents as string[],
    }
  }
  return {
    kind: value.kind,
    host: value.host,
    hasPath: value.hasPath,
    hasSecret: value.hasSecret,
    state: value.state,
    lastDeliveredEventId: value.lastDeliveredEventId as string | null,
    lastDeliveredAt: value.lastDeliveredAt,
    lastFailureAt: value.lastFailureAt,
    lastFailureCode: value.lastFailureCode as AuditStreamFailureCode | null,
    consecutiveFailures: value.consecutiveFailures,
    nextAttemptAt: value.nextAttemptAt,
    pendingEvents: value.pendingEvents,
    lagSeconds: value.lagSeconds,
    gap,
    updatedAt: value.updatedAt,
  }
}

function closedRecord(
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
