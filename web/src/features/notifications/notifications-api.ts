import { validateUUIDIdentifier } from '../../components/entity-picker'
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { record } from '../../lib/wire-json'

export interface NotificationEvent {
  readonly eventType: string
  readonly displayName: string
}
export interface NotificationSink {
  readonly id: string
  readonly kind: 'email' | 'slack' | 'webhook' | 'teams'
  readonly destinationSource: 'sealed' | 'process-configuration'
  readonly destination: string
  readonly host: string
  readonly createdAt: string
  readonly lastSuccessAt: string | null
  readonly lastFailureAt: string | null
  /** Set once the sink failed its limit of attempts in a row; an owner resumes it. */
  readonly pausedAt: string | null
  /** Deliveries that used all their retries since the last success. */
  readonly consecutiveFailures: number
  /** Events skipped since the sink paused; they are not replayed on resume. */
  readonly droppedWhilePaused: number
}

export function notificationSinkFailing(sink: NotificationSink): boolean {
  const { lastFailureAt, lastSuccessAt } = sink
  if (lastFailureAt === null) return false
  if (lastSuccessAt === null) return true
  const difference = Date.parse(lastFailureAt) - Date.parse(lastSuccessAt)
  if (difference !== 0) return difference > 0

  // Date.parse drops sub-millisecond precision. Go also trims trailing zeros.
  const fraction = (value: string) =>
    (value.match(/\.(\d+)/)?.[1] ?? '').padEnd(9, '0')
  return fraction(lastFailureAt) > fraction(lastSuccessAt)
}

export interface NotificationSubscription {
  readonly id: string
  readonly sinkId: string
  readonly groupScoped: boolean
  readonly groupIds: readonly string[]
  readonly eventType: string
  readonly createdAt: string
}
export interface NotificationSinkInput {
  readonly kind: 'email' | 'slack' | 'webhook' | 'teams'
  readonly destinationSource: 'sealed' | 'process-configuration'
  readonly host: string
  readonly url: string
  readonly signingKey: string
  readonly recipient: string
}
export interface NotificationTestResult {
  readonly outcome: 'succeeded' | 'failed'
  readonly testedAt: string
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}

function headers(write = false): Record<string, string> {
  return {
    Accept: 'application/json',
    'X-CSRF-Token': csrf(),
    'Sec-Fetch-Site': 'same-origin',
    'Sec-Fetch-Mode': 'cors',
    ...(write ? { Origin: window.location.origin } : {}),
  }
}

async function request(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  const response = await fetch(path, {
    credentials: 'same-origin',
    redirect: 'error',
    ...init,
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}

async function getItems<T>(
  path: string,
  valid: (value: unknown) => value is T,
  background?: boolean,
): Promise<readonly T[]> {
  const response = await request(path, {
    headers: { ...headers(), ...consolePollHeaders(background) },
  })
  const value: unknown = await response.json()
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const items = (value as Record<string, unknown>).items
  if (!Array.isArray(items) || items.some((item) => !valid(item)))
    throw ConsoleAPIError.invalidResponse()
  return items
}

export function listNotificationEvents(): Promise<
  readonly NotificationEvent[]
> {
  return getItems('/api/v1/notifications/events', isEvent)
}

export interface NotificationReference {
  readonly kind: 'device' | 'enrolment' | 'operation' | 'group'
  readonly id: string
}

function isReference(value: unknown): value is NotificationReference | null {
  return (
    value === null ||
    (record(value) &&
      (value.kind === 'device' ||
        value.kind === 'enrolment' ||
        value.kind === 'operation' ||
        value.kind === 'group') &&
      typeof value.id === 'string' &&
      validateUUIDIdentifier(value.id) === null)
  )
}

export async function readNotificationRecord(id: string, signal: AbortSignal) {
  if (validateUUIDIdentifier(id) !== null)
    throw ConsoleAPIError.invalidResponse()
  const response = await request(`/api/v1/notifications/event-records/${id}`, {
    headers: headers(),
    signal,
  })
  const data: unknown = await response.json()
  if (
    !record(data) ||
    data.id !== id ||
    typeof data.eventType !== 'string' ||
    !data.eventType ||
    typeof data.occurredAt !== 'string' ||
    !Number.isFinite(Date.parse(data.occurredAt)) ||
    typeof data.consoleUrl !== 'string' ||
    !isReference(data.subject) ||
    !isReference(data.related)
  ) {
    throw ConsoleAPIError.invalidResponse()
  }
  return {
    id,
    eventType: data.eventType,
    occurredAt: data.occurredAt,
    subject: data.subject,
    related: data.related,
  }
}

export function listNotificationSinks(
  options?: ConsoleReadOptions,
): Promise<readonly NotificationSink[]> {
  return getItems('/api/v1/notifications/sinks', isSink, options?.background)
}

export function listNotificationSubscriptions(): Promise<
  readonly NotificationSubscription[]
> {
  return getItems('/api/v1/notifications/subscriptions', isSubscription)
}

async function sendJSON<T>(
  path: string,
  method: 'POST' | 'PUT',
  body: unknown,
): Promise<T> {
  const response = await request(path, {
    method,
    headers: { ...headers(true), 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  })
  try {
    return (await response.json()) as T
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}

export function createNotificationSink(
  input: NotificationSinkInput,
): Promise<NotificationSink> {
  return sendJSON('/api/v1/notifications/sinks', 'POST', input)
}

export function updateNotificationSink(
  sinkId: string,
  input: NotificationSinkInput,
): Promise<NotificationSink> {
  return sendJSON(
    `/api/v1/notifications/sinks/${encodeURIComponent(sinkId)}`,
    'PUT',
    input,
  )
}

export function createNotificationSubscriptions(input: {
  sinkId: string
  eventTypes: readonly string[]
  groupIds: readonly string[]
}): Promise<{ items: readonly NotificationSubscription[] }> {
  return sendJSON('/api/v1/notifications/subscriptions/batch', 'POST', input)
}

export function createNotificationSubscription(input: {
  sinkId: string
  eventType: string
}): Promise<NotificationSubscription> {
  return sendJSON('/api/v1/notifications/subscriptions', 'POST', input)
}

export async function deleteNotificationSink(sinkId: string): Promise<void> {
  await request(`/api/v1/notifications/sinks/${encodeURIComponent(sinkId)}`, {
    method: 'DELETE',
    headers: headers(true),
  })
}

export async function deleteNotificationSubscription(
  subscriptionId: string,
): Promise<void> {
  await request(
    `/api/v1/notifications/subscriptions/${encodeURIComponent(subscriptionId)}`,
    { method: 'DELETE', headers: headers(true) },
  )
}

export function testNotificationSink(
  sinkId: string,
): Promise<NotificationTestResult> {
  return sendJSON(
    `/api/v1/notifications/sinks/${encodeURIComponent(sinkId)}/test`,
    'POST',
    {},
  )
}

export function resumeNotificationSink(
  sinkId: string,
): Promise<NotificationSink> {
  return sendJSON(
    `/api/v1/notifications/sinks/${encodeURIComponent(sinkId)}/resume`,
    'POST',
    {},
  )
}

function isTimestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}

function isEvent(value: unknown): value is NotificationEvent {
  if (!record(value) || Object.keys(value).length !== 2) return false
  return (
    typeof value.eventType === 'string' && typeof value.displayName === 'string'
  )
}

function isSink(value: unknown): value is NotificationSink {
  if (!record(value) || Object.keys(value).length !== 11) return false
  return (
    typeof value.id === 'string' &&
    (value.kind === 'email' ||
      value.kind === 'slack' ||
      value.kind === 'webhook' ||
      value.kind === 'teams') &&
    (value.destinationSource === 'sealed' ||
      value.destinationSource === 'process-configuration') &&
    typeof value.destination === 'string' &&
    typeof value.host === 'string' &&
    isTimestamp(value.createdAt) &&
    (value.lastSuccessAt === null || isTimestamp(value.lastSuccessAt)) &&
    (value.lastFailureAt === null || isTimestamp(value.lastFailureAt)) &&
    (value.pausedAt === null || isTimestamp(value.pausedAt)) &&
    typeof value.consecutiveFailures === 'number' &&
    Number.isInteger(value.consecutiveFailures) &&
    value.consecutiveFailures >= 0 &&
    typeof value.droppedWhilePaused === 'number' &&
    Number.isInteger(value.droppedWhilePaused) &&
    value.droppedWhilePaused >= 0
  )
}

function isSubscription(value: unknown): value is NotificationSubscription {
  if (!record(value) || Object.keys(value).length !== 6) return false
  return (
    typeof value.id === 'string' &&
    typeof value.sinkId === 'string' &&
    typeof value.groupScoped === 'boolean' &&
    Array.isArray(value.groupIds) &&
    value.groupIds.every((id) => typeof id === 'string') &&
    typeof value.eventType === 'string' &&
    isTimestamp(value.createdAt)
  )
}
