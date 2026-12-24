import { ConsoleAPIError } from '../../lib/console-api-error'
import { reportUnauthenticated } from '../../lib/session-signal'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type NoticeTarget = {
  readonly kind: 'device' | 'group'
  readonly id: string
}

export type NoticeInput = {
  readonly title: string
  readonly body: string
  readonly deadlineText?: string
}

type NoticeSend = {
  readonly id: string
  readonly sentAt: string
  readonly recipients: number
  readonly excludedMembers: number
}

type NoticeReceipt = {
  readonly localUid: number
  readonly displayedAt: string
  readonly acknowledgedAt: string | null
}

export type DeviceNotice = NoticeSend & {
  readonly title: string
  readonly body: string
  readonly deadlineText: string | null
  readonly expiresAt: string
  readonly withdrawnAt: string | null
  readonly deliveredAt: string | null
  readonly receipts: readonly NoticeReceipt[]
  readonly readAt?: string
}

function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}

function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

function optionalTimestamp(value: unknown): value is string | null {
  return value === null || timestamp(value)
}

function parseSend(value: unknown): NoticeSend {
  const { id, sentAt, recipients, excludedMembers } = record(value)
  if (
    typeof id !== 'string' ||
    !timestamp(sentAt) ||
    !count(recipients) ||
    recipients === 0 ||
    !count(excludedMembers)
  )
    throw ConsoleAPIError.invalidResponse()
  return { id, sentAt, recipients, excludedMembers }
}

function parseReceipt(value: unknown): NoticeReceipt {
  const { localUid, displayedAt, acknowledgedAt } = record(value)
  if (
    !count(localUid) ||
    !timestamp(displayedAt) ||
    !optionalTimestamp(acknowledgedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  return { localUid, displayedAt, acknowledgedAt }
}

function parseNotice(value: unknown): DeviceNotice {
  const {
    title,
    body,
    deadlineText,
    expiresAt,
    withdrawnAt,
    deliveredAt,
    receipts,
    readAt,
  } = record(value)
  if (
    typeof title !== 'string' ||
    typeof body !== 'string' ||
    (deadlineText !== null && typeof deadlineText !== 'string') ||
    !timestamp(expiresAt) ||
    !optionalTimestamp(withdrawnAt) ||
    !optionalTimestamp(deliveredAt) ||
    !Array.isArray(receipts) ||
    (readAt !== undefined && !timestamp(readAt))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...parseSend(value),
    title,
    body,
    deadlineText,
    expiresAt,
    withdrawnAt,
    deliveredAt,
    receipts: receipts.map(parseReceipt),
    ...(readAt === undefined ? {} : { readAt }),
  }
}

export function createCompanionNoticesAPI({
  fetch: requestFetch = fetch,
  cookies = () => document.cookie,
  unauthenticated = reportUnauthenticated,
}: {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
  readonly unauthenticated?: () => void
} = {}) {
  async function request(
    path: string,
    status: number,
    init: RequestInit = {},
  ): Promise<unknown> {
    const token = readCSRFCookie(cookies())
    if (!token) {
      unauthenticated()
      throw ConsoleAPIError.fromHTTPStatus(401)
    }
    const headers = new Headers(init.headers)
    headers.set('X-CSRF-Token', token)
    let response: Response
    try {
      response = await requestFetch(path, {
        ...init,
        headers,
        credentials: 'same-origin',
        mode: 'cors',
        redirect: 'error',
        cache: 'no-store',
      })
    } catch (error) {
      throw ConsoleAPIError.fromTransportFailure(error) ?? error
    }
    if (response.status !== status) {
      if (response.status === 401) unauthenticated()
      throw await ConsoleAPIError.fromHTTPResponse(response)
    }
    try {
      return await response.json()
    } catch {
      throw ConsoleAPIError.invalidResponse(
        response.headers.get('X-Request-ID'),
      )
    }
  }

  return {
    async send(
      target: NoticeTarget,
      input: NoticeInput,
      key: string,
    ): Promise<NoticeSend> {
      return parseSend(
        await request(
          `/api/v1/device-messages/${target.kind}/${encodeURIComponent(target.id)}`,
          201,
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'Idempotency-Key': key,
            },
            body: JSON.stringify(input),
          },
        ),
      )
    },
    async listDevice(
      deviceId: string,
      signal: AbortSignal,
    ): Promise<readonly DeviceNotice[]> {
      const { items } = record(
        await request(
          `/api/v1/devices/${encodeURIComponent(deviceId)}/messages`,
          200,
          { signal },
        ),
      )
      if (!Array.isArray(items)) throw ConsoleAPIError.invalidResponse()
      return items.map(parseNotice)
    },
  }
}
