import limits from '../../../../internal/mdm/enrolmentlife/link-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import { readCSRFCookie } from '../../lib/session-elevation'

const resource = '/api/v1/mdm/enrolment-links'
export const enrolmentLinksHref = `${consoleHref('mdm-enrolments')}?view=links`

// Keep the longest preset just inside the server's clock-checked maximum so
// small browser-to-database clock skew does not reject a 30-day selection.
const clockSkewBufferSeconds = 60

export const enrolmentExpiryPresets = (
  [
    { id: '1h', label: '1 hour', seconds: 3600 },
    { id: '24h', label: '24 hours', seconds: 86400 },
    { id: '7d', label: '7 days', seconds: 7 * 86400 },
    {
      id: '30d',
      label: '30 days',
      seconds: Math.max(
        1,
        Math.min(30 * 86400, limits.maximumLifetimeSeconds) -
          clockSkewBufferSeconds,
      ),
    },
  ] as const
).filter((preset) => preset.seconds <= limits.maximumLifetimeSeconds)

export type EnrolmentExpiryChoice =
  (typeof enrolmentExpiryPresets)[number]['id'] | 'custom'

export const defaultEnrolmentExpiryChoice: EnrolmentExpiryChoice = '24h'

export function resolveEnrolmentExpiry(
  choice: string,
  customValue: string,
  now = Date.now(),
): Date | null {
  if (choice === 'custom') {
    const expiry = new Date(customValue)
    return Number.isFinite(expiry.getTime()) && expiry.getTime() > now
      ? expiry
      : null
  }
  const preset = enrolmentExpiryPresets.find((item) => item.id === choice)
  if (preset === undefined) return null
  return new Date(now + preset.seconds * 1000)
}

export interface EnrolmentLinkDraft {
  readonly platform: string
  readonly expiryChoice: string
  readonly customExpiry: string
  readonly maxUses: string
  readonly requireSignIn: boolean
}

export interface PendingEnrolmentLinkMutation {
  readonly inputKey: string
  readonly body: string
  readonly key: string
}

/**
 * Reuse the resolved timestamp and idempotency key when retrying an unchanged
 * form submission, so clock drift does not mint a duplicate preset link.
 */
export function prepareEnrolmentLinkMutation(
  pending: PendingEnrolmentLinkMutation | null,
  draft: EnrolmentLinkDraft,
  now = Date.now(),
  createKey: () => string = () => crypto.randomUUID(),
): PendingEnrolmentLinkMutation | null {
  const inputKey = JSON.stringify([
    draft.platform,
    draft.expiryChoice,
    draft.expiryChoice === 'custom' ? draft.customExpiry : '',
    draft.maxUses,
    draft.requireSignIn,
  ])
  if (pending !== null && pending.inputKey === inputKey) return pending
  const expiry = resolveEnrolmentExpiry(
    draft.expiryChoice,
    draft.customExpiry,
    now,
  )
  if (expiry === null) return null
  const body = JSON.stringify({
    platform: draft.platform,
    expiresAt: expiry.toISOString(),
    ...(draft.maxUses === '' ? {} : { maxUses: Number(draft.maxUses) }),
    requireSignIn: draft.requireSignIn,
  })
  return { inputKey, body, key: createKey() }
}

export interface EnrolmentLink {
  readonly id: string
  readonly platform: 'iOS' | 'macOS'
  readonly expiresAt: string
  readonly maxUses: number | null
  readonly requireSignIn: boolean
  readonly uses: number
  readonly revokedAt: string | null
}

export interface EnrolmentLinkPage {
  readonly items: readonly EnrolmentLink[]
  readonly next: string | null
  readonly observedAt: string
}

export function enrolmentLinkState(link: EnrolmentLink, observedAt: string) {
  if (link.revokedAt !== null) return 'Revoked'
  if (Date.parse(link.expiresAt) <= Date.parse(observedAt)) return 'Expired'
  if (link.maxUses !== null && link.uses >= link.maxUses) return 'Used up'
  return 'Active'
}

/** Ready-to-send wording for an admin to paste into a message or email. */
export function enrolmentInvitation(link: EnrolmentLink, url: string) {
  const device = link.platform === 'iOS' ? 'iPhone or iPad' : 'Mac'
  const lines = [
    `Please enrol your ${device} so your organisation can manage it.`,
    '',
    `Open this link in Safari on your ${device}:`,
    url,
    '',
    `The link works until ${new Date(link.expiresAt).toLocaleString()}.`,
  ]
  if (link.requireSignIn)
    lines.push('You will be asked to sign in with your work account.')
  const subject = `Enrol your ${device}`
  const body = lines.join('\n')
  return {
    subject,
    body,
    mailto: `mailto:?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`,
  }
}

function object(value: unknown): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw new Error('Invalid enrolment link response')
  return value as Record<string, unknown>
}

function date(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}

function id(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(value)
  )
}

function integer(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value)
}

function parseLink(raw: unknown): EnrolmentLink {
  const {
    id: linkID,
    platform,
    expiresAt,
    maxUses,
    requireSignIn,
    uses,
    revokedAt,
  } = object(raw)
  if (
    !id(linkID) ||
    (platform !== 'iOS' && platform !== 'macOS') ||
    !date(expiresAt) ||
    !(maxUses === null || (integer(maxUses) && maxUses > 0)) ||
    typeof requireSignIn !== 'boolean' ||
    !integer(uses) ||
    uses < 0 ||
    !(revokedAt === null || date(revokedAt))
  )
    throw new Error('Invalid enrolment link metadata')
  return {
    id: linkID,
    platform,
    expiresAt,
    maxUses,
    requireSignIn,
    uses,
    revokedAt,
  }
}

export function parseEnrolmentLinkPage(raw: unknown): EnrolmentLinkPage {
  const { items, next, observedAt } = object(raw)
  if (
    !Array.isArray(items) ||
    !(next === null || id(next)) ||
    !date(observedAt)
  )
    throw new Error('Invalid enrolment link list')
  return { items: items.map(parseLink), next, observedAt }
}

export function enrolmentLinkFailure(
  error: unknown,
  action: 'load' | 'create' | 'revoke',
): string {
  if (error instanceof ConsoleAPIError && error.cause.kind === 'http-status') {
    switch (error.cause.status) {
      case 400:
        if (action === 'create')
          return `Check the link details. Choose a future expiry within ${limits.maximumLifetimeSeconds / 86400} days. Leave the download limit blank or enter a whole number from 1 to ${limits.maximumUses}.`
        return 'The link request was invalid. Reload Enrolment links and try again.'
      case 401:
        return 'Your session has ended. Sign in again to manage enrolment links.'
      case 403:
        return 'You need permission to manage enrolment links. Ask an Owner or Admin for help.'
      case 404:
        return 'The enrolment link is no longer available. Refresh the list to see the remaining links.'
      case 409:
        if (action === 'create')
          return 'An earlier request used different link details. Reload the page and check the list before creating another link.'
        break
      case 429:
        return 'Too many link requests. Wait a moment and try again.'
    }
  }
  if (action === 'load') return 'Could not refresh enrolment links. Try again.'
  return action === 'create'
    ? 'Creation was not confirmed. Refresh the list before trying again.'
    : 'Revocation was not confirmed. Refresh the list and try again.'
}

async function request(
  path: string,
  mutation?: { readonly body: string; readonly key: string },
) {
  const csrf = readCSRFCookie(document.cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const headers = new Headers({ 'X-CSRF-Token': csrf })
  if (mutation !== undefined) {
    headers.set('Content-Type', 'application/json')
    headers.set('Idempotency-Key', mutation.key)
  }
  const response = await fetch(path, {
    credentials: 'same-origin',
    cache: 'no-store',
    headers,
    ...(mutation === undefined ? {} : { method: 'POST', body: mutation.body }),
  })
  if (!response.ok) throw ConsoleAPIError.fromHTTPStatus(response.status)
  return response
}

export async function listEnrolmentLinks(after: string | null) {
  const response = await request(
    after === null
      ? resource
      : `${resource}?after=${encodeURIComponent(after)}`,
  )
  return parseEnrolmentLinkPage(await response.json())
}

export async function createEnrolmentLink(body: string, key: string) {
  const response = await request(resource, { body, key })
  const { link, shareUrl } = object(await response.json())
  const parsed = parseLink(link)
  if (shareUrl === null && response.status === 200)
    return { link: parsed, url: null }
  if (typeof shareUrl !== 'string' || response.status !== 201)
    throw new Error('Invalid enrolment link creation response')
  const address = new URL(shareUrl)
  if (
    address.origin !== window.location.origin ||
    address.pathname !== '/enrol' ||
    address.search !== '' ||
    address.username !== '' ||
    address.password !== '' ||
    !/^#link=[A-Za-z0-9_-]+$/u.test(address.hash)
  )
    throw new Error('Invalid invitation address')
  return { link: parsed, url: address.href }
}

export async function revokeEnrolmentLink(link: EnrolmentLink) {
  await request(`${resource}/${encodeURIComponent(link.id)}/revoke`, {
    body: '{}',
    key: crypto.randomUUID(),
  })
}
