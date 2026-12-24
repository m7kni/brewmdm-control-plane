import { validateUUIDIdentifier } from '../../components/entity-picker'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

const keyPath = '/api/v1/policy/signing-key'
const format = 'brewmdm.policy-signing-key.v1'
const states = ['active', 'retiring', 'retired'] as const

export interface SigningKey {
  readonly epoch: number
  /** SHA-256 of the public key. */
  readonly fingerprint: string
  readonly state: (typeof states)[number]
  readonly createdAt: string
  readonly retiredAt?: string
  /** Whether the server can sign with the key. */
  readonly opens: boolean
  /** Active devices holding this key in their agent or script runner. */
  readonly macs: number
}

export interface SigningKeys {
  /** Newest first. */
  readonly keys: readonly SigningKey[]
  /** Enrolled Macs whose agent can follow a change of key. */
  readonly macsAbleToMove: number
}

async function request(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<Response> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...(signal ? { signal } : {}),
    redirect: 'error',
    cache: 'no-store',
    headers: {
      Accept: path.endsWith('/profile')
        ? 'application/x-apple-aspen-config'
        : 'application/json',
      'X-CSRF-Token': csrf,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    ...(body === undefined
      ? {}
      : { method: 'POST', body: JSON.stringify(body) }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}

// An unknown key is refused, so a reply that ever grew key material would not
// be shown.
function exactRecord(
  value: unknown,
  required: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const object = value as Record<string, unknown>
  if (
    required.some((key) => !(key in object)) ||
    Object.keys(object).some(
      (key) => !required.includes(key) && !optional.includes(key),
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return object
}

function whole(value: unknown, minimum: number): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum
  )
    throw ConsoleAPIError.invalidResponse()
  return value
}

function time(value: unknown): string {
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value)))
    throw ConsoleAPIError.invalidResponse()
  return value
}

function parseKey(value: unknown): SigningKey {
  const object = exactRecord(
    value,
    ['epoch', 'fingerprint', 'state', 'createdAt', 'opens', 'macs'],
    ['retiredAt'],
  )
  const state = states.find((candidate) => candidate === object.state)
  if (
    state === undefined ||
    typeof object.opens !== 'boolean' ||
    typeof object.fingerprint !== 'string' ||
    !/^[0-9a-f]{64}$/u.test(object.fingerprint) ||
    (state === 'retired') !== (object.retiredAt !== undefined)
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    epoch: whole(object.epoch, 1),
    fingerprint: object.fingerprint,
    state,
    createdAt: time(object.createdAt),
    ...(object.retiredAt === undefined
      ? {}
      : { retiredAt: time(object.retiredAt) }),
    opens: object.opens,
    macs: whole(object.macs, 0),
  }
}

export function parseSigningKeys(value: unknown): SigningKeys {
  const object = exactRecord(value, ['format', 'keys', 'macsAbleToMove'])
  if (object.format !== format || !Array.isArray(object.keys))
    throw ConsoleAPIError.invalidResponse()
  const keys = object.keys.map(parseKey)
  if (keys.filter(({ state }) => state === 'active').length > 1)
    throw ConsoleAPIError.invalidResponse()
  return { keys, macsAbleToMove: whole(object.macsAbleToMove, 0) }
}

const holds = ['agent', 'script-runner', 'both'] as const

function deviceID(value: unknown): string {
  if (typeof value !== 'string' || validateUUIDIdentifier(value) !== null)
    throw ConsoleAPIError.invalidResponse()
  return value
}

export function parseSigningKeyDevices(value: unknown, epoch: number) {
  const page = exactRecord(value, ['epoch', 'items', 'nextCursor'])
  if (page.epoch !== epoch || !Array.isArray(page.items))
    throw ConsoleAPIError.invalidResponse()
  const items = page.items.map((item: unknown) => {
    const row = exactRecord(item, ['id', 'name', 'platform', 'heldBy'])
    const heldBy = holds.find((kind) => kind === row.heldBy)
    if (
      !heldBy ||
      typeof row.name !== 'string' ||
      !row.name ||
      typeof row.platform !== 'string'
    )
      throw ConsoleAPIError.invalidResponse()
    return {
      id: deviceID(row.id),
      name: row.name,
      platform: row.platform,
      heldBy,
    }
  })
  const nextCursor = page.nextCursor === null ? null : deviceID(page.nextCursor)
  if (nextCursor !== null && nextCursor !== items.at(-1)?.id)
    throw ConsoleAPIError.invalidResponse()
  return { items, nextCursor }
}

export const policySigningKeyApi = {
  async devices(
    epoch: number,
    cursor: string | undefined,
    signal: AbortSignal,
  ) {
    const params = new URLSearchParams({ devicesForEpoch: String(epoch) })
    if (cursor) params.set('cursor', cursor)
    const value: unknown = await (
      await request(keyPath + '?' + params.toString(), undefined, signal)
    ).json()
    return parseSigningKeyDevices(value, epoch)
  },
  async read(signal?: AbortSignal): Promise<SigningKeys> {
    const value: unknown = await (await request(keyPath)).json()
    signal?.throwIfAborted()
    return parseSigningKeys(value)
  },
  /** The profile that tells the agent which key to accept. It is public. */
  async profile(): Promise<Blob> {
    return (await request(`${keyPath}/profile`)).blob()
  },
  /**
   * Makes a new key active. Name `macsLeftBehind` only when the active key does
   * not open: the Macs on every key that does not open.
   */
  async change(epoch: number, macsLeftBehind?: number): Promise<void> {
    await request(`${keyPath}/change`, {
      epoch,
      ...(macsLeftBehind === undefined ? {} : { macsLeftBehind }),
    })
  },
  /** The server refuses this while an enrolled Mac still holds the key. */
  async retire(epoch: number): Promise<void> {
    await request(`${keyPath}/${epoch}/retire`, {})
  },
}

export type PolicySigningKeyApi = typeof policySigningKeyApi
