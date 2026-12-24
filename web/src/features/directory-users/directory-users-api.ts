import { ConsoleAPIError } from '../../lib/console-api-error'
import type { DirectorySource } from '../fleet/device-directory-presentation'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface DirectoryUser {
  readonly id: string
  readonly provider: string
  readonly subjectId: string
  readonly userName: string | null
  readonly displayName: string | null
  /** null when the directory has not provisioned the person. */
  readonly directoryActive: boolean | null
  readonly currentDevices: number
}

export interface DirectoryUserDevice {
  readonly id: string
  readonly deviceId: string
  readonly deviceName: string
  readonly deviceRetired: boolean
  readonly targetKind?: 'enrolment'
  readonly source: DirectorySource
  readonly verified: boolean
  readonly startedAt: string
  readonly endedAt: string | null
  readonly endReason: 'reassigned' | 'retired' | 'cleared' | null
}

export interface DirectoryUserPage {
  readonly items: readonly DirectoryUser[]
  readonly nextCursor: string | null
}

export interface DirectoryUserDevicePage {
  readonly user: DirectoryUser
  readonly items: readonly DirectoryUserDevice[]
  readonly nextCursor: string | null
}

export interface DirectoryUsersClient {
  /** The people who hold or have held a device, by name. */
  search(
    search: string,
    cursor?: string,
    signal?: AbortSignal,
  ): Promise<DirectoryUserPage>
  /** One person's devices, the current ones first. */
  devices(
    directoryUserId: string,
    cursor?: string,
    signal?: AbortSignal,
  ): Promise<DirectoryUserDevicePage>
}

export function createDirectoryUsersClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): DirectoryUsersClient {
  const requestFetch =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init))
  const cookies = options.cookies ?? (() => document.cookie)
  async function send<T>(
    path: string,
    body: unknown,
    parse: (value: unknown) => T,
    signal?: AbortSignal,
  ): Promise<T> {
    signal?.throwIfAborted()
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers = new Headers({ 'X-CSRF-Token': csrf })
    if (body !== undefined) headers.set('Content-Type', 'application/json')
    let response: Response
    try {
      response = await requestFetch(path, {
        method: body === undefined ? 'GET' : 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        headers,
        signal,
        body: body === undefined ? undefined : JSON.stringify(body),
      })
    } catch {
      signal?.throwIfAborted()
      throw (
        ConsoleAPIError.fromTransportFailure(new DOMException('failed')) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return parse((await response.json()) as unknown)
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    // The name goes in the body, so it is in no URL.
    search(search, cursor, signal) {
      return send(
        '/api/v1/directory-users/search',
        {
          ...(search === '' ? {} : { search }),
          ...(cursor === undefined ? {} : { cursor }),
        },
        parsePage,
        signal,
      )
    },
    devices(directoryUserId, cursor, signal) {
      return send(
        `/api/v1/directory-users/${encodeURIComponent(directoryUserId)}${cursor === undefined ? '' : `?cursor=${encodeURIComponent(cursor)}`}`,
        undefined,
        parseDevicePage,
        signal,
      )
    },
  }
}

function parsePage(value: unknown): DirectoryUserPage {
  const record = exactRecord(value, ['items', 'nextCursor'])
  if (!Array.isArray(record.items) || !nullableString(record.nextCursor))
    throw ConsoleAPIError.invalidResponse()
  return {
    items: record.items.map(parseUser),
    nextCursor: record.nextCursor,
  }
}

function parseDevicePage(value: unknown): DirectoryUserDevicePage {
  const record = exactRecord(value, ['user', 'items', 'nextCursor'])
  if (!Array.isArray(record.items) || !nullableString(record.nextCursor))
    throw ConsoleAPIError.invalidResponse()
  return {
    user: parseUser(record.user),
    items: record.items.map(parseDevice),
    nextCursor: record.nextCursor,
  }
}

function parseUser(value: unknown): DirectoryUser {
  const record = exactRecord(value, [
    'id',
    'provider',
    'subjectId',
    'userName',
    'displayName',
    'directoryActive',
    'currentDevices',
  ])
  if (
    !uuid(record.id) ||
    typeof record.provider !== 'string' ||
    typeof record.subjectId !== 'string' ||
    !nullableString(record.userName) ||
    !nullableString(record.displayName) ||
    (record.directoryActive !== null &&
      typeof record.directoryActive !== 'boolean') ||
    !Number.isSafeInteger(record.currentDevices) ||
    (record.currentDevices as number) < 0
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as DirectoryUser
}

function parseDevice(value: unknown): DirectoryUserDevice {
  const record = exactRecord(
    value,
    [
      'id',
      'deviceId',
      'deviceName',
      'deviceRetired',
      'source',
      'verified',
      'startedAt',
      'endedAt',
      'endReason',
    ],
    ['targetKind'],
  )
  if (
    !uuid(record.id) ||
    !uuid(record.deviceId) ||
    typeof record.deviceName !== 'string' ||
    typeof record.deviceRetired !== 'boolean' ||
    ('targetKind' in record && record.targetKind !== 'enrolment') ||
    !['enrolment', 'manual', 'import'].includes(record.source as string) ||
    typeof record.verified !== 'boolean' ||
    !timestamp(record.startedAt) ||
    !(record.endedAt === null || timestamp(record.endedAt)) ||
    (record.endedAt === null) !== (record.endReason === null) ||
    !(
      record.endReason === null ||
      ['reassigned', 'retired', 'cleared'].includes(record.endReason as string)
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as DirectoryUserDevice
}

function exactRecord(
  value: unknown,
  keys: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).some(
      (key) => !keys.includes(key) && !optional.includes(key),
    ) ||
    keys.some((key) => !(key in record))
  )
    throw ConsoleAPIError.invalidResponse()
  return record
}

function uuid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}

function nullableString(value: unknown): value is string | null {
  return value === null || typeof value === 'string'
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && Number.isFinite(Date.parse(value))
}
