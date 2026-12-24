import appsBooksLimits from '../../../../internal/mdm/appsbooks/apps-books-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error.ts'

// Strict client for Apps and Books location setup and renewal. The content
// token is write-only and never put in a URL.
export type AppsLocationState =
  'registered' | 'expired' | 'incomplete' | 'quarantined'
export type AppsLocation = {
  unitId: string
  libraryUid: string
  displayName: string
  state: AppsLocationState
  expiresAt: string | null
}
export type AppsLocationsRead = { asOf: string; locations: AppsLocation[] }
export type AppsLocationReceipt = {
  unitId: string
  libraryUid: string
  assetRefresh: 'recorded' | 'pending'
}
export type AppsLocationPreview = {
  libraryUid: string
  locationName: string
  expiresAt: string
}
export type AppsLocationRegistration = {
  expectedLibraryUid: string
  displayName: string
  contentToken: string
  /** A replacement token for a registration that never finished. */
  recoverIncomplete: boolean
}

/** The server's token bound (custodyTokenBytes in apps-books-limits.v1.json). */
export const tokenFileLimit: number = appsBooksLimits.custodyTokenBytes

/** A chosen token file larger than the server accepts is refused before it is read. */
export function tokenFileTooLarge(size: number): boolean {
  return size > tokenFileLimit
}

const path = '/api/v1/mdm/apps-catalogue/locations'

/**
 * read resolves null when the server does not route registration (404). The
 * root supplies the owner client's transports, so its CSRF handling, error
 * mapping and in-place step-up apply.
 */
export function createAppsLocationsAPI(
  read: (path: string) => Promise<unknown>,
  post: (path: string, body: unknown) => Promise<unknown>,
) {
  return {
    async read(): Promise<AppsLocationsRead | null> {
      const value = await read(path)
      return value === null ? null : parseAppsLocations(value)
    },
    async preview(contentToken: string): Promise<AppsLocationPreview> {
      const preview = exact(await post(path, { preview: true, contentToken }), [
        'libraryUid',
        'locationName',
        'expiresAt',
      ])
      return {
        libraryUid: text(preview.libraryUid),
        locationName: text(preview.locationName),
        expiresAt: time(preview.expiresAt),
      }
    },
    async register(input: AppsLocationRegistration) {
      return parseAppsLocationReceipt(
        await post(path, {
          expectedLibraryUid: input.expectedLibraryUid,
          displayName: input.displayName,
          contentToken: input.contentToken,
          confirmExclusiveLocation: true,
          ...(input.recoverIncomplete ? { recoverIncomplete: true } : {}),
        }),
      )
    },
    async renew(unitId: string, contentToken: string) {
      return parseAppsLocationReceipt(
        await post(`${path}/${uuid(unitId)}/renew`, { contentToken }),
      )
    },
  }
}
export type AppsLocationsAPI = ReturnType<typeof createAppsLocationsAPI>

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(value: unknown, keys: string[]): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    return fail()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== keys.length ||
    keys.some((key) => !Object.hasOwn(record, key))
  )
    fail()
  return record
}
function text(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) return fail()
  return value
}
function time(value: unknown): string {
  const s = text(value)
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/u.test(s) ||
    !Number.isFinite(Date.parse(s))
  )
    fail()
  return s
}
function uuid(value: unknown): string {
  const s = text(value)
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u.test(s)
  )
    fail()
  return s
}
function one<T extends string>(value: unknown, choices: readonly T[]): T {
  if (!choices.includes(value as T)) return fail()
  return value as T
}

export function parseAppsLocations(value: unknown): AppsLocationsRead {
  const record = exact(value, ['asOf', 'locations'])
  if (!Array.isArray(record.locations)) return fail()
  const locations = record.locations.map((item): AppsLocation => {
    const l = exact(item, [
      'unitId',
      'libraryUid',
      'displayName',
      'state',
      'expiresAt',
    ])
    const location = {
      unitId: uuid(l.unitId),
      libraryUid: text(l.libraryUid),
      displayName: text(l.displayName),
      state: one(l.state, [
        'registered',
        'expired',
        'incomplete',
        'quarantined',
      ] as const),
      expiresAt: l.expiresAt === null ? null : time(l.expiresAt),
    }
    // An active credential always has a recorded expiry.
    if (
      (location.state === 'registered' || location.state === 'expired') &&
      location.expiresAt === null
    )
      fail()
    return location
  })
  if (new Set(locations.map(({ unitId }) => unitId)).size !== locations.length)
    fail()
  return { asOf: time(record.asOf), locations }
}

export function parseAppsLocationReceipt(value: unknown): AppsLocationReceipt {
  const r = exact(value, ['unitId', 'libraryUid', 'assetRefresh'])
  return {
    unitId: uuid(r.unitId),
    libraryUid: text(r.libraryUid),
    assetRefresh: one(r.assetRefresh, ['recorded', 'pending'] as const),
  }
}

/** The library has a recorded catalogue entry, whatever its token's state. */
export function inCatalogue(location: AppsLocation): boolean {
  return location.state !== 'incomplete'
}

/** Report only safe renewal details, including the server's fixed conflict cause. */
export function renewalFailure(failure: ConsoleAPIError | null): string {
  if (failure === null || failure.cause.kind !== 'http-status')
    return 'The renewal result could not be read. Check the location’s token expiry before trying again.'
  const { status, code, detail } = failure.cause
  if (code === 'step-up-required')
    return 'Uploading a token needs recent confirmation. Choose Renew token again and confirm when asked.'
  switch (status) {
    case 400:
      return 'Use the whole, unexpired content token downloaded from Apple for this location.'
    case 401:
    case 403:
      return 'Only an Owner can renew a location token.'
    case 409:
      return (
        detail ??
        'The replacement token does not match this location’s current state.'
      )
    default:
      return 'Apple did not accept the token or a required service could not be reached. Check the location’s token expiry and try again.'
  }
}

/** Why registration failed, and the one next step the server supports. */
export function registrationFailure(
  failure: ConsoleAPIError | null,
  preview = false,
): string {
  if (failure === null || failure.cause.kind !== 'http-status')
    return preview
      ? 'The token could not be checked. Nothing was registered. Try checking it again.'
      : 'The result could not be read, so the registration may have taken effect. Check the status above, then register again with the same token: the same token never claims the location twice.'
  const { status, code, detail } = failure.cause
  if (code === 'step-up-required')
    return 'Uploading a token needs a recent confirmation. Try again and confirm when asked.'
  if (code === 'apps-books-token-rejected')
    return (
      detail ??
      'Apple did not accept this content token. Download a new location token and try again.'
    )
  if (code === 'apps-books-registration-incomplete')
    return 'Apple may already hold this claim, but registration did not finish here. Register again with the same token. If that token has expired or was revoked, choose a replacement token.'
  switch (status) {
    case 400:
      return 'The request was not accepted. Use the whole token as downloaded from Apple, and check that it has not expired.'
    case 401:
    case 403:
      return 'Only an Owner can register a location. Nothing was changed.'
    case 404:
    case 405:
      return 'This server does not offer Apps and Books registration. It needs Apple device management, which is set up when the server starts.'
    case 409:
      return detail ?? 'The request conflicts with the recorded registration.'
    default:
      return preview
        ? 'Apple could not verify the token. Nothing was registered. Try checking it again.'
        : 'Apple or the key service could not be used. Check the token and try again with the same one.'
  }
}
