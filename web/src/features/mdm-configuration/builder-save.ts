import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import { searchSessionProofMatches } from '../../auth-client'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { uploadMDMProfile } from '../mdm-profiles/mdm-profiles-api'
import {
  managementPropertiesType,
  managementPropertiesWire,
} from './management-property-json'
import { limitMebibytes } from './builder-errors'
import { managedAppType, managedAppSourceProblem } from './managed-app-version'
import { readCSRFCookie } from '../../lib/csrf-cookie'

// Saving goes through the existing routes only: POST /api/v1/mdm/declarations
// for every declaration class, and the unsigned profile intent route
// (POST /api/v1/mdm/profiles, per enrolment) for generated profile payloads.

// Uploaded asset files have content-specific limits, the server's own, from
// api/admin-api-limits.v1.json: a credential, or a data file of a JSON,
// property list, XML or text media type, is bounded by declarationAssetBytes;
// any other data file, such as a macOS service or background-task archive, by
// the larger declarationArchiveAssetBytes. A file over declarationAssetBytes
// goes through the binary upload route, because that is all the JSON save
// carries.
export const maximumAssetBytes = adminLimits.declarationAssetBytes
export const maximumArchiveAssetBytes = adminLimits.declarationArchiveAssetBytes
export const assetUploadLimitsText = `${limitMebibytes(maximumArchiveAssetBytes)} MiB for an archive or other binary file, ${limitMebibytes(maximumAssetBytes)} MiB for JSON, property list, XML or text`
const dataAssetDeclarationType = 'com.apple.asset.data'
const boundedDataMediaTypes = new Set([
  'application/json',
  'application/plist',
  'application/x-plist',
  'application/xml',
])

export function maximumUploadBytes(type: string, contentType: string): number {
  if (type !== dataAssetDeclarationType) return maximumAssetBytes
  const media = (contentType.split(';')[0] ?? '').trim().toLowerCase()
  return media === '' ||
    media.startsWith('text/') ||
    media.endsWith('+json') ||
    media.endsWith('+xml') ||
    boundedDataMediaTypes.has(media)
    ? maximumAssetBytes
    : maximumArchiveAssetBytes
}
export const relayDeclarationType = 'com.apple.configuration.network.relay'

export interface ProtectedRelayHeader {
  readonly relayIndex: number
  readonly header: string
  readonly value: string
}

export type DeclarationClass =
  'configuration' | 'activation' | 'asset' | 'management'

const uuidPattern =
  /^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

function csrfToken(): string {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  return csrf
}

export function base64Bytes(bytes: Uint8Array): string {
  let binary = ''
  for (const byte of bytes) binary += String.fromCharCode(byte)
  return btoa(binary)
}

// Only values JSON round-trips unchanged: an undefined, bigint, function or
// symbol anywhere (array items included) is refused rather than silently
// dropped, nulled or thrown by JSON.stringify.
export function safeJSON(value: unknown): boolean {
  if (value === null) return true
  switch (typeof value) {
    case 'string':
    case 'boolean':
      return true
    case 'number':
      return (
        Number.isFinite(value) &&
        (!Number.isInteger(value) || Number.isSafeInteger(value))
      )
    case 'object':
      return Array.isArray(value)
        ? value.every(safeJSON)
        : Object.values(value).every(safeJSON)
    default:
      return false
  }
}

export interface DeclarationSave {
  readonly declarationId?: string
  readonly class: DeclarationClass
  readonly type: string
  readonly identifier: string
  readonly displayName?: string
  readonly payload: Record<string, unknown>
  readonly enrolmentIds: readonly string[]
  readonly asset?: { readonly contentType: string; readonly bytes: Uint8Array }
  readonly protectedValues?: readonly ProtectedRelayHeader[]
}

export async function saveDeclaration(
  input: DeclarationSave,
  idempotencyKey: string,
  protectedRelayProof: string | null = null,
  initiatingSession?: object,
): Promise<string> {
  if (
    input.type === managedAppType &&
    managedAppSourceProblem(input.payload) !== null
  )
    throw ConsoleAPIError.fromHTTPStatus(400)
  const exact =
    input.class === 'management' && input.type === managementPropertiesType
  const payload = exact
    ? managementPropertiesWire(input.payload)
    : safeJSON(input.payload)
      ? JSON.stringify(input.payload)
      : undefined
  if (payload === undefined) throw ConsoleAPIError.invalidResponse()
  if (input.declarationId === undefined && input.enrolmentIds.length === 0)
    throw ConsoleAPIError.fromHTTPStatus(400)
  if (input.asset !== undefined && input.asset.bytes.length > maximumAssetBytes)
    throw ConsoleAPIError.fromHTTPStatus(413)
  const protectedValues = input.protectedValues ?? []
  if (
    protectedValues.length > 0 &&
    (input.class !== 'configuration' || input.type !== relayDeclarationType)
  )
    throw ConsoleAPIError.fromHTTPStatus(400)
  const body = {
    ...(input.declarationId === undefined
      ? {}
      : { declarationId: input.declarationId }),
    class: input.class,
    type: input.type,
    identifier: input.identifier,
    ...(input.displayName === undefined || input.displayName === ''
      ? {}
      : { displayName: input.displayName }),
    payload: base64Bytes(new TextEncoder().encode(payload)),
    enrolmentIds: [...input.enrolmentIds],
    ...(protectedValues.length === 0 ? {} : { protectedValues }),
    ...(input.asset === undefined
      ? {}
      : {
          asset: {
            contentType: input.asset.contentType,
            contentBase64: base64Bytes(input.asset.bytes),
          },
        }),
  }
  let response: Response
  try {
    // The protected write must never adopt a replacement session's cookie.
    const csrf = protectedValues.length > 0 ? protectedRelayProof : csrfToken()
    if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers = {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrf,
      'Idempotency-Key': idempotencyKey,
    }
    // A multi-write caller can require the same session proof on every request.
    if (
      initiatingSession !== undefined &&
      !searchSessionProofMatches(initiatingSession, new Headers(headers))
    )
      throw ConsoleAPIError.fromHTTPStatus(401)
    response = await fetch('/api/v1/mdm/declarations', {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers,
      body: JSON.stringify(body),
    })
  } catch (error) {
    if (error instanceof ConsoleAPIError) throw error
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  return savedDeclarationId(response, input.declarationId)
}

async function savedDeclarationId(
  response: Response,
  declarationId: string | undefined,
): Promise<string> {
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value: unknown = await response.json().catch(() => null)
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  if (
    Object.keys(record).length !== 2 ||
    record.state !== 'saved' ||
    typeof record.declarationId !== 'string' ||
    !uuidPattern.test(record.declarationId) ||
    (declarationId !== undefined && record.declarationId !== declarationId)
  )
    throw ConsoleAPIError.invalidResponse()
  return record.declarationId
}

export interface DeclarationFileUpload {
  readonly declarationId?: string
  readonly type: string
  readonly identifier: string
  readonly displayName?: string
  readonly payload: Record<string, unknown>
  readonly enrolmentIds: readonly string[]
  readonly file: {
    readonly name: string
    readonly contentType: string
    readonly bytes: Uint8Array
  }
}

// Saves a file-backed asset with its file as raw bytes through
// POST /api/v1/mdm/declarations/upload: the declaration save JSON, then the
// file part. Without declarationId it creates the asset; with one it replaces
// the file under a new revision, and earlier revisions keep their bytes.
export async function uploadDeclarationFile(
  input: DeclarationFileUpload,
  idempotencyKey: string,
): Promise<string> {
  if (!safeJSON(input.payload)) throw ConsoleAPIError.invalidResponse()
  if (input.declarationId === undefined && input.enrolmentIds.length === 0)
    throw ConsoleAPIError.fromHTTPStatus(400)
  const size = input.file.bytes.length
  if (
    size === 0 ||
    size > maximumUploadBytes(input.type, input.file.contentType)
  )
    throw ConsoleAPIError.fromHTTPStatus(413)
  const declaration = {
    ...(input.declarationId === undefined
      ? {}
      : { declarationId: input.declarationId }),
    class: 'asset',
    type: input.type,
    identifier: input.identifier,
    ...(input.displayName === undefined || input.displayName === ''
      ? {}
      : { displayName: input.displayName }),
    payload: base64Bytes(
      new TextEncoder().encode(JSON.stringify(input.payload)),
    ),
    enrolmentIds: [...input.enrolmentIds],
  }
  const form = new FormData()
  form.append('declaration', JSON.stringify(declaration))
  form.append(
    'file',
    new Blob([input.file.bytes as Uint8Array<ArrayBuffer>], {
      type: input.file.contentType,
    }),
    input.file.name === '' ? 'asset' : input.file.name,
  )
  let response: Response
  try {
    // The browser writes the multipart Content-Type with its boundary.
    response = await fetch('/api/v1/mdm/declarations/upload', {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: {
        'X-CSRF-Token': csrfToken(),
        'Idempotency-Key': idempotencyKey,
      },
      body: form,
    })
  } catch (error) {
    if (error instanceof ConsoleAPIError) throw error
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  return savedDeclarationId(response, input.declarationId)
}

// Renames a declaration in place: its own PUT, no revision. The member is
// required on the wire, so the empty string is how a name is cleared (omitting
// it is a 400). An owner update route: the CSRF header, no Idempotency-Key.
// Resolves to the stored name after the request, null when it has none.
export async function renameDeclaration(
  declarationId: string,
  displayName: string,
): Promise<string | null> {
  if (!uuidPattern.test(declarationId)) throw ConsoleAPIError.invalidResponse()
  let response: Response
  try {
    response = await fetch(
      `/api/v1/mdm/declarations/${declarationId}/display-name`,
      {
        method: 'PUT',
        credentials: 'same-origin',
        redirect: 'error',
        cache: 'no-store',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrfToken(),
        },
        body: JSON.stringify({ displayName }),
      },
    )
  } catch (error) {
    if (error instanceof ConsoleAPIError) throw error
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  const value: unknown = await response.json().catch(() => null)
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  const stored = record.displayName
  if (
    Object.keys(record).length !== 2 ||
    record.declarationId !== declarationId ||
    !(stored === null || (typeof stored === 'string' && stored !== '')) ||
    // The server stores the name it was sent, untrimmed, or none for "".
    stored !== (displayName === '' ? null : displayName)
  )
    throw ConsoleAPIError.invalidResponse()
  return stored
}

function xmlText(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll(String.fromCharCode(13), '&#13;')
}

export interface PlistField {
  readonly path: string
  readonly wireKey: string
  readonly valueType: string
  readonly arrayItem?: boolean
  readonly recursesTo?: string
}

function childOf(
  fields: readonly PlistField[],
  parent: string,
  key: string | null,
): PlistField | undefined {
  const from =
    fields.find((field) => field.path === parent)?.recursesTo ?? parent
  const children = fields.filter((field) =>
    from === ''
      ? field.path === field.wireKey
      : field.path === `${from}.${field.wireKey}`,
  )
  if (key === null) return children.find((field) => field.arrayItem)
  return (
    children.find((field) => field.wireKey === key && !field.arrayItem) ??
    children.find((field) => field.wireKey === 'ANY')
  )
}

// Serialises a form value with the schema's value kind, so a real stays a
// real, a date a date and base64 text a data element.
export function plistValue(
  value: unknown,
  field?: PlistField,
  fields: readonly PlistField[] = [],
): string {
  const kind = field?.valueType
  if (kind === 'real' && typeof value === 'number' && Number.isFinite(value))
    return `<real>${value}</real>`
  if (kind === 'date' && typeof value === 'string')
    return `<date>${xmlText(value)}</date>`
  if (kind === 'data' && typeof value === 'string')
    return `<data>${xmlText(value)}</data>`
  if (typeof value === 'boolean') return value ? '<true/>' : '<false/>'
  if (typeof value === 'number' && Number.isSafeInteger(value))
    return `<integer>${value}</integer>`
  if (typeof value === 'number' && Number.isFinite(value))
    return `<real>${value}</real>`
  if (typeof value === 'string') return `<string>${xmlText(value)}</string>`
  if (Array.isArray(value)) {
    const item =
      field === undefined ? undefined : childOf(fields, field.path, null)
    return `<array>${value.map((entry) => plistValue(entry, item, fields)).join('')}</array>`
  }
  if (value !== null && typeof value === 'object')
    return `<dict>${Object.entries(value)
      .map(([key, entry]) => {
        const child =
          field === undefined && fields.length === 0
            ? undefined
            : childOf(fields, field?.path ?? '', key)
        return `<key>${xmlText(key)}</key>${plistValue(entry, child, fields)}`
      })
      .join('')}</dict>`
  throw new Error('Unsupported profile value.')
}

export interface ProfileIdentity {
  readonly identifier: string
  readonly displayName: string
  readonly profileUuid: string
  readonly payloadUuid: string
}

// The plist preview and the uploaded bytes come from the same function.
export function profilePlist(
  payloadType: string,
  payload: Record<string, unknown>,
  identity: ProfileIdentity,
  fields: readonly PlistField[] = [],
): string {
  const content = `<dict>${Object.entries({
    ...payload,
    PayloadType: payloadType,
    PayloadVersion: 1,
    PayloadIdentifier: `${identity.identifier}.payload`,
    PayloadUUID: identity.payloadUuid,
  })
    .map(
      ([key, entry]) =>
        `<key>${xmlText(key)}</key>${plistValue(entry, childOf(fields, '', key), fields)}`,
    )
    .join('')}</dict>`
  const envelope = {
    PayloadType: 'Configuration',
    PayloadVersion: 1,
    PayloadScope: 'System',
    PayloadIdentifier: identity.identifier,
    PayloadUUID: identity.profileUuid,
    PayloadDisplayName: identity.displayName,
  }
  const head = Object.entries(envelope)
    .map(([key, entry]) => `<key>${xmlText(key)}</key>${plistValue(entry)}`)
    .join('')
  return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>${head}<key>PayloadContent</key><array>${content}</array></dict></plist>`
}

export async function saveGeneratedProfile(
  enrolmentId: string,
  contents: string,
  identifier: string,
  idempotencyKey: string,
): Promise<string> {
  const delivery = await uploadMDMProfile(
    enrolmentId,
    new TextEncoder().encode(contents),
    idempotencyKey,
  )
  if (
    delivery.profileIdentifier !== identifier ||
    delivery.source !== 'raw_upload' ||
    delivery.profileId === null
  )
    throw ConsoleAPIError.invalidResponse()
  return delivery.profileId
}

export async function restoreDeclaration(
  declarationId: string,
  restoreRevisionId: string,
  expectedRevisionId: string,
  expectedEnrolmentIds: readonly string[],
  key: string,
) {
  const response = await fetch('/api/v1/mdm/declarations', {
    method: 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: {
      'Content-Type': 'application/json',
      'X-CSRF-Token': csrfToken(),
      'Idempotency-Key': key,
    },
    body: JSON.stringify({
      declarationId,
      restoreRevisionId,
      expectedRevisionId,
      expectedEnrolmentIds,
    }),
  })
  return savedDeclarationId(response, declarationId)
}
