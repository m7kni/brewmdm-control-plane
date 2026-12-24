import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  ManagementPropertyJSON,
  managementPropertiesType,
  parseManagementPropertyJSON,
} from '../mdm-configuration/management-property-json'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export const productivitySchemas = [
  'intelligence.settings',
  'external-intelligence.settings',
  'siri.settings',
  'keyboard.settings',
  'safari.settings',
  'safari.bookmarks',
  'safari.extensions.settings',
  'screensharing.connection',
  'screensharing.connection.group',
  'screensharing.host.settings',
  'content-cache.settings',
  'migration-assistant.settings',
  'math.settings',
  'accessibility.settings',
] as const
export interface BuilderSupport {
  readonly OS: string
  readonly Introduced?: string
  readonly Deprecated?: string
  readonly Removed?: string
  readonly DeviceChannel?: boolean
  readonly UserChannel?: boolean
  readonly AllowedEnrollments?: readonly string[]
  readonly AllowedScopes?: readonly string[]
  readonly Supervised?: boolean
  readonly RequiresADE?: boolean
  readonly UserEnrollmentMode?: string
  readonly SharedIPadMode?: string
  readonly SharedIPadDeviceChannel?: boolean
  readonly SharedIPadUserChannel?: boolean
  readonly SharedIPadAllowedScopes?: readonly string[]
}
export interface BuilderField {
  readonly path: string
  readonly wireKey: string
  readonly title: string
  readonly help: string
  readonly valueType:
    | 'string'
    | 'boolean'
    | 'integer'
    | 'real'
    | 'date'
    | 'data'
    | 'array'
    | 'dictionary'
    | 'any'
  readonly required: boolean
  readonly arrayItem?: boolean
  readonly default?: string
  readonly range?: readonly string[]
  readonly minimum?: string
  readonly maximum?: string
  // The path of the ancestor whose keys this value repeats, at every depth.
  readonly recursesTo?: string
  readonly support: readonly BuilderSupport[]
}
export interface BuilderType {
  readonly family: 'declaration' | 'profile'
  readonly schema: string
  readonly payloadType: string
  readonly class: string
  readonly title: string
  readonly help: string
  readonly support: readonly BuilderSupport[]
  readonly fields: readonly BuilderField[]
}
export type BuilderSummary = Omit<BuilderType, 'fields'> & {
  readonly fieldCount: number
}
export interface BuilderDocument {
  readonly declarationId: string
  readonly revisionId: string
  readonly identifier: string
  readonly type: string
  readonly payload: Record<string, unknown>
}
function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  return value as Record<string, unknown>
}
function safeJSON(value: unknown): boolean {
  if (typeof value === 'number')
    return (
      Number.isFinite(value) &&
      (!Number.isInteger(value) || Number.isSafeInteger(value))
    )
  if (Array.isArray(value)) return value.every(safeJSON)
  if (value !== null && typeof value === 'object')
    return Object.values(value).every(safeJSON)
  return true
}
const nonzeroUUID =
  /^(?!00000000-0000-0000-0000-000000000000$)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
function headers(key?: string): Record<string, string> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  return {
    'X-CSRF-Token': csrf,
    ...(key
      ? { 'Content-Type': 'application/json', 'Idempotency-Key': key }
      : {}),
  }
}
async function request(
  path: string,
  signal?: AbortSignal,
  body?: unknown,
  key?: string,
  read: (response: Response) => Promise<unknown> = (response) =>
    response.json(),
): Promise<unknown> {
  const response = await fetch(path, {
    method: body === undefined ? 'GET' : 'POST',
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    headers: headers(key),
    signal,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return read(response)
}
function supports(value: unknown): boolean {
  if (!Array.isArray(value)) return false
  return value.every((raw) => {
    const row = object(raw)
    return (
      typeof row.OS === 'string' &&
      [
        'Introduced',
        'Deprecated',
        'Removed',
        'UserEnrollmentMode',
        'SharedIPadMode',
      ].every((k) => row[k] === undefined || typeof row[k] === 'string') &&
      [
        'DeviceChannel',
        'UserChannel',
        'Supervised',
        'RequiresADE',
        'SharedIPadDeviceChannel',
        'SharedIPadUserChannel',
      ].every((k) => row[k] === undefined || typeof row[k] === 'boolean') &&
      ['AllowedEnrollments', 'AllowedScopes', 'SharedIPadAllowedScopes'].every(
        (k) =>
          row[k] === undefined ||
          (Array.isArray(row[k]) &&
            row[k].every((v: unknown) => typeof v === 'string')),
      )
    )
  })
}
function schemaType(value: unknown, fields: boolean): BuilderType {
  const t = object(value)
  if (
    !['declaration', 'profile'].includes(String(t.family)) ||
    typeof t.schema !== 'string' ||
    typeof t.payloadType !== 'string' ||
    typeof t.class !== 'string' ||
    typeof t.title !== 'string' ||
    typeof t.help !== 'string' ||
    !supports(t.support)
  )
    throw ConsoleAPIError.invalidResponse()
  if (fields) {
    if (!Array.isArray(t.fields)) throw ConsoleAPIError.invalidResponse()
    for (const raw of t.fields) {
      const f = object(raw)
      if (
        typeof f.path !== 'string' ||
        typeof f.wireKey !== 'string' ||
        typeof f.title !== 'string' ||
        typeof f.help !== 'string' ||
        typeof f.required !== 'boolean' ||
        !supports(f.support) ||
        ['default', 'minimum', 'maximum', 'recursesTo'].some(
          (k) => f[k] !== undefined && typeof f[k] !== 'string',
        ) ||
        (f.range !== undefined &&
          (!Array.isArray(f.range) ||
            !f.range.every((v: unknown) => typeof v === 'string'))) ||
        (f.arrayItem !== undefined && typeof f.arrayItem !== 'boolean') ||
        ![
          'string',
          'boolean',
          'integer',
          'real',
          'date',
          'data',
          'array',
          'dictionary',
          'any',
        ].includes(String(f.valueType))
      )
        throw ConsoleAPIError.invalidResponse()
    }
  } else if (!Number.isInteger(t.fieldCount))
    throw ConsoleAPIError.invalidResponse()
  return t as unknown as BuilderType
}
function envelope(value: unknown): Record<string, unknown> {
  const v = object(value)
  if (
    v.format !== 'brewmdm.mdm-builder/v1' ||
    typeof v.appleRevision !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return v
}
export async function listBuilderTypes(
  signal?: AbortSignal,
): Promise<readonly BuilderSummary[]> {
  const v = envelope(await request('/api/v1/mdm/builder/types', signal))
  if (!Array.isArray(v.types)) throw ConsoleAPIError.invalidResponse()
  return v.types.map((t) => schemaType(t, false) as unknown as BuilderSummary)
}
export async function getBuilderType(
  family: string,
  schema: string,
  signal?: AbortSignal,
): Promise<BuilderType> {
  const v = envelope(
    await request(
      `/api/v1/mdm/builder/types/${encodeURIComponent(family)}/${encodeURIComponent(schema)}`,
      signal,
    ),
  )
  const t = schemaType(v.type, true)
  if (t.family !== family || t.schema !== schema)
    throw ConsoleAPIError.invalidResponse()
  return t
}
export async function readBuilderDocument(
  id: string,
  signal?: AbortSignal,
  editManagementProperties = false,
): Promise<BuilderDocument> {
  const response = await request(
    `/api/v1/mdm/declarations/${encodeURIComponent(id)}/document`,
    signal,
    undefined,
    undefined,
    editManagementProperties ? (response) => response.text() : undefined,
  )
  const source =
    editManagementProperties && typeof response === 'string'
      ? response
      : undefined
  // Check the plain envelope and payload shape before wrapping any numbers.
  // A raw JSON number is represented by an object, not a payload dictionary.
  const d = object(source === undefined ? response : parseEditorJSON(source))
  if (
    Object.keys(d).length !== 5 ||
    d.declarationId !== id ||
    typeof d.revisionId !== 'string' ||
    !nonzeroUUID.test(d.revisionId) ||
    !nonzeroUUID.test(id) ||
    typeof d.identifier !== 'string' ||
    typeof d.type !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  const payload = object(d.payload)
  if (source !== undefined && d.type === managementPropertiesType) {
    const exact = object(parseEditorJSON(source, parseManagementPropertyJSON))
    return {
      ...(d as unknown as BuilderDocument),
      payload: Object.fromEntries(
        Object.entries(object(exact.payload)).map(([name, value]) => [
          name,
          new ManagementPropertyJSON(JSON.stringify(value)),
        ]),
      ),
    }
  }
  if (!safeJSON(payload)) throw ConsoleAPIError.invalidResponse()
  return d as unknown as BuilderDocument
}

function parseEditorJSON(
  source: string,
  parse: (source: string) => unknown = JSON.parse,
): unknown {
  try {
    return parse(source)
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}
export async function saveBuilderDeclaration(
  input: {
    readonly declarationId?: string
    readonly identifier: string
    readonly type: string
    readonly payload: Record<string, unknown>
    readonly enrolmentId: string
  },
  key: string,
): Promise<string> {
  if (!safeJSON(input.payload)) throw ConsoleAPIError.invalidResponse()
  const bytes = new TextEncoder().encode(JSON.stringify(input.payload))
  let encoded = ''
  for (const b of bytes) encoded += String.fromCharCode(b)
  const value = object(
    await request(
      '/api/v1/mdm/declarations',
      undefined,
      {
        ...(input.declarationId ? { declarationId: input.declarationId } : {}),
        class: 'configuration',
        type: input.type,
        identifier: input.identifier,
        payload: btoa(encoded),
        enrolmentIds: input.enrolmentId ? [input.enrolmentId] : [],
      },
      key,
    ),
  )
  if (
    Object.keys(value).length !== 2 ||
    value.state !== 'saved' ||
    typeof value.declarationId !== 'string' ||
    !nonzeroUUID.test(value.declarationId) ||
    (input.declarationId && value.declarationId !== input.declarationId)
  )
    throw ConsoleAPIError.invalidResponse()
  return value.declarationId
}
