import type {
  BuilderField,
  BuilderSupport,
} from '../mdm-declarations/builder-api'
import { parentPath, schemaIndex } from '../mdm-declarations/schema-index'
import { isManagementPropertyNumber } from './management-property-json'

// Per-key and per-type facts, read from the generated support rows
// the catalogue serves. Nothing here is hand-written per type.

function supported(row: BuilderSupport): boolean {
  return row.Introduced !== undefined && row.Introduced !== 'n/a'
}

export function osFloors(rows: readonly BuilderSupport[]): string {
  return rows
    .filter(supported)
    .sort((a, b) => (a.OS === 'macOS' ? -1 : b.OS === 'macOS' ? 1 : 0))
    .map((row) => `${row.OS} ${row.Introduced}+`)
    .join(', ')
}

// Channels from the generated row: the explicit booleans first, then the
// allowed scopes (system is the device channel, user the user channel). A row
// with neither says nothing, and nothing is claimed for it.
function channelFacts(rows: readonly BuilderSupport[]): {
  readonly device: boolean | null
  readonly user: boolean | null
} {
  const mac = rows.find((row) => row.OS === 'macOS' && supported(row))
  const pool = mac === undefined ? rows.filter(supported) : [mac]
  const fact = (flag: 'DeviceChannel' | 'UserChannel', scope: string) => {
    if (
      pool.some(
        (row) => row[flag] === true || row.AllowedScopes?.includes(scope),
      )
    )
      return true
    if (
      pool.length > 0 &&
      pool.every(
        (row) =>
          row[flag] === false ||
          (row[flag] === undefined && row.AllowedScopes !== undefined),
      )
    )
      return false
    return null
  }
  return {
    device: fact('DeviceChannel', 'system'),
    user: fact('UserChannel', 'user'),
  }
}

export function channels(rows: readonly BuilderSupport[]): string {
  const facts = channelFacts(rows)
  const result: string[] = []
  if (facts.device === true) result.push('device')
  if (facts.user === true) result.push('user')
  return result.join(', ')
}

// True only when the generated facts rule the user channel out.
export function deviceOnly(rows: readonly BuilderSupport[]): boolean {
  return channelFacts(rows).user === false
}

// Apple gives content caching's status interval a default outside its own
// range (0, off). The server admits a documented default, so the form does too.
function defaultOutsideRange(field: BuilderField): string | null {
  if (
    field.default === undefined ||
    field.minimum === undefined ||
    field.maximum === undefined
  )
    return null
  const value = Number(field.default)
  return value < Number(field.minimum) || value > Number(field.maximum)
    ? field.default
    : null
}

function rangeText(field: BuilderField): string {
  const fallback = defaultOutsideRange(field)
  const range = `${field.minimum} to ${field.maximum}`
  return fallback === null ? range : `${range}, or ${fallback}`
}

export function valueKind(
  field: BuilderField,
  fields: readonly BuilderField[],
): string {
  if (field.range !== undefined && field.range.length > 0) return 'enum'
  if (field.valueType === 'integer' || field.valueType === 'real') {
    if (field.minimum !== undefined && field.maximum !== undefined)
      return `${field.valueType} ${rangeText(field)}`
    return field.valueType
  }
  if (field.valueType === 'array') {
    const path = field.recursesTo ?? field.path
    const item = schemaIndex(fields)
      .children.get(path)
      ?.find(
        (candidate) =>
          candidate.arrayItem === true &&
          candidate.path === `${path}.${candidate.wireKey}`,
      )
    if (item === undefined) return 'array'
    return item.valueType === 'dictionary'
      ? 'array of dictionaries'
      : `array of ${item.valueType}s`
  }
  return field.valueType
}

// Apple's iOS support row covers iPhone and iPad; keep each platform's
// supervision and lifecycle attached to its own floor, not to other platforms.
export function supportFacts(metadata: {
  readonly support: readonly BuilderSupport[]
}): readonly string[] {
  const rows = metadata.support
    .filter(supported)
    .sort((a, b) => (a.OS === 'macOS' ? -1 : b.OS === 'macOS' ? 1 : 0))
  const result = rows.map((row) =>
    [
      `${row.OS === 'iOS' ? 'iOS/iPadOS' : row.OS} ${row.Introduced}+`,
      row.Supervised === true ? 'supervised' : null,
      row.Deprecated && row.Deprecated !== 'n/a'
        ? `deprecated ${row.Deprecated}`
        : null,
      row.Removed && row.Removed !== 'n/a' ? `removed ${row.Removed}` : null,
    ]
      .filter(Boolean)
      .join('; '),
  )
  if (
    rows.some(
      (row) =>
        (row.Deprecated && row.Deprecated !== 'n/a') ||
        (row.Removed && row.Removed !== 'n/a'),
    )
  ) {
    // The shared builder client preserves catalogue properties but does not
    // yet declare replacement. Narrow the generated fact without interpreting
    // help prose or guessing a successor from a similar type name.
    const replacement =
      'replacement' in metadata ? metadata.replacement : undefined
    if (
      replacement !== null &&
      typeof replacement === 'object' &&
      'payloadType' in replacement &&
      typeof replacement.payloadType === 'string'
    ) {
      const key =
        'key' in replacement && typeof replacement.key === 'string'
          ? replacement.key
          : ''
      result.push(
        `Replacement: ${replacement.payloadType}${key ? ` — ${key}` : ''}`,
      )
    } else result.push('No replacement specified in pinned metadata')
  }
  return result
}

export function fieldFacts(
  field: BuilderField,
  fields: readonly BuilderField[],
): readonly string[] {
  return [
    field.path,
    valueKind(field, fields),
    ...supportFacts(field),
    channels(field.support) || null,
  ].filter((fact): fact is string => fact !== null && fact !== '')
}

function describedKind(
  valueType: BuilderField['valueType'],
  value: unknown,
): boolean {
  switch (valueType) {
    case 'any':
      return true
    case 'boolean':
      return typeof value === 'boolean'
    case 'integer':
    case 'real':
      return typeof value === 'number'
    case 'dictionary':
      return (
        value !== null && typeof value === 'object' && !Array.isArray(value)
      )
    case 'array':
      return Array.isArray(value)
    default:
      return typeof value === 'string'
  }
}

// Client checks are hints only; the server validates on save.
export function fieldHint(field: BuilderField, value: unknown): string | null {
  if (value === undefined) return null
  // A control shows a value of another type as empty, so say it is there.
  if (!describedKind(field.valueType, value))
    return `The value is not of type ${field.valueType}. Enter a new value; the server refuses this one on save.`
  if (
    (field.valueType === 'integer' || field.valueType === 'real') &&
    typeof value === 'number' &&
    field.minimum !== undefined &&
    field.maximum !== undefined &&
    (value < Number(field.minimum) || value > Number(field.maximum)) &&
    value !== Number(field.default)
  )
    return `Must be ${rangeText(field)}. The server checks this again on save.`
  return null
}

function valueAt(payload: unknown, keys: readonly string[]): unknown {
  let current: unknown = payload
  for (const key of keys) {
    if (
      current === null ||
      typeof current !== 'object' ||
      Array.isArray(current)
    )
      return undefined
    current = (current as Record<string, unknown>)[key]
  }
  return current
}

// Hints over the top-level and nested dictionary keys (array items are
// checked by the server). Returns the fields needing attention, in path order.
export function attentionFields(
  fields: readonly BuilderField[],
  payload: Record<string, unknown>,
): readonly BuilderField[] {
  const { arrayItems } = schemaIndex(fields)
  const result: BuilderField[] = []
  for (const field of fields) {
    if (field.arrayItem || field.wireKey === 'ANY') continue
    const keys = field.path.split('.')
    // Under an array item: one of the path's own prefixes is an item's path.
    if (
      keys.some(
        (_, end) => end > 0 && arrayItems.has(keys.slice(0, end).join('.')),
      )
    )
      continue
    const parent = parentPath(field)
    const parentPresent =
      parent === '' || valueAt(payload, parent.split('.')) !== undefined
    if (!parentPresent) continue
    const value = valueAt(payload, keys)
    if (field.required && (value === undefined || value === ''))
      result.push(field)
    else if (fieldHint(field, value) !== null) result.push(field)
  }
  return result
}

// Masking by key name, never by value. This mirrors the server's one masking
// list (internal/auditexport/sensitive_key_rules.json, embedded by
// internal/auditexport/sensitive_key.go); builder.test.mjs reads that file and
// holds the lists below equal to it, and proves the rule against the
// generated catalogue with the fixture the Go proof also reads. Edit the JSON
// first, then these.
//
// A key is visible when its name (lower-cased, "_" and "-" removed) is in
// nonSecretKeys (an enum, URL or asset reference that only mentions a secret
// word), or is listed in nonSecretByKind under the JSON kind its value has
// (the kind the catalogue gives that name everywhere): a string, an array or a
// dictionary under a boolean name is masked. Otherwise it is masked when that name is in exactSecretKeys,
// contains a fragment, or the key's last camelCase or snake_case word, or its
// last two words joined, is one of sensitiveTailWords. Short words count only
// at the end of a key, so pinIncluded and BackupSkipSys stay visible.
export const sensitiveFragments = [
  'secret',
  'token',
  'password',
  'credential',
  'privatekey',
  'ciphertext',
  'wrappedvalue',
  'authorization',
  'cookie',
  'passphrase',
  'passwd',
  'sharedkey',
] as const

export const sensitiveTailWords = [
  'pin',
  'pincode',
  'challenge',
  'psk',
  'wpapsk',
  'ppk',
  'pwd',
  'apikey',
  'accesskey',
] as const

export const exactSecretKeys = ['identity', 'additionalhttpheaders'] as const

export const nonSecretKeys = [
  'acceptcookies',
  'authenticationcredentialsassetreference',
  'authenticationtokenassetreference',
  'credentialassetreference',
  'credentialsassetreference',
  'credentialusemode',
  'newuserauthorizationmode',
  'oauthtokenrequesturl',
  'passwordcontentregex',
  'passwordencryption',
  'systemmodecredentialssource',
  'tokenrequesturl',
  'userauthorizationmode',
  'xauthpasswordencryption',
] as const

export const nonSecretByKind = {
  boolean: [
    'allowairprintcredentialsstorage',
    'allowpassword',
    'allowpasswordautofill',
    'allowpasswordchange',
    'allowpasswordproximityrequests',
    'allowpasswordsharing',
    'allowpasswordsync',
    'allowwebloginpasswordsync',
    'askforpassword',
    'cachedaccounts.askforsecuretokenauthbypass',
    'disableusingicloudpassword',
    'dontallowpasswordresetui',
    'enableauthorization',
    'forceairplayincomingrequestspairingpassword',
    'forceairplayoutgoingrequestspairingpassword',
    'forceitunesstorepasswordentry',
    'forcepin',
    'monitorcredentialscache',
    'onetimeuserpassword',
    'outgoingpasswordsameasincomingpassword',
    'overridepreviouspassword',
    'promptforcredentials',
    'promptusertoallowbootstraptokenforauthentication',
    'synclocalpassword',
    'systemmodeuseopendirectorycredentials',
  ],
  number: [
    'askforpassworddelay',
    'safariacceptcookies',
    'tokencard',
    'tokenremovalaction',
  ],
  array: ['credentialbundleidacl', 'safaripasswordautofilldomains'],
  object: [
    'accesskey',
    'authorizationgroups',
    'passwordcontentdescription',
    'tokentousermapping',
  ],
} as const

export const sensitivePaths = [
  {
    payloadType: 'com.apple.security.pkcs12',
    key: 'PayloadContent',
    holds: 'PKCS #12 identity: certificate and private key',
  },
  {
    payloadType: 'com.apple.eas.account',
    key: 'Certificate',
    holds: '.p12 identity for certificate authentication',
  },
  {
    payloadType: 'com.apple.security.pkcs1',
    key: 'PayloadContent',
    holds: 'certificate data',
  },
  {
    payloadType: 'com.apple.security.pem',
    key: 'PayloadContent',
    holds: 'certificate data',
  },
  {
    payloadType: 'com.apple.security.root',
    key: 'PayloadContent',
    holds: 'certificate data',
  },
  {
    payloadType: 'com.apple.MCX.FileVault2',
    key: 'Certificate',
    holds: 'DER certificate for the institutional recovery key',
  },
  {
    payloadType: 'com.apple.systempolicy.rule',
    key: 'LeafCertificate',
    holds: 'leaf certificate data',
  },
] as const

// Members whose items are base64 declaration JSON (BMC-0434): each item is
// decoded and masked with every rule above, and an item that does not decode to
// a JSON object, or is oversized, is masked whole.
export const inlineDeclarations = [
  {
    payloadType: 'com.apple.declarations',
    key: 'Declarations',
    holds: 'inline declarations: base64 declaration JSON, one item each',
  },
] as const

// Mirrors MaxInlineDeclarationBytes and MaxInlineDeclarationDepth in
// internal/auditexport/sensitive_inline.go.
export const maxInlineDeclarationBytes = 1 << 20
export const maxInlineDeclarationDepth = 3

const nonSecretKeySet: ReadonlySet<string> = new Set(nonSecretKeys)
const nonSecretKindOf: ReadonlyMap<string, string> = new Map(
  Object.entries(nonSecretByKind).flatMap(([kind, names]) =>
    names.map((name): [string, string] => [name, kind]),
  ),
)

// The JSON kind of a value, as the server's masking names it.
export function jsonKind(value: unknown): string {
  if (isManagementPropertyNumber(value)) return 'number'
  if (value === null) return 'null'
  if (Array.isArray(value)) return 'array'
  if (typeof value === 'object') return 'object'
  return typeof value
}
const exactSecretKeySet: ReadonlySet<string> = new Set(exactSecretKeys)

// Splits at non-alphanumerics, lower-to-upper camelCase boundaries and the end
// of an acronym ("maxPINAge" is max, PIN, Age), lower-cased.
export function keyWords(key: string): string[] {
  const words: string[] = []
  let current = ''
  const upper = (c: string) => c >= 'A' && c <= 'Z'
  const lower = (c: string) => c >= 'a' && c <= 'z'
  const digit = (c: string) => c >= '0' && c <= '9'
  const chars = Array.from(key)
  chars.forEach((c, index) => {
    if (!upper(c) && !lower(c) && !digit(c)) {
      if (current) words.push(current.toLowerCase())
      current = ''
      return
    }
    const previous = chars[index - 1]
    const next = chars[index + 1]
    if (current && previous !== undefined) {
      const lowerThenUpper = (lower(previous) || digit(previous)) && upper(c)
      const acronymEnd =
        upper(previous) && upper(c) && next !== undefined && lower(next)
      if (lowerThenUpper || acronymEnd) {
        words.push(current.toLowerCase())
        current = ''
      }
    }
    current += c
  })
  if (current) words.push(current.toLowerCase())
  return words
}

const normalizeKey = (key: string) =>
  key.replaceAll('_', '').replaceAll('-', '').toLowerCase()

// kind is the JSON kind of the member's value (undefined for a key on its
// own): a nonSecretByKind exemption holds only for its own kind. It reads the
// value's kind, never its content.
export function sensitiveKeyName(key: string, kind?: string): boolean {
  const normalized = normalizeKey(key)
  if (nonSecretKeySet.has(normalized)) return false
  const exempt = nonSecretKindOf.get(normalized)
  if (exempt !== undefined && (kind === undefined || kind === exempt))
    return false
  if (exactSecretKeySet.has(normalized)) return true
  if (sensitiveFragments.some((fragment) => normalized.includes(fragment)))
    return true
  const words = keyWords(key)
  const last = words.at(-1)
  if (last === undefined) return false
  const tail: readonly string[] = sensitiveTailWords
  if (tail.includes(last)) return true
  const previous = words.at(-2)
  return previous !== undefined && tail.includes(previous + last)
}

// Masking by payload type plus key, whatever the key's name: the certificate
// and key data fields. PayloadContent is masked only inside a certificate
// payload, so a profile's payload array stays visible.
const sensitivePathSet: ReadonlySet<string> = new Set(
  sensitivePaths.map(
    ({ payloadType, key }) =>
      `${payloadType.toLowerCase()}\u0000${normalizeKey(key)}`,
  ),
)

export function sensitivePath(payloadType: string, key: string): boolean {
  return sensitivePathSet.has(
    `${payloadType.toLowerCase()}\u0000${normalizeKey(key)}`,
  )
}

const inlineSet: ReadonlySet<string> = new Set(
  inlineDeclarations.map(
    ({ payloadType, key }) =>
      `${payloadType.toLowerCase()}\u0000${normalizeKey(key)}`,
  ),
)

export function inlineDeclarationKey(payloadType: string, key: string) {
  return inlineSet.has(`${payloadType.toLowerCase()}\u0000${normalizeKey(key)}`)
}

// The payload types an object answers to: its own PayloadType, plus the type
// the surface supplies for a flat top-level payload (the selected builder
// type). A nested object answers only to its own.
function payloadTypes(
  object: Record<string, unknown>,
  inherited: string | undefined,
): string[] {
  const own = object.PayloadType
  return [inherited, typeof own === 'string' ? own : undefined].filter(
    (type): type is string => type !== undefined && type !== '',
  )
}

// Whether one member of an object is masked, by name or by path.
export function maskedMember(
  object: Record<string, unknown>,
  key: string,
  inherited?: string,
): boolean {
  if (key in object && sensitiveKeyName(key, jsonKind(object[key]))) return true
  if (!(key in object) && sensitiveKeyName(key)) return true
  return payloadTypes(object, inherited).some((type) =>
    sensitivePath(type, key),
  )
}

export const maskedValue = '••••••••'

// Whether one member of an object holds inline declarations.
export function inlineMember(
  object: Record<string, unknown>,
  key: string,
  inherited?: string,
): boolean {
  return payloadTypes(object, inherited).some((type) =>
    inlineDeclarationKey(type, key),
  )
}

// Decodes one inline declaration item: a base64 string (standard or URL
// alphabet, padded or not, whitespace ignored) holding one JSON object. An
// object item passes through. undefined is an item that cannot be shown: not
// base64, not UTF-8, not one JSON object, or over the size bound.
export function decodeInlineDeclaration(
  item: unknown,
): Record<string, unknown> | undefined {
  if (item !== null && typeof item === 'object' && !Array.isArray(item))
    return item as Record<string, unknown>
  if (typeof item !== 'string') return undefined
  if (item.length > maxInlineDeclarationBytes * 2) return undefined
  const compact = item.replace(/[ \t\r\n]/g, '')
  // The same refusals as the server's decoder: one alphabet only, padding
  // either exact or absent, and nothing outside base64.
  const std = /[+/]/.test(compact)
  const url = /[-_]/.test(compact)
  if (std && url) return undefined
  const match = /^([A-Za-z0-9+/_-]*)(={0,2})$/.exec(compact)
  if (match === null) return undefined
  const [, body, padding] = match
  if (body.length === 0 || body.length % 4 === 1) return undefined
  if (padding !== '' && (body.length + padding.length) % 4 !== 0)
    return undefined
  try {
    const standard = body.replace(/-/g, '+').replace(/_/g, '/')
    const binary = atob(
      standard.padEnd(Math.ceil(standard.length / 4) * 4, '='),
    )
    if (binary.length > maxInlineDeclarationBytes) return undefined
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0))
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    const value: unknown = JSON.parse(text)
    return value !== null && typeof value === 'object' && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : undefined
  } catch {
    return undefined
  }
}

// The masked value of an inline declarations member. depth counts inline
// declarations entered; a member that is not an array, an item that does not
// decode and anything past the depth bound is masked whole.
export function maskInlineDeclarations(
  value: unknown,
  depth = 0,
  onMask?: () => void,
): unknown {
  if (!Array.isArray(value) || depth >= maxInlineDeclarationDepth) {
    onMask?.()
    return maskedValue
  }
  return value.map((item) => {
    // A decodable item can still nest deeper than the stack allows: whatever
    // fails while masking it is masked whole.
    try {
      const decoded = decodeInlineDeclaration(item)
      if (decoded === undefined) {
        onMask?.()
        return maskedValue
      }
      return maskDeep(decoded, undefined, depth + 1, onMask)
    } catch {
      onMask?.()
      return maskedValue
    }
  })
}

// The read-only preview and Copy show this; the save still sends the value.
// payloadType is the selected builder type, the type of the top-level payload.
export function maskSecrets(value: unknown, payloadType?: string): unknown {
  return maskDeep(value, payloadType, 0)
}

// A new draft cannot inherit secrets or a reference that would reuse an old
// credential. Omit the whole inline declaration or asset reference rather than
// displaying a mask as a real field value.
export function duplicateDeclarationPayload(
  payload: Record<string, unknown>,
  payloadType: string,
): Record<string, unknown> {
  return duplicateRecord(payload, payloadType)
}

function duplicateRecord(
  record: Record<string, unknown>,
  payloadType?: string,
): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(record)
      .filter(
        ([key]) =>
          !maskedMember(record, key, payloadType) &&
          !inlineMember(record, key, payloadType) &&
          !/asset.*reference/i.test(key),
      )
      .map(([key, value]) => [key, duplicateValue(value)]),
  )
}

function duplicateValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(duplicateValue)
  if (value !== null && typeof value === 'object')
    return duplicateRecord(value as Record<string, unknown>)
  return value
}

// Reports classification, never compares rendered values or searches content.
// Sharing the masking walk also covers malformed and bounded inline items.
export function diffValueIsMasked(value: unknown, inline: boolean): boolean {
  if (value === undefined) return false
  let masked = false
  const onMask = () => {
    masked = true
  }
  if (inline) maskInlineDeclarations(value, 0, onMask)
  else maskDeep(value, undefined, 0, onMask)
  return masked
}

function maskDeep(
  value: unknown,
  payloadType: string | undefined,
  depth: number,
  onMask?: () => void,
): unknown {
  if (Array.isArray(value))
    return value.map((entry) => maskDeep(entry, undefined, depth, onMask))
  if (isManagementPropertyNumber(value)) return value
  if (value !== null && typeof value === 'object') {
    const object = value as Record<string, unknown>
    return Object.fromEntries(
      Object.entries(object).map(([key, entry]) => {
        if (maskedMember(object, key, payloadType)) {
          onMask?.()
          return [key, maskedValue]
        }
        return [
          key,
          inlineMember(object, key, payloadType)
            ? maskInlineDeclarations(entry, depth, onMask)
            : maskDeep(entry, undefined, depth, onMask),
        ]
      }),
    )
  }
  return value
}
