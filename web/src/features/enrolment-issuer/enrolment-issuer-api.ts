import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

const issuerPath = '/api/v1/mdm/enrolment-issuer'
const externalPath = `${issuerPath}/external`
const statusFormat = 'brewmdm.mdm-enrolment-issuer.v1'

const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
const fingerprintPattern = /^[0-9a-f]{64}$/u
// The five-dash PEM armour, built rather than written so no literal armour
// line sits in source.
const armour = '-'.repeat(5)

/** What the CA, or its certificate, did wrong. The server never sends its bytes. */
export const failureCodes = [
  'dns',
  'connect',
  'tls',
  'timeout',
  'http-status',
  'not-scep',
  'capabilities',
  'ca-untrusted',
  'rejected',
  'pending',
  'bad-reply',
  'leaf-key',
  'leaf-chain',
  'leaf-validity',
  'leaf-shape',
] as const
export type FailureCode = (typeof failureCodes)[number]
export type ProbeResult = 'ok' | FailureCode

export interface Issuer {
  readonly id: string
  readonly state: 'draft' | 'active' | 'retired'
  readonly displayName: string
  readonly urlScheme: 'http' | 'https'
  readonly urlHost: string
  readonly trustAnchorSubject: string
  readonly trustAnchorSha256: string
  readonly intermediates: number
  readonly trustNotAfter: string
  readonly savedAt: string
  readonly activatedAt?: string
}

export interface IssuerHealth {
  readonly unavailable: boolean
  readonly consecutiveFailures: number
  readonly lastIssuedAt?: string
  readonly lastIssuedLifetimeSeconds?: number
  readonly lastFailureAt?: string
  readonly lastFailureCause?: FailureCode
}

/** The built-in CA, by its public certificates. */
export interface BuiltInCA {
  readonly issuerSubject: string
  readonly rootSubject: string
  readonly rootSha256: string
  readonly notAfter: string
}

/** A chain that holds a certificate inside the saved expiry warning. */
export const chainNames = ['active', 'built-in', 'draft'] as const
export type ChainName = (typeof chainNames)[number]

export interface IssuerStatus {
  /** The saved certificate expiry warning, in days. */
  readonly expiryWarningDays: number
  readonly chainWarnings: readonly ChainName[]
  /** Absent when the server could not load its built-in CA. */
  readonly builtIn?: BuiltInCA
  readonly draft?: Issuer
  readonly active?: Issuer
  readonly health?: IssuerHealth
}

export const revocationReasons = [
  'superseded',
  'retired',
  'revoked',
  'refused-leaf',
  'record-failed',
] as const
export type RevocationReason = (typeof revocationReasons)[number]

/** A live certificate from the operator's CA that BrewMDM does not accept. */
export interface RevocationDue {
  readonly certificateSha256: string
  readonly serialNumber: string
  readonly issuer: { readonly id: string; readonly displayName: string }
  readonly expiresAt: string
  readonly reason: RevocationReason
}

export interface RevocationPage {
  readonly items: readonly RevocationDue[]
  /** Absent on the last page. */
  readonly next?: string
}

export interface IssuerInput {
  readonly displayName: string
  readonly url: string
  readonly caIdentifier: string
  /** Write-only. Blank keeps the stored one. */
  readonly challenge: string
  readonly caCertificatesPem: string
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}

async function request(
  path: string,
  init: RequestInit = {},
  accept = 'application/json',
): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('Accept', accept)
  headers.set('X-CSRF-Token', csrf())
  const response = await fetch(path, {
    credentials: 'same-origin',
    redirect: 'error',
    cache: 'no-store',
    ...init,
    headers,
  })
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  return response
}

function change(method: string, body: unknown): RequestInit {
  return {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  }
}

// An unknown key is refused, so a response that ever grew a challenge or the
// connection URL would not be shown.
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

function text(value: unknown, pattern?: RegExp): string {
  if (
    typeof value !== 'string' ||
    value === '' ||
    (pattern !== undefined && !pattern.test(value))
  )
    throw ConsoleAPIError.invalidResponse()
  return value
}

// A root may carry an empty subject.
function subjectText(value: unknown): string {
  if (typeof value !== 'string') throw ConsoleAPIError.invalidResponse()
  return value
}

function time(value: unknown): string {
  const parsed = text(value)
  if (Number.isNaN(Date.parse(parsed))) throw ConsoleAPIError.invalidResponse()
  return parsed
}

function count(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
    throw ConsoleAPIError.invalidResponse()
  return value
}

function list(value: unknown): readonly unknown[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value
}

function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T {
  const found = allowed.find((candidate) => candidate === value)
  if (found === undefined) throw ConsoleAPIError.invalidResponse()
  return found
}

function parseIssuer(
  value: unknown,
  states: readonly Issuer['state'][],
): Issuer {
  const object = exactRecord(
    value,
    [
      'id',
      'state',
      'displayName',
      'urlScheme',
      'urlHost',
      'trustAnchorSubject',
      'trustAnchorSha256',
      'intermediates',
      'trustNotAfter',
      'savedAt',
    ],
    ['activatedAt', 'requestId'],
  )
  return {
    id: text(object.id, uuidPattern),
    state: oneOf(object.state, states),
    displayName: text(object.displayName),
    urlScheme: oneOf(object.urlScheme, ['http', 'https'] as const),
    urlHost: text(object.urlHost),
    trustAnchorSubject: subjectText(object.trustAnchorSubject),
    trustAnchorSha256: text(object.trustAnchorSha256, fingerprintPattern),
    intermediates: count(object.intermediates),
    trustNotAfter: time(object.trustNotAfter),
    savedAt: time(object.savedAt),
    ...(object.activatedAt === undefined
      ? {}
      : { activatedAt: time(object.activatedAt) }),
  }
}

function parseHealth(value: unknown): IssuerHealth {
  const object = exactRecord(
    value,
    ['unavailable', 'consecutiveFailures'],
    [
      'lastIssuedAt',
      'lastIssuedLifetimeSeconds',
      'lastFailureAt',
      'lastFailureCause',
    ],
  )
  if (typeof object.unavailable !== 'boolean')
    throw ConsoleAPIError.invalidResponse()
  return {
    unavailable: object.unavailable,
    consecutiveFailures: count(object.consecutiveFailures),
    ...(object.lastIssuedAt === undefined
      ? {}
      : { lastIssuedAt: time(object.lastIssuedAt) }),
    ...(object.lastIssuedLifetimeSeconds === undefined
      ? {}
      : { lastIssuedLifetimeSeconds: count(object.lastIssuedLifetimeSeconds) }),
    ...(object.lastFailureAt === undefined
      ? {}
      : { lastFailureAt: time(object.lastFailureAt) }),
    ...(object.lastFailureCause === undefined
      ? {}
      : { lastFailureCause: oneOf(object.lastFailureCause, failureCodes) }),
  }
}

function parseBuiltIn(value: unknown): BuiltInCA {
  const object = exactRecord(value, [
    'issuerSubject',
    'rootSubject',
    'rootSha256',
    'notAfter',
  ])
  return {
    issuerSubject: subjectText(object.issuerSubject),
    rootSubject: subjectText(object.rootSubject),
    rootSha256: text(object.rootSha256, fingerprintPattern),
    notAfter: time(object.notAfter),
  }
}

export function parseIssuerStatus(value: unknown): IssuerStatus {
  const object = exactRecord(
    value,
    ['format', 'newIdentities', 'expiryWarningDays', 'chainWarnings'],
    ['builtIn', 'draft', 'active', 'health', 'requestId'],
  )
  if (object.format !== statusFormat) throw ConsoleAPIError.invalidResponse()
  const active =
    object.active === undefined
      ? undefined
      : parseIssuer(object.active, ['active'])
  // The server says where new identities come from; it must agree with the
  // issuer it lists as active. ACME identities always use the built-in CA.
  const sources = exactRecord(object.newIdentities, ['scep', 'acme'])
  if (
    sources.scep !== (active === undefined ? 'built-in' : 'external') ||
    sources.acme !== 'built-in'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    expiryWarningDays: count(object.expiryWarningDays),
    chainWarnings: list(object.chainWarnings).map((name) =>
      oneOf(name, chainNames),
    ),
    ...(object.builtIn === undefined
      ? {}
      : { builtIn: parseBuiltIn(object.builtIn) }),
    ...(object.draft === undefined
      ? {}
      : { draft: parseIssuer(object.draft, ['draft']) }),
    ...(active === undefined ? {} : { active }),
    ...(object.health === undefined
      ? {}
      : { health: parseHealth(object.health) }),
  }
}

export async function readIssuerStatus(
  signal?: AbortSignal,
): Promise<IssuerStatus> {
  return parseIssuerStatus(await (await request(issuerPath, { signal })).json())
}

function parseRevocation(value: unknown): RevocationDue {
  const object = exactRecord(value, [
    'certificateSha256',
    'serialNumber',
    'issuer',
    'expiresAt',
    'reason',
  ])
  const issuer = exactRecord(object.issuer, ['id', 'displayName'])
  return {
    certificateSha256: text(object.certificateSha256, fingerprintPattern),
    serialNumber: text(object.serialNumber, /^(?:[0-9a-f]{2})+$/u),
    issuer: {
      id: text(issuer.id, uuidPattern),
      displayName: text(issuer.displayName),
    },
    expiresAt: time(object.expiresAt),
    reason: oneOf(object.reason, revocationReasons),
  }
}

export async function readRevocationsDue(
  after: string | null,
  signal?: AbortSignal,
): Promise<RevocationPage> {
  const query = after === null ? '' : `?after=${encodeURIComponent(after)}`
  const response = await request(`${externalPath}/revocations-due${query}`, {
    signal,
  })
  const object = exactRecord(
    await response.json(),
    ['items'],
    ['next', 'requestId'],
  )
  return {
    items: list(object.items).map(parseRevocation),
    ...(object.next === undefined ? {} : { next: text(object.next) }),
  }
}

export async function saveIssuer(input: IssuerInput): Promise<Issuer> {
  const response = await request(
    externalPath,
    change('PUT', {
      displayName: input.displayName,
      url: input.url,
      caCertificatesPem: input.caCertificatesPem,
      ...(input.caIdentifier === ''
        ? {}
        : { caIdentifier: input.caIdentifier }),
      ...(input.challenge === '' ? {} : { challenge: input.challenge }),
    }),
  )
  return parseIssuer(await response.json(), ['draft'])
}

export async function testIssuer(): Promise<ProbeResult> {
  const response = await request(`${externalPath}/test`, change('POST', {}))
  const object = exactRecord(await response.json(), ['result'], ['requestId'])
  return oneOf(object.result, ['ok', ...failureCodes] as const)
}

/** Tests the draft and activates it only when the test passes. */
export async function activateIssuer(): Promise<ProbeResult> {
  const response = await request(
    `${externalPath}/activation`,
    change('POST', {}),
  )
  const object = exactRecord(
    await response.json(),
    ['result', 'issuer'],
    ['requestId'],
  )
  const result = oneOf(object.result, ['ok', ...failureCodes] as const)
  parseIssuer(object.issuer, [result === 'ok' ? 'active' : 'draft'])
  return result
}

export async function deactivateIssuer(): Promise<void> {
  const response = await request(`${externalPath}/activation`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
  })
  parseIssuer(await response.json(), ['retired'])
}

export async function discardIssuerDraft(draftId: string): Promise<void> {
  if (!uuidPattern.test(draftId)) throw ConsoleAPIError.invalidResponse()
  await request(`${externalPath}/drafts/${draftId}`, {
    method: 'DELETE',
    headers: { 'Content-Type': 'application/json' },
  })
}

export async function downloadIssuerChain(): Promise<string> {
  const chain = await (
    await request(`${externalPath}/chain`, {}, 'application/x-pem-file')
  ).text()
  if (!chain.startsWith(`${armour}BEGIN CERTIFICATE${armour}`))
    throw ConsoleAPIError.invalidResponse()
  return chain
}

export const enrolmentIssuerApi = {
  read: readIssuerStatus,
  revocationsDue: readRevocationsDue,
  save: saveIssuer,
  test: testIssuer,
  activate: activateIssuer,
  deactivate: deactivateIssuer,
  discardDraft: discardIssuerDraft,
  chain: downloadIssuerChain,
}
export type EnrolmentIssuerApi = typeof enrolmentIssuerApi
