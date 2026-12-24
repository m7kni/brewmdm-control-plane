import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

const bindingsPath = '/api/v1/mdm/baseline/bindings'
const bindingsFormat = 'brewmdm.macos-baseline.bindings.v1'

// The closed placeholder vocabulary of the baseline manifest. A Go test keeps
// this list equal to internal/mdm/baseline Placeholders.
export const baselinePlaceholders = [
  '<bundle-id>',
  '<certificate-ref>',
  '<code-requirement>',
  '<containing-app-bundle-id>',
  '<credential-ref>',
  '<extension-bundle-id>',
  '<private-domain>',
  '<private-path>',
  '<profile-id>',
  '<server-address>',
  '<team-id>',
  '<tenant-value>',
  '<third-party-domain>',
] as const

export interface BaselineBindingSummary {
  readonly revision: number
  readonly values: number
  readonly grants: number
  readonly createdAt: string
}

export interface BaselineBoundValue {
  readonly row: string
  readonly placeholder: string
  readonly value: string
}

export interface BaselineCodeIdentity {
  readonly identifier: string
  readonly identifierType: string
  readonly codeRequirement: string
}

export interface BaselinePPPCGrant {
  readonly row: string
  readonly service: string
  readonly authorization: string
  readonly identity: BaselineCodeIdentity
  readonly receiver?: BaselineCodeIdentity
}

export interface BaselineBindingInput {
  readonly values: readonly BaselineBoundValue[]
  readonly pppc: readonly BaselinePPPCGrant[]
}

function csrf(): string {
  const value = readCSRFCookie(document.cookie)
  if (!value) throw ConsoleAPIError.fromHTTPStatus(401)
  return value
}

async function request(
  path: string,
  init: RequestInit = {},
): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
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

function exactRecord(
  value: unknown,
  required: readonly string[],
  optional: readonly string[] = [],
): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const object = value as Record<string, unknown>
  const keys = Object.keys(object)
  if (
    required.some((key) => !(key in object)) ||
    keys.some((key) => !required.includes(key) && !optional.includes(key))
  )
    throw ConsoleAPIError.invalidResponse()
  return object
}

function count(value: unknown, minimum: number): number {
  if (
    typeof value !== 'number' ||
    !Number.isSafeInteger(value) ||
    value < minimum
  )
    throw ConsoleAPIError.invalidResponse()
  return value
}

// A binding read is value-free by contract: the parser refuses any extra key,
// so a server projection that grew a value field fails closed.
export function parseBindingSummary(value: unknown): BaselineBindingSummary {
  const object = exactRecord(
    value,
    ['revision', 'values', 'grants', 'createdAt'],
    ['requestId'],
  )
  if (
    typeof object.createdAt !== 'string' ||
    Number.isNaN(Date.parse(object.createdAt))
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    revision: count(object.revision, 1),
    values: count(object.values, 0),
    grants: count(object.grants, 0),
    createdAt: object.createdAt,
  }
}

function parseBindingPage(value: unknown): {
  readonly revisions: readonly BaselineBindingSummary[]
  readonly nextCursor: number | null
} {
  const object = exactRecord(
    value,
    ['format', 'revisions'],
    ['nextCursor', 'requestId'],
  )
  if (object.format !== bindingsFormat || !Array.isArray(object.revisions))
    throw ConsoleAPIError.invalidResponse()
  const revisions = object.revisions.map((item) =>
    parseBindingSummary(
      exactRecord(item, ['revision', 'values', 'grants', 'createdAt']),
    ),
  )
  return {
    revisions,
    nextCursor:
      object.nextCursor === undefined ? null : count(object.nextCursor, 1),
  }
}

// latestBindingRevision follows the ascending summary pages to the newest
// revision. The cursor must strictly increase, so a misbehaving server cannot
// loop the console.
export async function latestBindingRevision(): Promise<BaselineBindingSummary | null> {
  let latest: BaselineBindingSummary | null = null
  let cursor: number | null = null
  for (;;) {
    const path: string =
      cursor === null ? bindingsPath : `${bindingsPath}?cursor=${cursor}`
    const page = parseBindingPage(await (await request(path)).json())
    if (page.revisions.length > 0)
      latest = page.revisions[page.revisions.length - 1]
    if (page.nextCursor === null) return latest
    if (cursor !== null && page.nextCursor <= cursor)
      throw ConsoleAPIError.invalidResponse()
    cursor = page.nextCursor
  }
}

// saveBinding stores a complete new binding revision. The request carries the
// entered values once; the response is the stored revision's value-free
// summary.
export async function saveBinding(
  input: BaselineBindingInput,
): Promise<BaselineBindingSummary> {
  const response = await request(bindingsPath, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ values: input.values, pppc: input.pppc }),
  })
  return parseBindingSummary(await response.json())
}

const revisionsPath = '/api/v1/mdm/baseline/revisions'
const revisionsFormat = 'brewmdm.macos-baseline.revisions.v1'
const revisionPattern = /^[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}$/u
const digestPattern = /^sha256:[0-9a-f]{64}$/u
// Every download name the server can issue; the route enforces the same set.
const baselineFilenamePattern =
  /^brewmdm-macos-baseline-(?:diff-[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}-to-[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}|[0-9]{4}\.[0-9]{2}\.[0-9]{1,4}-(?:laptop|server))\.json$/u

export const baselineTemplates = ['laptop', 'server'] as const
export type BaselineTemplate = (typeof baselineTemplates)[number]

export interface BaselinePublishedRevision {
  readonly revision: string
  readonly digest: string
}

export interface BaselineFile {
  readonly filename: string
  // The response body exactly as served; the console never re-encodes it.
  readonly bytes: ArrayBuffer
}

export function parsePublishedRevisions(
  value: unknown,
): readonly BaselinePublishedRevision[] {
  const object = exactRecord(value, ['format', 'revisions'])
  if (object.format !== revisionsFormat || !Array.isArray(object.revisions))
    throw ConsoleAPIError.invalidResponse()
  return object.revisions.map((item) => {
    const row = exactRecord(item, ['revision', 'digest'])
    if (
      typeof row.revision !== 'string' ||
      !revisionPattern.test(row.revision) ||
      typeof row.digest !== 'string' ||
      !digestPattern.test(row.digest)
    )
      throw ConsoleAPIError.invalidResponse()
    return { revision: row.revision, digest: row.digest }
  })
}

export async function listPublishedRevisions(): Promise<
  readonly BaselinePublishedRevision[]
> {
  return parsePublishedRevisions(await (await request(revisionsPath)).json())
}

export function exportPath(revision: string, template: BaselineTemplate) {
  if (!revisionPattern.test(revision) || !baselineTemplates.includes(template))
    throw ConsoleAPIError.invalidResponse()
  return `${revisionsPath}/${revision}/templates/${template}/export`
}

export function diffPath(from: string, to: string) {
  if (!revisionPattern.test(from) || !revisionPattern.test(to))
    throw ConsoleAPIError.invalidResponse()
  return `${revisionsPath}/${from}/diff/${to}`
}

// attachmentFilename accepts only the exact disposition the route writes,
// with a name from the server's closed set.
export function attachmentFilename(header: string | null): string {
  const match = /^attachment; filename="([^"]+)"$/u.exec(header ?? '')
  if (!match || !baselineFilenamePattern.test(match[1]))
    throw ConsoleAPIError.invalidResponse()
  return match[1]
}

async function baselineFile(path: string): Promise<BaselineFile> {
  const response = await request(path)
  const filename = attachmentFilename(
    response.headers.get('Content-Disposition'),
  )
  const bytes = await response.arrayBuffer()
  if (bytes.byteLength === 0) throw ConsoleAPIError.invalidResponse()
  return { filename, bytes }
}

export function exportBaseline(
  revision: string,
  template: BaselineTemplate,
): Promise<BaselineFile> {
  return baselineFile(exportPath(revision, template))
}

export function diffBaseline(from: string, to: string): Promise<BaselineFile> {
  return baselineFile(diffPath(from, to))
}

// diffText decodes the served bytes for display without altering them; a body
// that is not valid UTF-8 is refused rather than shown with replacements.
export function diffText(file: BaselineFile): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
      file.bytes,
    )
  } catch {
    throw ConsoleAPIError.invalidResponse()
  }
}
