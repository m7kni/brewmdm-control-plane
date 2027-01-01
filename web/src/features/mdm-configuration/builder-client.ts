import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { exactKeys } from '../../lib/wire-json'

// Strict clients for the configuration-builder reads (BMC-0181.01 gaps A2 to
// A4, internal/mdm/builderread). Every record is exact-key: a field the server
// adds without a matching console change is refused, never ignored.

export type LibraryWord = 'OK' | 'WARN' | 'FAIL' | 'INFO' | 'RETIRED'
export type ReadStatus = 'empty' | 'complete' | 'partial'

export interface LibraryTargets {
  readonly total: number
  readonly ok: number
  readonly warn: number
  readonly fail: number
  readonly withdrawing: number
  // Targets of a configuration whose enrolment has no activation listing it.
  readonly unactivated: number
}
export interface LayerAssignments {
  readonly groups: number
  readonly devices: number
  readonly groupNames: readonly string[] | null
  readonly groupIds?: readonly string[]
}
const standingPlatforms = [
  'supported',
  'macos',
  'ios',
  'tvos',
  'watchos',
  'visionos',
] as const
export type StandingPlatform = (typeof standingPlatforms)[number]
const profileEditorKinds = ['pppc', 'filevault', 'sysext'] as const
export type ProfileEditorKind = (typeof profileEditorKinds)[number]

export interface LibraryItem {
  readonly kind: 'declaration' | 'profile'
  readonly id: string
  readonly identifier: string
  readonly name: string | null
  readonly class: string
  readonly type: string | null
  readonly payloadTypes: readonly string[]
  readonly editorKind?: ProfileEditorKind
  readonly revisionId: string
  readonly revisionCount: number
  // A library profile's current revision number, which revisionId names.
  readonly libraryRevision?: number
  readonly updatedAt: string
  readonly targets: LibraryTargets
  readonly layerAssignments: LayerAssignments | null
  readonly standingPlatforms?: readonly StandingPlatform[]
  readonly worst: LibraryWord
}
export interface Library {
  readonly status: ReadStatus
  readonly readAt: string
  readonly items: readonly LibraryItem[]
}
export interface ProfileRevision {
  readonly id: string
  readonly createdAt: string
  readonly author: string | null
  // The reinstall choice recorded with a library revision; null for a file no
  // library revision numbers.
  readonly reinstall: boolean | null
}
export interface ProfileRevisions {
  readonly status: 'complete' | 'partial'
  readonly identifier: string
  readonly profile: ProfileRevision
  readonly revisions: readonly ProfileRevision[]
}
export interface BuilderDeclarationRef {
  readonly id: string
  readonly identifier: string
  readonly class: string
  readonly type: string
}
export interface Revision {
  readonly ordinal: number
  readonly id: string
  readonly createdAt: string
  readonly current: boolean
  readonly reportedTargets: number
  // The saving user's display name; null when none is recorded (BMC-0399).
  readonly author: string | null
}
export interface Revisions {
  readonly status: 'complete' | 'partial'
  readonly declaration: BuilderDeclarationRef
  readonly revisions: readonly Revision[]
}
export interface RevisionChange {
  readonly path: string
  readonly keys: readonly string[]
  readonly change: 'added' | 'removed' | 'changed'
  readonly fromKind: string | null
  readonly toKind: string | null
}
export interface RevisionDiff {
  readonly declaration: BuilderDeclarationRef
  readonly from: { readonly id: string; readonly createdAt: string }
  readonly to: { readonly id: string; readonly createdAt: string }
  readonly changes: readonly RevisionChange[]
  readonly truncated: boolean
}
export interface Reference {
  readonly identifier: string
  readonly declarationId: string | null
  readonly class: string | null
  readonly type: string | null
  readonly origin: string | null
}
export interface Dependencies {
  readonly status: 'complete' | 'partial'
  readonly declaration: BuilderDeclarationRef
  readonly activatedBy: readonly Reference[]
  readonly activates: readonly Reference[]
  readonly assets: readonly Reference[]
  readonly referencedBy: readonly Reference[]
  readonly omittedReferences: number
}

function fail(): never {
  throw ConsoleAPIError.invalidResponse()
}
function exact(
  value: unknown,
  keys: readonly string[],
): Record<string, unknown> {
  if (!exactKeys(value, keys)) return fail()
  return value
}
function text(value: unknown): string {
  if (typeof value !== 'string' || value.length === 0) fail()
  return value
}
function nullableText(value: unknown): string | null {
  return value === null ? null : text(value)
}
function count(value: unknown): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0)
    fail()
  return value
}
function flag(value: unknown): boolean {
  if (typeof value !== 'boolean') fail()
  return value
}
function oneOf<T extends string>(value: unknown, allowed: readonly T[]): T {
  if (!allowed.includes(value as T)) fail()
  return value as T
}
function list<T>(value: unknown, parse: (item: unknown) => T): T[] {
  if (!Array.isArray(value)) fail()
  return value.map(parse)
}
const uuidPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
function uuid(value: unknown): string {
  const result = text(value)
  if (!uuidPattern.test(result)) fail()
  return result
}
function timestamp(value: unknown): string {
  const result = text(value)
  if (
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u.test(
      result,
    ) ||
    !Number.isFinite(Date.parse(result))
  )
    fail()
  return result
}

const words = ['OK', 'WARN', 'FAIL', 'INFO', 'RETIRED'] as const

function parseTargets(value: unknown): LibraryTargets {
  const v = exact(value, [
    'total',
    'ok',
    'warn',
    'fail',
    'withdrawing',
    'unactivated',
  ])
  const targets = {
    total: count(v.total),
    ok: count(v.ok),
    warn: count(v.warn),
    fail: count(v.fail),
    withdrawing: count(v.withdrawing),
    unactivated: count(v.unactivated),
  }
  if (targets.ok + targets.warn + targets.fail > targets.total) fail()
  return targets
}
function optionalKey(value: unknown, key: string): boolean {
  return (
    value !== null && typeof value === 'object' && Object.hasOwn(value, key)
  )
}

function parseLibraryItem(value: unknown): LibraryItem {
  const hasEditorKind = optionalKey(value, 'editorKind')
  const hasLibraryRevision = optionalKey(value, 'libraryRevision')
  const hasStandingPlatforms = optionalKey(value, 'standingPlatforms')
  const v = exact(value, [
    ...(hasEditorKind ? ['editorKind'] : []),
    ...(hasLibraryRevision ? ['libraryRevision'] : []),
    ...(hasStandingPlatforms ? ['standingPlatforms'] : []),
    'kind',
    'id',
    'identifier',
    'name',
    'class',
    'type',
    'payloadTypes',
    'revisionId',
    'revisionCount',
    'updatedAt',
    'targets',
    'layerAssignments',
    'worst',
  ])
  const kind = oneOf(v.kind, ['declaration', 'profile'] as const)
  const layer =
    v.layerAssignments === null
      ? null
      : (() => {
          const hasGroupIds = optionalKey(v.layerAssignments, 'groupIds')
          const l = exact(v.layerAssignments, [
            'groups',
            'devices',
            'groupNames',
            ...(hasGroupIds ? ['groupIds'] : []),
          ])
          const groups = count(l.groups)
          const groupNames =
            l.groupNames === null ? null : list(l.groupNames, text)
          if (
            groupNames !== null &&
            (groupNames.length > groups ||
              new Set(groupNames).size !== groupNames.length)
          )
            fail()
          const groupIds = hasGroupIds ? list(l.groupIds, uuid) : undefined
          if (
            groupIds !== undefined &&
            (groupNames === null ||
              groupIds.length > groups ||
              new Set(groupIds).size !== groupIds.length)
          )
            fail()
          return {
            groups,
            devices: count(l.devices),
            groupNames,
            ...(groupIds === undefined ? {} : { groupIds }),
          }
        })()
  const platforms = hasStandingPlatforms
    ? list(v.standingPlatforms, (scope) => oneOf(scope, standingPlatforms))
    : undefined
  if (platforms !== undefined && new Set(platforms).size !== platforms.length)
    fail()
  const item: LibraryItem = {
    kind,
    id: uuid(v.id),
    identifier: text(v.identifier),
    name: nullableText(v.name),
    class: text(v.class),
    type: nullableText(v.type),
    payloadTypes: list(v.payloadTypes, text),
    ...(hasEditorKind
      ? { editorKind: oneOf(v.editorKind, profileEditorKinds) }
      : {}),
    revisionId: uuid(v.revisionId),
    revisionCount: count(v.revisionCount),
    ...(hasLibraryRevision
      ? { libraryRevision: count(v.libraryRevision) }
      : {}),
    updatedAt: timestamp(v.updatedAt),
    targets: parseTargets(v.targets),
    layerAssignments: layer,
    ...(platforms === undefined ? {} : { standingPlatforms: platforms }),
    worst: oneOf(v.worst, words),
  }
  // A declaration has a type and no layer claims; a profile is the reverse.
  if (
    kind === 'declaration'
      ? item.type === null || layer !== null || hasEditorKind
      : item.type !== null ||
        layer === null ||
        item.class !== 'profile' ||
        (hasLibraryRevision &&
          (hasEditorKind || (item.libraryRevision ?? 0) < 1))
  )
    fail()
  return item
}
export function parseLibrary(value: unknown): Library {
  const v = exact(value, ['status', 'readAt', 'items'])
  const library = {
    status: oneOf(v.status, ['empty', 'complete', 'partial'] as const),
    readAt: timestamp(v.readAt),
    items: list(v.items, parseLibraryItem),
  }
  if ((library.status === 'empty') !== (library.items.length === 0)) fail()
  return library
}
function parseProfileRevisions(
  value: unknown,
  profileId: string,
): ProfileRevisions {
  function parseRecord(raw: unknown): ProfileRevision {
    const r = exact(raw, ['id', 'createdAt', 'author', 'reinstall'])
    return {
      id: uuid(r.id),
      createdAt: timestamp(r.createdAt),
      author: nullableText(r.author),
      reinstall: r.reinstall === null ? null : flag(r.reinstall),
    }
  }
  const v = exact(value, ['status', 'identifier', 'profile', 'revisions'])
  const result = {
    status: oneOf(v.status, ['complete', 'partial'] as const),
    identifier: text(v.identifier),
    profile: parseRecord(v.profile),
    revisions: list(v.revisions, parseRecord),
  }
  if (result.profile.id !== profileId || result.revisions.length === 0) fail()
  return result
}
function parseDeclarationRef(value: unknown): BuilderDeclarationRef {
  const v = exact(value, ['id', 'identifier', 'class', 'type'])
  return {
    id: uuid(v.id),
    identifier: text(v.identifier),
    class: text(v.class),
    type: text(v.type),
  }
}
export function parseRevisions(
  value: unknown,
  declarationId: string,
): Revisions {
  const v = exact(value, ['status', 'declaration', 'revisions'])
  const result = {
    status: oneOf(v.status, ['complete', 'partial'] as const),
    declaration: parseDeclarationRef(v.declaration),
    revisions: list(v.revisions, (raw): Revision => {
      const r = exact(raw, [
        'ordinal',
        'id',
        'createdAt',
        'current',
        'reportedTargets',
        'author',
      ])
      const ordinal = count(r.ordinal)
      if (ordinal < 1) fail()
      return {
        ordinal,
        id: uuid(r.id),
        createdAt: timestamp(r.createdAt),
        current: flag(r.current),
        reportedTargets: count(r.reportedTargets),
        author: nullableText(r.author),
      }
    }),
  }
  if (result.declaration.id !== declarationId) fail()
  if (result.revisions.filter((r) => r.current).length > 1) fail()
  return result
}
function revisionRef(value: unknown) {
  const v = exact(value, ['id', 'createdAt'])
  return { id: uuid(v.id), createdAt: timestamp(v.createdAt) }
}
export function parseRevisionDiff(
  value: unknown,
  declarationId: string,
  fromId: string,
  toId: string,
): RevisionDiff {
  const v = exact(value, ['declaration', 'from', 'to', 'changes', 'truncated'])
  const diff: RevisionDiff = {
    declaration: parseDeclarationRef(v.declaration),
    from: revisionRef(v.from),
    to: revisionRef(v.to),
    changes: list(v.changes, (raw): RevisionChange => {
      const c = exact(raw, ['path', 'keys', 'change', 'fromKind', 'toKind'])
      const change = oneOf(c.change, ['added', 'removed', 'changed'] as const)
      const fromKind = nullableText(c.fromKind)
      const toKind = nullableText(c.toKind)
      if (
        (change === 'added' && (fromKind !== null || toKind === null)) ||
        (change === 'removed' && (fromKind === null || toKind !== null)) ||
        (change === 'changed' && (fromKind === null || toKind === null))
      )
        fail()
      const keys = list(c.keys, (k) => {
        if (typeof k !== 'string') fail()
        return k
      })
      if (keys.length === 0 || keys.join('.') !== c.path) fail()
      return { path: c.path as string, keys, change, fromKind, toKind }
    }),
    truncated: flag(v.truncated),
  }
  if (
    diff.declaration.id !== declarationId ||
    diff.from.id !== fromId ||
    diff.to.id !== toId
  )
    fail()
  return diff
}
function parseReference(value: unknown): Reference {
  const v = exact(value, [
    'identifier',
    'declarationId',
    'class',
    'type',
    'origin',
  ])
  const reference = {
    identifier: text(v.identifier),
    declarationId: v.declarationId === null ? null : uuid(v.declarationId),
    class: nullableText(v.class),
    type: nullableText(v.type),
    origin: nullableText(v.origin),
  }
  const resolved = [
    reference.declarationId,
    reference.class,
    reference.type,
    reference.origin,
  ].map((field) => field !== null)
  if (resolved.some((r) => r !== resolved[0])) fail()
  return reference
}
export function parseDependencies(
  value: unknown,
  declarationId: string,
): Dependencies {
  const v = exact(value, [
    'status',
    'declaration',
    'activatedBy',
    'activates',
    'assets',
    'referencedBy',
    'omittedReferences',
  ])
  const result = {
    status: oneOf(v.status, ['complete', 'partial'] as const),
    declaration: parseDeclarationRef(v.declaration),
    activatedBy: list(v.activatedBy, parseReference),
    activates: list(v.activates, parseReference),
    assets: list(v.assets, parseReference),
    referencedBy: list(v.referencedBy, parseReference),
    omittedReferences: count(v.omittedReferences),
  }
  if (result.declaration.id !== declarationId) fail()
  return result
}

function csrfToken(): string {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  return csrf
}

// The palette search uses POST so operator search terms are not in the URL.
// Only opaque IDs travel on builder read URLs.
async function read<T>(
  path: string,
  parse: (value: unknown) => T,
  signal?: AbortSignal,
  request: typeof fetch = fetch,
  body?: string,
): Promise<T> {
  let response: Response
  try {
    response = await request(path, {
      method: body === undefined ? 'GET' : 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: {
        'X-CSRF-Token': csrfToken(),
        ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      },
      body,
      signal,
    })
  } catch (error) {
    if (error instanceof ConsoleAPIError) throw error
    const transport = ConsoleAPIError.fromTransportFailure(error)
    throw transport ?? error
  }
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  let value: unknown
  try {
    value = await response.json()
  } catch {
    fail()
  }
  return parse(value)
}

const base = '/api/v1/mdm/builder'

export const readLibrary = (signal?: AbortSignal, request?: typeof fetch) =>
  read(`${base}/library`, parseLibrary, signal, request)

export function readLibraryEntry(id: string, signal?: AbortSignal) {
  return read(
    `${base}/library?configurationId=${encodeURIComponent(id)}`,
    parseLibrary,
    signal,
  )
}

export function searchLibrary(
  search: string,
  signal?: AbortSignal,
  request?: typeof fetch,
) {
  return read(
    `${base}/library/search`,
    (value) => {
      const { items, truncated } = exact(value, ['items', 'truncated'])
      return {
        items: list(items, (value) => {
          const { kind, id, name } = exact(value, ['kind', 'id', 'name'])
          return {
            kind: oneOf(kind, ['profile', 'declaration'] as const),
            id: uuid(id),
            name: text(name),
          }
        }),
        truncated: flag(truncated),
      }
    },
    signal,
    request,
    JSON.stringify({ search }),
  )
}

export function readProfileDraft(profileId: string, signal?: AbortSignal) {
  return read(
    `${base}/profile-drafts/${encodeURIComponent(profileId)}`,
    (value) => {
      const { kind, name, payload } = exact(value, ['kind', 'name', 'payload'])
      if (
        payload === null ||
        typeof payload !== 'object' ||
        Array.isArray(payload)
      )
        fail()
      return {
        kind: oneOf(kind, profileEditorKinds),
        name: text(name),
        payload: payload as Record<string, unknown>,
      }
    },
    signal,
  )
}

export async function archiveConfiguration(item: LibraryItem): Promise<void> {
  const response = await fetch(
    `${base}/library/${item.kind}/${encodeURIComponent(item.id)}`,
    {
      method: 'DELETE',
      credentials: 'same-origin',
      redirect: 'error',
      cache: 'no-store',
      headers: { 'X-CSRF-Token': csrfToken() },
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (response.status !== 204) fail()
}

const revisionPageQuery = (before?: string) =>
  before === undefined ? '' : `?beforeRevisionId=${encodeURIComponent(before)}`

export const readProfileRevisions = (
  profileId: string,
  signal?: AbortSignal,
  before?: string,
) =>
  read(
    `${base}/profiles/${encodeURIComponent(profileId)}/revisions${revisionPageQuery(before)}`,
    (value) => parseProfileRevisions(value, profileId),
    signal,
  )

export const readRevisions = (
  declarationId: string,
  signal?: AbortSignal,
  before?: string,
) =>
  read(
    `${base}/declarations/${encodeURIComponent(declarationId)}/revisions${revisionPageQuery(before)}`,
    (value) => parseRevisions(value, declarationId),
    signal,
  )

export const readRevisionDiff = (
  declarationId: string,
  fromId: string,
  toId: string,
  signal?: AbortSignal,
) =>
  read(
    `${base}/declarations/${encodeURIComponent(declarationId)}/revisions/${encodeURIComponent(fromId)}/diff/${encodeURIComponent(toId)}`,
    (value) => parseRevisionDiff(value, declarationId, fromId, toId),
    signal,
  )

export const readDependencies = (declarationId: string, signal?: AbortSignal) =>
  read(
    `${base}/declarations/${encodeURIComponent(declarationId)}/dependencies`,
    (value) => parseDependencies(value, declarationId),
    signal,
  )

export interface VersionComparison {
  readonly changes: readonly (RevisionChange & {
    readonly masked: boolean
    readonly from: unknown
    readonly to: unknown
  })[]
  readonly truncated: boolean
}
export function readVersionComparison(
  kind: 'profile' | 'declaration',
  id: string,
  from: string,
  to: string,
  values: boolean,
  signal: AbortSignal,
) {
  return read(
    `${base}/${kind}s/${encodeURIComponent(id)}/revisions/${encodeURIComponent(from)}/diff/${encodeURIComponent(to)}${values ? '/values' : ''}`,
    (value) => {
      const ref = kind === 'profile' ? 'profileId' : 'declaration'
      const raw = exact(value, [ref, 'from', 'to', 'changes', 'truncated'])
      if (
        (kind === 'profile'
          ? uuid(raw.profileId)
          : parseDeclarationRef(raw.declaration).id) !== id ||
        revisionRef(raw.from).id !== from ||
        revisionRef(raw.to).id !== to
      )
        fail()
      const changes = list(raw.changes, (item) => {
        const c = exact(item, [
          'path',
          'keys',
          'change',
          'fromKind',
          'toKind',
          'masked',
          'from',
          'to',
        ])
        const masked = flag(c.masked)
        if (
          (!values && !masked) ||
          (masked && (c.from !== null || c.to !== null))
        )
          fail()
        const keys = list(c.keys, (k) => text(k))
        if (!keys.length || keys.join('.') !== c.path) fail()
        return {
          path: text(c.path),
          keys,
          change: oneOf(c.change, ['added', 'removed', 'changed'] as const),
          fromKind: nullableText(c.fromKind),
          toKind: nullableText(c.toKind),
          masked,
          from: c.from,
          to: c.to,
        }
      })
      return { changes, truncated: flag(raw.truncated) }
    },
    signal,
  )
}

export interface SettingSource {
  readonly name: string
  readonly group: string
  readonly value: unknown
  readonly masked: boolean
}
export interface EffectiveSettings {
  readonly partial: boolean
  readonly rows: readonly {
    readonly key: string
    readonly required: SettingSource | null
    readonly others: readonly SettingSource[]
    readonly rule: string
  }[]
}
export function readEffectiveSettings(
  enrolmentId: string,
  values: boolean,
  signal: AbortSignal,
) {
  const source = (value: unknown): SettingSource => {
    const s = exact(value, ['name', 'group', 'value', 'masked'])
    const masked = flag(s.masked)
    if ((!values && !masked) || (masked && s.value !== null)) fail()
    return { name: text(s.name), group: text(s.group), value: s.value, masked }
  }
  return read(
    `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/configuration/settings${values ? '/values' : ''}`,
    (raw): EffectiveSettings => {
      const data = exact(raw, ['enrolmentId', 'partial', 'rows'])
      if (uuid(data.enrolmentId) !== enrolmentId) fail()
      const seen = new Set<string>()
      return {
        partial: flag(data.partial),
        rows: list(data.rows, (value) => {
          const row = exact(value, ['key', 'required', 'others', 'rule'])
          const key = text(row.key)
          if (seen.has(key) || typeof row.rule !== 'string') fail()
          seen.add(key)
          return {
            key,
            required: row.required === null ? null : source(row.required),
            others: list(row.others, source),
            rule: row.rule,
          }
        }),
      }
    },
    signal,
  )
}
