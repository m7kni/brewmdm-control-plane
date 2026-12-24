import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type DriftStatus =
  'exact' | 'missing' | 'different' | 'unexpected' | 'unproven'

export interface VersionLockAssignment {
  readonly endpointId: string
  readonly effectiveRevision: number
  readonly manifestDigest: string
  readonly snapshotId: string
  readonly appliedReceiptAt: string | null
}
export interface VersionLockManifest {
  readonly manifestId: string
  readonly manifestDigest: string
  readonly snapshotId: string
  readonly createdAt: string
}
// Exactly one of effectiveRevision and groupId names where the compared
// manifest came from: the signed assignment at the device's policy head, or
// the group lock its current group membership resolves to, which no device
// has received yet.
export interface VersionLockDrift {
  readonly endpointId: string
  readonly manifestDigest: string
  readonly effectiveRevision: number | null
  readonly groupId: string | null
  readonly identity: string
  readonly status: DriftStatus
  readonly observationId: string | null
  readonly collectedAt: string | null
  readonly observedAt: string | null
}
// A device group's current lock. A withdrawn lock has no manifest and keeps
// its revision, which the next change must name.
export interface VersionLockGroupLock {
  readonly groupId: string
  readonly groupName: string
  readonly revision: number
  readonly manifestDigest: string | null
  readonly snapshotId: string | null
  readonly sourceStale: boolean
  readonly changedAt: string
  readonly memberCount: number
  readonly conflictCount: number
}
export interface VersionLockGroupLockChange {
  readonly groupId: string
  readonly revision: number
  readonly manifestDigest: string | null
  readonly changed: boolean
}
export interface VersionLockPage {
  readonly manifests: readonly VersionLockManifest[]
  readonly groupLocks: readonly VersionLockGroupLock[]
  readonly assignments: readonly VersionLockAssignment[]
  readonly drift: readonly VersionLockDrift[]
}

export interface FormulaVersion {
  readonly version: string
  readonly revision: string
}
export interface ManifestComparison {
  readonly identity: string
  readonly kind: 'added' | 'removed' | 'changed'
  readonly from: FormulaVersion | null
  readonly to: FormulaVersion | null
}

export function createVersionLockApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  async function send(
    path: string,
    document?: File | { readonly method: 'PUT'; readonly json: string },
    signal?: AbortSignal,
  ): Promise<unknown> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await request(path, {
        method:
          document === undefined
            ? 'GET'
            : document instanceof File
              ? 'POST'
              : document.method,
        body:
          document === undefined || document instanceof File
            ? document
            : document.json,
        signal,
        headers:
          document === undefined
            ? { 'X-CSRF-Token': csrf }
            : { 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        credentials: 'same-origin',
        redirect: 'error',
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    async author(
      id: string,
      revision: number,
      document: File,
    ): Promise<VersionLockManifest> {
      const value = await send(
        `/api/v1/version-locks/brewfiles/${encodeURIComponent(id)}/revisions/${revision}`,
        document,
      )
      return parseManifest(value)
    },
    async compare(
      from: string,
      to: string,
      signal?: AbortSignal,
    ): Promise<readonly ManifestComparison[]> {
      if (!digest(from) || !digest(to)) throw ConsoleAPIError.invalidResponse()
      const query = new URLSearchParams({ from, to })
      const value = await send(
        `/api/v1/version-locks?${query}`,
        undefined,
        signal,
      )
      return parseComparison(value)
    },
    async drift(signal?: AbortSignal): Promise<readonly VersionLockDrift[]> {
      return parseDrift(
        await send('/api/v1/version-locks/drift', undefined, signal),
      )
    },
    async page(): Promise<VersionLockPage> {
      const [manifests, groupLocks, assignments, drift] = await Promise.all([
        send('/api/v1/version-locks'),
        send('/api/v1/version-locks/group-locks'),
        send('/api/v1/version-locks/assignments'),
        send('/api/v1/version-locks/drift'),
      ])
      return {
        manifests: parseManifests(manifests),
        groupLocks: parseGroupLocks(groupLocks),
        assignments: parseAssignments(assignments),
        drift: parseDrift(drift),
      }
    },
    // Lock a group to a manifest, or withdraw its lock with null. The
    // revision is the group's current lock revision, 0 for a group never
    // locked; asking for the lock the group already has changes nothing.
    async setGroupLock(
      groupId: string,
      manifestDigest: string | null,
      expectedRevision: number,
    ): Promise<VersionLockGroupLockChange> {
      if (
        !uuid(groupId) ||
        (manifestDigest !== null && !digest(manifestDigest)) ||
        !Number.isSafeInteger(expectedRevision) ||
        expectedRevision < 0
      )
        throw ConsoleAPIError.invalidResponse()
      const value = await send(
        `/api/v1/version-locks/group-locks/${encodeURIComponent(groupId)}`,
        {
          method: 'PUT',
          json: JSON.stringify({ manifestDigest, expectedRevision }),
        },
      )
      if (
        !record(value) ||
        value.groupId !== groupId ||
        !Number.isSafeInteger(value.revision) ||
        (value.revision as number) < 0 ||
        !(value.manifestDigest === null || digest(value.manifestDigest)) ||
        typeof value.changed !== 'boolean'
      )
        throw ConsoleAPIError.invalidResponse()
      return value as unknown as VersionLockGroupLockChange
    },
  }
}

export function parseManifests(value: unknown): readonly VersionLockManifest[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map(parseManifest)
}

function parseManifest(item: unknown): VersionLockManifest {
  if (
    !record(item) ||
    typeof item.manifestId !== 'string' ||
    !digest(item.manifestDigest) ||
    typeof item.snapshotId !== 'string' ||
    !nullableTimestamp(item.createdAt) ||
    item.createdAt === null
  )
    throw ConsoleAPIError.invalidResponse()
  return item as unknown as VersionLockManifest
}

export function parseAssignments(
  value: unknown,
): readonly VersionLockAssignment[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item) => {
    if (
      !record(item) ||
      typeof item.endpointId !== 'string' ||
      !positive(item.effectiveRevision) ||
      !digest(item.manifestDigest) ||
      typeof item.snapshotId !== 'string' ||
      !nullableTimestamp(item.appliedReceiptAt)
    )
      throw ConsoleAPIError.invalidResponse()
    return item as unknown as VersionLockAssignment
  })
}
export function parseGroupLocks(
  value: unknown,
): readonly VersionLockGroupLock[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item) => {
    if (
      !record(item) ||
      !uuid(item.groupId) ||
      typeof item.groupName !== 'string' ||
      item.groupName === '' ||
      !positive(item.revision) ||
      !(item.manifestDigest === null || digest(item.manifestDigest)) ||
      !(item.snapshotId === null || typeof item.snapshotId === 'string') ||
      (item.manifestDigest === null) !== (item.snapshotId === null) ||
      typeof item.sourceStale !== 'boolean' ||
      !nullableTimestamp(item.changedAt) ||
      item.changedAt === null ||
      !count(item.memberCount) ||
      !count(item.conflictCount)
    )
      throw ConsoleAPIError.invalidResponse()
    return item as unknown as VersionLockGroupLock
  })
}
export function parseDrift(value: unknown): readonly VersionLockDrift[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item) => {
    if (
      !record(item) ||
      typeof item.endpointId !== 'string' ||
      !digest(item.manifestDigest) ||
      !(
        (positive(item.effectiveRevision) && item.groupId === null) ||
        (item.effectiveRevision === null && uuid(item.groupId))
      ) ||
      typeof item.identity !== 'string' ||
      typeof item.status !== 'string' ||
      !['exact', 'missing', 'different', 'unexpected', 'unproven'].includes(
        item.status,
      ) ||
      (item.observationId !== null && !uuid(item.observationId)) ||
      !nullableTimestamp(item.collectedAt) ||
      item.observedAt !== item.collectedAt ||
      (item.observationId === null) !== (item.collectedAt === null) ||
      (item.observationId === null && item.status !== 'unproven')
    )
      throw ConsoleAPIError.invalidResponse()
    return item as unknown as VersionLockDrift
  })
}
function parseComparison(value: unknown): readonly ManifestComparison[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item): ManifestComparison => {
    if (
      !record(item) ||
      typeof item.identity !== 'string' ||
      item.identity === ''
    )
      throw ConsoleAPIError.invalidResponse()
    const { identity, kind, from, to } = item
    if (kind === 'added' && from === null && formulaVersion(to))
      return { identity, kind, from, to }
    if (kind === 'removed' && formulaVersion(from) && to === null)
      return { identity, kind, from, to }
    if (kind === 'changed' && formulaVersion(from) && formulaVersion(to))
      return { identity, kind, from, to }
    throw ConsoleAPIError.invalidResponse()
  })
}
function formulaVersion(value: unknown): value is FormulaVersion {
  return (
    record(value) &&
    typeof value.version === 'string' &&
    value.version !== '' &&
    typeof value.revision === 'string' &&
    /^(0|[1-9][0-9]*)$/.test(value.revision)
  )
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
function positive(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}
function count(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
function digest(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value)
}
function uuid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value)
  )
}
function nullableTimestamp(value: unknown): boolean {
  return (
    value === null ||
    (typeof value === 'string' &&
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
        value,
      ) &&
      !Number.isNaN(Date.parse(value)))
  )
}
