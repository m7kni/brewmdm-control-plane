import { ConsoleAPIError } from '../../lib/console-api-error.ts'

export type CodeOwnership = {
  readonly state: 'code-owned' | 'suspended'
  readonly resourceKey: string
  readonly sourceRevision: string
  readonly bundleDigest: string
  readonly receiptId: string
  /** Who applied: a token or agent credential, or else a person. */
  readonly tokenId?: string
  readonly userId?: string
  readonly userName?: string
  readonly lastApply: string
  readonly drift: 'in-sync' | 'different' | 'suspended' | 'unknown'
  readonly version: number
}

export function parseOwnership(value: unknown): CodeOwnership | null {
  if (value === null) return null
  if (typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const v = value as Record<string, unknown>
  const fields = [
    'state',
    'resourceKey',
    'sourceRevision',
    'bundleDigest',
    'receiptId',
    'lastApply',
    'drift',
    'version',
  ]
  const actor = 'tokenId' in v ? v.tokenId : v.userId
  const allowed = [
    ...fields,
    ...('tokenId' in v ? ['tokenId'] : ['userId', 'userName']),
  ]
  if (
    Object.keys(v).some((key) => !allowed.includes(key)) ||
    fields.some((key) => !(key in v)) ||
    !['code-owned', 'suspended'].includes(v.state as string) ||
    typeof v.resourceKey !== 'string' ||
    !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/u.test(v.resourceKey) ||
    typeof v.sourceRevision !== 'string' ||
    !/^[0-9a-f]{40}$/u.test(v.sourceRevision) ||
    typeof v.bundleDigest !== 'string' ||
    !/^[0-9a-f]{64}$/u.test(v.bundleDigest) ||
    ![v.receiptId, actor].every(
      (id) =>
        typeof id === 'string' &&
        /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/u.test(id),
    ) ||
    !(v.userName === undefined || typeof v.userName === 'string') ||
    typeof v.lastApply !== 'string' ||
    !Number.isFinite(Date.parse(v.lastApply)) ||
    !['in-sync', 'different', 'suspended', 'unknown'].includes(
      v.drift as string,
    ) ||
    !Number.isSafeInteger(v.version) ||
    (v.version as number) < 1 ||
    (v.state === 'suspended' && v.drift === 'in-sync') ||
    (v.state === 'code-owned' && v.drift === 'suspended')
  )
    throw ConsoleAPIError.invalidResponse()
  return v as CodeOwnership
}
