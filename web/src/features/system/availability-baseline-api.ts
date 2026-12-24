import { ConsoleAPIError } from '../../lib/console-api-error.ts'

// Strict client for GET /api/v1/catalogue/availability/baseline. The embedded flag marks a
// baseline built into this control plane and never checked upstream; that is not a failed refresh.
export type AvailabilityBaselineState =
  'fresh' | 'stale' | 'partial' | 'expired' | 'invalid'
export type AvailabilityBaseline = {
  id: string
  generatorFormat: string
  generatedAt: string
  sourceAsOf: string
  payloadDigest: string
  freshnessState: AvailabilityBaselineState
  complete: boolean
  activatedAt: string
  embedded: boolean
  ageSeconds: number
}
export type AvailabilityBaselineTransport = (path: string) => Promise<unknown>

const fields = [
  'id',
  'generatorFormat',
  'generatedAt',
  'sourceAsOf',
  'payloadDigest',
  'freshnessState',
  'complete',
  'activatedAt',
  'embedded',
  'ageSeconds',
]
const states = ['fresh', 'stale', 'partial', 'expired', 'invalid']

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}

export function parseAvailabilityBaseline(
  value: unknown,
): AvailabilityBaseline {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse()
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
  if (
    keys.length !== fields.length ||
    fields.some((field) => !(field in record))
  )
    throw ConsoleAPIError.invalidResponse()
  if (
    typeof record.id !== 'string' ||
    typeof record.generatorFormat !== 'string' ||
    !timestamp(record.generatedAt) ||
    !timestamp(record.sourceAsOf) ||
    !timestamp(record.activatedAt) ||
    typeof record.payloadDigest !== 'string' ||
    !/^[0-9a-f]{64}$/.test(record.payloadDigest) ||
    typeof record.freshnessState !== 'string' ||
    !states.includes(record.freshnessState) ||
    typeof record.complete !== 'boolean' ||
    typeof record.embedded !== 'boolean' ||
    typeof record.ageSeconds !== 'number' ||
    !Number.isSafeInteger(record.ageSeconds) ||
    record.ageSeconds < 0
  )
    throw ConsoleAPIError.invalidResponse()
  return record as unknown as AvailabilityBaseline
}

type AvailabilityCell = {
  platform: 'macos' | 'linux'
  architecture: 'arm64' | 'x86_64'
  status: 'bottle' | 'no-bottle' | 'hard-refused' | 'unknown'
  bottleTag: string | null
  sourceAsOf?: string
  freshnessState?: string
}

function packageCells(
  value: unknown,
  kind: string,
  identity: string,
): AvailabilityCell[] {
  if (
    !value ||
    typeof value !== 'object' ||
    !('items' in value) ||
    !Array.isArray(value.items) ||
    value.items.length !== 4
  )
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  return value.items.map((item) => {
    if (
      !item ||
      item.source !== 'control-plane-baseline' ||
      item.packageKind !== kind ||
      item.packageIdentity !== identity ||
      !['macos', 'linux'].includes(item.platform) ||
      !['arm64', 'x86_64'].includes(item.architecture) ||
      !['bottle', 'no-bottle', 'hard-refused', 'unknown'].includes(
        item.status,
      ) ||
      (item.bottleTag !== null && typeof item.bottleTag !== 'string') ||
      (item.sourceAsOf !== undefined && !timestamp(item.sourceAsOf)) ||
      (item.freshnessState != null && !states.includes(item.freshnessState))
    )
      throw ConsoleAPIError.invalidResponse()
    const key = item.platform + '/' + item.architecture
    if (seen.has(key)) throw ConsoleAPIError.invalidResponse()
    seen.add(key)
    return item as AvailabilityCell
  })
}

// The root supplies the owner client's read transport; no fetch or auth lives here.
export function createAvailabilityBaselineAPI(
  read: AvailabilityBaselineTransport,
) {
  return {
    async package(kind: 'formula' | 'cask', identity: string) {
      const query = new URLSearchParams({ kind, identity })
      return packageCells(
        await read('/api/v1/catalogue/availability/package?' + query),
        kind,
        identity,
      )
    },
    async read() {
      return parseAvailabilityBaseline(
        await read('/api/v1/catalogue/availability/baseline'),
      )
    },
  }
}
export type AvailabilityBaselineAPI = ReturnType<
  typeof createAvailabilityBaselineAPI
>
