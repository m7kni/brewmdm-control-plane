import { parseOwnership, type CodeOwnership } from '../code-ownership/ownership'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
export interface BrewfileTargetGroup {
  readonly groupId: string
  readonly revision: number
  readonly priority: number
}
export interface Brewfile {
  readonly ownership: CodeOwnership | null
  readonly id: string
  readonly name: string
  readonly source: string
  readonly authoritative: boolean
  readonly targetGroup: BrewfileTargetGroup | null
  readonly targetDeviceId: string | null
  readonly compiledPolicyRevision: number | null
  readonly currentPolicyRevision: number
  readonly configurationRevision: number
  readonly createdAt: string
  readonly updatedAt: string
}
interface BrewfileSearchPage {
  readonly items: readonly { readonly id: string; readonly name: string }[]
  readonly truncated: boolean
}
export interface LegacyPublicationReview {
  readonly id: string
  readonly name: string
  readonly source: string
  readonly sourceDigest: string
  readonly authoritative: boolean
  readonly configurationRevision: number
  readonly observedLegacyPolicyRevision: number
  readonly fleetSelectorWitness: 'stored-contribution' | 'current-fleet-head'
}
export interface BrewfileHistory {
  readonly endpointId: string
  readonly policyRevision: number
  readonly effectiveRevision: number
  readonly event: 'policy-delivered'
  readonly selectorKind: 'fleet' | 'group' | 'device'
  readonly recordedAt: string
  readonly applicationState: 'applied' | 'refused' | 'failed' | 'unknown'
  readonly applicationReason: string | null
  readonly applicationAt: string | null
  readonly applicationSeenAt: string | null
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
function parseBrewfile(value: unknown): Brewfile {
  if (
    !record(value) ||
    typeof value.id !== 'string' ||
    typeof value.name !== 'string' ||
    typeof value.source !== 'string' ||
    typeof value.authoritative !== 'boolean' ||
    !(
      value.targetGroup === null ||
      (record(value.targetGroup) &&
        typeof value.targetGroup.groupId === 'string' &&
        typeof value.targetGroup.revision === 'number' &&
        typeof value.targetGroup.priority === 'number')
    ) ||
    !(
      value.targetDeviceId === null || typeof value.targetDeviceId === 'string'
    ) ||
    !(
      value.compiledPolicyRevision === null ||
      typeof value.compiledPolicyRevision === 'number'
    ) ||
    !Number.isSafeInteger(value.configurationRevision) ||
    (value.configurationRevision as number) < 1 ||
    !Number.isSafeInteger(value.currentPolicyRevision) ||
    (value.currentPolicyRevision as number) < 0 ||
    typeof value.createdAt !== 'string' ||
    typeof value.updatedAt !== 'string'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    ...value,
    ownership: parseOwnership(value.ownership),
  } as unknown as Brewfile
}
export function createBrewfilesApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
    readonly idempotencyKey?: () => string
  } = {},
) {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const key = options.idempotencyKey ?? (() => crypto.randomUUID())
  async function call(
    path: string,
    method: 'GET' | 'POST' | 'PUT',
    body?: unknown,
    expected = 200,
    idempotent = false,
    signal?: AbortSignal,
  ): Promise<unknown> {
    const csrf = readCSRFCookie(cookies())
    if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers: Record<string, string> = { 'X-CSRF-Token': csrf }
    if (method !== 'GET') headers['Content-Type'] = 'application/json'
    if (idempotent) headers['Idempotency-Key'] = key()
    let response: Response
    try {
      response = await request(path, {
        method,
        headers,
        credentials: 'same-origin',
        ...(signal && { signal }),
        redirect: 'error',
        body: body === undefined ? undefined : JSON.stringify(body),
      })
    } catch (error) {
      throw (
        ConsoleAPIError.fromTransportFailure(error) ??
        ConsoleAPIError.invalidResponse()
      )
    }
    if (response.status !== expected)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return (await response.json()) as unknown
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    async search(query: string): Promise<BrewfileSearchPage> {
      const value = await call(
        `/api/v1/brewfiles/search?${new URLSearchParams({ search: query })}`,
        'GET',
      )
      if (
        !record(value) ||
        Object.keys(value).length !== 2 ||
        !Array.isArray(value.items) ||
        typeof value.truncated !== 'boolean'
      )
        throw ConsoleAPIError.invalidResponse()
      const items = value.items.map((item: unknown) => {
        if (
          !record(item) ||
          Object.keys(item).length !== 2 ||
          typeof item.id !== 'string' ||
          typeof item.name !== 'string'
        )
          throw ConsoleAPIError.invalidResponse()
        return { id: item.id, name: item.name }
      })
      return { items, truncated: value.truncated }
    },
    async list(): Promise<readonly Brewfile[]> {
      const value = await call('/api/v1/brewfiles', 'GET')
      if (!record(value) || !Array.isArray(value.items))
        throw ConsoleAPIError.invalidResponse()
      return value.items.map(parseBrewfile)
    },
    async create(value: {
      name: string
      source: string
      authoritative: boolean
      targetGroup?: BrewfileTargetGroup
      targetDeviceId?: string
    }): Promise<Brewfile> {
      return parseBrewfile(await call('/api/v1/brewfiles', 'POST', value, 201))
    },
    async revise(
      id: string,
      value: {
        name: string
        source: string
        authoritative: boolean
        expectedConfigurationRevision: number
        targetGroup?: BrewfileTargetGroup
        targetDeviceId?: string
      },
    ): Promise<Brewfile> {
      if (
        !Number.isSafeInteger(value.expectedConfigurationRevision) ||
        value.expectedConfigurationRevision < 1
      )
        throw ConsoleAPIError.invalidResponse()
      return parseBrewfile(
        await call(`/api/v1/brewfiles/${encodeURIComponent(id)}`, 'PUT', value),
      )
    },
    async reviewLegacyPublication(
      id: string,
    ): Promise<LegacyPublicationReview> {
      const value = await call(
        `/api/v1/brewfiles/${encodeURIComponent(id)}/publication-adoption`,
        'GET',
      )
      if (
        !record(value) ||
        value.id !== id ||
        typeof value.name !== 'string' ||
        typeof value.source !== 'string' ||
        typeof value.authoritative !== 'boolean' ||
        typeof value.sourceDigest !== 'string' ||
        !/^[0-9a-f]{64}$/.test(value.sourceDigest) ||
        !Number.isSafeInteger(value.configurationRevision) ||
        (value.configurationRevision as number) < 1 ||
        !Number.isSafeInteger(value.observedLegacyPolicyRevision) ||
        (value.observedLegacyPolicyRevision as number) < 1 ||
        (value.fleetSelectorWitness !== 'stored-contribution' &&
          value.fleetSelectorWitness !== 'current-fleet-head')
      )
        throw ConsoleAPIError.invalidResponse()
      return value as unknown as LegacyPublicationReview
    },
    adoptLegacyPublication: (review: LegacyPublicationReview) =>
      call(
        `/api/v1/brewfiles/${encodeURIComponent(review.id)}/publication-adoption`,
        'POST',
        {
          expectedConfigurationRevision: review.configurationRevision,
          observedLegacyPolicyRevision: review.observedLegacyPolicyRevision,
          sourceDigest: review.sourceDigest,
          reviewed: true,
        },
        201,
      ),
    activate: (id: string, expectedRevision: number) =>
      call(
        `/api/v1/brewfiles/${encodeURIComponent(id)}/activate`,
        'POST',
        { expectedRevision },
        200,
        true,
      ),
    async history(
      id: string,
      signal?: AbortSignal,
    ): Promise<readonly BrewfileHistory[]> {
      const value = await call(
        `/api/v1/brewfiles/${encodeURIComponent(id)}/history`,
        'GET',
        undefined,
        200,
        false,
        signal,
      )
      if (!record(value) || !Array.isArray(value.items))
        throw ConsoleAPIError.invalidResponse()
      for (const item of value.items) {
        if (
          !record(item) ||
          typeof item.endpointId !== 'string' ||
          typeof item.policyRevision !== 'number' ||
          typeof item.effectiveRevision !== 'number' ||
          item.event !== 'policy-delivered' ||
          !['fleet', 'group', 'device'].includes(String(item.selectorKind)) ||
          typeof item.recordedAt !== 'string' ||
          !['applied', 'refused', 'failed', 'unknown'].includes(
            String(item.applicationState),
          ) ||
          !(
            item.applicationReason === null ||
            typeof item.applicationReason === 'string'
          ) ||
          !(
            item.applicationAt === null ||
            typeof item.applicationAt === 'string'
          ) ||
          !(
            item.applicationSeenAt === null ||
            typeof item.applicationSeenAt === 'string'
          )
        )
          throw ConsoleAPIError.invalidResponse()
      }
      return value.items as BrewfileHistory[]
    },
  }
}
