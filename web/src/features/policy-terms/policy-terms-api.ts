import { ConsoleAPIError } from '../../lib/console-api-error'
import type { PolicySection, UpgradeSafetyIntent } from '../../admin-api'
import type { CategoryTerms } from './policy-terms-categories'
import type { TapTrustPair } from './tap-remotes'
import {
  parseVersionCeilings,
  type VersionCeiling,
  type VersionCeilingsPage,
} from './version-ceilings'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { record } from '../../lib/wire-json'

export interface PolicyTermsActivation {
  readonly expectedRevision: number
  readonly formulae: PolicySection
  readonly casks: PolicySection
  readonly forbiddenLicences: readonly string[]
  readonly forbiddenPackages: readonly {
    readonly kind: 'formula' | 'cask'
    readonly identity: string
  }[]
  readonly allowedTaps: readonly string[]
  /** The complete set of explicit tap remotes; an empty list clears them. */
  readonly tapTrustTerms: readonly TapTrustPair[]
  /** Categories the server expands to explicit identities at activation. */
  readonly categories?: CategoryTerms
}

export function createPolicyTermsApi(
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
    method: 'GET' | 'POST',
    body?: unknown,
    expected = 200,
  ): Promise<unknown> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers: Record<string, string> = { 'X-CSRF-Token': csrf }
    if (method === 'POST') {
      headers['Content-Type'] = 'application/json'
      headers['Idempotency-Key'] = key()
    }
    let response: Response
    try {
      response = await request(path, {
        method,
        headers,
        credentials: 'same-origin',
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
    activate: (value: PolicyTermsActivation) =>
      call('/api/v1/policy/terms/activate', 'POST', value),
    activateUpgradeSafety: (
      expectedRevision: number,
      upgradeSafety: UpgradeSafetyIntent,
    ) =>
      call('/api/v1/policy/terms/activate', 'POST', {
        expectedRevision,
        upgradeSafety,
      }),
    /** Explicit identities a category currently covers (advisory preview). */
    async categoryPackages(
      kind: 'formula' | 'cask',
      tag: string,
    ): Promise<readonly string[]> {
      const value = await call(
        `/api/v1/package-taxonomy/packages?kind=${kind}&tag=${encodeURIComponent(tag)}`,
        'GET',
      )
      return taxonomyItems(value).map((item) => {
        const identity = item.identity
        if (typeof identity !== 'string')
          throw ConsoleAPIError.invalidResponse()
        return identity
      })
    },
    async categoryTags(): Promise<readonly string[]> {
      const value = await call('/api/v1/package-taxonomy/tags', 'GET')
      return taxonomyItems(value).map((item) => {
        const tag = item.tag
        if (typeof tag !== 'string') throw ConsoleAPIError.invalidResponse()
        return tag
      })
    },
    async versionCeilings(): Promise<VersionCeilingsPage> {
      return parseVersionCeilings(
        await call('/api/v1/policy/version-ceilings', 'GET'),
      )
    },
    /** Replaces the whole fleet set; an empty set removes every ceiling. */
    activateVersionCeilings: (
      expectedRevision: number,
      versionCeilings: readonly VersionCeiling[],
    ) =>
      call('/api/v1/policy/version-ceilings/activate', 'POST', {
        expectedRevision,
        versionCeilings,
      }),
  }
}

function taxonomyItems(value: unknown): readonly Record<string, unknown>[] {
  if (!record(value) || !Array.isArray(value.items))
    throw ConsoleAPIError.invalidResponse()
  return value.items.map((item: unknown) => {
    if (!record(item)) throw ConsoleAPIError.invalidResponse()
    return item
  })
}
