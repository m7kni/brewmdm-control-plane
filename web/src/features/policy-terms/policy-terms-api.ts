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

export interface ConformanceFinding {
  readonly deviceId: string
  readonly kind: 'formula' | 'cask'
  readonly identity: string
  readonly tap: string | null
  readonly licenceExpression: string | null
  readonly finding:
    | 'forbidden-package'
    | 'forbidden-licence'
    | 'licence-coverage-gap'
    | 'tap-not-allowed'
  readonly outcome: 'forbidden' | 'unknown'
  readonly observationId: string
  readonly collectedAt: string
  readonly changeObservationId: string
}

export interface CandidateFinding {
  readonly package: { readonly kind: string; readonly identity: string }
  readonly outcome: 'forbidden' | 'unknown'
  readonly reason: string
}
export interface CandidateReport {
  readonly deviceId: string
  readonly observationId: string
  readonly collectedAt: string
  readonly candidate: { readonly kind: string; readonly identity: string }
  readonly closureComplete: boolean
  readonly result: {
    readonly blocked: boolean
    readonly directViolations: readonly CandidateFinding[]
    readonly closureViolations: readonly CandidateFinding[]
    readonly coverageGaps: readonly CandidateFinding[]
  }
}
export interface ConformancePage {
  readonly items: readonly ConformanceFinding[]
  readonly candidateEvidence: readonly CandidateReport[]
  /** Endpoints with a current Homebrew inventory: the ones evaluated. */
  readonly assessedDeviceIds: readonly string[]
  readonly truncated: boolean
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
    async conformance(): Promise<ConformancePage> {
      return parseConformance(await call('/api/v1/conformance', 'GET'))
    },
    remediate: (finding: ConformanceFinding) =>
      call(
        '/api/v1/conformance/remediate',
        'POST',
        {
          kind: finding.kind,
          identity: finding.identity,
          endpointIds: [finding.deviceId],
        },
        201,
      ),
  }
}

function parseConformance(value: unknown): ConformancePage {
  if (
    !record(value) ||
    !Array.isArray(value.items) ||
    !Array.isArray(value.candidateEvidence) ||
    !Array.isArray(value.assessedDeviceIds) ||
    !value.assessedDeviceIds.every((id) => typeof id === 'string') ||
    typeof value.truncated !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  const items = value.items.map((item) => {
    if (
      !record(item) ||
      typeof item.deviceId !== 'string' ||
      (item.kind !== 'formula' && item.kind !== 'cask') ||
      typeof item.identity !== 'string' ||
      !(item.tap === null || typeof item.tap === 'string') ||
      !(
        item.licenceExpression === null ||
        typeof item.licenceExpression === 'string'
      ) ||
      ![
        'forbidden-package',
        'forbidden-licence',
        'licence-coverage-gap',
        'tap-not-allowed',
      ].includes(String(item.finding)) ||
      !['forbidden', 'unknown'].includes(String(item.outcome)) ||
      typeof item.observationId !== 'string' ||
      typeof item.collectedAt !== 'string' ||
      Number.isNaN(Date.parse(item.collectedAt)) ||
      typeof item.changeObservationId !== 'string'
    )
      throw ConsoleAPIError.invalidResponse()
    return item as unknown as ConformanceFinding
  })
  const candidateEvidence = value.candidateEvidence.map((report) => {
    if (
      !record(report) ||
      typeof report.deviceId !== 'string' ||
      typeof report.observationId !== 'string' ||
      typeof report.collectedAt !== 'string' ||
      !record(report.candidate) ||
      typeof report.candidate.kind !== 'string' ||
      typeof report.candidate.identity !== 'string' ||
      typeof report.closureComplete !== 'boolean' ||
      !record(report.result) ||
      typeof report.result.blocked !== 'boolean' ||
      !Array.isArray(report.result.directViolations) ||
      !Array.isArray(report.result.closureViolations) ||
      !Array.isArray(report.result.coverageGaps)
    )
      throw ConsoleAPIError.invalidResponse()
    return report as unknown as CandidateReport
  })
  return {
    items,
    candidateEvidence,
    assessedDeviceIds: value.assessedDeviceIds as string[],
    truncated: value.truncated,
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

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
