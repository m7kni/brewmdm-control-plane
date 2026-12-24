import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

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

export function createConformanceApi(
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
    async conformance(): Promise<ConformancePage> {
      return parseConformance(await call('/api/v1/conformance', 'GET'))
    },
    /** Creates the uninstall and returns its operation ID when one came back. */
    async remediate(finding: ConformanceFinding): Promise<string | null> {
      return createdOperationId(
        await call(
          '/api/v1/conformance/remediate',
          'POST',
          {
            kind: finding.kind,
            identity: finding.identity,
            endpointIds: [finding.deviceId],
          },
          201,
        ),
      )
    },
  }
}

// The uninstall exists once the server answered 201, so an answer without a
// readable operation ID loses only the link to it.
function createdOperationId(value: unknown): string | null {
  return record(value) &&
    record(value.operation) &&
    typeof value.operation.operationId === 'string' &&
    value.operation.operationId !== ''
    ? value.operation.operationId
    : null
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

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
