import { ConsoleAPIError } from '../../lib/console-api-error'
import type { StatedRetentionPolicyModel } from './StatedRetentionPolicy'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface StatedRetentionPolicyUpdate {
  readonly expectedRevision: number
  readonly reason: string
  readonly confirmShortening: boolean
  readonly changes: Readonly<Record<string, number | null>>
}

interface StatedRetentionPolicyView {
  readonly policy: StatedRetentionPolicyModel
  readonly writeAvailable: boolean
}

export interface StatedRetentionPolicyApi {
  current(): Promise<StatedRetentionPolicyView>
  update(
    input: StatedRetentionPolicyUpdate,
  ): Promise<StatedRetentionPolicyModel>
}

export function createStatedRetentionPolicyApi(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
    readonly idempotencyKey?: () => string
  } = {},
): StatedRetentionPolicyApi {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  const key = options.idempotencyKey ?? (() => crypto.randomUUID())

  async function call<T>(
    method: 'GET' | 'PUT',
    parse: (value: unknown) => T,
    body?: StatedRetentionPolicyUpdate,
  ): Promise<T> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    const headers: Record<string, string> = { 'X-CSRF-Token': csrf }
    if (method === 'PUT') {
      headers['Content-Type'] = 'application/json'
      headers['Idempotency-Key'] = key()
    }
    let response: Response
    try {
      response = await request('/api/v1/governance/retention-policy', {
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
    if (response.status !== 200)
      throw await ConsoleAPIError.fromHTTPResponse(response)
    try {
      return parse((await response.json()) as unknown)
    } catch (error) {
      if (error instanceof ConsoleAPIError) throw error
      throw ConsoleAPIError.invalidResponse(
        response.headers.get('X-Request-ID'),
      )
    }
  }

  return {
    current: () => call('GET', parseStatedRetentionPolicyView),
    update: (input) => call('PUT', parseStatedRetentionPolicyResponse, input),
  }
}

const retentionClasses = new Set([
  'raw-inventory-evidence',
  'command-output',
  'normalized-inventory-history',
  'audit-events',
  'transient-auth-device-state',
  'operation-delivery-attempts',
  'operations',
  'command-analytics',
  'endpoint-log-diagnostic',
  'endpoint-log-audit',
])

function parseStatedRetentionPolicyView(
  value: unknown,
): StatedRetentionPolicyView {
  if (
    !record(value) ||
    !exactKeys(value, ['policy', 'writeAvailable']) ||
    typeof value.writeAvailable !== 'boolean'
  )
    throw ConsoleAPIError.invalidResponse()
  return {
    policy: parsePolicy(value.policy),
    writeAvailable: value.writeAvailable,
  }
}

export function parseStatedRetentionPolicyResponse(
  value: unknown,
): StatedRetentionPolicyModel {
  if (!record(value) || !exactKeys(value, ['policy']))
    throw ConsoleAPIError.invalidResponse()
  return parsePolicy(value.policy)
}

function parsePolicy(policy: unknown): StatedRetentionPolicyModel {
  if (
    !record(policy) ||
    !exactKeys(policy, ['revision', 'items', 'updatedAt']) ||
    !positiveInteger(policy.revision) ||
    !Array.isArray(policy.items) ||
    policy.items.length !== retentionClasses.size ||
    !timestamp(policy.updatedAt)
  )
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  const items = policy.items.map((value) => {
    if (
      !record(value) ||
      !exactKeys(value, [
        'class',
        'displayName',
        'retentionDays',
        'minimumDays',
        'maximumDays',
        'auditFloorDays',
        'unboundedAllowed',
      ]) ||
      typeof value.class !== 'string' ||
      !retentionClasses.has(value.class) ||
      seen.has(value.class) ||
      typeof value.displayName !== 'string' ||
      value.displayName === '' ||
      !(value.retentionDays === null || positiveInteger(value.retentionDays)) ||
      !positiveInteger(value.minimumDays) ||
      !positiveInteger(value.maximumDays) ||
      !nonNegativeInteger(value.auditFloorDays) ||
      typeof value.unboundedAllowed !== 'boolean' ||
      value.minimumDays > value.maximumDays ||
      value.auditFloorDays > value.maximumDays ||
      (value.retentionDays === null && !value.unboundedAllowed) ||
      (value.retentionDays !== null &&
        (value.retentionDays < value.minimumDays ||
          value.retentionDays > value.maximumDays ||
          value.retentionDays < value.auditFloorDays))
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(value.class)
    return {
      class: value.class,
      displayName: value.displayName,
      retentionDays: value.retentionDays,
      minimumDays: value.minimumDays,
      maximumDays: value.maximumDays,
      auditFloorDays: value.auditFloorDays,
      unboundedAllowed: value.unboundedAllowed,
    }
  })
  return { revision: policy.revision, items, updatedAt: policy.updatedAt }
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
): boolean {
  const keys = Object.keys(value)
  return (
    keys.length === expected.length && expected.every((key) => key in value)
  )
}

function positiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0
}

function nonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function timestamp(value: unknown): value is string {
  return typeof value === 'string' && !Number.isNaN(Date.parse(value))
}
