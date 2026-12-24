import {
  consolePollHeaders,
  type ConsoleReadOptions,
} from '../../lib/console-poll'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export type PolicyAssignmentState =
  'no-policy-assigned' | 'policy-assigned-not-applied' | 'policy-applied'

export interface PolicyAssignmentStateResponse {
  readonly items: readonly {
    readonly endpointId: string
    readonly state: PolicyAssignmentState
  }[]
  readonly noPolicyAssignedCount: number
}

export interface PolicyAssignmentStateAPI {
  read(
    endpointIds: readonly string[],
    options?: ConsoleReadOptions,
  ): Promise<PolicyAssignmentStateResponse>
}

export function createPolicyAssignmentStateAPI(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
): PolicyAssignmentStateAPI {
  const request = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  return {
    async read(endpointIds, options) {
      if (new Set(endpointIds).size !== endpointIds.length)
        throw ConsoleAPIError.invalidResponse()
      const csrf = readCSRFCookie(cookies())
      if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
      const parameters = new URLSearchParams()
      for (const endpointId of endpointIds)
        parameters.append('endpointId', endpointId)
      const query = parameters.toString()
      let response: Response
      try {
        response = await request(
          `/api/v1/policy-assignment-state${query === '' ? '' : `?${query}`}`,
          {
            credentials: 'same-origin',
            redirect: 'error',
            headers: {
              'X-CSRF-Token': csrf,
              ...consolePollHeaders(options?.background),
            },
          },
        )
      } catch (error) {
        throw (
          ConsoleAPIError.fromTransportFailure(error) ??
          ConsoleAPIError.invalidResponse()
        )
      }
      if (response.status !== 200)
        throw await ConsoleAPIError.fromHTTPResponse(response)
      try {
        return parsePolicyAssignmentStateResponse(await response.json())
      } catch (error) {
        if (error instanceof ConsoleAPIError) throw error
        throw ConsoleAPIError.invalidResponse(
          response.headers.get('X-Request-ID'),
        )
      }
    },
  }
}

export function parsePolicyAssignmentStateResponse(
  value: unknown,
): PolicyAssignmentStateResponse {
  if (
    !record(value) ||
    !exactKeys(value, ['items', 'noPolicyAssignedCount']) ||
    !Array.isArray(value.items) ||
    !nonNegativeInteger(value.noPolicyAssignedCount)
  )
    throw ConsoleAPIError.invalidResponse()
  const seen = new Set<string>()
  const items = value.items.map((item) => {
    if (
      !record(item) ||
      !exactKeys(item, ['endpointId', 'state']) ||
      !uuid(item.endpointId) ||
      !validState(item.state) ||
      seen.has(item.endpointId)
    )
      throw ConsoleAPIError.invalidResponse()
    seen.add(item.endpointId)
    return { endpointId: item.endpointId, state: item.state }
  })
  return { items, noPolicyAssignedCount: value.noPolicyAssignedCount }
}

export function policyAssignmentStateLabel(
  state: PolicyAssignmentState,
): string {
  switch (state) {
    case 'no-policy-assigned':
      return 'No policy assigned'
    case 'policy-assigned-not-applied':
      return 'Policy assigned, not applied'
    case 'policy-applied':
      return 'Policy applied'
  }
  throw ConsoleAPIError.invalidResponse()
}

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}
function exactKeys(
  value: Record<string, unknown>,
  keys: readonly string[],
): boolean {
  return (
    Object.keys(value).length === keys.length &&
    keys.every((key) => key in value)
  )
}
function nonNegativeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}
function validState(value: unknown): value is PolicyAssignmentState {
  return (
    value === 'no-policy-assigned' ||
    value === 'policy-assigned-not-applied' ||
    value === 'policy-applied'
  )
}
function uuid(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(
      value,
    )
  )
}
