import type { SkippedTarget } from '../../lib/skipped-targets.ts'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import type { LeftOutMac } from '../../lib/left-out-macs'

export type VettedOutcome = 'passed' | 'failed' | 'unreachable' | 'pending'
export type VettedChange =
  'no_previous_result' | 'unchanged' | 'improved' | 'regressed' | 'changed'
export interface VettedResult {
  readonly endpointId: string
  readonly outcome: VettedOutcome
  readonly exitStatus: number | null
  readonly change: VettedChange
}
export type VettedTrigger = 'on_demand' | 'scheduled'
export interface VettedRun {
  readonly id: string
  readonly checkId: string
  readonly commandInvocationId: string
  readonly actorUserId: string
  readonly trigger: VettedTrigger
  readonly scheduleId: string | null
  readonly createdAt: string
  readonly results: readonly VettedResult[]
  /** Only on a new run: Macs the server left out. */
  readonly leftOut?: readonly LeftOutMac[]
}
export interface VettedGroupTarget {
  readonly groupId: string
  /** The group revision the assignment froze; a run reaches that revision's devices. */
  readonly revision: number
}
export interface VettedCheck {
  readonly id: string
  readonly name: string
  readonly description: string
  readonly subcommand: string
  readonly createdAt: string
  readonly runs: readonly VettedRun[]
  readonly scheduleIds: readonly string[]
  readonly groups: readonly VettedGroupTarget[]
  readonly skippedTargets?: readonly SkippedTarget[]
}

export function createVettedCommandsApiClient(
  options: {
    readonly fetch?: typeof fetch
    readonly cookies?: () => string
  } = {},
) {
  const requestFetch = options.fetch ?? fetch
  const cookies = options.cookies ?? (() => document.cookie)
  async function request<T>(
    path: string,
    method: 'GET' | 'POST' | 'PUT',
    body?: unknown,
    signal?: AbortSignal,
    noContent = false,
  ): Promise<T> {
    const csrf = readCSRFCookie(cookies())
    if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
    let response: Response
    try {
      response = await requestFetch(path, {
        method,
        credentials: 'same-origin',
        redirect: 'error',
        headers: {
          'X-CSRF-Token': csrf,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        ...(signal === undefined ? {} : { signal }),
      })
    } catch (error) {
      const failure = ConsoleAPIError.fromTransportFailure(error)
      if (failure !== null) throw failure
      throw error
    }
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    if (noContent && response.status === 204) return undefined as T
    try {
      return (await response.json()) as T
    } catch {
      throw ConsoleAPIError.invalidResponse()
    }
  }
  return {
    list: async (
      signal?: AbortSignal,
    ): Promise<{ readonly items: readonly VettedCheck[] }> =>
      request('/api/v1/vetted-commands', 'GET', undefined, signal),
    save: async (input: {
      readonly name: string
      readonly description: string
      readonly subcommand: string
      readonly targetEndpointIds: readonly string[]
    }): Promise<VettedCheck> =>
      request('/api/v1/vetted-commands', 'POST', { ...input, target: null }),
    /** Replaces the groups a check is assigned to; an empty list withdraws them all. */
    setGroups: async (
      checkID: string,
      groupIds: readonly string[],
    ): Promise<{ readonly groups: readonly VettedGroupTarget[] }> =>
      request(
        `/api/v1/vetted-commands/${encodeURIComponent(checkID)}/groups`,
        'PUT',
        { groupIds },
      ),
    run: async (checkID: string): Promise<VettedRun> =>
      request(
        `/api/v1/vetted-commands/${encodeURIComponent(checkID)}/runs`,
        'POST',
        {},
      ),
    associateSchedule: async (
      checkID: string,
      scheduleID: string,
    ): Promise<void> => {
      await request(
        `/api/v1/vetted-commands/${encodeURIComponent(checkID)}/schedules/${encodeURIComponent(scheduleID)}`,
        'POST',
        {},
        undefined,
        true,
      )
    },
  }
}
