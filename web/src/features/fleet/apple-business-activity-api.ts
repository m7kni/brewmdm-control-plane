import { ConsoleAPIError } from '../../lib/console-api-error'
import { readCSRFCookie } from '../../lib/csrf-cookie'

export interface AppleBusinessDevice {
  readonly orgDeviceId: string
  readonly destinationServerId: string
  readonly canAssign: boolean
  readonly canUnassign: boolean
  readonly canSchedule: boolean
  readonly canManage: boolean
  readonly deadline: string | null
}

export type AppleBusinessActivity =
  | { readonly action: 'schedule' | 'update'; readonly deadline: string }
  | { readonly action: 'assign' }
  | { readonly action: 'unassign' }
  | { readonly action: 'cancel' }

export type AppleBusinessActivityOutcome = 'submitted' | 'refused' | 'unknown'

export interface AppleBusinessActivityAPI {
  connected(signal: AbortSignal): Promise<boolean>
  lookup(serialNumber: string): Promise<AppleBusinessDevice>
  submit(
    target: Pick<AppleBusinessDevice, 'orgDeviceId' | 'destinationServerId'>,
    activity: AppleBusinessActivity,
  ): Promise<AppleBusinessActivityOutcome>
}

export function createAppleBusinessActivityAPI(
  requestFetch: typeof fetch = (...args) => globalThis.fetch(...args),
  cookies: () => string = () => document.cookie,
): AppleBusinessActivityAPI {
  async function request(
    body: unknown,
    signal?: AbortSignal,
  ): Promise<Record<string, unknown>> {
    const token = readCSRFCookie(cookies())
    if (!token) throw ConsoleAPIError.fromHTTPStatus(401)
    const response = await requestFetch(
      '/api/v1/mdm/apple-business/device-activities',
      {
        method: 'POST',
        signal,
        credentials: 'same-origin',
        redirect: 'error',
        mode: 'cors',
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': token },
        body: JSON.stringify(body),
      },
    )
    if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
    const result: unknown = await response.json()
    if (result === null || typeof result !== 'object' || Array.isArray(result))
      throw ConsoleAPIError.invalidResponse()
    return result as Record<string, unknown>
  }
  return {
    async connected(signal) {
      const { connected } = await request({ action: 'status' }, signal)
      if (typeof connected !== 'boolean')
        throw ConsoleAPIError.invalidResponse()
      return connected
    },
    async lookup(serialNumber) {
      const {
        orgDeviceId,
        destinationServerId,
        canAssign,
        canUnassign,
        canSchedule,
        canManage,
        deadline,
      } = await request({
        action: 'lookup',
        serialNumber,
      })
      if (
        typeof orgDeviceId !== 'string' ||
        orgDeviceId === '' ||
        typeof destinationServerId !== 'string' ||
        destinationServerId === '' ||
        typeof canAssign !== 'boolean' ||
        typeof canUnassign !== 'boolean' ||
        typeof canSchedule !== 'boolean' ||
        typeof canManage !== 'boolean' ||
        !(
          deadline === null ||
          (typeof deadline === 'string' &&
            Number.isFinite(Date.parse(deadline)))
        )
      )
        throw ConsoleAPIError.invalidResponse()
      return {
        orgDeviceId,
        destinationServerId,
        canAssign,
        canUnassign,
        canSchedule,
        canManage,
        deadline,
      }
    },
    async submit({ orgDeviceId, destinationServerId }, activity) {
      const { outcome } = await request({
        ...activity,
        orgDeviceId,
        destinationServerId,
        confirmed: true,
      })
      if (
        outcome !== 'submitted' &&
        outcome !== 'refused' &&
        outcome !== 'unknown'
      )
        throw ConsoleAPIError.invalidResponse()
      return outcome
    },
  }
}
