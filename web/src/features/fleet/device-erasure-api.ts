import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { stepUpRequiredCode } from '../../lib/step-up'
import { readCSRFCookie } from '../../lib/csrf-cookie'

const canonicalUUIDPattern =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u

export interface DeviceErasureReceipt {
  readonly deviceId: string
  readonly erasedByUserId: string
  readonly erasedAt: string
}

export type EraseDeviceFn = (
  deviceId: string,
  confirmDeviceName: string,
) => Promise<DeviceErasureReceipt>

export interface EraseDeviceOptions {
  readonly fetch?: typeof fetch
  readonly cookies?: () => string
}

function parseDeviceErasureReceipt(
  value: unknown,
  expectedDeviceId: string,
  requestId: string | null,
): DeviceErasureReceipt {
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw ConsoleAPIError.invalidResponse(requestId)
  const record = value as Record<string, unknown>
  const keys = Object.keys(record)
  if (
    keys.length !== 3 ||
    record.deviceId !== expectedDeviceId ||
    typeof record.erasedByUserId !== 'string' ||
    !canonicalUUIDPattern.test(record.erasedByUserId) ||
    typeof record.erasedAt !== 'string' ||
    !Number.isFinite(Date.parse(record.erasedAt))
  )
    throw ConsoleAPIError.invalidResponse(requestId)
  return {
    deviceId: expectedDeviceId,
    erasedByUserId: record.erasedByUserId,
    erasedAt: record.erasedAt,
  }
}

/**
 * Browser client for collected-data erasure on one retired or revoked device.
 * Uses the global fetch by default so 403 step-up-required
 * triggers in-place identity-provider confirmation and retries once without
 * signing out.
 */
export async function eraseDeviceData(
  deviceId: string,
  confirmDeviceName: string,
  options: EraseDeviceOptions = {},
): Promise<DeviceErasureReceipt> {
  if (!canonicalUUIDPattern.test(deviceId) || confirmDeviceName === '')
    throw ConsoleAPIError.fromHTTPStatus(400)
  const readCookies =
    options.cookies ??
    (() => (typeof document === 'undefined' ? '' : document.cookie))
  const csrf = readCSRFCookie(readCookies())
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const requestFetch =
    options.fetch ?? ((...args: Parameters<typeof fetch>) => fetch(...args))
  let response: Response
  try {
    response = await requestFetch(
      `/api/v1/devices/${encodeURIComponent(deviceId)}/erase`,
      {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrf,
        },
        body: JSON.stringify({ confirmDeviceName }),
      },
    )
  } catch (error) {
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (response.status !== 200)
    throw await ConsoleAPIError.fromHTTPResponse(response)
  const requestId = response.headers.get('X-Request-ID')
  let decoded: unknown
  try {
    decoded = await response.json()
  } catch {
    throw ConsoleAPIError.invalidResponse(requestId)
  }
  return parseDeviceErasureReceipt(decoded, deviceId, requestId)
}

const erasureOutcomeUnknown =
  'Could not confirm whether device data was erased. Check the device record and audit log before trying again.'

export function deviceErasureFailureMessage(error: unknown): string {
  // The server can commit the erase before a usable receipt reaches the browser.
  if (!(error instanceof ConsoleAPIError) || error.cause.kind !== 'http-status')
    return erasureOutcomeUnknown
  const cause = error.cause
  if (cause.status === 400)
    return 'The server refused the erasure request. Check the device and confirmation.'
  if (cause.status === 401)
    return 'Device data was not erased because this browser session is no longer active. Sign in again, then retry.'
  if (cause.status === 403) {
    if (cause.code === stepUpRequiredCode) return consoleAPIErrorMessage(error)
    return 'Device data was not erased because this session is not permitted to erase retired device data.'
  }
  if (cause.status === 404)
    return 'This device record no longer exists. Refresh the retired devices list.'
  if (cause.status === 409) {
    if (cause.detail !== null) return consoleAPIErrorMessage(error)
    return 'Device data was not erased because the device state or typed confirmation name did not match.'
  }
  return erasureOutcomeUnknown
}
