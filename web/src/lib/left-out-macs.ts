import { ConsoleAPIError } from './console-api-error.ts'

/** A Mac that new work passed over, because the server lost the key it accepts. */
export interface LeftOutMac {
  readonly endpointId: string
  readonly reason: 'policy-key-lost'
}

export function parseLeftOut(value: unknown): readonly LeftOutMac[] {
  if (!Array.isArray(value)) throw ConsoleAPIError.invalidResponse()
  return value.map((item: unknown) => {
    const mac = item as Partial<LeftOutMac> | null
    if (typeof mac?.endpointId !== 'string' || mac.reason !== 'policy-key-lost')
      throw ConsoleAPIError.invalidResponse()
    return { endpointId: mac.endpointId, reason: mac.reason }
  })
}

/** What the page says about them, or null when none was left out. */
export function leftOutText(
  leftOut: readonly LeftOutMac[] | undefined,
): string | null {
  if (leftOut === undefined || leftOut.length === 0) return null
  const macs =
    leftOut.length === 1 ? '1 Mac was' : `${leftOut.length} Macs were`
  return `${macs} left out, because the server lost the policy signing key they accept. Uninstall the agent there, then enrol again. Left out: ${leftOut.map(({ endpointId }) => endpointId).join(', ')}.`
}

/** The refusal when that is every selected Mac, or null for any other error. */
export function allLeftOutText(error: unknown): string | null {
  return error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.code === 'policy-key-lost'
    ? 'Nothing was started. The server lost the policy signing key that every selected Mac accepts. Uninstall the agent on each Mac, then enrol it again.'
    : null
}
