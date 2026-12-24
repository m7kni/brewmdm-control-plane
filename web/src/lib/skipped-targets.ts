import { ConsoleAPIError } from './console-api-error.ts'

/** A group member an action left out because its platform does not take it. */
export interface SkippedTarget {
  readonly endpointId: string
  readonly reason: 'platform-unsupported'
}

/** Reads the optional list; an absent one means nothing was left out. */
export function parseSkippedTargets(
  value: unknown,
): readonly SkippedTarget[] | undefined {
  if (value === undefined) return undefined
  if (
    !Array.isArray(value) ||
    !value.every(
      (item: unknown) =>
        typeof item === 'object' &&
        item !== null &&
        Object.keys(item).sort().join(',') === 'endpointId,reason' &&
        'endpointId' in item &&
        typeof item.endpointId === 'string' &&
        item.endpointId !== '' &&
        'reason' in item &&
        item.reason === 'platform-unsupported',
    )
  )
    throw ConsoleAPIError.invalidResponse()
  return value as readonly SkippedTarget[]
}

export function skippedTargetsNotice(
  skipped: readonly SkippedTarget[] | undefined,
): string {
  if (skipped === undefined || skipped.length === 0) return ''
  return `${skipped.length === 1 ? '1 Linux device' : `${skipped.length} Linux devices`} skipped: this action is not available on Linux.`
}
