import waveLimits from '../../../../api/migration-wave-limits.v1.json' with { type: 'json' }
import appleLimits from '../../../../internal/mdm/applebusiness/businesslimits/apple-business-limits.v1.json' with { type: 'json' }
import { ConsoleAPIError } from '../../lib/console-api-error'
import type { WaveActivityResult } from './migration-waves-api'

const hour = 3_600_000
const minute = 60_000
const { scheduleMinimumLeadHours: leadHours } = waveLimits
const { migrationDeadlineMaxDays: maxDays } = appleLimits

/** The server's deadline window, as words. */
export const deadlineRule = `At least ${leadHours} hours and at most ${maxDays} days from now.`

/** The first and last whole minute the server would take a deadline at. */
export function deadlineWindow(now: number) {
  return {
    earliest: new Date(
      Math.ceil((now + leadHours * hour) / minute) * minute,
    ).toISOString(),
    latest: new Date(
      Math.floor((now + maxDays * 24 * hour) / minute) * minute,
    ).toISOString(),
  }
}

/**
 * Why the server would refuse this deadline, or null. The server still decides:
 * this only says so before the request is made.
 */
export function deadlineProblem(at: number, now: number): string | null {
  if (at < now + leadHours * hour)
    return `Choose a deadline at least ${leadHours} hours from now.`
  if (at > now + maxDays * 24 * hour)
    return `Choose a deadline at most ${maxDays} days from now.`
  return null
}

/** How a request for a whole wave ended, over all its batches. */
export interface WaveActivityRun {
  /** Devices Apple accepted a request for. */
  readonly accepted: number
  /** Left out when the run began, by reason. */
  readonly skipped: WaveActivityResult['skipped']
  /** Why the run ended early, or null when it reached every ready device. */
  readonly stopped:
    | {
        readonly kind: 'refused' | 'unknown'
        readonly cause: string | null
        readonly devices: number
        readonly remaining: number
      }
    | { readonly kind: 'error'; readonly error: unknown }
    | { readonly kind: 'left'; readonly remaining: number }
    | null
}

/**
 * Repeats one confirmed request while devices remain. The first outcome that is
 * not an acceptance ends it, and nothing is sent a second time.
 */
export async function runWaveActivity(
  submit: () => Promise<WaveActivityResult>,
  onProgress: (accepted: number, remaining: number) => void,
  isCurrent: () => boolean = () => true,
): Promise<WaveActivityRun> {
  let accepted = 0
  let left = Number.POSITIVE_INFINITY
  let skipped: WaveActivityResult['skipped'] | null = null
  for (;;) {
    let result: WaveActivityResult
    try {
      result = await submit()
      // Every accepted batch leaves fewer devices. Anything else would loop.
      if (result.activity !== null && result.remainingDevices >= left)
        throw ConsoleAPIError.invalidResponse()
    } catch (error) {
      return {
        accepted,
        skipped: skipped ?? [],
        stopped: { kind: 'error', error },
      }
    }
    // Later answers also count the devices this run has just asked about.
    skipped ??= result.skipped
    const { activity, submittedDevices, remainingDevices: remaining } = result
    if (activity === null) return { accepted, skipped, stopped: null }
    if (activity.outcome !== 'submitted')
      return {
        accepted,
        skipped,
        stopped: {
          kind: activity.outcome,
          cause: activity.cause,
          devices: submittedDevices,
          remaining,
        },
      }
    accepted += submittedDevices
    left = remaining
    onProgress(accepted, remaining)
    if (remaining === 0) return { accepted, skipped, stopped: null }
    if (!isCurrent())
      return { accepted, skipped, stopped: { kind: 'left', remaining } }
  }
}
