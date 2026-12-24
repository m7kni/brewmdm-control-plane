import { countsText } from '../library-assignments/assigned-groups'
import type { VettedCheck } from './vetted-commands-api'

/**
 * The Library deployment words for one saved check: devices that passed its
 * newest run (deployed), still pending, or failed. A device that did not run
 * is named apart and never counted as failed.
 */
export function latestRunText(check: Pick<VettedCheck, 'runs'>): string {
  const latest = check.runs.reduce<VettedCheck['runs'][number] | null>(
    (newest, run) =>
      // Instants, not text: Go drops trailing fractional zeros, so strings
      // mis-order. A tie keeps the earlier entry (the server lists newest first).
      newest === null ||
      Date.parse(run.createdAt) > Date.parse(newest.createdAt)
        ? run
        : newest,
    null,
  )
  if (latest === null) return 'Not run yet'
  const count = (outcome: string) =>
    latest.results.filter((result) => result.outcome === outcome).length
  const unreachable = count('unreachable')
  const text = countsText({
    deployed: count('passed'),
    pending: count('pending'),
    failed: count('failed'),
  })
  return unreachable === 0 ? text : `${text}, ${unreachable} unreachable`
}
