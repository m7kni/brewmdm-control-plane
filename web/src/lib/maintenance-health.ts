import type { MaintenanceHealthDomain } from '../admin-api'

// The owner API validates UTC RFC 3339 timestamps with up to nine fractional
// digits. Compare at that precision rather than truncating to milliseconds.
function orderedTimestamp(value: string): string {
  return value.slice(0, 19) + value.slice(20, -1).padEnd(9, '0')
}

/** Whether a recorded error still contributes to this operation's current health. */
export function hasCurrentMaintenanceFailure(
  domain: MaintenanceHealthDomain,
): boolean {
  if (domain.lastErrorClass === 'none') return false
  // A cursor with a run attached may be retrying; keep its failure visible.
  // A receipt and an error at the same time also prove no recovery (for
  // example a failed ADE sync records both at its completion time).
  return !(
    domain.cursorState === 'scheduled' &&
    domain.leaseState === 'none' &&
    domain.dueState !== 'unknown' &&
    domain.receiptState === 'recorded' &&
    domain.lastCompletedAt !== null &&
    domain.lastErrorAt !== null &&
    orderedTimestamp(domain.lastCompletedAt) >
      orderedTimestamp(domain.lastErrorAt)
  )
}

export function checkInWarningSentence(count: number) {
  const affected =
    count === 1
      ? '1 device has a check-in warning'
      : `${count} devices have check-in warnings`
  return `${affected}. Open the device enrolment to see the reason.`
}
