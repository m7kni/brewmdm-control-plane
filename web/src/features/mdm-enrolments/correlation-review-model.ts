import type { MDMUncorrelatedEnrolment } from '../../admin-api'
import { mdmCorrelationPresentation } from '../fleet/device-detail-facts-panels'

// One row per uncorrelated device channel. The server gives no row identifier,
// so the key is the evaluation time with the row's place in the page.
export type CorrelationRow = {
  readonly key: string
  readonly channel: string
  readonly correlation: string
  readonly evidence: string
  readonly evaluatedAt: string
}

/** A channel is named by what the device reported; nothing reported says so. */
export function reportedIdentity(item: MDMUncorrelatedEnrolment): string {
  const values = [
    item.modelIdentifier,
    item.operatingSystem,
    item.osVersion,
  ].filter((value): value is string => value !== null)
  return values.length === 0 ? 'Not reported' : values.join(' · ')
}

export function correlationReviewRows(
  items: readonly MDMUncorrelatedEnrolment[],
): readonly CorrelationRow[] {
  return items.map((item, index) => ({
    key: `${item.correlation.evaluatedAt}:${index}`,
    channel: reportedIdentity(item),
    correlation: mdmCorrelationPresentation(item.correlation.status),
    evidence: `${item.correlation.evidence.basis} · ${item.correlation.evidence.tuple}`,
    evaluatedAt: item.correlation.evaluatedAt,
  }))
}
