import type {
  AppleBusinessFacts,
  DetailField,
  ImportOutcome,
  ImportPreview,
  ImportRow,
} from './device-details-api'

export const detailFieldLabels: Readonly<Record<DetailField, string>> = {
  custodian: 'Custodian',
  assetTag: 'Asset tag',
  department: 'Department',
  location: 'Location',
  notes: 'Notes',
  purchaseDate: 'Purchase date',
  supplier: 'Supplier',
  orderNumber: 'Order number',
  warrantyEnd: 'Warranty end',
  leaseEnd: 'Lease end',
  price: 'Purchase price',
}

export const importOutcomeLabels: Readonly<Record<ImportOutcome, string>> = {
  change: 'Will change',
  unchanged: 'No change',
  unmatched: 'Not matched',
  conflict: 'Conflict',
  invalid: 'Invalid',
}

const reasons: Readonly<Record<string, string>> = {
  unknown_serial: 'No active device has this serial number.',
  no_agent_record:
    'This serial number is enrolled in MDM without the agent, so it has no device record to hold details.',
  duplicate_serial: 'The file lists this serial number more than once.',
  ambiguous_serial: 'More than one active device reports this serial number.',
  uncorrelated_enrolment:
    'An MDM enrolment with this serial number is not correlated with the device whose agent reports it. Correlate the enrolment, then choose the file again.',
  serial_disagreement:
    'The agent and MDM report different serial numbers for this device.',
  serial_missing: 'The row has no serial number.',
  wrong_column_count: 'The row does not have the same columns as the header.',
  notes_cannot_be_cleared:
    'Notes cannot be cleared by import. Redact the note on the device record.',
  purchaseDate_invalid:
    'Purchase date must be a valid date in YYYY-MM-DD format.',
  warrantyEnd_invalid:
    'Warranty end must be a valid date in YYYY-MM-DD format.',
  leaseEnd_invalid: 'Lease end must be a valid date in YYYY-MM-DD format.',
  price_invalid:
    'Purchase price must be a non-negative decimal without a currency symbol.',
}

/** Why a row is not applied, or null for one that is. */
export function importRowReason(row: ImportRow): string | null {
  if (row.reason === null) return null
  const known = reasons[row.reason]
  if (known !== undefined) return known
  const field = row.reason.replace(/_invalid$/u, '')
  return field in detailFieldLabels
    ? `${detailFieldLabels[field as DetailField]} is too long or is not one line of text.`
    : 'The row cannot be applied.'
}

/** Why the whole file is refused. */
export function importProblemMessage(
  problem: NonNullable<ImportPreview['problem']>,
): string {
  switch (problem.code) {
    case 'empty':
      return 'The file has no rows.'
    case 'unknown_column':
      return `The column "${problem.column ?? ''}" is not a device detail. Remove it or rename it.`
    case 'duplicate_column':
      return `The column "${problem.column ?? ''}" appears more than once.`
    case 'missing_serial_column':
      return 'The file has no serialNumber column.'
    case 'no_detail_columns':
      return 'The file has no column to import.'
    case 'too_many_rows':
      return 'The file is too large for one import. Split it into smaller files.'
    default:
      return 'The file is not a readable CSV file.'
  }
}

/** Facts Apple Business reports, or the reason there are none. */
export function appleBusinessSummary(facts: AppleBusinessFacts): string | null {
  switch (facts.state) {
    case 'not_configured':
      return 'Apple Business is not connected.'
    case 'unknown':
      return 'Apple Business has no confirmed record for this device.'
    default:
      return null
  }
}

/** The name of one file of an export, which can be the only one. */
export function exportFileName(index: number, count: number): string {
  return count === 1
    ? 'device-details.csv'
    : `device-details-${index + 1}-of-${count}.csv`
}

/** An empty field clears the detail. */
export function detailInput(value: string): string | null {
  const trimmed = value.trim()
  return trimmed === '' ? null : trimmed
}
