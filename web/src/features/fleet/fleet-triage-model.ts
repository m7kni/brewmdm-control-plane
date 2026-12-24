import {
  stateLabels as complianceLabels,
  stateTones as complianceTones,
} from '../mdm-posture/presentation'
import {
  deviceManagementLabels,
  deviceMDMInactivity,
  type AllDevicesRow,
} from './all-devices-model'

export type TriageComplianceCoverage = 'complete' | 'partial' | 'unavailable'

export function complianceCellLabel(
  row: AllDevicesRow,
  coverage: TriageComplianceCoverage = 'complete',
): string {
  if (row.complianceValue !== null) return complianceLabels[row.complianceValue]
  if (coverage === 'unavailable') return 'Not available'
  if (coverage === 'partial') return 'Not confirmed'
  return 'Not evaluated'
}

export const complianceCellTone = (row: AllDevicesRow) =>
  row.complianceValue === null
    ? 'neutral'
    : complianceTones[row.complianceValue]

/** Only an MDM enrolment records how it was enrolled; an agent-only row does not. */
export function adeCellLabel(row: AllDevicesRow): string {
  if (row.mdm === null) return 'Not reported'
  return row.mdm.ade ? 'ADE' : 'Manual'
}

export function groupsCellLabel(row: AllDevicesRow): string {
  if (row.groups === null) return 'Not available'
  const names = row.groups.map(({ name }) => name).join(', ')
  if (row.groups.length === 0)
    return row.groupMembershipPartial ? 'Not confirmed' : 'None'
  return row.groupMembershipPartial ? names + ' (partial)' : names
}

/** How a device looks to an operator scanning for what needs a follow-up. */
export type TriageStatus =
  'current' | 'stale' | 'never-seen' | 'inactive' | 'disabled' | 'revoked'

export const triageStatusLabels: Readonly<Record<TriageStatus, string>> = {
  current: 'Checking in',
  stale: 'Stale',
  'never-seen': 'Never seen',
  inactive: 'MDM inactive',
  disabled: 'MDM disabled',
  revoked: 'Agent revoked',
}

export const triageStatusTones: Readonly<
  Record<TriageStatus, 'success' | 'warn' | 'danger' | 'neutral'>
> = {
  current: 'success',
  stale: 'warn',
  'never-seen': 'warn',
  inactive: 'warn',
  disabled: 'neutral',
  revoked: 'danger',
}

export function triageStatus(row: AllDevicesRow): TriageStatus {
  if (row.agent !== null) {
    if (row.agent.authorityStatus === 'revoked' || row.agent.retiredAt !== null)
      return 'revoked'
    if (row.agent.liveness === 'never-seen') return 'never-seen'
    if (row.agent.liveness === 'stale') return 'stale'
    return deviceMDMInactivity(row) === undefined ? 'current' : 'inactive'
  }
  if (row.mdm !== null) {
    if (row.mdm.state !== 'active') return 'disabled'
    return row.mdm.inactivity === undefined ? 'current' : 'inactive'
  }
  return 'never-seen'
}

export const triageFilters = [
  'all',
  'attention',
  'stale',
  'never-seen',
  'mdm-only',
  'agent-and-mdm',
] as const
export type TriageFilter = (typeof triageFilters)[number]

export const triageFilterLabels: Readonly<Record<TriageFilter, string>> = {
  all: 'All',
  attention: 'Needs attention',
  stale: 'Stale',
  'never-seen': 'Never seen',
  'mdm-only': deviceManagementLabels.mdm,
  'agent-and-mdm': deviceManagementLabels.both,
}

export function isTriageFilter(value: string | null): value is TriageFilter {
  return triageFilters.some((filter) => filter === value)
}

export function matchesTriageFilter(
  row: AllDevicesRow,
  filter: TriageFilter,
): boolean {
  switch (filter) {
    case 'all':
      return true
    case 'attention':
      return (
        triageStatus(row) !== 'current' ||
        row.complianceValue === 'non-compliant'
      )
    case 'stale':
      return triageStatus(row) === 'stale'
    case 'never-seen':
      return triageStatus(row) === 'never-seen'
    case 'mdm-only':
      return row.managementValue === 'mdm'
    case 'agent-and-mdm':
      return row.managementValue === 'both'
  }
}

export function triageCounts(
  rows: readonly AllDevicesRow[],
): Readonly<Record<TriageFilter, number>> {
  const counts = Object.fromEntries(
    triageFilters.map((filter) => [filter, 0]),
  ) as Record<TriageFilter, number>
  for (const row of rows)
    for (const filter of triageFilters)
      if (matchesTriageFilter(row, filter)) counts[filter] += 1
  return counts
}

const statusOrder: Readonly<Record<TriageStatus, number>> = {
  revoked: 0,
  'never-seen': 1,
  stale: 2,
  inactive: 3,
  disabled: 4,
  current: 5,
}

/** Rows to follow up first, then name; the name match is case-insensitive. */
export function triageRows(
  rows: readonly AllDevicesRow[],
  filter: TriageFilter,
  search: string,
): AllDevicesRow[] {
  const needle = search.trim().toLowerCase()
  return rows
    .filter(
      (row) =>
        matchesTriageFilter(row, filter) &&
        (needle === '' || row.name.toLowerCase().includes(needle)),
    )
    .sort(
      (a, b) =>
        statusOrder[triageStatus(a)] - statusOrder[triageStatus(b)] ||
        Number(b.complianceValue === 'non-compliant') -
          Number(a.complianceValue === 'non-compliant') ||
        a.name.localeCompare(b.name),
    )
}
