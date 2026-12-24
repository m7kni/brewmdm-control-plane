import type { MDMFleetEnrolment } from '../../admin-api'
import {
  deviceListPlatformLabels,
  mdmEnrolmentName,
  mdmPlatform,
} from '../fleet/all-devices-model'

// The MDM enrolment list's columns, labels and sorts. The table and its tests
// read these, so the wording of each fact lives in one place.

export type EnrolmentSortKey =
  'device' | 'platform' | 'osVersion' | 'state' | 'lastSeenAt'

export const enrolmentTypeLabels: Readonly<
  Record<MDMFleetEnrolment['enrolmentType'], string>
> = {
  device: 'Device',
  user: 'User',
  'shared-ipad': 'Shared iPad',
  'user-enrollment-device': 'User Enrollment device',
  'user-enrollment': 'User Enrollment',
}

export const bootstrapEscrowLabels: Readonly<
  Record<MDMFleetEnrolment['bootstrapEscrow'], string>
> = {
  present: 'Escrowed',
  absent: 'Not escrowed',
  'not-applicable': 'Not applicable',
}

/** Null supervision is not reported by the device, which is not the same as No. */
export function supervisionLabel(value: boolean | null): string {
  if (value === null) return 'Not reported'
  return value ? 'Yes' : 'No'
}

export function correlationLabel(
  value: MDMFleetEnrolment['correlation'],
): string {
  if (value === 'high') return 'Suggested link'
  return value === 'pending' ? 'Pending / unknown' : value
}

export function enrolmentPlatformLabel(
  item: Pick<MDMFleetEnrolment, 'platform' | 'modelFamily'>,
): string {
  const platform = mdmPlatform(item)
  return platform === null ? 'Unknown' : deviceListPlatformLabels[platform]
}

export function enrolmentSortValue(
  item: MDMFleetEnrolment,
  key: EnrolmentSortKey,
): string {
  switch (key) {
    case 'device':
      return mdmEnrolmentName(item)
    case 'platform':
      return enrolmentPlatformLabel(item)
    case 'osVersion':
      return item.osVersion ?? ''
    case 'state':
      return item.state
    case 'lastSeenAt':
      return item.lastSeenAt
  }
}

/**
 * Orders the rows of the page on screen. The server pages by enrolment id, so
 * a sort never reaches past the page the operator is looking at.
 */
export function sortEnrolments(
  items: readonly MDMFleetEnrolment[],
  sort: {
    readonly key: EnrolmentSortKey
    readonly direction: 'ascending' | 'descending'
  } | null,
): readonly MDMFleetEnrolment[] {
  if (sort === null) return items
  const sign = sort.direction === 'ascending' ? 1 : -1
  return [...items].sort((left, right) => {
    const a = enrolmentSortValue(left, sort.key)
    const b = enrolmentSortValue(right, sort.key)
    const order =
      sort.key === 'lastSeenAt'
        ? Date.parse(a) - Date.parse(b)
        : a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' })
    return sign * order || left.enrolmentId.localeCompare(right.enrolmentId)
  })
}
