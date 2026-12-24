import type { BadgeProps } from '../../components'
import type { DirectoryUser, DirectoryUserDevice } from './directory-users-api'

/** The name a person is listed by; never empty. */
export function directoryUserName(
  user: Pick<DirectoryUser, 'displayName' | 'userName' | 'subjectId'>,
): string {
  return user.displayName || user.userName || user.subjectId
}

/** What tells two people with one display name apart. */
export function directoryUserAccount(
  user: Pick<DirectoryUser, 'userName' | 'subjectId'>,
): string {
  return user.userName || user.subjectId
}

export function directoryUserStatus(active: boolean | null): {
  readonly label: string
  readonly tone: NonNullable<BadgeProps['tone']>
} {
  if (active === null) return { label: 'Not provisioned', tone: 'neutral' }
  return active
    ? { label: 'Active', tone: 'success' }
    : { label: 'Inactive', tone: 'warn' }
}

/** Rows from a later page that the page before already had are dropped. */
export function appendRows<Row extends { readonly id: string }>(
  rows: readonly Row[],
  next: readonly Row[],
): readonly Row[] {
  const known = new Set(rows.map((row) => row.id))
  return [...rows, ...next.filter((row) => !known.has(row.id))]
}

export function splitDevices(devices: readonly DirectoryUserDevice[]): {
  readonly current: readonly DirectoryUserDevice[]
  readonly earlier: readonly DirectoryUserDevice[]
} {
  return {
    current: devices.filter((device) => device.endedAt === null),
    earlier: devices.filter((device) => device.endedAt !== null),
  }
}
