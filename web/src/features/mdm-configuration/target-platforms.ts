import type { BuilderSupport } from '../mdm-declarations/builder-api'
import type { MDMFleetEnrolment } from '../../admin-api'

// Join only the enrolments in scope. Never report the schema's eligible
// platforms as the platforms that the preview actually reached.
export function targetPlatforms(
  enrolments: readonly Pick<
    MDMFleetEnrolment,
    'enrolmentId' | 'platform' | 'modelFamily'
  >[],
  targetIds: readonly string[],
): { readonly known: readonly string[]; readonly unknown: number } {
  const byId = new Map(enrolments.map((row) => [row.enrolmentId, row]))
  const known = new Set<string>()
  let unknown = 0
  for (const id of new Set(targetIds)) {
    const enrolment = byId.get(id)
    if (enrolment === undefined || enrolment.platform === null) {
      unknown += 1
    } else {
      known.add(
        {
          macos: 'macOS',
          ios: enrolment.modelFamily === 'iPad' ? 'iPadOS' : 'iOS',
          tvos: 'tvOS',
          watchos: 'watchOS',
          visionos: 'visionOS',
        }[enrolment.platform],
      )
    }
  }
  return { known: [...known].sort(), unknown }
}

export const versionPattern = /^\d+(?:\.\d+)*$/u

export function atLeast(version: string, floor: string): boolean {
  const actual = version.split('.').map(Number)
  const required = floor.split('.').map(Number)
  for (let i = 0; i < Math.max(actual.length, required.length); i++) {
    const delta = (actual[i] ?? 0) - (required[i] ?? 0)
    if (delta !== 0) return delta > 0
  }
  return true
}

// Only compare facts shared with schema.Item.validate. iPadOS displays
// separately but uses the iOS schema row. Channel, key and enrolment rules
// remain with the server, even when the platform and version match.
export function platformCheck(
  device: Pick<MDMFleetEnrolment, 'platform' | 'osVersion'> | undefined,
  support: readonly BuilderSupport[],
): { status: 'unknown' | 'match' | 'incompatible'; reason: string } {
  if (device?.platform == null || support.length === 0)
    return { status: 'unknown', reason: 'Platform or schema unavailable' }
  const os = {
    macos: 'macOS',
    ios: 'iOS',
    tvos: 'tvOS',
    watchos: 'watchOS',
    visionos: 'visionOS',
  }[device.platform]
  const row = support.find((item) => item.OS === os)
  if (!row || row.Introduced === 'n/a')
    return {
      status: 'incompatible',
      reason: os + ' is outside the supported platforms',
    }
  const version = device.osVersion
  if (version === null || !versionPattern.test(version))
    return { status: 'unknown', reason: os + ' version unknown' }
  if (
    row.Introduced &&
    versionPattern.test(row.Introduced) &&
    !atLeast(version, row.Introduced)
  )
    return {
      status: 'incompatible',
      reason: 'Requires ' + os + ' ' + row.Introduced + ' or later',
    }
  if (
    row.Removed &&
    versionPattern.test(row.Removed) &&
    atLeast(version, row.Removed)
  )
    return {
      status: 'incompatible',
      reason: 'Removed in ' + os + ' ' + row.Removed,
    }
  return { status: 'match', reason: os + ' platform match' }
}
