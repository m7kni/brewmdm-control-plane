import type { MDMFleetEnrolment } from '../../admin-api'
import { consoleHref } from '../../lib/console-links'
import type { BuilderType } from '../mdm-declarations/builder-api'

export const appSettingsType = 'com.apple.configuration.app.settings'

export function blockableBundleId(value: string): boolean {
  // Apple's special web clip identifier would block every web clip, not one app.
  return (
    /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/u.test(value) &&
    value.toLowerCase() !== 'com.apple.webapp'
  )
}

export function appBlockHref(bundleId: string, enrolmentId?: string): string {
  return consoleHref('mdm-configuration-new', undefined, {
    blockApp: bundleId,
    enrolment: enrolmentId,
  })
}

export function canDraftAppBlock(
  has: (capability: 'operations.create' | 'fleet.read') => boolean,
): boolean {
  return has('operations.create') && has('fleet.read')
}

export function canDraftGroupAppBlock(
  has: (
    capability: 'operations.create' | 'fleet.read' | 'device-groups.read',
  ) => boolean,
): boolean {
  return canDraftAppBlock(has) && has('device-groups.read')
}

const versionPattern = /^\d+(?:\.\d+)*$/u

// Use the pinned field support, not the broader App Settings declaration
// support: macOS app blocking takes a signing identifier, not a bundle ID.
export function appBlockFloor(type: BuilderType): string | undefined {
  if (type.payloadType !== appSettingsType || type.class !== 'configuration')
    return undefined
  const levels = [
    type.support,
    ...[
      'Allowed',
      'Allowed.DeniedApps',
      'Allowed.DeniedApps.AppIdentifier',
    ].map(
      (path) => type.fields.find((field) => field.path === path)?.support ?? [],
    ),
  ]
  let floor: string | undefined
  for (const level of levels) {
    const support = level.find((row) => row.OS === 'iOS')
    const introduced = support?.Introduced
    if (
      introduced === undefined ||
      !versionPattern.test(introduced) ||
      support?.Removed !== undefined ||
      support?.RequiresADE === true ||
      support?.AllowedScopes?.includes('system') !== true ||
      support.AllowedEnrollments?.includes('supervised') !== true
    )
      return undefined
    if (floor === undefined || atLeast(introduced, floor)) floor = introduced
  }
  return floor
}

function atLeast(version: string, floor: string): boolean {
  const actual = version.split('.').map(Number)
  const required = floor.split('.').map(Number)
  for (let i = 0; i < Math.max(actual.length, required.length); i++) {
    const delta = (actual[i] ?? 0) - (required[i] ?? 0)
    if (delta !== 0) return delta > 0
  }
  return true
}

export function appBlockTargetReason(
  enrolment: MDMFleetEnrolment | undefined,
  floor: string | undefined,
): string | null {
  if (enrolment === undefined || enrolment.state !== 'active')
    return 'No active enrolment evidence'
  if (
    enrolment.platform !== 'ios' ||
    (enrolment.modelFamily !== 'iPhone' && enrolment.modelFamily !== 'iPad')
  )
    return 'Not an iPhone or iPad'
  if (enrolment.enrolmentType !== 'device')
    return 'Not a system-scope device enrolment'
  if (enrolment.supervised !== true) return 'Supervision not confirmed'
  if (floor === undefined) return 'Apple support could not be confirmed'
  if (enrolment.osVersion === null || !versionPattern.test(enrolment.osVersion))
    return 'OS version not confirmed'
  if (!atLeast(enrolment.osVersion, floor))
    return `Needs iOS or iPadOS ${floor} or later`
  return null
}
