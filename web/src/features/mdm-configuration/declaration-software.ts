import { managedAppType } from './managed-app-version'

const softwareTypes: ReadonlySet<string> = new Set([
  'com.apple.asset.data',
  'com.apple.configuration.package',
  'com.apple.configuration.services.background-tasks',
  // A profile payload that carries settings for any preference domain.
  'com.apple.ManagedClient.preferences',
  // A profile payload that carries login and logout scripts.
  'com.apple.mcxloginscripts',
])

/**
 * Whether a configuration can put new software, an administrator's own code or
 * custom profile content on a Mac. The server decides
 * (internal/mdm/declarative/declaration_software.go and
 * internal/mdm/profiles/custom_profile.go); this only keeps the console from
 * offering a save it will refuse.
 */
export function carriesSoftware(
  type: string,
  payload: Record<string, unknown> = {},
): boolean {
  return (
    softwareTypes.has(type) ||
    (type === managedAppType && Object.hasOwn(payload, 'ManifestURL'))
  )
}

export const softwareSaveMessage =
  'This configuration puts new software, your own code or custom profile content on a Mac. Only an Owner or Admin can save it.'
