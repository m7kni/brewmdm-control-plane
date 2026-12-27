export const managedAppType = 'com.apple.configuration.app.managed'
export const storeVersionPath = 'InstallBehavior.Version'

function dictionary(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
}

export function hasStoreSource(payload: Record<string, unknown>): boolean {
  const sources = [
    'AppStoreID',
    'BundleID',
    'ManifestURL',
    'AppComposedIdentifier',
  ].filter((key) => Object.hasOwn(payload, key))
  const [source] = sources
  if (
    sources.length !== 1 ||
    (source !== 'AppStoreID' && source !== 'BundleID')
  )
    return false
  const value = payload[source]
  return typeof value === 'string' && value.trim() !== ''
}

export function hasStoreVersion(payload: Record<string, unknown>): boolean {
  return Object.hasOwn(dictionary(payload.InstallBehavior), 'Version')
}

/** Apple ignores automatic updates while a version is pinned. */
export function pinStopsUpdates(payload: Record<string, unknown>): boolean {
  const { AutomaticAppUpdates: updates } = dictionary(payload.UpdateBehavior)
  return (
    hasStoreVersion(payload) &&
    (updates === 'AlwaysOn' || updates === 'StoreSettings')
  )
}

export function parseStoreVersionInput(
  text: string,
): number | string | undefined {
  const trimmed = text.trim()
  if (trimmed === '') return undefined
  // Keep invalid input as text so the operator can correct it. Check the
  // syntax before Number() can turn a decimal or exponent into an integer.
  const value = Number(trimmed)
  return /^-?[0-9]+$/u.test(trimmed) && Number.isSafeInteger(value)
    ? value
    : text
}

export function managedAppSourceProblem(
  payload: Record<string, unknown>,
): { path: string; message: string } | null {
  if (!hasStoreSource(payload)) {
    if (!hasStoreVersion(payload)) return null
    return {
      path: storeVersionPath,
      message:
        'A version pin needs one App Store ID or Store bundle ID as its only source. Clear the pin to use another source.',
    }
  }
  const install = dictionary(payload.InstallBehavior)
  if (hasStoreVersion(payload) && !Number.isSafeInteger(install.Version))
    return {
      path: storeVersionPath,
      message:
        'Enter a whole external version identifier this editor can represent exactly, or clear the field to leave it unpinned.',
    }
  const assignment = dictionary(install.License).Assignment
  return assignment === 'Device' || assignment === 'User'
    ? null
    : {
        path: 'InstallBehavior.License.Assignment',
        message:
          'Choose Device or User to match the App Store licence assignment. Set up the licence in Apps and Books before installation.',
      }
}
