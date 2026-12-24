import type { PackageAdoptionItem } from '../../admin-api'

function list(values: readonly string[]): string {
  return values.length === 0 ? 'none reported' : values.join(', ')
}

function requiredTap(item: PackageAdoptionItem): string {
  return item.identity.split('/').slice(0, 2).join('/')
}

// The provenance word an operator reads first. Adopted and installed by
// BrewMDM are deliberately different: adoption installed nothing.
export function packageAdoptionLabel(item: PackageAdoptionItem): string {
  switch (item.state) {
    case 'adopted':
      return 'Adopted'
    case 'platform-installed':
      return 'Installed by BrewMDM'
    case 'absent':
      return 'Not installed'
    case 'conflict':
      return 'Conflict: decision needed'
  }
}

export function packageAdoptionExplanation(item: PackageAdoptionItem): string {
  const tap = requiredTap(item)
  switch (item.state) {
    case 'adopted':
      return `Already installed from ${tap} at ${list(item.observedVersions)}, inside the policy's version window. BrewMDM took it under management without installing anything.`
    case 'platform-installed':
      return item.installExecutionId === null
        ? `Installed while the policy required it, so BrewMDM installed it. Version ${list(item.observedVersions)}.`
        : `Installed by BrewMDM execution ${item.installExecutionId}. Version ${list(item.observedVersions)}.`
    case 'absent':
      return 'Required but not installed. The endpoint installs required packages itself.'
    case 'conflict':
      switch (item.conflict) {
        case 'wrong-tap':
          return `Installed from ${list(item.observedTaps)}, not the required tap ${tap}. BrewMDM has not adopted or replaced it. Change the policy's tap, or replace the install with an operation.`
        case 'mixed-tap':
          return `Installed from ${tap} and also from ${list(item.observedTaps.filter((value) => value !== tap))}. BrewMDM has not adopted either. Remove the extra install or change the policy.`
        case 'tap-unverifiable':
          return `Installed, but the inventory does not say which tap it came from, so it cannot be matched to ${tap}. BrewMDM has not adopted or replaced it.`
        case 'out-of-window':
          return `Installed version ${list(item.observedVersions)} is below the policy's target version ${item.minimumVersion ?? ''}. BrewMDM has not adopted it. Upgrade it, or change the target version.`
        case 'version-unverifiable':
          return `Installed version ${list(item.observedVersions)} cannot be compared with the policy's target version ${item.minimumVersion ?? ''}. BrewMDM has not adopted it. Replace the install, or change the target version.`
        default:
          return 'BrewMDM has not adopted it.'
      }
  }
}

export function packageAdoptionTone(
  item: PackageAdoptionItem,
): 'success' | 'info' | 'warn' | 'danger' | 'neutral' {
  if (item.stale) return 'neutral'
  switch (item.state) {
    case 'adopted':
      return 'success'
    case 'platform-installed':
      return 'info'
    case 'absent':
      return 'warn'
    case 'conflict':
      return 'danger'
  }
}
