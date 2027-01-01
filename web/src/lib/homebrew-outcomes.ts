import type { DevicePlatform, PackageKind } from '../admin-api'

// Visible labels only: wire values and filter submissions are unchanged.
const statusLabels: Readonly<Record<string, string>> = {
  compliant: 'Compliant',
  'non-compliant': 'Non-compliant',
  'not-evaluated': 'Not evaluated',
  broad: 'Broad rollout',
  canary: 'Canary rollout',
  pilot: 'Pilot rollout',
  'policy-unavailable-or-corrupt': 'Policy unavailable or corrupt',
  'target-denied': 'Target denied by policy',
  'prediction-unavailable-or-ambiguous': 'Prediction unavailable or ambiguous',
  'predicted-member-denied': 'Predicted package denied by policy',
  'pre-state-changed': 'State changed before execution',
  'executed-contained': 'Executed within containment',
  'executed-with-admitted-divergence': 'Executed with permitted divergence',
  'execution-failed-contained': 'Execution failed within containment',
  'containment-breach': 'Containment breached',
  'containment-unknown': 'Containment unknown',
}

export function presentation(value: string): string {
  return Object.hasOwn(statusLabels, value)
    ? statusLabels[value]
    : value.replaceAll('-', ' ')
}

const outcomeHints: Readonly<Record<string, string>> = {
  failed:
    'The operation failed without a recorded cause. Check the device activity and software inventory before retrying.',
  'attempts-exhausted':
    'The device ran out of attempts. Check its connection and last check-in before retrying.',
  'policy-changed':
    'Policy changed before the operation ran. Review the current policy before retrying.',
  'policy-unavailable':
    'The device could not get the policy. Check policy delivery before retrying.',
  'target-authority-changed':
    'Device authority changed. Check that the device is still managed before retrying.',
  'policy-refresh-unavailable':
    'The device could not refresh its policy. Check policy delivery before retrying.',
  'authoritative-state-unavailable':
    'The device could not verify its current state. Check its connection and inventory.',
  'mirror-admission-refused':
    'The mirror refused this package. Check the package and mirror policy.',
  'mirror-admission-unavailable':
    'The device could not reach the mirror for approval. Check mirror availability.',
  'report-construction-or-reservation-unavailable':
    'The device could not record the result. Check installed software before retrying.',
  'prediction-unavailable-or-ambiguous':
    'Homebrew could not preview the change. One cause is a formula from a tap this Mac has not added: allow the tap in policy or list it in a published Brewfile for this Mac, then try again.',
}

/** What to do about an outcome, where its name alone does not say. */
export function outcomeHint(
  outcome: string,
  platform?: DevicePlatform,
  kind?: PackageKind,
): string | null {
  if (platform === 'linux' && outcome === 'prediction-unavailable-or-ambiguous')
    return 'Homebrew could not preview the change. Check the formula and its tap in the Linux inventory and effective policy.'
  if (kind === 'cask' && outcome === 'prediction-unavailable-or-ambiguous')
    return "Homebrew could not preview the change. The installed app may not belong to the managed Homebrew account, for example if an administrator installed it, and BrewMDM leaves such an app unchanged. Use the app's own updater, or deploy the vendor's package through device management."
  return Object.hasOwn(outcomeHints, outcome) ? outcomeHints[outcome] : null
}

export const complianceOutcomes = [
  'policy-unavailable-or-corrupt',
  'target-denied',
  'prediction-unavailable-or-ambiguous',
  'predicted-member-denied',
  'pre-state-changed',
  'executed-contained',
  'executed-with-admitted-divergence',
  'execution-failed-contained',
  'containment-breach',
  'containment-unknown',
] as const
