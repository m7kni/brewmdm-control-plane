import type {
  Bounds,
  Evidence,
  ExceptionRef,
  Fleet,
  OSVersionBounds,
  Reason,
  Rule,
  RuleResult,
  RuleState,
  Source,
  State,
  Verdict,
} from './posture-api'

export type Tone = 'neutral' | 'info' | 'success' | 'warn' | 'danger'

export const stateLabels: Readonly<Record<State, string>> = {
  compliant: 'Compliant',
  'non-compliant': 'Non-compliant',
  stale: 'Stale',
  unknown: 'Unknown',
  'evaluation-error': 'Not evaluated',
}
// An excepted rule is set aside, not passing: it is never shown green.
// A rule that does not apply is neither a pass nor a gap: it is shown plainly
// as not applicable, in the neutral tone.
export const ruleStateLabels: Readonly<Record<RuleState, string>> = {
  ...stateLabels,
  excepted: 'Excepted',
  'not-applicable': 'Not applicable',
  unsupported: 'Not yet supported',
  'switched-off': 'Switched off',
}
export const stateTones: Readonly<Record<RuleState, Tone>> = {
  compliant: 'success',
  'non-compliant': 'danger',
  stale: 'warn',
  unknown: 'neutral',
  // No verdict is a fault to look at, never a pass.
  'evaluation-error': 'warn',
  excepted: 'info',
  'not-applicable': 'neutral',
  unsupported: 'neutral',
  // A switched-off rule is not assessed: never green, never a gap.
  'switched-off': 'neutral',
}
export const sourceLabels: Readonly<Record<Source, string>> = {
  'mdm-security-info': 'MDM security query',
  'ddm-status': 'Declarative status',
  'mdm-os-observation': 'Reported OS version',
  'mdm-installed-applications': 'Installed app inventory',
  'agent-check-in': 'Agent check-in',
  'agent-policy-application': 'Agent policy report',
  'advisory-findings': 'Vulnerability refresh',
  'homebrew-inventory': 'Homebrew inventory',
  'mdm-device-information': 'MDM device information',
  'agent-device-facts': 'Agent device facts',
  'agent-custom-attribute': 'Agent custom attribute',
}
const ruleLabels: Readonly<Record<string, string>> = {
  'system-integrity-protection': 'System Integrity Protection on',
  'storage-encryption': 'FileVault on',
  firewall: 'Firewall on',
  'gatekeeper-app-source': 'App sources restricted',
  'password-required': 'Password required',
  'password-expiration': 'Password expiry enforced',
  'passcode-required': 'Passcode set',
  'passcode-compliance': 'Passcode meets its requirements',
  'restricted-apps': 'No restricted apps installed',
  'jailbreak-blocked': 'Not jailbroken',
  'os-current': 'OS up to date',
  'agent-reporting': 'Agent reporting',
  'homebrew-policy-conformance': 'Homebrew policy applied',
  'critical-vulnerabilities': 'No overdue critical vulnerability',
  'homebrew-current': 'Homebrew up to date',
}
const platformLabels: Readonly<Record<string, string>> = {
  macos: 'macOS',
  ios: 'iOS and iPadOS',
}

export function platformLabel(platform: string): string {
  return platformLabels[platform] ?? platform
}

export function ruleLabel(ruleId: string): string {
  return ruleLabels[ruleId] ?? ruleId
}

export function policyRuleLabel(
  policy: { rules: readonly { id: string; name?: string }[] } | undefined,
  ruleId: string,
): string {
  return (
    policy?.rules.find((rule) => rule.id === ruleId)?.name ?? ruleLabel(ruleId)
  )
}

export const posturePath = '/compliance/device-posture'
export const groupExceptionsAnchor = 'posture-group-exceptions'
export const deviceExceptionsAnchor = 'posture-device-exceptions'
export const postureResultAnchor = (ruleId: string) =>
  `posture-result-${ruleId}`
export const postureRuleAnchor = (policyId: string, ruleId: string) =>
  `posture-rule-${policyId}-${ruleId}`

export const updateDelayPlatforms = ['ios', 'macos'] as const
export type UpdateDelayPlatform = (typeof updateDelayPlatforms)[number]

export function updateDelayPlatform(
  platform: string,
): UpdateDelayPlatform | null {
  return platform === 'ios' || platform === 'macos' ? platform : null
}

export const updateDelayAnchor = (platform: UpdateDelayPlatform) =>
  `posture-${platform}-update-delay-setting`
export const updateDelayHref = (platform: UpdateDelayPlatform) =>
  `${posturePath}#${updateDelayAnchor(platform)}`

export function platformDelayIsUnset(
  fleet: Pick<Fleet, 'iosUpdateDelay' | 'macosUpdateDelay'>,
  platform: UpdateDelayPlatform,
): boolean {
  return (
    (platform === 'ios' ? fleet.iosUpdateDelay : fleet.macosUpdateDelay)
      .delayDays === null
  )
}

// periodText words a period exactly, in the largest unit that divides it. A
// single day reads as 24 hours.
export function periodText(seconds: number): string {
  const unit = (
    [
      ['day', 86400, 172800],
      ['hour', 3600, 3600],
      ['minute', 60, 60],
    ] as const
  ).find(([, size, from]) => seconds >= from && seconds % size === 0)
  const [name, size] = unit ?? ['second', 1]
  const value = seconds / size
  return `${value} ${name}${value === 1 ? '' : 's'}`
}

// reasonText words a server reason. The bounds come from the same response,
// so the text always states the limits the server applied.
export function reasonText(reason: Reason, bounds: Bounds): string {
  switch (reason) {
    case 'satisfied':
      return 'Fresh reports satisfy the rule.'
    case 'value-mismatch':
      return 'A fresh report does not satisfy the rule.'
    case 'grace-period':
      return 'A fresh report does not satisfy the rule, but its grace period has not ended.'
    case 'fact-stale':
      return `The newest report is older than ${periodText(bounds.factMaxAgeSeconds)}.`
    case 'fact-missing':
      return 'No report of this fact has been received.'
    case 'fact-invalid':
      return 'The report could not be read.'
    case 'fact-not-collected':
      return 'BrewMDM does not collect this fact yet. This rule does not count towards the device verdict.'
    case 'source-conflict':
      return 'Fresh reports from different sources disagree.'
    case 'excepted':
      return 'Set aside by an Owner exception until it expires.'
    case 'device-offline':
      return `Not seen for more than ${periodText(bounds.offlineNonCompliantSeconds)}.`
    case 'never-seen':
      return 'The device has never checked in.'
    case 'not-applicable':
      return 'Apple does not offer this report for this enrolment type, so the rule does not apply.'
    case 'switched-off':
      return 'Switched off by an Owner for the whole policy. It is not assessed and never counts as compliant.'
    case 'reference-missing':
      return "The latest-release reference (the recorded update catalogue, the platform's update delay and the device's hardware identifier) is not available, so the rule cannot pass."
    case 'evaluation-failed':
      return "BrewMDM could not read this device's reports, so it was not evaluated. This is not a pass."
  }
}

// The Homebrew rules rest on the Mac's agent and on Settings values, so their
// reasons say what is missing or failing rather than the general wording.
const ruleReasons: Readonly<
  Record<string, Readonly<Partial<Record<Reason, string>>>>
> = {
  'restricted-apps': {
    satisfied:
      'Current app inventory has none of the restricted bundle identifiers.',
    'value-mismatch': 'Current app inventory shows a restricted app installed.',
    'fact-missing': 'No current app inventory has been received.',
    'fact-invalid': 'The app inventory is incomplete or could not be read.',
    'fact-stale':
      'The last app inventory is too old to determine whether a restricted app is installed.',
  },
  'agent-reporting': {
    satisfied: 'The agent reported within the time set in Settings.',
    'value-mismatch':
      'The agent has not reported within the time set in Settings.',
    'fact-missing':
      'No BrewMDM agent is linked to this device, or the agent has not made an authenticated check-in.',
  },
  'homebrew-policy-conformance': {
    satisfied: 'The agent applied its current Homebrew policy revision.',
    'value-mismatch':
      'The agent refused or failed to apply its current Homebrew policy revision.',
    'fact-missing':
      'The agent has not reported on its current Homebrew policy revision, or no agent is linked to this Mac.',
    'reference-missing': 'No Homebrew policy is assigned to this Mac.',
  },
  'critical-vulnerabilities': {
    satisfied:
      'No open critical vulnerability is older than the number of days set in Settings.',
    'value-mismatch':
      'An open critical vulnerability is older than the number of days set in Settings.',
    'fact-missing':
      'No package on this Mac has been checked for vulnerabilities, or no agent is linked to it.',
    'fact-invalid':
      'The last vulnerability refresh could not check every package on this Mac.',
    'fact-stale': 'The last vulnerability refresh is too old to rely on.',
  },
  'homebrew-current': {
    satisfied: 'Homebrew is no older than the minimum release set in Settings.',
    'value-mismatch':
      'Homebrew is older than the minimum release set in Settings.',
    'fact-missing':
      'The agent has not reported Homebrew inventory, or no agent is linked to this Mac.',
    'fact-invalid': 'The reported Homebrew version names no exact release.',
    'fact-stale': 'The last Homebrew inventory is too old to rely on.',
    'switched-off':
      'Switched off: it ships off because it needs the minimum Homebrew release in Settings. It is not assessed and never counts as compliant.',
    'reference-missing':
      'No minimum Homebrew release is set in Settings, so this rule cannot pass.',
  },
}

// ruleReasonText words a rule's reason, in the rule's own terms where it has
// them.
export function ruleReasonText(
  ruleId: string,
  reason: Reason,
  bounds: Bounds,
): string {
  return ruleReasons[ruleId]?.[reason] ?? reasonText(reason, bounds)
}

// ruleStatusText explains whether a rule can be assessed on that platform.
export function ruleStatusText(rule: Rule): string {
  if (rule.id === 'homebrew-current')
    return rule.switchedOff
      ? ': switched off for every device, as it ships; it needs the minimum Homebrew release in Settings. Not assessed and never counted as compliant'
      : ': judged against the minimum Homebrew release in Settings; always unknown while none is set, unless excepted or switched off'
  if (rule.switchedOff)
    return ': switched off by Owner for every device; not assessed and never counted as compliant'
  return rule.collected
    ? ''
    : ': not yet supported; not assessed and never counted as compliant'
}

// decidingRule is the rule that gave the verdict its reason, if one did.
export function decidingRule(verdict: Verdict): RuleResult | undefined {
  return verdict.rules.find(
    (rule) =>
      rule.reason === verdict.reason &&
      rule.state !== 'compliant' &&
      rule.state !== 'excepted' &&
      rule.state !== 'switched-off' &&
      rule.state !== 'unsupported',
  )
}

const inventoryComparison = {
  yes: 'matches the check',
  no: 'does not match the check',
  unreadable: 'unreadable',
}

// What an agent or vulnerability source showed. The device's own sources keep
// the on, off and unreadable wording.
const observedBySource: Readonly<
  Partial<Record<Source, { yes: string; no: string; unreadable: string }>>
> = {
  'agent-check-in': {
    yes: 'within the limit',
    no: 'past the limit',
    unreadable: 'unreadable',
  },
  'agent-policy-application': {
    yes: 'applied',
    no: 'refused or failed',
    unreadable: 'unreadable',
  },
  'advisory-findings': {
    yes: 'nothing overdue',
    no: 'a critical vulnerability is overdue',
    unreadable: 'some packages not checked',
  },
  'homebrew-inventory': {
    yes: 'at or above the minimum release',
    no: 'below the minimum release',
    unreadable: 'no exact release reported',
  },
  'mdm-device-information': inventoryComparison,
  'agent-device-facts': inventoryComparison,
  'agent-custom-attribute': inventoryComparison,
}

export function osVersionBoundsText(bounds: OSVersionBounds): string | null {
  if (bounds.minimumOSVersion === undefined) return null
  const minimum = `Minimum OS ${bounds.minimumOSVersion}`
  return bounds.maximumOSVersion === undefined
    ? minimum
    : `${minimum}, maximum ${bounds.maximumOSVersion}`
}

// evidenceText words one observation. On a stale Homebrew result, keep the
// recorded value visible without suggesting it still satisfies the rule.
export function evidenceText(item: Evidence, state: RuleState): string {
  const words = observedBySource[item.source]
  const age = ageText(item.ageSeconds)
  const label = sourceLabels[item.source]
  if (item.source === 'mdm-installed-applications') {
    const app = item.restrictedApp
    const value = app
      ? `${app.name ? `${app.name} (${app.bundleId})` : app.bundleId} installed`
      : item.observed === true
        ? 'no restricted apps found'
        : item.observed === false
          ? 'restricted app found'
          : 'does not establish a result'
    return `${label}: ${value}, ${age}`
  }
  if (item.osVersion !== undefined)
    return `${label}: OS ${item.osVersion}, ${age}`
  if (words === undefined)
    return `${label} reported ${observedText(item.observed)}, ${age}`
  const value =
    item.observed === null
      ? words.unreadable
      : item.observed
        ? words.yes
        : words.no
  return state === 'stale'
    ? `${label}: stale evidence (${value}, ${age})`
    : `${label}: ${value}, ${age}`
}

// exceptionScopeText names who an honoured exception was granted to: this
// device, or a device group it is a member of.
export function exceptionScopeText(exception: ExceptionRef): string {
  return exception.scope === 'cohort'
    ? 'Device group exception (on a device group this device belongs to)'
    : 'Exception'
}

export function observedText(observed: boolean | null): string {
  return observed === null ? 'unreadable' : observed ? 'on' : 'off'
}

export function ageText(seconds: number): string {
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min old`
  if (seconds < 172800) return `${Math.floor(seconds / 3600)} h old`
  return `${Math.floor(seconds / 86400)} days old`
}

// A device compliant only because rules are excepted or switched off is shown
// apart from plain compliance: its own label, a non-green tone, and its own
// explanation.
export function verdictExcepted(verdict: Verdict): boolean {
  return verdict.state === 'compliant' && verdict.reason === 'excepted'
}
export function verdictSwitchedOff(verdict: Verdict): boolean {
  return verdict.state === 'compliant' && verdict.reason === 'switched-off'
}
export function verdictLabel(verdict: Verdict): string {
  if (verdictExcepted(verdict)) return 'Compliant with exceptions'
  if (verdictSwitchedOff(verdict)) return 'Compliant with rules switched off'
  return stateLabels[verdict.state]
}
export function verdictTone(verdict: Verdict): Tone {
  return verdictExcepted(verdict) || verdictSwitchedOff(verdict)
    ? 'info'
    : stateTones[verdict.state]
}
export function verdictReasonText(verdict: Verdict, bounds: Bounds): string {
  if (verdictExcepted(verdict))
    return 'Compliant only because one or more rules are set aside by an Owner exception.'
  if (verdictSwitchedOff(verdict))
    return 'Compliant on the rules still assessed; one or more rules are switched off.'
  if (verdict.state === 'unknown' && verdict.reason === 'switched-off')
    return 'No supported rule that applies is switched on, so nothing was assessed.'
  if (verdict.state === 'unknown' && verdict.reason === 'fact-not-collected')
    return 'No supported rule applies, so nothing was assessed.'
  const deciding = decidingRule(verdict)
  return deciding === undefined
    ? reasonText(verdict.reason, bounds)
    : ruleReasonText(deciding.ruleId, verdict.reason, bounds)
}
