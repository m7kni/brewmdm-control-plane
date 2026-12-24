import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  evidenceText,
  exceptionScopeText,
  ruleLabel,
  ruleStateLabels,
} from '../mdm-posture/presentation'
import type { RuleState } from '../mdm-posture/posture-api'
import type {
  BenchmarkCatalogueRelease,
  BenchmarkImport,
  BenchmarkRule,
  BenchmarkSource,
  BenchmarkSummary,
  DeviceRule,
  Disposition,
  FleetRule,
  RefusedRelease,
} from './benchmark-api'

export const dispositionLabels: Readonly<Record<Disposition, string>> = {
  enforceable: 'Enforceable',
  'check-only': 'Check only',
  unsupported: 'Unsupported',
}

// What BrewMDM lacks for an unsupported rule, by the reviewed code.
const missingText: Readonly<Record<string, string>> = {
  'audit-configuration':
    'BrewMDM collects no audit subsystem configuration or log file state.',
  'authenticated-root-posture-check':
    'The sealed system volume is reported but no posture check judges it.',
  'authorisation-database-state':
    'BrewMDM does not collect the authorisation database.',
  'certificate-trust-state':
    'BrewMDM does not judge which certificate authorities are trusted.',
  'filevault-disable-prevention':
    'FileVault is reported, but nothing reports that a user is prevented from turning it off.',
  'file-permission-state': 'BrewMDM does not collect file permissions.',
  'firewall-stealth-mode-posture-check':
    'Stealth mode is reported but no posture check judges it.',
  'gatekeeper-allowed-app-source-tier':
    'macOS does not report the allowed app source tier to BrewMDM.',
  'gatekeeper-state': 'Gatekeeper state is not collected as posture evidence.',
  'last-user-hot-corners':
    'BrewMDM does not report the hot corner settings of the last signed-in user.',
  'local-account-state': 'BrewMDM does not judge local accounts.',
  'managed-setting-value':
    'A setting alone is not evidence: BrewMDM has no report of the value in force.',
  'no-device-evidence':
    'This is a design property or a procedure, not something a Mac reports.',
  'packet-filter-rules': 'BrewMDM does not collect packet filter rules.',
  'pam-configuration': 'BrewMDM does not collect PAM configuration.',
  'password-policy-state':
    'macOS does not report password policy compliance to BrewMDM.',
  'policy-banner-content': 'BrewMDM does not collect policy banners.',
  'recovery-lock-posture-check':
    'Recovery Lock is reported but no posture check judges it.',
  'secure-boot-level': 'The secure boot level is not collected.',
  'smart-card-setting-value':
    'BrewMDM has no report of the smart card settings in force.',
  'software-update-scan-date':
    'BrewMDM judges the installed version, not the date of the last update scan.',
  'ssh-configuration': 'BrewMDM does not collect SSH configuration.',
  'sudo-configuration': 'BrewMDM does not collect sudo configuration.',
  'system-service-state':
    'BrewMDM does not collect the state of this system service.',
  'system-volume-mount-state':
    'BrewMDM does not collect how the system volume is mounted.',
  'user-app-install-restriction':
    'BrewMDM has no evidence that users are prevented from installing and running software from their home folders.',
  'user-approved-enrolment-posture-check':
    'No posture check judges how the Mac was enrolled.',
  'vendor-os-support':
    'BrewMDM can report the installed macOS version, but does not judge whether the vendor still supports it.',
}

/** Why a rule has its disposition, in words. */
export function ruleReasonText(rule: BenchmarkRule): string {
  switch (rule.disposition) {
    case 'enforceable':
      return 'A configuration sets it and a posture check confirms it.'
    case 'check-only':
      return 'A posture check confirms it. No configuration in this mapping sets it.'
    default:
      return (
        missingText[rule.missing ?? ''] ??
        `No equivalent evidence (${rule.missing ?? 'unknown'}).`
      )
  }
}

/** What a rule maps to: its posture check, and the setting when it has one. */
export function ruleMappingText(rule: BenchmarkRule): string {
  if (rule.posture === null) return 'None'
  const check = `Check: ${ruleLabel(rule.posture.ruleId)}`
  if (rule.configuration === null) return check
  const keys = rule.configuration.keys
    .map((key) => `${key.path} = ${String(key.boolean)}`)
    .join(', ')
  return `${check}. Setting: ${rule.configuration.payloadType} ${keys}`
}

/** One rule's Macs by posture state. No evidence is never shown as a pass. */
export function fleetRuleText(rule: FleetRule | undefined): string {
  if (rule === undefined) return 'Not checked'
  const parts = (Object.keys(ruleStateLabels) as RuleState[])
    .filter((state) => (rule.states[state] ?? 0) > 0)
    .map((state) => `${rule.states[state]} ${ruleStateLabels[state]}`)
  if (rule.unavailable > 0) parts.push(`${rule.unavailable} no evidence`)
  if (rule.notApplicable > 0)
    parts.push(`${rule.notApplicable} other macOS version`)
  return parts.length === 0 ? 'No Macs' : parts.join(', ')
}

const unavailableText: Readonly<Record<string, string>> = {
  'no-verdict': 'No posture verdict.',
  'other-enrolment': 'The verdict is for another enrolment.',
  'os-version-unknown': 'This Mac has reported no macOS version.',
  'policy-mismatch':
    'The posture policy has changed since this benchmark revision.',
  'rule-absent': 'The check policies on this Mac do not require this check.',
  'predicate-mismatch':
    'The posture check has changed since this benchmark revision.',
}

/** One rule for one Mac, with the reports it rests on and how old they are. */
export function deviceRuleText(rule: DeviceRule): string {
  if (rule.evidence === 'coverage-gap') return 'Not covered'
  if (rule.evidence === 'not-applicable')
    return 'Not applicable. This benchmark is reviewed for another macOS version.'
  const result = rule.result
  if (result === null)
    return `No evidence. ${unavailableText[rule.unavailable ?? ''] ?? ''}`.trim()
  const label = ruleStateLabels[result.state]
  const exception = result.exception
  const state =
    exception === null
      ? label
      : `${label} until ${exception.expiresAt} (${exceptionScopeText(exception)})`
  return [
    state,
    ...result.evidence.map(
      (item) =>
        `${evidenceText(item, result.state)} (observed ${item.observedAt})`,
    ),
  ].join('. ')
}

/** The macOS version a benchmark was reviewed for: every release of one major. */
export function reviewedVersionText(summary: BenchmarkSummary): string {
  return `macOS ${summary.baseline.version.split('.')[0]}`
}

const refusedText: Readonly<Record<string, string>> = {
  'consumer-drift':
    "Apple's settings schema has changed since this release was reviewed.",
  'posture-binding-invalid':
    'A posture check it maps to has changed since it was reviewed.',
  'configuration-invalid':
    'A setting it maps to is no longer valid as reviewed.',
}

/** Why a shipped release is not offered. */
export function refusedReleaseText(refused: RefusedRelease): string {
  const why =
    refusedText[refused.code] ??
    `It no longer matches its review (${refused.code}).`
  return `${refused.name} is not offered. ${why}`
}

/** An import's check policy: its name, and its revision then and now. */
export function importedPolicyText(item: BenchmarkImport): string {
  const name = item.checkPolicyRetired
    ? `${item.checkPolicyName} (retired)`
    : item.checkPolicyName
  return item.checkPolicyCurrentRevision === item.checkPolicyRevision
    ? `${name}, revision ${item.checkPolicyRevision}`
    : `${name}, revision ${item.checkPolicyCurrentRevision}, imported as revision ${item.checkPolicyRevision}`
}

/** The name offered for an import's check policy, independent of history paging. */
export function suggestedPolicyName(
  release: BenchmarkCatalogueRelease,
): string {
  return `${release.title} v${release.latestImportVersion + 1}`
}

function conflictText(error: unknown, conflict: string): string {
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 409
  )
    return conflict
  return error instanceof Error && error.message !== ''
    ? error.message
    : 'The request failed.'
}

export function importFailureText(error: unknown): string {
  return conflictText(
    error,
    'The import conflicted with server state. Check that this revision is not imported already, that no live check policy has this name, and that the check policy limit is not reached.',
  )
}

export function assignFailureText(error: unknown): string {
  return conflictText(
    error,
    'The assignment conflicted with server state. Check that the group still exists, has a layer priority, and does not already have a standing assignment for this profile.',
  )
}

/** A pinned upstream file, derived from the pin and never from file content. */
export function sourceHref(source: BenchmarkSource, path: string): string {
  return `${source.repository}/blob/${source.commit}/${path}`
}
