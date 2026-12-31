import type { MDMDeclarationDriftVerdict } from '../../admin-api'
import type { AllDevicesRow, ComplianceIndex } from '../fleet/all-devices-model'
import type { Policy, RuleState } from '../mdm-posture/posture-api'
import { platformLabel, ruleLabel } from '../mdm-posture/presentation'

// Compliance asks one question of every device under every rule: does it pass,
// fail or not yet say. A rule is a key; the same key names the rule in the
// Overview count and in the All devices filter, so a count and the list its link
// opens are computed by one function and cannot disagree.
export type ComplianceOutcome = 'passing' | 'failing' | 'unknown'

export const complianceOutcomes: readonly ComplianceOutcome[] = [
  'passing',
  'failing',
  'unknown',
]

export const complianceOutcomeLabels: Readonly<
  Record<ComplianceOutcome, string>
> = {
  passing: 'Passing',
  failing: 'Failing',
  unknown: 'Unknown',
}

/** Which rules the Overview lists: all, or those with such devices. */
export type RuleFilter = 'all' | 'failing' | 'unknown'

/** The rules a URL asks for; anything else lists them all. */
export function ruleFilter(value: string | null): RuleFilter {
  return value === 'failing' || value === 'unknown' ? value : 'all'
}

export type RuleSetId =
  | 'posture'
  | 'conformance'
  | 'policy-deviations'
  | 'outdated-os'
  | 'baseline'
  | 'unsupported-posture'

export interface RuleSetDefinition {
  readonly id: RuleSetId
  readonly title: string
  readonly description: string
  /** The tab that holds the rule set's own page. */
  readonly href: string
  readonly tabLabel: string
}

export const ruleSetDefinitions: readonly RuleSetDefinition[] = [
  {
    id: 'posture',
    title: 'Posture rules',
    description:
      'Device state the MDM and the agent report, held against the tenant posture policy.',
    href: '/compliance/device-posture',
    tabLabel: 'Device posture',
  },
  {
    id: 'conformance',
    title: 'Conformance checks',
    description:
      'Installed packages, licences and taps held against the active policy terms.',
    href: '/compliance/conformance',
    tabLabel: 'Conformance',
  },
  {
    id: 'policy-deviations',
    title: 'Policy deviations',
    description: 'Devices whose Homebrew state deviates from their policy.',
    href: '/devices?compliance=policy-deviations:failing',
    tabLabel: 'Devices',
  },
  {
    id: 'outdated-os',
    title: 'Outdated OS',
    description:
      'Counts Macs, iPhones and iPads running an older release than the newest one the update catalogue offers for their hardware, less the Owner-set update delay for their platform. A device with no catalogue, delay, hardware identifier or OS version is unknown.',
    href: '/compliance/os-updates',
    tabLabel: 'OS updates',
  },
  {
    id: 'baseline',
    title: 'Baseline drift',
    description:
      'Whether active Mac device channels match their assigned declarations.',
    href: '/compliance/macos-baseline',
    tabLabel: 'macOS baseline',
  },
]

export interface ComplianceRule {
  /** `posture.<rule id>`, `conformance.<finding>` or `policy-deviations`. */
  readonly key: string
  readonly label: string
  readonly ruleSet: RuleSetId
  readonly detail: string | null
}

export const conformanceFindings = [
  'forbidden-package',
  'forbidden-licence',
  'licence-coverage-gap',
  'tap-not-allowed',
] as const
export type ConformanceFindingKind = (typeof conformanceFindings)[number]

export const conformanceRules: readonly ComplianceRule[] = [
  {
    key: 'conformance.forbidden-package',
    label: 'No forbidden package installed',
    ruleSet: 'conformance',
    detail: null,
  },
  {
    key: 'conformance.forbidden-licence',
    label: 'No forbidden licence installed',
    ruleSet: 'conformance',
    detail: null,
  },
  {
    key: 'conformance.licence-coverage-gap',
    label: 'Licence evidence covers every package',
    ruleSet: 'conformance',
    detail:
      'A package with no licence evidence is unknown, not a violation and not a pass.',
  },
  {
    key: 'conformance.tap-not-allowed',
    label: 'Only allowed taps in use',
    ruleSet: 'conformance',
    detail: null,
  },
]

export const policyDeviationRule: ComplianceRule = {
  key: 'policy-deviations',
  label: 'No policy deviation',
  ruleSet: 'policy-deviations',
  detail: 'Agent-managed devices only.',
}

export const baselineDriftRule: ComplianceRule = {
  key: 'baseline-drift',
  label: 'macOS declaration drift',
  ruleSet: 'baseline',
  detail:
    'Only an in-sync device channel passes. Macs with no target are left out, and missing evidence is unknown.',
}

const homebrewRules: readonly string[] = [
  'agent-reporting',
  'homebrew-policy-conformance',
  'critical-vulnerabilities',
  'homebrew-current',
]

// The posture policies carry one rule list per platform. os-current is the
// outdated-OS rule set; the macOS controls are the baseline; what remains (the
// Mac's Homebrew health rules and the iOS and iPadOS passcode and jailbreak
// rules) is the posture rule set.
export function postureRuleSet(
  policy: Pick<Policy, 'platform'>,
  ruleId: string,
): RuleSetId {
  if (ruleId === 'os-current') return 'outdated-os'
  return policy.platform === 'macos' &&
    !ruleId.startsWith('inventory-') &&
    !homebrewRules.includes(ruleId)
    ? 'baseline'
    : 'posture'
}

export function postureRules(
  policies: readonly Policy[],
): readonly ComplianceRule[] {
  // A rule id can appear in more than one platform policy; every policy's own
  // status (switched off, not collected) is kept, not only the first one's.
  const byKey = new Map<
    string,
    { ruleSet: RuleSetId; label: string; notes: string[]; collected: boolean }
  >()
  for (const policy of policies)
    for (const rule of policy.rules) {
      const key = `posture.${rule.id}`
      const notes = [`${platformLabel(policy.platform)} policy`]
      if (rule.switchedOff)
        notes.push(
          rule.id === 'homebrew-current'
            ? 'ships switched off, as it needs the minimum Homebrew release in Settings'
            : 'switched off by an Owner',
        )
      else if (!rule.collected) notes.push('not yet supported')
      const existing = byKey.get(key)
      if (existing === undefined)
        byKey.set(key, {
          ruleSet: postureRuleSet(policy, rule.id),
          label: rule.name ?? ruleLabel(rule.id),
          notes: [notes.join('; ')],
          collected: rule.collected,
        })
      else {
        // Keep counts where even one platform collects the rule.
        if (!existing.collected && rule.collected)
          existing.ruleSet = postureRuleSet(policy, rule.id)
        existing.collected ||= rule.collected
        existing.notes.push(notes.join('; '))
      }
    }
  return [...byKey].map(([key, rule]) => ({
    key,
    label: rule.label,
    ruleSet: rule.collected ? rule.ruleSet : 'unsupported-posture',
    detail: rule.notes.join('. '),
  }))
}

/** Every rule the Overview lists, grouped by rule set in display order. */
export function complianceRules(
  policies: readonly Policy[] | null,
): readonly ComplianceRule[] {
  return [
    ...(policies === null ? [] : postureRules(policies)),
    ...conformanceRules,
    policyDeviationRule,
  ]
}

const postureKeyPattern = /^posture\.[a-z][a-z0-9-]{0,62}$/u

export function isComplianceRuleKey(value: unknown): value is string {
  if (typeof value !== 'string') return false
  if (value === 'policy-deviations' || value === baselineDriftRule.key)
    return true
  if (postureKeyPattern.test(value)) return true
  return (
    value.startsWith('conformance.') &&
    (conformanceFindings as readonly string[]).includes(
      value.slice('conformance.'.length),
    )
  )
}

export function isComplianceOutcome(
  value: unknown,
): value is ComplianceOutcome {
  return value === 'passing' || value === 'failing' || value === 'unknown'
}

/** The rule and outcome an All devices link or URL asks for. */
export interface ComplianceSelection {
  readonly key: string
  readonly outcome: ComplianceOutcome
}

/** `compliance=<rule key>:<outcome>`. Anything else is no filter at all. */
export function parseComplianceSelection(
  value: string | null,
): ComplianceSelection | undefined {
  if (value === null) return undefined
  const split = value.lastIndexOf(':')
  if (split < 1) return undefined
  const key = value.slice(0, split)
  const outcome = value.slice(split + 1)
  return isComplianceRuleKey(key) && isComplianceOutcome(outcome)
    ? { key, outcome }
    : undefined
}

export function complianceSelectionParameter(
  selection: ComplianceSelection,
): string {
  return `${selection.key}:${selection.outcome}`
}

/** The All devices list filtered to the devices a count stands for. */
export function complianceDevicesHref(
  key: string,
  outcome: ComplianceOutcome,
): string {
  // Rule keys are lowercase words, dots and hyphens, so the value needs no escaping.
  return `/devices?compliance=${complianceSelectionParameter({ key, outcome })}`
}

export function complianceSelectionLabel(
  selection: ComplianceSelection,
  rules: readonly ComplianceRule[] = complianceRules(null),
): string {
  const rule =
    selection.key === baselineDriftRule.key
      ? baselineDriftRule
      : rules.find((candidate) => candidate.key === selection.key)
  const label =
    rule?.label ??
    (selection.key.startsWith('posture.')
      ? ruleLabel(selection.key.slice('posture.'.length))
      : selection.key)
  return `${label}: ${complianceOutcomeLabels[selection.outcome].toLowerCase()}`
}

/** What the filter needs beyond the posture verdicts the list already loads. */
export interface ComplianceEvidence {
  /** Per agent endpoint, the outcome of each conformance finding it has. */
  readonly conformance: ReadonlyMap<
    string,
    ReadonlyMap<string, 'forbidden' | 'unknown'>
  > | null
  /** Whether a missing conformance finding may have been left out of the read. */
  readonly conformanceTruncated: boolean
  /** Endpoints the policy-deviation read lists. */
  readonly deviating: ReadonlySet<string> | null
  /**
   * Endpoints with a current Homebrew inventory, loaded with `conformance`.
   * An endpoint missing from it was never evaluated, so it is unknown.
   */
  readonly assessed: ReadonlySet<string> | null
  /** Declaration verdicts by macOS device-channel enrolment ID. */
  readonly declarationDrift: ReadonlyMap<
    string,
    MDMDeclarationDriftVerdict
  > | null
}

export const noComplianceEvidence: ComplianceEvidence = {
  conformance: null,
  conformanceTruncated: false,
  deviating: null,
  assessed: null,
  declarationDrift: null,
}

// A set-aside or unsupported rule is not assessed. It is in none of the
// three counts, unlike an assessed rule without usable evidence.
export function postureOutcome(state: RuleState): ComplianceOutcome | null {
  switch (state) {
    case 'compliant':
      return 'passing'
    case 'non-compliant':
      return 'failing'
    case 'stale':
    case 'unknown':
    case 'evaluation-error':
      return 'unknown'
    case 'excepted':
    case 'not-applicable':
    case 'switched-off':
    case 'unsupported':
      return null
  }
}

export function postureStateOf(
  rule: string,
  row: AllDevicesRow,
  index: ComplianceIndex | null,
): RuleState | undefined {
  if (index === null) return undefined
  const verdict =
    row.agent !== null
      ? index.byDeviceId.get(row.agent.id)
      : row.mdm !== null
        ? index.byEnrolmentId.get(row.mdm.enrolmentId)
        : undefined
  return verdict?.rules?.get(rule)
}

/**
 * The outcome of one rule for one device row, or null when the rule does not
 * cover the row or its evidence is not loaded. A rule that does not cover a
 * device never counts it as passing.
 */
export function classifyRow(
  key: string,
  row: AllDevicesRow,
  index: ComplianceIndex | null,
  evidence: ComplianceEvidence,
): ComplianceOutcome | null {
  if (key === baselineDriftRule.key) {
    if (evidence.declarationDrift === null || row.platformValue !== 'macos')
      return null
    // For a dual-managed Mac, the posture read supplies only the persisted
    // device-channel identity. Its posture verdict does not decide drift.
    const enrolmentId =
      row.mdm?.state === 'active'
        ? row.mdm.enrolmentId
        : row.agent !== null && row.managementValue === 'both'
          ? index?.byDeviceId.get(row.agent.id)?.enrolmentId
          : null
    if (enrolmentId === null) return null
    switch (
      enrolmentId === undefined
        ? undefined
        : evidence.declarationDrift.get(enrolmentId)
    ) {
      case 'in-sync':
        return 'passing'
      case 'drifting':
        return 'failing'
      case 'unreported':
      case undefined:
        return 'unknown'
      case 'not-targeted':
        return null
    }
  }
  if (key.startsWith('posture.')) {
    const state = postureStateOf(key.slice('posture.'.length), row, index)
    return state === undefined ? null : postureOutcome(state)
  }
  if (row.agent === null) return null
  if (key === 'policy-deviations')
    return evidence.deviating === null
      ? null
      : evidence.deviating.has(row.agent.id)
        ? 'failing'
        : 'passing'
  if (key.startsWith('conformance.')) {
    if (evidence.conformance === null || evidence.assessed === null) return null
    if (!evidence.assessed.has(row.agent.id)) return 'unknown'
    const outcome = evidence.conformance
      .get(row.agent.id)
      ?.get(key.slice('conformance.'.length))
    if (outcome === 'forbidden') return 'failing'
    if (outcome === 'unknown' || evidence.conformanceTruncated) return 'unknown'
    return 'passing'
  }
  return null
}

export interface RuleCounts {
  readonly passing: number
  readonly failing: number
  readonly unknown: number
}

export function countRule(
  key: string,
  rows: readonly AllDevicesRow[],
  index: ComplianceIndex | null,
  evidence: ComplianceEvidence,
): RuleCounts {
  const counts = { passing: 0, failing: 0, unknown: 0 }
  for (const row of rows) {
    const outcome = classifyRow(key, row, index, evidence)
    if (outcome !== null) counts[outcome] += 1
  }
  return counts
}

export function filterByCompliance(
  rows: readonly AllDevicesRow[],
  selection: ComplianceSelection,
  index: ComplianceIndex | null,
  evidence: ComplianceEvidence,
): AllDevicesRow[] {
  return rows.filter(
    (row) =>
      classifyRow(selection.key, row, index, evidence) === selection.outcome,
  )
}

/** Which evidence a rule key needs loaded before it can classify a row. */
export function evidenceNeeds(key: string | undefined): {
  readonly conformance: boolean
  readonly deviations: boolean
  readonly declarationDrift: boolean
} {
  return {
    conformance: key?.startsWith('conformance.') === true,
    deviations: key === 'policy-deviations',
    declarationDrift: key === baselineDriftRule.key,
  }
}

/** What the All devices list has read of the agent endpoints so far. */
export interface AgentReadProgress {
  /** A rule filter is selected. */
  readonly active: boolean
  /** The list reports a further page. */
  readonly hasMore: boolean
  readonly listState: 'idle' | 'loading' | 'ready' | 'failed' | 'partial-failed'
  /** The list's own failure message; empty when its last read worked. */
  readonly listMessage: string
  /** Pages the filter has read on its own, after the list's first page. */
  readonly autoPagesRead: number
}

/**
 * The list reads one agent page itself; the filter reads further pages until
 * the total matches the Overview's agent bound.
 */
export function mayReadAnotherAgentPage(
  autoPagesRead: number,
  pageLimit: number,
): boolean {
  return autoPagesRead < pageLimit - 1
}

/**
 * True while the filter is still reading agent pages. A failed read stops it:
 * the list shows what it has and the notice says it is partial.
 */
export function complianceAgentsPending(
  progress: AgentReadProgress,
  pageLimit: number,
): boolean {
  return (
    progress.active &&
    progress.hasMore &&
    progress.listState !== 'failed' &&
    progress.listState !== 'partial-failed' &&
    progress.listMessage === '' &&
    mayReadAnotherAgentPage(progress.autoPagesRead, pageLimit)
  )
}

export interface ComplianceNoticeInput {
  readonly key: string
  readonly evidence: {
    readonly status: 'idle' | 'loading' | 'ready' | 'failed'
    readonly notes: readonly string[]
  }
  readonly agentsPending: boolean
  readonly hasMoreAgents: boolean
  readonly agentsLoaded: number
  /** The device posture read: still loading, read, or failed. */
  readonly posture: 'loading' | 'loaded' | 'unavailable'
}

/** The one status line a compliance filter shows over the All devices list. */
export function complianceFilterNotice(input: ComplianceNoticeInput): string {
  if (input.evidence.status === 'failed')
    return 'The evidence this compliance filter needs could not be loaded, so no devices are listed.'
  const needsPosture = input.key.startsWith('posture.')
  const needsEnrolments = input.key === baselineDriftRule.key
  if (
    input.evidence.status === 'loading' ||
    input.agentsPending ||
    ((needsPosture || needsEnrolments) && input.posture === 'loading')
  )
    return 'Checking every device against this compliance rule. The list fills in as devices are read.'
  return [
    ...(input.hasMoreAgents
      ? [
          `Only the first ${input.agentsLoaded} agent-managed devices were checked against this compliance rule.`,
        ]
      : []),
    ...input.evidence.notes,
    ...(needsPosture && input.posture === 'unavailable'
      ? ['Device posture could not be loaded, so this rule lists no devices.']
      : []),
    ...(needsEnrolments && input.posture === 'unavailable'
      ? [
          'Enrolment links for agent-managed Macs could not be loaded; their declaration drift is unknown.',
        ]
      : []),
  ].join(' ')
}
