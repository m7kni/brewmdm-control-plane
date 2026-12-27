import type {
  CheckEntry,
  CheckPlatform,
  CheckPolicy,
  CheckPolicyLimits,
  InventoryCheckInput,
  RemediationScript,
} from './check-policy-api'
import { maxRemediationRetries, restrictedAppsCheck } from './check-policy-api'
import {
  isBundleID,
  isOSVersion,
  type OSVersionBounds,
} from '../mdm-posture/posture-api'
import { unnamedGroup } from '../library-assignments/assigned-groups'

export interface CheckPolicyForm extends OSVersionBounds {
  name: string
  platform: CheckPlatform
  ruleIds: readonly string[]
  groupIds: readonly string[]
  graceDays: string
  notifyUserDuringGrace: boolean
  customCheck?: InventoryCheckInput | undefined
  restrictedBundles: string
  remediationScriptId?: string
  remediationScriptRevision?: number | null
  remediationApprovalAssignmentId?: string
  remediationRetryCap?: string
}

/**
 * Prepare a new revision without retired checks. Any existing remediation
 * script is cleared so saving a revision never auto-carries an old action
 * unless the administrator explicitly opts in again.
 */
export function checkPolicyEditForm(
  policy: CheckPolicy,
  offered: readonly CheckEntry[],
): CheckPolicyForm {
  const ruleIds = orderedChecks(policy.ruleIds, offered)
  const keepsOSCheck = ruleIds.includes('os-current')
  return {
    name: policy.name,
    platform: policy.platform,
    ruleIds,
    minimumOSVersion: keepsOSCheck ? policy.minimumOSVersion : undefined,
    maximumOSVersion: keepsOSCheck ? policy.maximumOSVersion : undefined,
    groupIds: policy.groups.map((group) => group.id),
    graceDays: String(policy.graceDays),
    notifyUserDuringGrace: policy.notifyUserDuringGrace,
    ...(policy.customCheck === undefined
      ? {}
      : {
          customCheck: {
            name: policy.customCheck.name,
            predicate: policy.customCheck.predicate,
          },
        }),
    restrictedBundles: ruleIds.includes(restrictedAppsCheck)
      ? (policy.restrictedBundleIds ?? []).join('\n')
      : '',
    remediationScriptId: '',
    remediationScriptRevision: null,
    remediationApprovalAssignmentId: '',
    remediationRetryCap: '0',
  }
}

export function remediationScriptInput(
  form: CheckPolicyForm,
): RemediationScript | undefined {
  if (!form.remediationScriptId) return undefined
  if (
    form.platform !== 'macos' ||
    !form.remediationScriptRevision ||
    !form.remediationApprovalAssignmentId
  )
    return undefined
  return {
    scriptId: form.remediationScriptId,
    scriptRevision: form.remediationScriptRevision,
    approvalAssignmentId: form.remediationApprovalAssignmentId,
    retryCap: Number(form.remediationRetryCap ?? '0'),
  }
}

/** Read the bundle IDs from the draft without changing their case. */
export function restrictedBundleIds(
  form: CheckPolicyForm,
): string[] | undefined {
  if (!form.ruleIds.includes(restrictedAppsCheck)) return undefined
  return form.restrictedBundles
    .split(/\r?\n/u)
    .map((id) => id.trim())
    .filter(Boolean)
}

/** The first reason a form cannot be submitted, or null when it can. */
export function checkPolicyFormError(
  form: CheckPolicyForm,
  offered: readonly CheckEntry[],
  limits: CheckPolicyLimits,
): string | null {
  const name = form.name.trim()
  if (name === '') return 'Name the policy.'
  if ([...name].length > limits.nameMaxChars)
    return `Use at most ${limits.nameMaxChars} characters for the name.`
  const custom = form.customCheck
  if (custom !== undefined) {
    if (custom.name.trim() === '') return 'Name the inventory check.'
    if ([...custom.name.trim()].length > limits.nameMaxChars)
      return `Use at most ${limits.nameMaxChars} characters for the inventory check name.`
    if (!custom.predicate.fact || !custom.predicate.op)
      return 'Choose an inventory fact and comparison.'
    if (
      !['present', 'absent'].includes(custom.predicate.op) &&
      custom.predicate.value.trim() === ''
    )
      return 'Enter a comparison value.'
  }
  const checkCount = form.ruleIds.length + Number(custom !== undefined)
  if (checkCount === 0) return 'Choose at least one check.'
  if (checkCount > limits.maxChecks)
    return `Choose at most ${limits.maxChecks} checks.`
  if (form.groupIds.length > limits.maxGroups)
    return `Assign at most ${limits.maxGroups} groups.`
  const known = new Set(offered.map((check) => check.id))
  if (form.ruleIds.some((id) => !known.has(id)))
    return 'A chosen check is not offered for this platform.'
  const bundles = restrictedBundleIds(form)
  if (bundles !== undefined) {
    if (form.platform !== 'ios')
      return 'Restricted apps are only checked on iPhone and iPad.'
    if (bundles.length === 0) return 'Enter at least one bundle identifier.'
    if (bundles.length > limits.maxRestrictedBundleIds)
      return `Enter at most ${limits.maxRestrictedBundleIds} bundle identifiers.`
    if (
      bundles.some(
        (id) => !isBundleID(id) || id.length > limits.bundleIdMaxChars,
      )
    )
      return `Enter exact bundle identifiers of up to ${limits.bundleIdMaxChars} characters, without wildcards.`
    if (new Set(bundles).size !== bundles.length)
      return 'Enter each bundle identifier only once.'
  }
  const grace = Number(form.graceDays)
  if (!Number.isInteger(grace) || grace < 0 || grace > limits.maxGraceDays)
    return `Use a whole number from 0 to ${limits.maxGraceDays} for grace days.`
  if (form.notifyUserDuringGrace && (form.platform !== 'macos' || grace === 0))
    return 'A companion notice needs a positive macOS grace period.'
  if (form.remediationScriptId) {
    if (form.platform !== 'macos')
      return 'Remediation scripts are only supported on macOS check policies.'
    if (
      !Number.isInteger(form.remediationScriptRevision) ||
      (form.remediationScriptRevision ?? 0) < 1
    )
      return 'Choose an approved script revision.'
    if (!form.remediationApprovalAssignmentId)
      return 'Choose a live approval assignment for the remediation script.'
    const retries = Number(form.remediationRetryCap ?? '0')
    if (
      form.remediationRetryCap?.trim() === '' ||
      !Number.isInteger(retries) ||
      retries < 0 ||
      retries > maxRemediationRetries
    )
      return `Use a whole number from 0 to ${maxRemediationRetries} for the retry cap.`
  }
  const { minimumOSVersion: min, maximumOSVersion: max } = form
  if (!min && !max) return null
  if (!form.ruleIds.includes('os-current'))
    return 'Choose the OS check to set version bounds.'
  if (!min) return 'Set a minimum OS version before setting a maximum.'
  if (!isOSVersion(min) || (max && !isOSVersion(max)))
    return 'Use a numeric OS version such as 27.2 or 27.2.1.'
  if (
    min.length > limits.osVersionMaxChars ||
    (max && max.length > limits.osVersionMaxChars)
  )
    return `Use at most ${limits.osVersionMaxChars} characters per OS version.`
  if (max && compareOSVersions(min, max) > 0)
    return 'The maximum OS version cannot be below the minimum.'
  return null
}

function compareOSVersions(a: string, b: string): number {
  const left = a.split('.')
  const right = b.split('.')
  for (let i = 0; i < Math.max(left.length, right.length); i++) {
    const x = left[i] ?? '0'
    const y = right[i] ?? '0'
    if (x.length !== y.length) return x.length - y.length
    if (x !== y) return x < y ? -1 : 1
  }
  return 0
}

export function platformLabel(platform: CheckPlatform): string {
  return platform === 'macos' ? 'macOS' : 'iOS and iPadOS'
}

/** Checks in the platform's own order, so the list never depends on click order. */
export function orderedChecks(
  chosen: readonly string[],
  offered: readonly CheckEntry[],
): string[] {
  const set = new Set(chosen)
  return offered.filter((check) => set.has(check.id)).map((check) => check.id)
}

export function toggleCheck(
  chosen: readonly string[],
  id: string,
  offered: readonly CheckEntry[],
): string[] {
  return orderedChecks(
    chosen.includes(id)
      ? chosen.filter((item) => item !== id)
      : [...chosen, id],
    offered,
  )
}

/**
 * Where a device's requirement comes from: the names of the policies that
 * require it, or the platform default when no policy does.
 */
export function sourceLabel(
  sources: readonly string[],
  applied: readonly { id: string; name: string }[],
): string {
  if (sources.length === 0) return 'Platform default'
  const names = new Map(applied.map((policy) => [policy.id, policy.name]))
  return sources.map((id) => names.get(id) ?? 'Unknown policy').join(', ')
}

/**
 * The list carries group ids and counts only, so the names come from the
 * device group directory; an id it does not know reads as an unnamed group.
 */
export function groupSummary(
  policy: CheckPolicy,
  names: ReadonlyMap<string, string> = new Map(),
): string {
  if (policy.retired) return 'Retired'
  if (policy.groups.length === 0) return 'No groups assigned'
  return policy.groups
    .map((group) => {
      const name = names.get(group.id) ?? unnamedGroup
      return group.memberCount === null
        ? name
        : `${name} (${group.memberCount})`
    })
    .join(', ')
}

export interface CheckPolicyFilters {
  readonly platform: CheckPlatform | null
  readonly status: 'active' | 'retired' | null
}

/** What the URL asks for; an unknown value is no filter. */
export function checkPolicyFilters(
  parameters: URLSearchParams,
): CheckPolicyFilters {
  const platform = parameters.get('platform')
  const status = parameters.get('status')
  return {
    platform: platform === 'macos' || platform === 'ios' ? platform : null,
    status: status === 'active' || status === 'retired' ? status : null,
  }
}

/** `details` is the text the list shows for the policy's checks and groups. */
export function checkPolicyMatches(
  policy: CheckPolicy,
  filters: CheckPolicyFilters,
  search: string,
  details: string,
): boolean {
  if (filters.platform !== null && policy.platform !== filters.platform)
    return false
  const retired = filters.status === 'retired'
  if (filters.status !== null && policy.retired !== retired) return false
  return [policy.name, platformLabel(policy.platform), details]
    .join(' ')
    .toLowerCase()
    .includes(search.trim().toLowerCase())
}

/** The list by name, or in the server's order until a sort is chosen. */
export function sortCheckPolicies(
  policies: readonly CheckPolicy[],
  sort: { readonly direction: 'ascending' | 'descending' } | null,
): readonly CheckPolicy[] {
  if (sort === null) return policies
  const direction = sort.direction === 'ascending' ? 1 : -1
  return [...policies].sort(
    (left, right) => left.name.localeCompare(right.name) * direction,
  )
}

/** True while the live policy limit still allows a new policy. */
export function mayCreatePolicy(
  policies: readonly CheckPolicy[],
  limits: CheckPolicyLimits,
): boolean {
  return (
    policies.filter((policy) => !policy.retired).length < limits.maxPolicies
  )
}
