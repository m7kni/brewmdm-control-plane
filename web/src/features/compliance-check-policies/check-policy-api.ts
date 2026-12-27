import managedScriptLimits from '../../../../api/managed-script-limits.v1.json' with { type: 'json' }
import {
  exact,
  fail,
  identifier,
  isBundleID,
  list,
  osVersionBoundKeys,
  parseOSVersionBounds,
  request,
  type OSVersionBounds,
  timestamp,
  uuid,
  whole,
} from '../mdm-posture/posture-api'

export const maxRemediationRetries = managedScriptLimits.retryCountMaximum

export type CheckPlatform = 'macos' | 'ios'

export interface RemediationScript {
  scriptId: string
  scriptRevision: number
  approvalAssignmentId: string
  retryCap: number
}

export interface RemediationSummary {
  openEpisodes: number
  exhaustedEpisodes: number
}

export interface InventoryCheckInput {
  name: string
  predicate: { fact: string; op: string; value: string }
}
export interface InventoryCheck extends InventoryCheckInput {
  id: string
}
function readInventoryCheck(value: unknown, ruleIds: readonly string[]) {
  if (value === undefined) return undefined
  const check = exact(value, ['id', 'name', 'predicate'])
  if (!identifier(check.id) || !ruleIds.includes(check.id)) return fail()
  const predicate = exact(check.predicate, ['fact', 'op', 'value'])
  if (typeof predicate.value !== 'string') return fail()
  return {
    id: check.id,
    name: text(check.name),
    predicate: {
      fact: text(predicate.fact),
      op: text(predicate.op),
      value: predicate.value,
    },
  }
}
export const restrictedAppsCheck = 'restricted-apps'

export interface CheckEntry {
  id: string
  fact: string
  collected: boolean
}
export interface PlatformChecks {
  platform: CheckPlatform
  checks: CheckEntry[]
}
export interface CheckPolicyGroup {
  id: string
  // null when the reader may not read device groups: counts are withheld.
  memberCount: number | null
}
export interface CheckPolicy extends OSVersionBounds {
  id: string
  name: string
  platform: CheckPlatform
  revision: number
  ruleIds: string[]
  graceDays: number
  notifyUserDuringGrace: boolean
  customCheck?: InventoryCheck | undefined
  restrictedBundleIds?: string[]
  remediationScript?: RemediationScript | undefined
  remediationSummary?: RemediationSummary | undefined
  groups: CheckPolicyGroup[]
  retired: boolean
  createdAt: string
  updatedAt: string
}
export interface CheckPolicyRevision extends OSVersionBounds {
  revision: number
  name: string
  ruleIds: string[]
  graceDays: number
  notifyUserDuringGrace: boolean
  customCheck?: InventoryCheck | undefined
  remediationScript?: RemediationScript | undefined
  groupIds: string[]
  restrictedBundleIds?: string[]
  platformPolicyVersion: number
  retired: boolean
  changedBy: string
  changedAt: string
}
export interface CheckPolicyDetail extends CheckPolicy {
  history: CheckPolicyRevision[]
}
// The bounds the server applies, echoed from the posture limits file.
export interface CheckPolicyLimits {
  nameMaxChars: number
  maxChecks: number
  maxGroups: number
  maxPolicies: number
  osVersionMaxChars: number
  maxGraceDays: number
  maxRestrictedBundleIds: number
  bundleIdMaxChars: number
}
export interface CheckPolicyList {
  platforms: PlatformChecks[]
  policies: CheckPolicy[]
  limits: CheckPolicyLimits
}
export interface CheckPolicyInput extends OSVersionBounds {
  name: string
  platform: CheckPlatform
  ruleIds: readonly string[]
  groupIds: readonly string[]
  customCheck?: InventoryCheckInput | undefined
  restrictedBundleIds?: readonly string[]
  remediationScript?: RemediationScript | undefined
  graceDays: number
  notifyUserDuringGrace: boolean
}

const platforms: readonly string[] = ['macos', 'ios']

function platform(value: unknown): CheckPlatform {
  return platforms.includes(value as string) ? (value as CheckPlatform) : fail()
}
function text(value: unknown): string {
  return typeof value === 'string' && value !== '' ? value : fail()
}
function flag(value: unknown): boolean {
  return typeof value === 'boolean' ? value : fail()
}
function revision(value: unknown): number {
  return whole(value) && value >= 1 ? value : fail()
}
function ids(value: unknown): string[] {
  return list(value, (item) => (identifier(item) ? item : fail()))
}
function uuids(value: unknown): string[] {
  return list(value, (item) => (uuid(item) ? item : fail()))
}
function time(value: unknown): string {
  return timestamp(value) ? value : fail()
}

export function parseCheckEntry(value: unknown): CheckEntry {
  const v = exact(value, ['id', 'fact', 'collected'])
  if (!identifier(v.id) || !identifier(v.fact)) return fail()
  return { id: v.id, fact: v.fact, collected: flag(v.collected) }
}
export function parsePlatformChecks(value: unknown): PlatformChecks {
  const v = exact(value, ['platform', 'checks'])
  return {
    platform: platform(v.platform),
    checks: list(v.checks, parseCheckEntry),
  }
}
export function parseCheckPolicyGroup(value: unknown): CheckPolicyGroup {
  const v = exact(value, ['id', 'memberCount'])
  if (!uuid(v.id) || !(v.memberCount === null || whole(v.memberCount)))
    return fail()
  return {
    id: v.id,
    memberCount: v.memberCount as number | null,
  }
}
const policyKeys = [
  'id',
  'name',
  'platform',
  'revision',
  'ruleIds',
  'groups',
  'graceDays',
  'notifyUserDuringGrace',
  'retired',
  'createdAt',
  'updatedAt',
]
const policyOptionalKeys = [
  ...osVersionBoundKeys,
  'customCheck',
  'restrictedBundleIds',
  'remediationScript',
  'remediationSummary',
]
const revisionOptionalKeys = [
  ...osVersionBoundKeys,
  'customCheck',
  'restrictedBundleIds',
  'remediationScript',
]

function parseRemediationScript(
  value: unknown,
  platformName?: CheckPlatform,
): RemediationScript | undefined {
  if (value === undefined) return undefined
  if (platformName !== undefined && platformName !== 'macos') return fail()
  const v = exact(value, [
    'scriptId',
    'scriptRevision',
    'approvalAssignmentId',
    'retryCap',
  ])
  if (
    !uuid(v.scriptId) ||
    !uuid(v.approvalAssignmentId) ||
    !whole(v.retryCap) ||
    v.retryCap > maxRemediationRetries
  )
    return fail()
  return {
    scriptId: v.scriptId,
    scriptRevision: revision(v.scriptRevision),
    approvalAssignmentId: v.approvalAssignmentId,
    retryCap: v.retryCap,
  }
}

function parseRemediationSummary(
  value: unknown,
  hasAction: boolean,
  retired: boolean,
): RemediationSummary | undefined {
  if (value === undefined) return undefined
  if (!hasAction || retired) return fail()
  const v = exact(value, ['openEpisodes', 'exhaustedEpisodes'])
  if (
    !whole(v.openEpisodes) ||
    !whole(v.exhaustedEpisodes) ||
    v.exhaustedEpisodes > v.openEpisodes
  )
    return fail()
  return {
    openEpisodes: v.openEpisodes,
    exhaustedEpisodes: v.exhaustedEpisodes,
  }
}

function parseRestrictedBundleIDs(
  value: unknown,
  required: boolean,
): string[] | undefined {
  if (value === undefined && !required) return undefined
  if (!required) return fail()
  const parsed = list(value, (id) => (isBundleID(id) ? id : fail()))
  if (parsed.length === 0 || parsed.length !== new Set(parsed).size)
    return fail()
  return parsed
}

function policyFrom(v: Record<string, unknown>): CheckPolicy {
  if (!uuid(v.id) || !whole(v.graceDays)) return fail()
  const ruleIds = ids(v.ruleIds)
  const platformName = platform(v.platform)
  const hasRestrictedApps = ruleIds.includes(restrictedAppsCheck)
  if (hasRestrictedApps && platformName !== 'ios') return fail()
  const retired = flag(v.retired)
  const remediationScript = parseRemediationScript(
    v.remediationScript,
    platformName,
  )
  const remediationSummary = parseRemediationSummary(
    v.remediationSummary,
    remediationScript !== undefined,
    retired,
  )
  return {
    ...parseOSVersionBounds(v, ruleIds.includes('os-current')),
    restrictedBundleIds: parseRestrictedBundleIDs(
      v.restrictedBundleIds,
      hasRestrictedApps,
    ),
    ...(remediationScript === undefined ? {} : { remediationScript }),
    ...(remediationSummary === undefined ? {} : { remediationSummary }),
    id: v.id,
    name: text(v.name),
    platform: platformName,
    revision: revision(v.revision),
    ruleIds,
    ...(v.customCheck === undefined
      ? {}
      : { customCheck: readInventoryCheck(v.customCheck, ruleIds) }),
    groups: list(v.groups, parseCheckPolicyGroup),
    graceDays: v.graceDays,
    notifyUserDuringGrace: flag(v.notifyUserDuringGrace),
    retired,
    createdAt: time(v.createdAt),
    updatedAt: time(v.updatedAt),
  }
}
export function parseCheckPolicy(value: unknown): CheckPolicy {
  return policyFrom(exact(value, policyKeys, policyOptionalKeys))
}
export function parseCheckPolicyRevision(value: unknown): CheckPolicyRevision {
  const v = exact(
    value,
    [
      'revision',
      'name',
      'ruleIds',
      'groupIds',
      'graceDays',
      'notifyUserDuringGrace',
      'platformPolicyVersion',
      'retired',
      'changedBy',
      'changedAt',
    ],
    revisionOptionalKeys,
  )
  if (!uuid(v.changedBy) || !whole(v.graceDays)) return fail()
  const ruleIds = ids(v.ruleIds)
  const remediationScript = parseRemediationScript(v.remediationScript)
  return {
    ...parseOSVersionBounds(v, ruleIds.includes('os-current')),
    revision: revision(v.revision),
    name: text(v.name),
    ruleIds,
    ...(v.customCheck === undefined
      ? {}
      : { customCheck: readInventoryCheck(v.customCheck, ruleIds) }),
    ...(remediationScript === undefined ? {} : { remediationScript }),
    groupIds: uuids(v.groupIds),
    restrictedBundleIds: parseRestrictedBundleIDs(
      v.restrictedBundleIds,
      ruleIds.includes(restrictedAppsCheck),
    ),
    graceDays: v.graceDays,
    notifyUserDuringGrace: flag(v.notifyUserDuringGrace),
    platformPolicyVersion: revision(v.platformPolicyVersion),
    retired: flag(v.retired),
    changedBy: v.changedBy,
    changedAt: time(v.changedAt),
  }
}
export function parseCheckPolicyList(value: unknown): CheckPolicyList {
  const v = exact(value, ['schemaVersion', 'platforms', 'policies', 'limits'])
  if (v.schemaVersion !== 1) return fail()
  const l = exact(v.limits, [
    'nameMaxChars',
    'maxChecks',
    'maxGroups',
    'maxPolicies',
    'osVersionMaxChars',
    'maxGraceDays',
    'maxRestrictedBundleIds',
    'bundleIdMaxChars',
  ])
  const bound = (n: unknown): number => (whole(n) && n >= 1 ? n : fail())
  return {
    limits: {
      nameMaxChars: bound(l.nameMaxChars),
      maxChecks: bound(l.maxChecks),
      maxGroups: bound(l.maxGroups),
      maxPolicies: bound(l.maxPolicies),
      osVersionMaxChars: bound(l.osVersionMaxChars),
      maxGraceDays: bound(l.maxGraceDays),
      maxRestrictedBundleIds: bound(l.maxRestrictedBundleIds),
      bundleIdMaxChars: bound(l.bundleIdMaxChars),
    },
    platforms: list(v.platforms, parsePlatformChecks),
    policies: list(v.policies, parseCheckPolicy),
  }
}
export function parseCheckPolicyResponse(value: unknown): CheckPolicy {
  const v = exact(value, ['schemaVersion', 'policy'])
  if (v.schemaVersion !== 1) return fail()
  return parseCheckPolicy(v.policy)
}
export function parseCheckPolicyDetailResponse(
  value: unknown,
): CheckPolicyDetail {
  const outer = exact(value, ['schemaVersion', 'policy'])
  if (outer.schemaVersion !== 1) return fail()
  const v = exact(outer.policy, [...policyKeys, 'history'], policyOptionalKeys)
  return {
    ...policyFrom(v),
    history: list(v.history, parseCheckPolicyRevision),
  }
}

const basePath = '/api/v1/posture/check-policies'

export const loadCheckPolicies = () =>
  request('GET', basePath, parseCheckPolicyList)
export const loadCheckPolicy = (id: string) =>
  request('GET', `${basePath}/${id}`, parseCheckPolicyDetailResponse)
export const createCheckPolicy = (input: CheckPolicyInput) =>
  request('POST', basePath, parseCheckPolicyResponse, {
    name: input.name,
    platform: input.platform,
    customCheck: input.customCheck,
    restrictedBundleIds: input.restrictedBundleIds,
    remediationScript: input.remediationScript,
    graceDays: input.graceDays,
    notifyUserDuringGrace: input.notifyUserDuringGrace,
    minimumOSVersion: input.minimumOSVersion,
    maximumOSVersion: input.maximumOSVersion,
    ruleIds: [...input.ruleIds],
    groupIds: [...input.groupIds],
  })
export const reviseCheckPolicy = (
  id: string,
  expectedRevision: number,
  input: Omit<CheckPolicyInput, 'platform'>,
) =>
  request('POST', `${basePath}/${id}/revise`, parseCheckPolicyResponse, {
    expectedRevision,
    name: input.name,
    customCheck: input.customCheck,
    restrictedBundleIds: input.restrictedBundleIds,
    remediationScript: input.remediationScript,
    graceDays: input.graceDays,
    notifyUserDuringGrace: input.notifyUserDuringGrace,
    minimumOSVersion: input.minimumOSVersion,
    maximumOSVersion: input.maximumOSVersion,
    ruleIds: [...input.ruleIds],
    groupIds: [...input.groupIds],
  })
export const retireCheckPolicy = (id: string, expectedRevision: number) =>
  request('POST', `${basePath}/${id}/retire`, parseCheckPolicyResponse, {
    expectedRevision,
  })
