import type { PolicyDocument, PolicySection } from '../../admin-api'
import type { SessionRole } from '../../auth-client'
import type {
  PolicyChanges,
  PolicySectionChanges,
  PolicySetChange,
} from './policy-api'

export type PolicyActivationMode =
  'editable' | 'owner-approval-required' | 'read-only'

export function policyActivationMode(
  role: SessionRole,
  canActivate: boolean,
  administrativeAuthority: boolean,
): PolicyActivationMode {
  if (administrativeAuthority && canActivate) return 'editable'
  if (role === 'auditor' || role === 'custom') return 'read-only'
  return 'owner-approval-required'
}

// The activation service remains the authority for canonical identities and
// every policy bound. The editor preserves the existing newline entry model.
export function policyValuesFromText(value: string): readonly string[] {
  return value.split(/\r?\n/).filter((item) => item !== '')
}

// This is the protocol's current canonical package-identity grammar. The
// server remains authoritative and rejects any value or ordering it does not
// accept; this early check exists only to give the operator useful feedback.
const canonicalPackageIdentity =
  /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/u

export function canonicalPolicyValues(
  values: readonly string[],
): readonly string[] {
  return [
    ...new Set(values.map((value) => value.trim()).filter(Boolean)),
  ].sort()
}

export function invalidPolicyValues(
  values: readonly string[],
): readonly string[] {
  return [
    ...new Set(values.filter((value) => !canonicalPackageIdentity.test(value))),
  ].sort()
}

export function unknownPolicyValues(
  values: readonly string[],
  known: ReadonlySet<string>,
): readonly string[] {
  return canonicalPolicyValues(values).filter(
    (value) => canonicalPackageIdentity.test(value) && !known.has(value),
  )
}

// This comparison is intentionally presentation-only. The policy service owns
// canonical identity validation, policy bounds, authorization, and activation.
export function policyDraftChanges(
  active: PolicyDocument,
  draft: Pick<PolicyDocument, 'formulae' | 'casks'>,
): PolicyChanges {
  return {
    formulae: policySectionChanges(active.formulae, draft.formulae),
    casks: policySectionChanges(active.casks, draft.casks),
  }
}

export function policyChangesEmpty(changes: PolicyChanges): boolean {
  return [changes.formulae, changes.casks].every(
    (section) =>
      section.admission === null &&
      section.allowed.added.length === 0 &&
      section.allowed.removed.length === 0 &&
      section.required.added.length === 0 &&
      section.required.removed.length === 0 &&
      section.prohibited.added.length === 0 &&
      section.prohibited.removed.length === 0,
  )
}

function policySectionChanges(
  before: PolicySection,
  after: PolicySection,
): PolicySectionChanges {
  return {
    admission:
      before.admission === after.admission
        ? null
        : { from: before.admission, to: after.admission },
    allowed: policySetChange(before.allowed, after.allowed),
    required: policySetChange(before.required, after.required),
    prohibited: policySetChange(before.prohibited, after.prohibited),
  }
}

function policySetChange(
  before: readonly string[],
  after: readonly string[],
): PolicySetChange {
  const beforeSet = new Set(before)
  const afterSet = new Set(after)
  return {
    added: [...afterSet].filter((value) => !beforeSet.has(value)).sort(),
    removed: [...beforeSet].filter((value) => !afterSet.has(value)).sort(),
  }
}

const policySectionNames = ['formulae', 'casks'] as const
const policySetNames = ['allowed', 'required', 'prohibited'] as const

/**
 * How many fields of the draft differ from the activated policy: each section's
 * admission and its three identity lists, plus the administrator contact.
 */
export function policyDraftChangeCount(
  active: PolicyDocument,
  draft: Pick<PolicyDocument, 'formulae' | 'casks' | 'administratorContact'>,
): number {
  const changes = policyDraftChanges(active, draft)
  let count = 0
  for (const name of policySectionNames) {
    const section = changes[name]
    if (section.admission !== null) count++
    for (const set of policySetNames) {
      if (section[set].added.length > 0 || section[set].removed.length > 0)
        count++
    }
  }
  if (
    (active.administratorContact?.email ?? '') !==
    (draft.administratorContact?.email ?? '')
  )
    count++
  return count
}

/** The id of the first identity list holding an invalid value, for the error link. */
export function firstInvalidPolicyField(
  draft: Pick<PolicyDocument, 'formulae' | 'casks'>,
): string | null {
  for (const name of policySectionNames) {
    for (const set of policySetNames) {
      if (invalidPolicyValues(draft[name][set]).length > 0)
        return `${name}-${set}`
    }
  }
  return null
}

/** The changed-field marker for one identity list, or null when it is unchanged. */
export function policyFieldMarker(
  baseline: readonly string[],
  values: readonly string[],
): string | null {
  const { added, removed } = policySetChange(baseline, values)
  if (added.length === 0 && removed.length === 0) return null
  return [
    added.length === 0 ? null : `${added.length} added`,
    removed.length === 0 ? null : `${removed.length} removed`,
  ]
    .filter((part) => part !== null)
    .join(', ')
}
