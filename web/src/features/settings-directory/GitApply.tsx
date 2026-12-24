import { useState } from 'react'
import { Button } from '../../components'
import { readCSRFCookie } from '../../lib/session-elevation'
import { stepUpRecoveryMessage, stepUpRequiredCode } from '../../lib/step-up'
import { ConfirmedAction } from '../runtime-settings/ConfirmedAction'

/** The reviewed plan as the server sent it: exactly what apply takes. */
export type ReviewedGitPlan = {
  bundle: { root: unknown; files: unknown[] }
  plan: {
    sourceRevision: string
    bundleDigest: string
    planDigest: string
    expiresAt: string
    entries: PlannedChange[]
  }
}

export type AppRemoval = {
  bundleIdentifier: string
  serialNumbers?: string[]
  unidentified?: number
}
type PlannedChange = {
  key: string
  action: string
  members?: { appRemovals?: AppRemoval[] }
  notes?: string[]
}

/** The note on a dynamic group whose new rule may take apps off devices. */
export const laterAppRemovals = 'later-app-removals'

export type ApplyOutcome =
  { applied: number } | { error: string; planAgain?: boolean }

export function planCounts(entries: { action: string }[]) {
  const count = (...actions: string[]) =>
    entries.filter(({ action }) => actions.includes(action)).length
  return {
    created: count('create'),
    changed: count('update', 'adopt'),
    deleted: count('delete'),
  }
}

/** The devices an app removal takes the app from, in words. */
export function removalTargets(removal: AppRemoval) {
  const count =
    (removal.serialNumbers?.length ?? 0) + (removal.unidentified ?? 0)
  const targets = [
    ...(removal.serialNumbers ?? []),
    ...(removal.unidentified
      ? [`${removal.unidentified} with no usable serial number`]
      : []),
  ].join(', ')
  return `${count} ${count === 1 ? 'device' : 'devices'} (${targets})`
}

/** What the person confirms: the resources written and the apps devices lose. */
export function applyConsequence(entries: PlannedChange[]) {
  const { created, changed, deleted } = planCounts(entries)
  const removals = entries
    .flatMap((entry) => entry.members?.appRemovals ?? [])
    .map(
      (removal) =>
        ` It removes the app ${removal.bundleIdentifier} from ${removalTargets(removal)}.`,
    )
  const rules = entries
    .filter((entry) => entry.notes?.includes(laterAppRemovals))
    .map(({ key }) => key)
  const later =
    rules.length > 0
      ? ` It changes the rule of dynamic groups that have an App Store app assigned: ${rules.join(', ')}. A device that no longer matches can lose the app later, and this plan cannot list those devices.`
      : ''
  return `This creates ${created}, changes ${changed} and deletes ${deleted} resources on this installation. Resources with no change are then managed from Git too.${removals.join('')}${later}`
}

const refusals = new Map([
  [
    'stale-plan',
    'This installation or the plan no longer matches what you reviewed. Nothing was changed. Prepare the plan again and review it.',
  ],
  [
    'plan-expired',
    'This plan has expired. Nothing was changed. Prepare the plan again and review it.',
  ],
  [
    'resource-conflict',
    'A planned resource conflicts with one here. Nothing was changed. Prepare the plan again.',
  ],
  [
    'resource-in-use',
    'A resource this plan deletes is still in use. Nothing was changed.',
  ],
  [
    'apply-conflict',
    'Another change was being applied. Nothing was changed. Try again.',
  ],
  [stepUpRequiredCode, stepUpRecoveryMessage],
])

const planAgainCodes = new Set([
  'stale-plan',
  'plan-expired',
  'resource-conflict',
])

export async function applyGitPlan(
  cookie: string,
  send: typeof fetch,
  { bundle, plan }: ReviewedGitPlan,
  key: string,
): Promise<ApplyOutcome> {
  const csrf = readCSRFCookie(cookie)
  const denied = { error: 'Sign in as an Owner or Admin to apply this plan.' }
  if (!csrf) return denied
  try {
    const response = await send('/api/v1/fleet-config/git-apply', {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrf,
        'Idempotency-Key': key,
      },
      body: JSON.stringify({
        root: bundle.root,
        files: bundle.files,
        planDigest: plan.planDigest,
        bundleDigest: plan.bundleDigest,
        sourceRevision: plan.sourceRevision,
        expiresAt: plan.expiresAt,
      }),
    })
    if (response.ok) {
      const receipt = await response.json()
      if (!Array.isArray(receipt?.mutations)) throw new Error('No receipt')
      return { applied: receipt.mutations.length }
    }
    const refusal = await response.json().catch(() => null)
    const code = typeof refusal?.error === 'string' ? refusal.error : ''
    const known = refusals.get(code)
    if (known)
      return {
        error: known,
        ...(planAgainCodes.has(code) ? { planAgain: true } : {}),
      }
    if (code === 'owner-required' && typeof refusal.cause === 'string')
      return { error: `${refusal.cause} Nothing was changed.` }
    if (response.status === 401 || response.status === 403) return denied
    if (typeof refusal?.cause === 'string')
      return { error: `${refusal.cause} Nothing was changed.` }
  } catch {
    // The answer was lost, so the outcome is not known here.
  }
  return {
    error:
      'The result of the apply is not known. Choose Apply plan again: a plan is never applied twice.',
  }
}

export function ApplyGitPlanView({
  reviewed,
  outcome,
  busy,
  onApply,
  onPlanAgain,
}: {
  reviewed: ReviewedGitPlan
  outcome?: ApplyOutcome
  busy: boolean
  onApply: () => void
  onPlanAgain: () => void
}) {
  if (outcome && 'applied' in outcome)
    return (
      <p role="status">
        Applied. {outcome.applied} resources were written from commit{' '}
        <code className="break-all">{reviewed.plan.sourceRevision}</code>.
      </p>
    )
  return (
    <>
      {outcome ? <p role="alert">{outcome.error}</p> : null}
      {outcome?.planAgain ? (
        <Button onClick={onPlanAgain}>Prepare again</Button>
      ) : (
        <ConfirmedAction
          label="Apply plan"
          confirm="Apply"
          consequence={applyConsequence(reviewed.plan.entries)}
          busy={busy}
          onConfirm={onApply}
        />
      )}
    </>
  )
}

/** Mount with the plan digest as its key: one reviewed plan, one retry key. */
export function ApplyGitPlan({
  reviewed,
  onPlanAgain,
}: {
  reviewed: ReviewedGitPlan
  onPlanAgain: () => void
}) {
  const [key] = useState(() => crypto.randomUUID())
  const [outcome, setOutcome] = useState<ApplyOutcome>()
  const [busy, setBusy] = useState(false)
  async function apply() {
    setBusy(true)
    try {
      setOutcome(await applyGitPlan(document.cookie, fetch, reviewed, key))
    } finally {
      setBusy(false)
    }
  }
  return (
    <ApplyGitPlanView
      reviewed={reviewed}
      outcome={outcome}
      busy={busy}
      onApply={() => void apply()}
      onPlanAgain={onPlanAgain}
    />
  )
}
