import { useState } from 'react'
import {
  Button,
  ConfirmWithBlastRadius,
  type ConfirmationImpact,
} from '../../components'
import { readCSRFCookie } from '../../lib/session-elevation'
import { stepUpRecoveryMessage, stepUpRequiredCode } from '../../lib/step-up'
import { gitResourceKinds } from './git-resource-kinds'

/** The reviewed plan as the server sent it: exactly what apply takes. */
export type ReviewedGitPlan = {
  repository: string
  environment: string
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
  kind: string
  key: string
  action: string
  members?: { appRemovals?: AppRemoval[] }
  notes?: string[]
}

/** The note on a dynamic group whose new rule may take apps off devices. */
export const laterAppRemovals = 'later-app-removals'

export type ApplyOutcome =
  { applied: number } | { error: string; planAgain?: boolean }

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
  onApply: () => Promise<void>
  onPlanAgain: () => void
}) {
  const [confirming, setConfirming] = useState(false)
  if (outcome && 'applied' in outcome)
    return (
      <p role="status">
        Applied. {outcome.applied} resources were written from commit{' '}
        <code className="break-all">{reviewed.plan.sourceRevision}</code>.
      </p>
    )
  const { entries, sourceRevision } = reviewed.plan
  const created = entries.filter(({ action }) => action === 'create').length
  const changed = entries.filter(
    ({ action }) => action === 'update' || action === 'adopt',
  ).length
  const deletions = entries.filter(({ action }) => action === 'delete')
  const removals = entries.flatMap((entry) =>
    (entry.members?.appRemovals ?? []).map((removal) => ({ entry, removal })),
  )
  const rules = entries.filter((entry) =>
    entry.notes?.includes(laterAppRemovals),
  )
  const consequences = [
    deletions.length ? 'Deleted resources must be recreated separately.' : '',
    removals.length || rules.length
      ? 'Reinstalling an app does not restore data removed with it.'
      : '',
  ].filter(Boolean)
  const description =
    'Apply the reviewed changes on this installation. Resources with no change are then managed from Git too.'
  const impact: ConfirmationImpact = consequences.length
    ? { kind: 'irreversible', description, notUndone: consequences.join(' ') }
    : { kind: 'fleet-change', description }
  async function confirm() {
    try {
      await onApply()
    } finally {
      setConfirming(false)
    }
  }
  return (
    <>
      {outcome ? <p role="alert">{outcome.error}</p> : null}
      {outcome?.planAgain ? (
        <Button onClick={onPlanAgain}>Prepare again</Button>
      ) : (
        <>
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => setConfirming(true)}
          >
            Apply plan
          </Button>
          <ConfirmWithBlastRadius
            open={confirming}
            title="Apply Git plan"
            actionLabel="Apply"
            object={{
              kind: 'Repository and environment',
              name: `${reviewed.repository} · ${reviewed.environment}`,
            }}
            blastRadius={`${created} to create, ${changed} to change and ${deletions.length} to delete.`}
            impact={impact}
            busy={busy}
            onCancel={() => setConfirming(false)}
            onConfirm={() => void confirm()}
          >
            <p>
              Commit <code className="break-all">{sourceRevision}</code>
            </p>
            {deletions.length ? (
              <>
                <p>Resources to delete</p>
                <ul>
                  {deletions.map(({ kind, key }) => (
                    <li key={`${kind}:${key}`}>
                      {gitResourceKinds.get(kind) ?? kind} <code>{key}</code>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
            {removals.length ? (
              <>
                <p>Apps to remove from devices</p>
                <ul>
                  {removals.map(({ entry, removal }) => (
                    <li
                      key={`${entry.kind}:${entry.key}:${removal.bundleIdentifier}`}
                    >
                      <code>{removal.bundleIdentifier}</code> from{' '}
                      <span className="break-all">
                        {removalTargets(removal)}
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            ) : null}
            {rules.length ? (
              <p>
                A device that no longer matches a changed rule can lose an App
                Store app later. This plan cannot list those devices. Affected
                dynamic groups{' '}
                <code>{rules.map(({ key }) => key).join(', ')}</code>.
              </p>
            ) : null}
          </ConfirmWithBlastRadius>
        </>
      )}
    </>
  )
}

/** The plan result is keyed by its digest, so each reviewed plan has one retry key. */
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
      onApply={apply}
      onPlanAgain={onPlanAgain}
    />
  )
}
