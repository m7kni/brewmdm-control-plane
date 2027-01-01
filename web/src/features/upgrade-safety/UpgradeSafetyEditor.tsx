import { useUnsavedChanges } from '../../components/unsaved-changes'
import { NativeSelect } from '@m7kni/ui'
import { useMemo, useState } from 'react'
import {
  createOwnerApiClient,
  type PolicyPackageReference,
  type PolicyTermsDocument,
  type UpgradeSafetyIntent,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field, QueryBoundary } from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import { createPolicyTermsApi } from '../policy-terms/policy-terms-api'

type Rule = UpgradeSafetyIntent['packages'][number]
type RuleDraft = Pick<
  Rule,
  'package' | 'targetVersion' | 'blockingBehavior'
> & {
  readonly blockers: string
  readonly offset: string
}

type Draft = {
  readonly start: string
  readonly end: string
  readonly zone: string
  readonly rules: readonly RuleDraft[]
}

const packageKey = ({ kind, identity }: PolicyPackageReference) =>
  `${kind}:${identity}`

function clockText(minute: number) {
  return [Math.floor(minute / 60), minute % 60]
    .map((part) => String(part).padStart(2, '0'))
    .join(':')
}

export function upgradeSafetyDraft(
  value: UpgradeSafetyIntent | undefined,
): Draft {
  return {
    start: value === undefined ? '' : clockText(value.quietHours.startMinute),
    end: value === undefined ? '' : clockText(value.quietHours.endMinute),
    zone: value?.quietHours.timeZone ?? '',
    rules:
      value?.packages.map((rule) => ({
        package: rule.package,
        targetVersion: rule.targetVersion,
        blockingBehavior: rule.blockingBehavior,
        blockers: rule.blockingProcesses.map(({ value }) => value).join('\n'),
        offset:
          rule.deadlineOffsetSeconds === null
            ? ''
            : String(rule.deadlineOffsetSeconds),
      })) ?? [],
  }
}

export function authoredUpgradeSafety(
  draft: Draft,
): UpgradeSafetyIntent | null {
  const minute = (clock: string) => {
    if (!/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(clock)) return NaN
    return Number(clock.slice(0, 2)) * 60 + Number(clock.slice(3))
  }
  const startMinute = minute(draft.start)
  const endMinute = minute(draft.end)
  const zone = draft.zone.trim()
  if (
    !Number.isFinite(startMinute) ||
    !Number.isFinite(endMinute) ||
    zone === ''
  )
    return null
  const packages: Rule[] = []
  for (const rule of draft.rules) {
    const text = rule.offset.trim()
    const offset = text === '' ? null : Number(text)
    const targetVersion = rule.targetVersion.trim()
    const identifiers = rule.blockers
      .split(/\r?\n/)
      .map((value) => value.trim())
      .filter(Boolean)
    if (
      targetVersion === '' ||
      (rule.blockingBehavior === 'defer' && identifiers.length === 0) ||
      (offset !== null &&
        (!/^\d+$/.test(text) || !Number.isSafeInteger(offset)))
    )
      return null
    packages.push({
      package: rule.package,
      targetVersion,
      blockingBehavior: rule.blockingBehavior,
      blockingProcesses: identifiers.map((value) => ({
        kind: 'bundle-identifier',
        value,
      })),
      deadlineOffsetSeconds: offset,
    })
  }
  return { quietHours: { startMinute, endMinute, timeZone: zone }, packages }
}

export function UpgradeSafetyEditor() {
  const { hasCapability } = useCapabilities()
  // Load on first open, then keep the editor mounted so closing the drawer
  // does not discard a draft or interrupt a pending save.
  const [open, setOpen] = useState<boolean | null>(null)
  if (!hasCapability('policy.activate')) return null
  return (
    <>
      <Button onClick={() => setOpen(true)}>Edit upgrade safety rules</Button>
      {open !== null && (
        <CreateDrawer
          open={open}
          title="Fleet upgrade safety rules"
          onClose={() => setOpen(false)}
        >
          <UpgradeSafetyPolicy />
        </CreateDrawer>
      )}
    </>
  )
}

function UpgradeSafetyPolicy() {
  const api = useMemo(() => createOwnerApiClient(), [])
  const { state, reload } = useConsoleQuery<PolicyTermsDocument>({
    key: 'upgrade-safety-policy',
    missing: 'The current fleet policy',
    load: async () => (await api.getPolicy()).policy,
  })
  return (
    <>
      <p>
        Rules apply only to required packages. Saving rules does not start an
        upgrade.
      </p>
      <QueryBoundary
        state={state}
        subject="fleet upgrade safety rules"
        capability="policy.read"
        onRetry={reload}
        empty={{ when: () => false, view: null }}
      >
        {(policy) => (
          <UpgradeSafetyForm
            key={policy.revision}
            policy={policy}
            disabled={state.status !== 'ready' || state.refreshing}
            onSaved={reload}
          />
        )}
      </QueryBoundary>
    </>
  )
}

export function UpgradeSafetyForm({
  policy,
  disabled,
  onSaved,
}: {
  readonly policy: PolicyTermsDocument
  readonly disabled: boolean
  readonly onSaved: () => void
}) {
  const [draft, setDraft] = useState(() =>
    upgradeSafetyDraft(policy.upgradeSafety),
  )
  const [chosen, setChosen] = useState('')
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<string>()
  const required: PolicyPackageReference[] = [
    ...policy.formulae.required.map((identity) => ({
      kind: 'formula' as const,
      identity,
    })),
    ...policy.casks.required.map((identity) => ({
      kind: 'cask' as const,
      identity,
    })),
  ]
  const remaining = required.filter(
    (item) =>
      !draft.rules.some(
        (rule) => packageKey(rule.package) === packageKey(item),
      ),
  )
  const selection = remaining.find((item) => packageKey(item) === chosen)
  const input = authoredUpgradeSafety(draft)
  const changed =
    JSON.stringify(draft) !==
    JSON.stringify(upgradeSafetyDraft(policy.upgradeSafety))
  useUnsavedChanges(changed)
  const updateRule = (item: RuleDraft, delta: Partial<RuleDraft>) =>
    setDraft((current) => ({
      ...current,
      rules: current.rules.map((rule) =>
        rule === item ? { ...rule, ...delta } : rule,
      ),
    }))
  async function save() {
    if (disabled || saving || !changed || input === null) return
    setSaving(true)
    setMessage(undefined)
    try {
      await createPolicyTermsApi().activateUpgradeSafety(policy.revision, input)
      // Render the new revision from the ordinary authorised read, not the submitted draft.
      onSaved()
    } catch (error) {
      setMessage(
        toConsoleAPIError(error)?.message ??
          'Upgrade safety rules could not be saved.',
      )
    } finally {
      setSaving(false)
    }
  }
  if (required.length === 0)
    return <p>No fleet packages are required by the current policy.</p>
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        void save()
      }}
    >
      <p>
        Fleet baseline revision {policy.revision}. The delay starts on each
        eligible device separately. A saved deadline does not move while the
        package is required.
      </p>
      <fieldset disabled={disabled || saving}>
        <legend>Quiet hours</legend>
        <Field id="upgrade-safety-start" label="Start">
          <input
            id="upgrade-safety-start"
            type="time"
            value={draft.start}
            onChange={(event) =>
              setDraft({ ...draft, start: event.target.value })
            }
          />
        </Field>
        <Field id="upgrade-safety-end" label="End">
          <input
            id="upgrade-safety-end"
            type="time"
            value={draft.end}
            onChange={(event) =>
              setDraft({ ...draft, end: event.target.value })
            }
          />
        </Field>
        <Field
          id="upgrade-safety-zone"
          label="Time zone"
          hint="For example, Europe/London. Matching start and end means quiet all day."
        >
          <input
            id="upgrade-safety-zone"
            value={draft.zone}
            onChange={(event) =>
              setDraft({ ...draft, zone: event.target.value })
            }
          />
        </Field>
      </fieldset>
      <fieldset disabled={disabled || saving}>
        <legend>Required packages</legend>
        <Field id="upgrade-safety-package" label="Package to add">
          <NativeSelect
            id="upgrade-safety-package"
            value={chosen}
            onChange={(event) => setChosen(event.target.value)}
          >
            <option value="">Choose a required package</option>
            {remaining.map((item) => (
              <option key={packageKey(item)} value={packageKey(item)}>
                {item.identity} ({item.kind})
              </option>
            ))}
          </NativeSelect>
        </Field>
        <Button
          variant="secondary"
          type="button"
          disabled={selection === undefined}
          onClick={() => {
            if (selection === undefined) return
            setDraft({
              ...draft,
              rules: [
                ...draft.rules,
                {
                  package: selection,
                  targetVersion: '',
                  blockingBehavior: 'defer',
                  blockers: '',
                  offset: '',
                },
              ],
            })
            setChosen('')
          }}
        >
          Add rule
        </Button>
        {draft.rules.map((rule, index) => {
          const id = `upgrade-safety-rule-${index}`
          return (
            <fieldset key={packageKey(rule.package)}>
              <legend>
                {rule.package.identity} ({rule.package.kind})
              </legend>
              <Field id={`${id}-version`} label="Exact target version">
                <input
                  id={`${id}-version`}
                  value={rule.targetVersion}
                  onChange={(event) =>
                    updateRule(rule, { targetVersion: event.target.value })
                  }
                />
              </Field>
              <Field
                id={`${id}-behaviour`}
                label="When blocking apps are running"
              >
                <NativeSelect
                  id={`${id}-behaviour`}
                  value={rule.blockingBehavior}
                  onChange={(event) => {
                    const value = event.target.value
                    if (
                      value === 'defer' ||
                      value === 'notify-then-proceed' ||
                      value === 'proceed'
                    )
                      updateRule(rule, { blockingBehavior: value })
                  }}
                >
                  <option value="defer">Defer</option>
                  <option value="notify-then-proceed">
                    Notify, then proceed
                  </option>
                  <option value="proceed">Proceed</option>
                </NativeSelect>
              </Field>
              <Field
                id={`${id}-apps`}
                label="Blocking app bundle identifiers"
                hint="One per line. Required when the behaviour is Defer."
              >
                <textarea
                  id={`${id}-apps`}
                  value={rule.blockers}
                  onChange={(event) =>
                    updateRule(rule, { blockers: event.target.value })
                  }
                />
              </Field>
              <Field
                id={`${id}-delay`}
                label="Deadline delay in seconds"
                hint="Leave blank for no new deadline. Zero means due as soon as the device qualifies."
              >
                <input
                  id={`${id}-delay`}
                  inputMode="numeric"
                  value={rule.offset}
                  onChange={(event) =>
                    updateRule(rule, { offset: event.target.value })
                  }
                />
              </Field>
              <Button
                type="button"
                onClick={() =>
                  setDraft({
                    ...draft,
                    rules: draft.rules.filter((item) => item !== rule),
                  })
                }
              >
                Remove rule
              </Button>
            </fieldset>
          )
        })}
      </fieldset>
      {message !== undefined && (
        <>
          <p role="alert">{message}</p>
          <Button type="button" variant="outline" onClick={onSaved}>
            Reload policy
          </Button>
        </>
      )}
      <Button
        type="submit"
        disabled={disabled || saving || !changed || input === null}
      >
        {saving ? 'Saving…' : 'Save upgrade safety rules'}
      </Button>
    </form>
  )
}
