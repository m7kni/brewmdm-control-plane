import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { useCallback, useEffect, useRef, useState } from 'react'

import {
  OwnerApiError,
  createOwnerApiClient,
  type MDMInactiveRetirementCandidates,
  type MDMInactiveRetirementResult,
  type MDMInactiveRetirementSettingsRead,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Button,
  ConfirmWithBlastRadius,
  DataLoadingState,
  EmptyState,
  ErrorState,
  Field,
  Panel,
  Skeleton,
  Timestamp,
} from '../../components'
import { SavedGroupMultiPicker } from '../../components/saved-group-picker'
import {
  createDeviceGroupsAPI,
  type DeviceGroupsAPI,
} from '../fleet/device-groups-api'
import {
  loadStaticGroups,
  sameGroupSet,
  type StaticGroupChoices,
} from './inactive-exclusion-groups'

import {
  approvedCopy,
  exclusionCopy,
  inactiveOutcomeText,
  inactiveResultSummary,
  inactiveRetirementRefusal,
  parseThreshold,
  provisionalCopy,
} from './inactive-retirement'

type InactiveApi = Pick<
  OwnerApiClient,
  | 'getMDMInactiveRetirementSettings'
  | 'updateMDMInactiveRetirementSettings'
  | 'getMDMInactiveRetirementCandidates'
  | 'retireMDMInactiveEnrolments'
>

type GroupsApi = Pick<DeviceGroupsAPI, 'list' | 'readRule'>

const ownerApi = createOwnerApiClient()
const groupsApi = createDeviceGroupsAPI()

// Reviewed retirement of inactive MDM enrolments: the Owner sets how long a
// device may stay silent, reads who has been, selects, and confirms. Nothing
// is retired without that confirmation, and the server re-checks every device
// again at the moment it retires it. The routes need Owner authority,
// which the server decides; the console offers the section only to a
// session holding the identity-management capability.
// onAbsent reports that the server has no inactive retirement route, so the
// host can withdraw the entry that opens this section.
export function InactiveRetirementSection({
  api = ownerApi,
  groups = groupsApi,
  onAbsent,
}: {
  readonly api?: InactiveApi
  readonly groups?: GroupsApi
  readonly onAbsent?: () => void
} = {}) {
  const allowed = useCapability('identity.manage')
  if (!allowed) return null
  return (
    <InactiveRetirementPanel api={api} groups={groups} onAbsent={onAbsent} />
  )
}

type LoadState = 'loading' | 'ready' | 'failed' | 'absent'

type GroupsState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'ready'; readonly choices: StaticGroupChoices }

function InactiveRetirementPanel({
  api,
  groups,
  onAbsent,
}: {
  readonly api: InactiveApi
  readonly groups: GroupsApi
  readonly onAbsent?: () => void
}) {
  const [read, setRead] = useState<MDMInactiveRetirementSettingsRead | null>(
    null,
  )
  const [state, setState] = useState<LoadState>('loading')
  const [loadFailure, setLoadFailure] = useState('')
  const [draft, setDraft] = useState('')
  const [draftGroups, setDraftGroups] = useState<readonly string[]>([])
  const [groupsState, setGroupsState] = useState<GroupsState>({
    kind: 'loading',
  })
  const [groupsAttempt, setGroupsAttempt] = useState(0)
  const [saving, setSaving] = useState(false)
  const [saveFailure, setSaveFailure] = useState('')
  const [candidates, setCandidates] =
    useState<MDMInactiveRetirementCandidates | null>(null)
  const [reviewing, setReviewing] = useState(false)
  const [reviewFailure, setReviewFailure] = useState('')
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [confirming, setConfirming] = useState(false)
  const [retiring, setRetiring] = useState(false)
  const [retireFailure, setRetireFailure] = useState('')
  const [result, setResult] = useState<MDMInactiveRetirementResult | null>(null)
  const key = useRef<string | null>(null)
  const inFlight = useRef(false)
  const generation = useRef(0)
  const resultRef = useRef<HTMLParagraphElement>(null)
  const [resultFocus, setResultFocus] = useState(0)
  useEffect(() => {
    if (resultFocus > 0) resultRef.current?.focus()
  }, [resultFocus])

  const loadSettings = useCallback(
    async (failureNote?: string) => {
      const request = ++generation.current
      try {
        const loaded = await api.getMDMInactiveRetirementSettings()
        if (request !== generation.current) return
        setRead(loaded)
        setDraft(String(loaded.settings.thresholdDays))
        setDraftGroups(loaded.settings.excludedGroupIds)
        setLoadFailure('')
        setState('ready')
      } catch (error) {
        if (request !== generation.current) return
        if (error instanceof OwnerApiError && error.status === 404) {
          setState('absent')
          return
        }
        setLoadFailure(failureNote ?? inactiveRetirementRefusal('load', error))
        setState('failed')
      }
    },
    [api],
  )
  const invalidateRequests = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) void loadSettings()
    })
    return () => {
      cancelled = true
      invalidateRequests()
    }
  }, [invalidateRequests, loadSettings])

  // The saved groups are read once the section is shown, and again on a retry.
  // A failed read never blocks the threshold: the stored exclusions are carried
  // through a save exactly as they are.
  const shown = state === 'ready'
  useEffect(() => {
    if (!shown) return
    let cancelled = false
    void loadStaticGroups(groups).then(
      (choices) => {
        if (!cancelled) setGroupsState({ kind: 'ready', choices })
      },
      () => {
        if (!cancelled) setGroupsState({ kind: 'failed' })
      },
    )
    return () => {
      cancelled = true
    }
  }, [shown, groups, groupsAttempt])

  useEffect(() => {
    if (state === 'absent') onAbsent?.()
  }, [state, onAbsent])

  const minimum = read?.minimumDays ?? 0
  const maximum = read?.maximumDays ?? 0
  const parsed = parseThreshold(draft, minimum, maximum)
  const stored = read?.settings.thresholdDays ?? 0
  const storedGroups = read?.settings.excludedGroupIds ?? []
  const unchanged = parsed === stored && sameGroupSet(draftGroups, storedGroups)
  useUnsavedChanges(read !== null && state !== 'absent' && !unchanged)
  const busy = saving || reviewing || retiring
  useBusyOverlay(busy)
  if (state === 'absent') return null
  const thresholdError =
    read !== null && parsed === null
      ? provisionalCopy.thresholdInvalid(minimum, maximum)
      : undefined

  const save = async () => {
    if (read === null || parsed === null || busy) return
    setSaving(true)
    setSaveFailure('')
    try {
      const saved = await api.updateMDMInactiveRetirementSettings({
        thresholdDays: parsed,
        excludedGroupIds: draftGroups,
        expectedRevision: read.settings.revision,
      })
      setRead(saved)
      setDraft(String(saved.settings.thresholdDays))
      setDraftGroups(saved.settings.excludedGroupIds)
      // A list read under the old settings no longer describes them: it is read
      // again when one was showing and the feature is still on, else dropped.
      const relist = candidates !== null && saved.settings.thresholdDays > 0
      setCandidates(null)
      setSelected(new Set())
      setResult(null)
      if (relist) {
        try {
          setCandidates(await api.getMDMInactiveRetirementCandidates())
        } catch (error) {
          setReviewFailure(inactiveRetirementRefusal('review', error))
        }
      }
    } catch (error) {
      setSaveFailure(inactiveRetirementRefusal('save', error))
      if (error instanceof OwnerApiError && error.status === 409)
        void loadSettings()
    } finally {
      setSaving(false)
    }
  }

  const review = async () => {
    if (busy) return
    setReviewing(true)
    setReviewFailure('')
    try {
      const loaded = await api.getMDMInactiveRetirementCandidates()
      setCandidates(loaded)
      setSelected(new Set())
    } catch (error) {
      setReviewFailure(inactiveRetirementRefusal('review', error))
      if (error instanceof OwnerApiError && error.status === 409)
        void loadSettings()
    } finally {
      setReviewing(false)
    }
  }

  const toggle = (enrolmentId: string, on: boolean) => {
    setSelected((current) => {
      const next = new Set(current)
      if (on) next.add(enrolmentId)
      else next.delete(enrolmentId)
      return next
    })
  }

  const openConfirm = () => {
    if (busy || selected.size === 0) return
    key.current = crypto.randomUUID()
    setRetireFailure('')
    setConfirming(true)
  }
  const closeConfirm = () => {
    if (inFlight.current) return
    setConfirming(false)
    setRetireFailure('')
    key.current = null
  }
  const confirm = async () => {
    if (key.current === null || inFlight.current || selected.size === 0) return
    const ids = [...(candidates?.candidates ?? [])]
      .map((candidate) => candidate.enrolmentId)
      .filter((id) => selected.has(id))
    if (ids.length === 0) return
    inFlight.current = true
    setRetiring(true)
    setRetireFailure('')
    try {
      const outcome = await api.retireMDMInactiveEnrolments(ids, key.current)
      setConfirming(false)
      key.current = null
      setResult(outcome)
      setResultFocus((count) => count + 1)
      setSelected(new Set())
      // The list is read again so it shows who is still a candidate.
      try {
        setCandidates(await api.getMDMInactiveRetirementCandidates())
      } catch {
        setCandidates(null)
      }
    } catch (error) {
      setRetireFailure(inactiveRetirementRefusal('retire', error))
      if (error instanceof OwnerApiError && error.status === 409)
        void loadSettings()
    } finally {
      inFlight.current = false
      setRetiring(false)
    }
  }

  return (
    <Panel>
      <section aria-label={approvedCopy.heading}>
        <h2>{approvedCopy.heading}</h2>
        {state === 'loading' ? (
          <DataLoadingState label={provisionalCopy.loading} rows={1} />
        ) : null}
        {state === 'failed' ? (
          <>
            <p role="alert">{loadFailure}</p>
            <Button
              variant="secondary"
              onClick={() => {
                setState('loading')
                void loadSettings()
              }}
            >
              {provisionalCopy.retry}
            </Button>
          </>
        ) : null}
        {read === null ? null : (
          <>
            <form
              onSubmit={(event) => {
                event.preventDefault()
                void save()
              }}
            >
              <Field
                id="mdm-inactive-threshold"
                label={approvedCopy.thresholdLabel}
                hint={provisionalCopy.thresholdHint}
                error={thresholdError}
              >
                <input
                  type="text"
                  inputMode="numeric"
                  autoComplete="off"
                  value={draft}
                  disabled={busy}
                  onChange={(event) => setDraft(event.target.value)}
                />
              </Field>
              <ExclusionEditor
                state={groupsState}
                selected={draftGroups}
                disabled={busy}
                onChange={setDraftGroups}
                onRetry={() => {
                  setGroupsState({ kind: 'loading' })
                  setGroupsAttempt((count) => count + 1)
                }}
              />
              <Button
                type="submit"
                variant="secondary"
                disabled={busy || parsed === null || unchanged}
              >
                {provisionalCopy.save}
              </Button>
            </form>
            {saveFailure === '' ? null : <p role="alert">{saveFailure}</p>}
            <Button
              variant="secondary"
              disabled={busy || stored === 0}
              onClick={() => void review()}
            >
              {approvedCopy.review}
            </Button>
            {reviewFailure === '' ? null : <p role="alert">{reviewFailure}</p>}
            {candidates === null || !candidates.enabled ? null : (
              <>
                {candidates.withheldUnprovenMembership > 0 ? (
                  <p>
                    {provisionalCopy.withheld(
                      candidates.withheldUnprovenMembership,
                    )}
                  </p>
                ) : null}
                {candidates.truncated ? (
                  <p>{provisionalCopy.truncated}</p>
                ) : null}
                <ul aria-label={approvedCopy.review}>
                  {candidates.candidates.map((candidate) => {
                    const id = `mdm-inactive-${candidate.enrolmentId}`
                    return (
                      <li key={candidate.enrolmentId}>
                        <input
                          id={id}
                          type="checkbox"
                          checked={selected.has(candidate.enrolmentId)}
                          disabled={busy}
                          onChange={(event) =>
                            toggle(candidate.enrolmentId, event.target.checked)
                          }
                        />{' '}
                        <label htmlFor={id}>
                          {candidate.platform ??
                            provisionalCopy.platformUnknown}{' '}
                          · {provisionalCopy.days(candidate.inactiveDays)} ·{' '}
                          <code>{candidate.enrolmentId}</code>
                        </label>{' '}
                        <Timestamp
                          value={{
                            kind: 'rfc3339',
                            value: candidate.lastSeenAt,
                          }}
                        />
                      </li>
                    )
                  })}
                </ul>
                <Button
                  variant="destructive"
                  disabled={busy || selected.size === 0}
                  onClick={openConfirm}
                >
                  {approvedCopy.retire}
                </Button>
              </>
            )}
            <p role="status" tabIndex={-1} ref={resultRef}>
              {result === null ? '' : inactiveResultSummary(result)}
            </p>
            {result === null ? null : (
              <ul aria-label={inactiveResultSummary(result)}>
                {result.outcomes.map((outcome) => (
                  <li key={outcome.enrolmentId}>
                    <code>{outcome.enrolmentId}</code>:{' '}
                    {inactiveOutcomeText(outcome)}
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
        <ConfirmWithBlastRadius
          open={confirming}
          title={provisionalCopy.confirmTitle(selected.size)}
          actionLabel={approvedCopy.retire}
          object={{
            kind: approvedCopy.heading,
            name: provisionalCopy.confirmObject(selected.size),
          }}
          blastRadius={provisionalCopy.blastRadius}
          impact={{
            kind: 'irreversible',
            description: provisionalCopy.impactDescription,
            notUndone: provisionalCopy.impactNotUndone,
          }}
          busy={retiring}
          onCancel={closeConfirm}
          onConfirm={() => void confirm()}
        >
          <p>{provisionalCopy.freshSession}</p>
          {retireFailure === '' ? null : <p role="alert">{retireFailure}</p>}
        </ConfirmWithBlastRadius>
      </section>
    </Panel>
  )
}

// Choosing the groups to exclude. It sits inside the threshold form so one Save
// writes both, so Enter in the picker's search box only searches.
function ExclusionEditor({
  state,
  selected,
  disabled,
  onChange,
  onRetry,
}: {
  readonly state: GroupsState
  readonly selected: readonly string[]
  readonly disabled: boolean
  readonly onChange: (identifiers: readonly string[]) => void
  readonly onRetry: () => void
}) {
  if (state.kind === 'loading')
    return <Skeleton label={exclusionCopy.loading} />
  if (state.kind === 'failed')
    return (
      <ErrorState
        message={exclusionCopy.unavailable}
        action={
          <Button variant="outline" size="sm" onClick={onRetry}>
            {exclusionCopy.retry}
          </Button>
        }
      />
    )
  const { groups, complete } = state.choices
  return (
    <>
      <p>{exclusionCopy.hint}</p>
      {complete ? null : (
        <ErrorState
          message={exclusionCopy.partial}
          action={
            <Button variant="outline" size="sm" onClick={onRetry}>
              {exclusionCopy.retry}
            </Button>
          }
        />
      )}
      {groups.length === 0 && selected.length === 0 ? (
        <EmptyState
          title={exclusionCopy.emptyTitle}
          description={exclusionCopy.emptyDescription}
        />
      ) : (
        <div
          onKeyDown={(event) => {
            if (
              event.key === 'Enter' &&
              event.target instanceof HTMLInputElement
            )
              event.preventDefault()
          }}
        >
          <SavedGroupMultiPicker
            label={exclusionCopy.label}
            groups={groups}
            selected={selected}
            onChange={onChange}
            disabled={disabled}
          />
        </div>
      )}
    </>
  )
}
