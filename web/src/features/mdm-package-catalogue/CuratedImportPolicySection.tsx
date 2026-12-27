import { NativeSelect } from '@m7kni/ui'
import {
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { OwnerApiError } from '../../admin-api'
import { Button, CreateDialog, Field } from '../../components'
import { AccessMessage } from '../access/access-presentation'
import { consoleAPIErrorIsStepUp } from '../../lib/console-api-error'
import type {
  CuratedImportPolicy,
  CuratedTitle,
  PackageCatalogueAPI,
} from './package-catalogue-api'

const policyLabels = {
  manual: 'Manual approval',
  'follow-latest': 'Follow latest verified release',
} as const

type Policy = CuratedImportPolicy['policy']

const promotionImpact =
  'Assignments that follow the active revision and self-service offers that follow it use the promoted revision. Future one-off installs that select the active revision use it too. Fixed assignments and offers keep their chosen revision. Deliveries already issued keep their original revision.'

export function CuratedImportPolicySection({
  api,
  itemId,
  title,
  hasBaseline,
  canEdit,
  canImport,
  busy,
  refreshToken,
  sessionIdentity,
  onImport,
  onRefresh,
}: {
  readonly api: PackageCatalogueAPI
  readonly itemId: string
  readonly title: CuratedTitle | undefined
  readonly hasBaseline: boolean
  readonly canEdit: boolean
  readonly canImport: boolean
  readonly busy: boolean
  readonly refreshToken: number
  readonly sessionIdentity: object
  readonly onImport: (titleId: string) => void
  readonly onRefresh: () => void
}) {
  const headingId = useId()
  const selectId = useId()
  // Read even without a current feed: the service may still hold consent for
  // a title that is no longer shipped. Write withdrawal with that saved ID.
  const scope = useMemo(
    () => ({ api, itemId, sessionIdentity, canEdit }),
    [api, itemId, sessionIdentity, canEdit],
  )
  const [retry, setRetry] = useState(0)
  const request = useMemo(
    () => ({ scope, refreshToken, retry }),
    [scope, refreshToken, retry],
  )
  const [result, setResult] = useState<{
    readonly request: typeof request
    readonly value: CuratedImportPolicy | 'failed'
    readonly showWithoutFeed: boolean
  } | null>(null)
  const current = result?.request === request ? result.value : null
  const policy = current === 'failed' ? null : current
  const [draft, setDraft] = useState<{
    readonly request: typeof request
    readonly titleId: string | undefined
    readonly choice: Policy | ''
  } | null>(null)
  const [feedback, setFeedback] = useState<{
    readonly scope: typeof scope
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const [error, setError] = useState<string | null>(null)
  const pending = useRef(false)
  const [saving, setSaving] = useState(false)
  const liveRequest = useRef<typeof request | null>(null)
  useLayoutEffect(() => {
    liveRequest.current = canEdit ? request : null
    return () => {
      liveRequest.current = null
    }
  }, [canEdit, request])
  useEffect(() => {
    let live = true
    void request.scope.api.readCuratedPolicy(request.scope.itemId).then(
      (value) => {
        if (live)
          setResult({
            request,
            value,
            showWithoutFeed: value.policy === 'follow-latest',
          })
      },
      () => {
        if (live)
          setResult((previous) => ({
            request,
            value: 'failed',
            showWithoutFeed:
              previous?.request.scope === request.scope &&
              previous.showWithoutFeed,
          }))
      },
    )
    return () => {
      live = false
    }
  }, [request])

  const notice = feedback?.scope === scope ? feedback : null
  const following = policy?.policy === 'follow-latest'
  const next = following ? 'manual' : 'follow-latest'
  const targetTitle = following ? policy.curatedTitleId : title?.id
  const mayChange =
    canEdit &&
    policy !== null &&
    targetTitle !== undefined &&
    (following || hasBaseline)
  const open =
    mayChange && draft?.request === request && draft.titleId === targetTitle
  const importTitle =
    title !== undefined &&
    (!following || (hasBaseline && policy.curatedTitleId === title.id))
      ? title.id
      : null
  const submit = async () => {
    if (
      !open ||
      busy ||
      pending.current ||
      policy === null ||
      targetTitle === undefined ||
      draft?.choice !== next
    )
      return
    pending.current = true
    setSaving(true)
    setError(null)
    try {
      // The existing console request wrapper handles step-up in place and
      // replays this exact body. The change ID still binds the Owner's choice.
      const value = await api.setCuratedPolicy(
        itemId,
        next,
        targetTitle,
        policy.policyChangeId,
      )
      if (liveRequest.current !== request) return
      setResult({
        request,
        value,
        showWithoutFeed: value.policy === 'follow-latest',
      })
      setDraft(null)
      setFeedback({
        scope,
        text: 'Policy saved.',
        failed: false,
      })
      onRefresh()
    } catch (cause) {
      if (liveRequest.current !== request) return
      if (
        cause instanceof OwnerApiError &&
        cause.failure !== null &&
        consoleAPIErrorIsStepUp(cause.failure)
      ) {
        setError('Fresh confirmation is required. The policy was not saved.')
        return
      }
      const status = cause instanceof OwnerApiError ? cause.status : null
      setDraft(null)
      setFeedback({
        scope,
        failed: true,
        text:
          status === 409
            ? 'The change conflicted with the current item or policy. Review the current policy before choosing again.'
            : status === 403
              ? 'The server refused this change. Only an Owner or Admin with fresh operations.create authority can change the policy.'
              : 'The save could not be confirmed. Review the current policy before choosing again.',
      })
      setRetry((n) => n + 1)
      onRefresh()
    } finally {
      pending.current = false
      setSaving(false)
    }
  }

  const savedPolicyMayExist =
    result?.request.scope === scope && result.showWithoutFeed
  if (title === undefined && !savedPolicyMayExist && notice === null)
    return null
  return (
    <section aria-labelledby={headingId}>
      <h3 id={headingId}>Curated import policy</h3>
      {notice !== null && (
        <AccessMessage failed={notice.failed}>{notice.text}</AccessMessage>
      )}
      {policy === null ? (
        current === 'failed' ? (
          <>
            <p>
              Current policy could not be read. Reviewed imports are unavailable
              until the policy is known.
            </p>
            <Button variant="secondary" onClick={() => setRetry((n) => n + 1)}>
              Retry policy
            </Button>
          </>
        ) : (
          <p>Reading the current policy…</p>
        )
      ) : (
        <>
          <p>
            Current policy: {policyLabels[policy.policy]}
            {following
              ? ` (${title !== undefined && title.id === policy.curatedTitleId ? title.displayName : policy.curatedTitleId})`
              : ''}
            .
          </p>
          <p>
            {following
              ? 'A reviewed import can approve and promote a strictly newer verified release with fresh authority.'
              : 'With manual approval, reviewed imports stage revisions for approval and promotion.'}
          </p>
          {following && <p>{promotionImpact}</p>}
          {following && importTitle === null && (
            <p>
              {!hasBaseline
                ? 'Promote a verified revision before importing again with this policy.'
                : 'The saved reviewed feed is unavailable. You can still withdraw consent.'}
            </p>
          )}
          {!following && title !== undefined && !hasBaseline && (
            <p>
              Promote a verified revision first to make this item eligible to
              follow new releases.
            </p>
          )}
        </>
      )}
      {mayChange && (
        <Button
          variant="secondary"
          disabled={busy || saving}
          onClick={() => {
            setDraft({ request, titleId: targetTitle, choice: '' })
            setError(null)
            setFeedback(null)
          }}
        >
          Change curated import policy
        </Button>
      )}
      {title !== undefined &&
        canImport &&
        (policy === null || importTitle !== null) && (
          <>
            <p>
              The server applies the policy in force at import time. Follow
              latest can approve and promote a newer verified release. Checking
              upstream metadata alone never does either.
            </p>
            <Button
              variant="secondary"
              disabled={
                busy || saving || policy === null || importTitle === null
              }
              onClick={() => {
                if (
                  policy !== null &&
                  importTitle !== null &&
                  !busy &&
                  !pending.current
                )
                  onImport(importTitle)
              }}
            >
              Check and import latest release
            </Button>
          </>
        )}
      <CreateDialog
        open={open}
        title="Change curated import policy"
        description={
          targetTitle === undefined
            ? undefined
            : `Reviewed title: ${title?.id === targetTitle ? title.displayName : targetTitle}. This is an item-wide choice.`
        }
        submitLabel="Save policy"
        submitDisabled={busy || draft?.choice !== next}
        busy={saving}
        error={error}
        onClose={() => setDraft(null)}
        onSubmit={() => void submit()}
      >
        <Field id={selectId} label="New policy">
          <NativeSelect
            value={draft?.choice ?? ''}
            disabled={saving}
            onChange={(event) =>
              setDraft({
                request,
                titleId: targetTitle,
                choice: event.target.value === next ? next : '',
              })
            }
          >
            <option value="">Choose a policy</option>
            <option value={next}>{policyLabels[next]}</option>
          </NativeSelect>
        </Field>
        <p>{promotionImpact}</p>
        <p>
          With Follow latest verified release, the server downloads and stages
          newer verified packages on schedule. Scheduled checks never approve or
          promote. Custom sources and uploads still need manual approval and
          promotion. Saving this choice does not import a package or undo a
          promotion.
        </p>
      </CreateDialog>
    </section>
  )
}
