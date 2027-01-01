import { useId, useState } from 'react'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import type { HomebrewBreachReview } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field, IdentifierCopy, Timestamp } from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { ownerApi, presentation } from './device-detail-shared'

const presenceLabels = {
  installed: 'Installed',
  'not-installed': 'Absent from inventory',
  unknown: 'Unknown',
} as const

type ReviewState =
  | { readonly status: 'closed' }
  | { readonly status: 'loading' }
  | { readonly status: 'failed'; readonly message: string }
  | { readonly status: 'ready'; readonly review: HomebrewBreachReview }

function httpStatus(error: unknown) {
  const failure = toConsoleAPIError(error)
  return failure?.cause.kind === 'http-status' ? failure.cause.status : null
}

export function ReviewHomebrewBreach({
  deviceId,
  onRefresh,
}: {
  readonly deviceId: string
  readonly onRefresh: () => Promise<void>
}) {
  const { hasAdministrativeCapability } = useCapabilities()
  const reasonId = useId()
  const [state, setState] = useState<ReviewState>({ status: 'closed' })
  const [reason, setReason] = useState('')
  const [message, setMessage] = useState('')
  const [submitting, setSubmitting] = useState(false)
  if (!hasAdministrativeCapability('fleet.read')) return null

  async function load() {
    setState({ status: 'loading' })
    try {
      const review = await ownerApi.reviewHomebrewBreach(deviceId)
      setState({ status: 'ready', review })
    } catch (error) {
      setState({
        status: 'failed',
        message:
          httpStatus(error) === 404
            ? 'There is no active Homebrew breach to review.'
            : 'The Homebrew breach could not be loaded.',
      })
    }
  }

  const trimmedReason = reason.trim()
  const reasonIsValid =
    trimmedReason.length > 0 &&
    new TextEncoder().encode(trimmedReason).length <=
      adminLimits.homebrewClearanceReasonUtf8Bytes &&
    !/\p{Cc}/u.test(trimmedReason)

  async function clear(review: HomebrewBreachReview) {
    if (submitting || !reasonIsValid) return
    setSubmitting(true)
    setMessage('')
    try {
      await ownerApi.clearHomebrewBreach(
        deviceId,
        review.executionId,
        trimmedReason,
      )
      setReason('')
      setState({ status: 'closed' })
      await onRefresh()
    } catch (error) {
      if (httpStatus(error) === 409) {
        setReason('')
        setMessage(
          'The active breach changed. Review the latest run before clearing it.',
        )
        await load()
      } else {
        setMessage('The breach could not be cleared. Try again.')
      }
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <>
      <Button
        variant="secondary"
        onClick={() => {
          setMessage('')
          void load()
        }}
      >
        Review breach
      </Button>
      <CreateDrawer
        open={state.status !== 'closed'}
        title="Review Homebrew breach"
        busy={submitting || state.status === 'loading'}
        dirty={trimmedReason !== ''}
        onClose={() => {
          setState({ status: 'closed' })
          setReason('')
        }}
      >
        {message === '' ? null : <p role="status">{message}</p>}
        {state.status === 'loading' ? (
          <p role="status">Loading breach…</p>
        ) : null}
        {state.status === 'failed' ? (
          <>
            <p role="alert">{state.message}</p>
            <Button variant="secondary" onClick={() => void load()}>
              Refresh review
            </Button>
          </>
        ) : null}
        {state.status === 'ready' ? (
          <form
            onSubmit={(event) => {
              event.preventDefault()
              void clear(state.review)
            }}
          >
            <BreachReviewEvidence review={state.review} />
            <Field id={reasonId} label="Reason for clearance">
              <input
                id={reasonId}
                required
                value={reason}
                disabled={submitting}
                aria-invalid={reason !== '' && !reasonIsValid}
                onChange={(event) => setReason(event.target.value)}
              />
            </Field>
            <Button type="submit" disabled={!reasonIsValid || submitting}>
              {submitting ? 'Clearing…' : 'Clear reviewed breach'}
            </Button>
          </form>
        ) : null}
      </CreateDrawer>
    </>
  )
}

function BreachReviewEvidence({
  review,
}: {
  readonly review: HomebrewBreachReview
}) {
  return (
    <>
      <dl className="fleet-summary">
        <div>
          <dt>Reviewed run</dt>
          <dd>
            {presentation(review.operation)} {review.targetIdentity}
          </dd>
          <dd>
            <IdentifierCopy
              variant="ghost"
              label="execution ID"
              value={review.executionId}
            />
          </dd>
        </div>
        <div>
          <dt>Outcome</dt>
          <dd>{presentation(review.outcome)}</dd>
        </div>
        <div>
          <dt>Report time</dt>
          <dd>
            <Timestamp value={{ kind: 'rfc3339', value: review.acceptedAt }} />
          </dd>
        </div>
        <div>
          <dt>Status after clearance</dt>
          <dd>{presentation(review.statusAfterClearance)}</dd>
        </div>
      </dl>
      <h3>Unexpected changes</h3>
      {review.inventoryCollectedAt === null ? (
        <p>Package presence is unknown until a new inventory is collected.</p>
      ) : (
        <p>
          Inventory collected{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: review.inventoryCollectedAt }}
          />
        </p>
      )}
      {review.changes.length === 0 ? (
        <p>The run recorded no individual package changes.</p>
      ) : (
        <ul>
          {review.changes.map((change) => (
            <li key={`${change.kind}:${change.identity}`}>
              {change.identity} · {presentation(change.changeKind)} ·{' '}
              {presenceLabels[change.presence]}
            </li>
          ))}
        </ul>
      )}
      <h3>Smart group changes</h3>
      {review.smartGroupChanges.some(
        (group) => group.change === 'unavailable',
      ) ? (
        <p>
          Directory data is unavailable. Membership may change for the groups
          marked below. You can still clear the reviewed breach.
        </p>
      ) : null}
      {review.smartGroupChanges.length === 0 ? (
        <p>No membership changes expected from the clearance.</p>
      ) : (
        <ul>
          {review.smartGroupChanges.map((group) => (
            <li key={group.groupId}>
              {group.change === 'unavailable'
                ? `${group.groupName} · Membership prediction unavailable`
                : `${presentation(group.change)} ${group.groupName}`}
            </li>
          ))}
        </ul>
      )}
      <p>
        Clearing the breach updates compliance. It does not uninstall packages.
      </p>
    </>
  )
}
