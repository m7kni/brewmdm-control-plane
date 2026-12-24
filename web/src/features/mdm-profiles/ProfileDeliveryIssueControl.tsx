import { useState } from 'react'
import { Button, Timestamp } from '../../components'
import {
  canRetryProfileDelivery,
  retryProfileDelivery,
  type ProfileDeliveryIssue,
} from './mdm-profiles-api'

export function ProfileDeliveryIssueControl({
  enrolmentId,
  issue,
  mayRetry,
  onRetrying,
}: {
  readonly enrolmentId: string
  readonly issue: ProfileDeliveryIssue
  readonly mayRetry: boolean
  readonly onRetrying?: (sending: boolean) => void
}) {
  // A new read can report another refusal even for the same action.
  const [feedback, setFeedback] = useState<{
    issue: ProfileDeliveryIssue
    result: 'sending' | 'requested' | 'failed'
  } | null>(null)
  const result = feedback?.issue === issue ? feedback.result : 'idle'
  const state = result === 'requested' ? 'pending' : issue.state
  const label = {
    parked: 'Parked',
    failed: 'Failed',
    pending: 'Pending',
    resolved: 'No longer blocked by this refusal',
  }[state]
  return (
    <div>
      <p className="m-0">
        {label} ({issue.action.replaceAll('_', ' ')})
      </p>
      <p className="m-0 text-sm text-ink-muted">
        Last device response: {issue.status}
        {issue.errorCode === undefined
          ? null
          : `, Apple error ${issue.errorCode}`}
        {' · '}
        <Timestamp value={{ kind: 'rfc3339', value: issue.observedAt }} />
      </p>
      {result === 'requested' ? (
        <p role="status" className="m-0 text-sm">
          Retry requested.
        </p>
      ) : null}
      {result === 'failed' ? (
        <p role="alert" className="m-0 text-sm">
          Retry was not confirmed. Refresh the delivery evidence before trying
          again.
        </p>
      ) : null}
      {mayRetry && canRetryProfileDelivery(issue) && result !== 'requested' ? (
        <Button
          size="sm"
          variant="secondary"
          disabled={result === 'sending' || result === 'failed'}
          onClick={async () => {
            onRetrying?.(true)
            setFeedback({ issue, result: 'sending' })
            try {
              await retryProfileDelivery(enrolmentId, issue)
              setFeedback({ issue, result: 'requested' })
            } catch {
              setFeedback({ issue, result: 'failed' })
            } finally {
              onRetrying?.(false)
            }
          }}
        >
          {result === 'sending' ? 'Requesting retry…' : 'Retry'}
        </Button>
      ) : null}
    </div>
  )
}
