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
}: {
  readonly enrolmentId: string
  readonly issue: ProfileDeliveryIssue
  readonly mayRetry: boolean
}) {
  const [result, setResult] = useState<
    'idle' | 'sending' | 'requested' | 'failed'
  >('idle')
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
            setResult('sending')
            try {
              await retryProfileDelivery(enrolmentId, issue)
            } catch {
              setResult('failed')
              return
            }
            setResult('requested')
          }}
        >
          {result === 'sending' ? 'Requesting retry…' : 'Retry'}
        </Button>
      ) : null}
    </div>
  )
}
