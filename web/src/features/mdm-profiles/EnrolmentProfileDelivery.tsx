import { useLivePage } from '../../lib/use-live-page'
import { useEffect, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataErrorState,
  DataLoadingState,
  Panel,
  Table,
} from '../../components'
import {
  listProfileDeliveryIssues,
  type ProfileDeliveryIssue,
} from './mdm-profiles-api'
import { ProfileDeliveryIssueControl } from './ProfileDeliveryIssueControl'

type DeliveryRead =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'loaded'
      readonly issues: readonly ProfileDeliveryIssue[]
    }

export function EnrolmentProfileDelivery({
  enrolmentId,
}: {
  readonly enrolmentId: string
}) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const [scope, setScope] = useState({ sessionIdentity, key: 0 })
  const [attempt, setAttempt] = useState(0)
  if (scope.sessionIdentity !== sessionIdentity) {
    setScope({ sessionIdentity, key: scope.key + 1 })
  }
  if (!hasCapability('operations.read')) {
    return (
      <Panel>
        <h2>Profile delivery</h2>
        <p>Profile delivery evidence requires Operations read access.</p>
      </Panel>
    )
  }
  return (
    <Panel>
      <h2>Profile delivery</h2>
      <p>Actions on this enrolment with a recorded device refusal.</p>
      <EnrolmentDeliveryRead
        key={`${enrolmentId}:${scope.key}:${attempt}`}
        enrolmentId={enrolmentId}
        mayRetry={hasCapability('operations.create')}
        onRefresh={() => setAttempt((value) => value + 1)}
      />
    </Panel>
  )
}

function EnrolmentDeliveryRead({
  enrolmentId,
  mayRetry,
  onRefresh,
}: {
  readonly enrolmentId: string
  readonly mayRetry: boolean
  readonly onRefresh: () => void
}) {
  const [retrying, setRetrying] = useState(0)
  const [read, setRead] = useState<DeliveryRead>({ kind: 'loading' })
  const {
    status: liveStatus,
    received,
    invalidate,
  } = useLivePage(
    read.kind === 'loaded' && retrying === 0,
    (options) => listProfileDeliveryIssues(enrolmentId, options),
    (issues) => setRead({ kind: 'loaded', issues }),
    () => setRead({ kind: 'failed' }),
    enrolmentId,
  )
  useEffect(() => {
    let active = true
    void listProfileDeliveryIssues(enrolmentId).then(
      (issues) => {
        if (active) {
          received()
          setRead({ kind: 'loaded', issues })
        }
      },
      () => {
        if (active) setRead({ kind: 'failed' })
      },
    )
    return () => {
      active = false
    }
  }, [enrolmentId, received])
  if (read.kind === 'loading') {
    return (
      <DataLoadingState label="Loading profile delivery evidence" rows={2} />
    )
  }
  const refresh = (
    <Button variant="secondary" disabled={retrying > 0} onClick={onRefresh}>
      Refresh profile delivery
    </Button>
  )
  if (read.kind === 'failed') {
    return (
      <>
        {refresh}
        <DataErrorState
          subject="profile delivery evidence"
          unchanged="Nothing was changed."
        />
      </>
    )
  }
  return (
    <>
      {refresh}
      {liveStatus && <p>{liveStatus}</p>}
      <Table
        caption="Profile delivery actions with device refusals"
        empty="No current profile actions have a recorded refusal."
        rows={read.issues}
        rowKey={(issue) => issue.actionId}
        columns={[
          {
            key: 'profileIdentifier',
            header: 'Profile identifier',
            render: (issue) => <code>{issue.profileIdentifier}</code>,
          },
          {
            key: 'state',
            header: 'Delivery state and last device response',
            render: (issue) => (
              <ProfileDeliveryIssueControl
                enrolmentId={enrolmentId}
                issue={issue}
                mayRetry={mayRetry}
                onRetrying={(sending) => {
                  invalidate()
                  setRetrying((count) => count + (sending ? 1 : -1))
                }}
              />
            ),
          },
        ]}
      />
    </>
  )
}
