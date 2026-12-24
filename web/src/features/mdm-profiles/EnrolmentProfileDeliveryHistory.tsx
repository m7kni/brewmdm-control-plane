import { useEffect, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Table, Timestamp } from '../../components'
import { AssignmentProfileDownloads } from './AssignmentProfileDownloads'
import { ProfileDownloadButton } from './ProfileDownloadButton'
import {
  listMDMProfileDeliveryHistory,
  type MDMProfileDeliveryHistory,
} from './mdm-profiles-api'

type Read = MDMProfileDeliveryHistory | 'loading' | 'failed'

export function EnrolmentProfileDeliveryHistory({
  enrolmentId,
}: {
  readonly enrolmentId: string
}) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const [scope, setScope] = useState({ sessionIdentity, key: 0 })
  if (scope.sessionIdentity !== sessionIdentity)
    setScope({ sessionIdentity, key: scope.key + 1 })
  if (!hasCapability('operations.read')) return null
  return (
    <History key={`${scope.key}:${enrolmentId}`} enrolmentId={enrolmentId} />
  )
}

function History({ enrolmentId }: { readonly enrolmentId: string }) {
  const [attempt, setAttempt] = useState(0)
  return (
    <section aria-label="Profile delivery history">
      <h2>Profile delivery history</h2>
      <p>
        Server delivery records for this enrolment, not installed-profile
        inventory.
      </p>
      <Receipts
        key={attempt}
        enrolmentId={enrolmentId}
        onRetry={() => setAttempt(attempt + 1)}
      />
    </section>
  )
}

function Receipts({
  enrolmentId,
  onRetry,
}: {
  readonly enrolmentId: string
  readonly onRetry: () => void
}) {
  const [read, setRead] = useState<Read>('loading')
  useEffect(() => {
    let current = true
    void listMDMProfileDeliveryHistory(enrolmentId).then(
      (rows) => {
        if (current) setRead(rows)
      },
      () => {
        if (current) setRead('failed')
      },
    )
    return () => {
      current = false
    }
  }, [enrolmentId])
  if (read === 'loading') return <p role="status">Loading profile deliveries</p>
  if (read === 'failed')
    return (
      <>
        <p role="alert">Profile deliveries could not be loaded.</p>
        <Button variant="secondary" onClick={onRetry}>
          Retry delivery history
        </Button>
      </>
    )
  return (
    <>
      <Table
        caption="Profile deliveries for this enrolment"
        empty="No profile deliveries are recorded for this enrolment."
        rows={read.deliveries}
        rowKey={(row) => row.id ?? `${row.profileId}:${row.requestedAt}`}
        columns={[
          {
            key: 'displayName',
            header: 'Profile',
            render: (row) => row.displayName || row.profileIdentifier,
          },
          {
            key: 'profileId',
            header: 'Profile revision',
            render: (row) => row.profileId ?? 'Not recorded',
          },
          {
            key: 'sentAt',
            header: 'Server dispatch',
            render: (row) =>
              row.sentAt === undefined ? (
                'Not recorded'
              ) : (
                <Timestamp value={{ kind: 'rfc3339', value: row.sentAt }} />
              ),
          },
          {
            key: 'downloadAvailable',
            header: 'Profile file',
            render: (row) =>
              row.downloadAvailable && row.id ? (
                <>
                  {row.downloadEvidence === 'declarative-fetch' && (
                    <div>Fetched by device</div>
                  )}
                  <ProfileDownloadButton
                    enrolmentId={enrolmentId}
                    deliveryId={row.id}
                  />
                </>
              ) : (
                'Download unavailable'
              ),
          },
        ]}
      />
      <AssignmentProfileDownloads
        enrolmentId={enrolmentId}
        files={read.assignmentDownloads}
      />
    </>
  )
}
