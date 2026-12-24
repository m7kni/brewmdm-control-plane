import type { MDMFleetEnrolmentDetail } from '../../admin-api'
import { Panel, Table, Timestamp } from '../../components'

type HistoryEvent = NonNullable<
  MDMFleetEnrolmentDetail['enrolmentHistory']
>[number]

const labels: Record<HistoryEvent['kind'], string> = {
  released: 'Released for re-enrolment',
  retired: 'Retired',
  reinstated: 'Fresh profile authenticated after retirement',
  'profile-replaced': 'Previous profile superseded',
  'checked-out': 'Device reported CheckOut',
}

export function EnrolmentHistory({
  detail,
}: {
  readonly detail: MDMFleetEnrolmentDetail
}) {
  return (
    <Panel>
      <h2>Enrolment history</h2>
      <p>
        Server records only. A release or a replacement profile does not confirm
        when the old profile was removed from the device.
      </p>
      {detail.enrolmentHistoryTruncated && (
        <p>Showing the latest events. Older events are not shown.</p>
      )}
      <Table
        caption="Enrolment events"
        rows={detail.enrolmentHistory ?? []}
        rowKey={(row) => `${row.kind}:${row.at}`}
        empty="No previous enrolment events are retained."
        columns={[
          { key: 'kind', header: 'Event', render: (row) => labels[row.kind] },
          {
            key: 'at',
            header: 'Recorded at',
            render: (row) => (
              <Timestamp value={{ kind: 'rfc3339', value: row.at }} />
            ),
          },
        ]}
      />
    </Panel>
  )
}
