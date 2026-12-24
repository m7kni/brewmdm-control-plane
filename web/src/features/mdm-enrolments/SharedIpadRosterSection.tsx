import type { SharedIpadRoster, SharedIpadRosterUser } from '../../admin-api'
import { Panel, Table, Timestamp } from '../../components'

type SharedIpadRosterRow = SharedIpadRosterUser & { readonly position: number }

function reportedBoolean(value: boolean | undefined) {
  return value === undefined ? 'Not reported' : value ? 'Yes' : 'No'
}

export function SharedIpadRosterSection({
  roster,
}: {
  readonly roster: SharedIpadRoster
}) {
  return (
    <Panel>
      <h2>Shared iPad roster</h2>
      {roster.users === null ? (
        <p>No valid roster has been observed.</p>
      ) : (
        <>
          <p>
            Last observed:{' '}
            <Timestamp value={{ kind: 'rfc3339', value: roster.observedAt }} />.
            This is not live login or sync status.
          </p>
          {roster.users.length === 0 ? (
            <p>The device reported no resident users.</p>
          ) : (
            <Table<SharedIpadRosterRow>
              caption="Resident users at last observation"
              rows={roster.users.map((user, position) => ({
                ...user,
                position,
              }))}
              rowKey={({ position }) => `${roster.observedAt}/${position}`}
              columns={[
                {
                  key: 'userName',
                  header: 'User name',
                  render: ({ userName }) => userName,
                },
                {
                  key: 'isLoggedIn',
                  header: 'Logged in',
                  render: ({ isLoggedIn }) => reportedBoolean(isLoggedIn),
                },
                {
                  key: 'hasDataToSync',
                  header: 'Data to sync',
                  render: ({ hasDataToSync }) => reportedBoolean(hasDataToSync),
                },
                {
                  key: 'dataQuotaBytes',
                  header: 'Quota (bytes)',
                  render: ({ dataQuotaBytes }) =>
                    dataQuotaBytes ?? 'Not reported',
                },
                {
                  key: 'dataUsedBytes',
                  header: 'Used (bytes)',
                  render: ({ dataUsedBytes }) =>
                    dataUsedBytes ?? 'Not reported',
                },
              ]}
            />
          )}
        </>
      )}
    </Panel>
  )
}
