import { useCallback, useState } from 'react'
import { Link, useLocation, useParams } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DetailPage,
  EmptyState,
  ErrorState,
  FactList,
  Panel,
  PermissionState,
  Skeleton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
} from '../../lib/console-api-error'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  directoryEndReason,
  directorySourceName,
} from '../fleet/device-directory-presentation'
import {
  useDirectoryPageRead,
  useDirectoryReadOwner,
} from './directory-read-owner'
import {
  createDirectoryUsersClient,
  type DirectoryUser,
  type DirectoryUserDevice,
  type DirectoryUsersClient,
} from './directory-users-api'
import { directoryUsersError } from './DirectoryUsersPage'
import {
  appendRows,
  directoryUserAccount,
  directoryUserName,
  directoryUserStatus,
  splitDevices,
} from './directory-users-presentation'

type LoadState = 'loading' | 'ready' | 'failed' | 'absent'

const defaultClient = createDirectoryUsersClient()

/** One directory user and every device that is or was assigned to them. */
export function DirectoryUserPage({
  client = defaultClient,
}: {
  readonly client?: DirectoryUsersClient
}) {
  const { directoryUserId = '' } = useParams()
  const { owner, onDenied } = useDirectoryReadOwner()
  return (
    <DirectoryUserRecord
      key={`${owner.key}:${directoryUserId}`}
      canRead={owner.canRead}
      onDenied={onDenied}
      directoryUserId={directoryUserId}
      client={client}
    />
  )
}

function DirectoryUserRecord({
  directoryUserId,
  client,
  canRead,
  onDenied,
}: {
  readonly canRead: boolean
  readonly onDenied: () => void
  readonly directoryUserId: string
  readonly client: DirectoryUsersClient
}) {
  const canOpenDevices = useCapability('fleet.read')
  const [user, setUser] = useState<DirectoryUser | null>(null)
  const [devices, setDevices] = useState<readonly DirectoryUserDevice[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const [message, setMessage] = useState('')

  const read = useCallback(
    async (signal: AbortSignal, after?: string) => {
      setState('loading')
      try {
        const page = await client.devices(directoryUserId, after, signal)
        if (signal.aborted) return
        setUser(page.user)
        setDevices((existing) =>
          after === undefined ? page.items : appendRows(existing, page.items),
        )
        setCursor(page.nextCursor)
        setMessage('')
        setState('ready')
      } catch (error) {
        if (signal.aborted) return
        if (
          error instanceof ConsoleAPIError &&
          consoleAPIErrorIsPermission(error)
        ) {
          onDenied()
          return
        }
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 404
        ) {
          setUser(null)
          setDevices([])
          setCursor(null)
          setState('absent')
          return
        }
        setMessage(directoryUsersError(error))
        setState('failed')
      }
    },
    [client, directoryUserId, onDenied],
  )
  const load = useDirectoryPageRead(canRead, read)

  return (
    <DetailPage
      eyebrow={user === null ? undefined : 'Assigned user'}
      title={user === null ? 'Assigned user' : directoryUserName(user)}
      description={user === null ? undefined : directoryUserAccount(user)}
      actions={
        <Button href="/devices/users" variant="ghost">
          Assigned users
        </Button>
      }
      facts={user === null ? undefined : <DirectoryUserFacts user={user} />}
    >
      {canRead ? (
        <>
          {state === 'absent' ? (
            <EmptyState
              title="No such assigned user"
              description="No directory user with a device has this link."
            />
          ) : null}
          {state === 'failed' ? (
            <ErrorState
              message={`The user's devices could not be loaded. ${message}`}
              action={
                <Button variant="outline" size="sm" onClick={() => load()}>
                  Try again
                </Button>
              }
            />
          ) : null}
          {state === 'loading' && user === null ? (
            <Skeleton label="Loading the user's devices" />
          ) : null}
          {user === null ? null : (
            <DirectoryUserDevices
              devices={devices}
              canOpenDevices={canOpenDevices}
            />
          )}
          {user === null || cursor === null ? null : (
            <Button
              variant="secondary"
              disabled={state === 'loading'}
              onClick={() => load(cursor)}
            >
              Load more devices
            </Button>
          )}
        </>
      ) : (
        <PermissionState capability="fleet.metadata.read" />
      )}
    </DetailPage>
  )
}

function DirectoryUserFacts({ user }: { readonly user: DirectoryUser }) {
  const status = directoryUserStatus(user.directoryActive)
  return (
    <FactList
      label="Directory user"
      items={[
        {
          label: 'Directory status',
          value: <Badge tone={status.tone}>{status.label}</Badge>,
        },
        { label: 'User name', value: user.userName },
        { label: 'Directory', value: user.provider },
        { label: 'Directory ID', value: user.subjectId },
      ]}
    />
  )
}

export function DirectoryUserDevices({
  devices,
  canOpenDevices,
}: {
  readonly devices: readonly DirectoryUserDevice[]
  readonly canOpenDevices: boolean
}) {
  const { current, earlier } = splitDevices(devices)
  const { pathname, search } = useLocation()
  const returnTo = `${pathname}${search}`
  return (
    <>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <h2 className="ui-panel__title">Current devices</h2>
          </div>
        </header>
        {current.length === 0 ? (
          <EmptyState
            title="No current device"
            description="No device is assigned to this user now."
          />
        ) : (
          <Table
            caption="Current devices"
            columns={[
              deviceColumn(canOpenDevices, returnTo),
              sourceColumn,
              verifiedColumn,
              startedColumn,
            ]}
            rows={current}
            rowKey={(device) => device.id}
          />
        )}
      </Panel>
      {earlier.length === 0 ? null : (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <h2 className="ui-panel__title">Earlier devices</h2>
            </div>
          </header>
          <Table
            caption="Earlier devices"
            columns={[
              deviceColumn(canOpenDevices, returnTo),
              sourceColumn,
              verifiedColumn,
              startedColumn,
              endedColumn,
              endReasonColumn,
            ]}
            rows={earlier}
            rowKey={(device) => device.id}
          />
        </Panel>
      )}
    </>
  )
}

function deviceColumn(
  canOpen: boolean,
  returnTo: string,
): TableColumn<DirectoryUserDevice> {
  return {
    key: 'deviceName',
    header: 'Device',
    render: (device) => (
      <>
        {canOpen ? (
          <Link
            to={
              device.targetKind === 'enrolment'
                ? deviceRecordHref('enrolment', device.deviceId, 'overview', {
                    returnTo,
                  })
                : deviceRecordHref('agent', device.deviceId, 'attributes', {
                    returnTo,
                  })
            }
          >
            {device.deviceName}
          </Link>
        ) : (
          device.deviceName
        )}
        {device.deviceRetired ? (
          <>
            {' '}
            <Badge tone="neutral">Retired</Badge>
          </>
        ) : null}
      </>
    ),
  }
}

const sourceColumn: TableColumn<DirectoryUserDevice> = {
  key: 'source',
  header: 'Source',
  render: (device) => directorySourceName(device.source),
}

const verifiedColumn: TableColumn<DirectoryUserDevice> = {
  key: 'verified',
  header: 'Match',
  render: (device) => (device.verified ? 'Verified' : 'Not verified'),
}

const startedColumn: TableColumn<DirectoryUserDevice> = {
  key: 'startedAt',
  header: 'From',
  render: (device) => (
    <Timestamp value={{ kind: 'rfc3339', value: device.startedAt }} />
  ),
}

const endedColumn: TableColumn<DirectoryUserDevice> = {
  key: 'endedAt',
  header: 'Until',
  render: (device) =>
    device.endedAt === null ? (
      'Current'
    ) : (
      <Timestamp value={{ kind: 'rfc3339', value: device.endedAt }} />
    ),
}

const endReasonColumn: TableColumn<DirectoryUserDevice> = {
  key: 'endReason',
  header: 'Ended by',
  render: (device) => directoryEndReason(device),
}
