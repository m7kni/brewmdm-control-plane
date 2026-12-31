import { Input } from '@m7kni/ui'
import { Link } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import { useCallback, useEffect, useState } from 'react'
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  ListPage,
  PermissionState,
  RefreshButton,
  Skeleton,
  Table,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import {
  directoryListControls,
  type DirectorySortKey,
  useDirectoryPageRead,
  useDirectoryReadOwner,
} from './directory-read-owner'
import {
  createDirectoryUsersClient,
  type DirectoryUser,
  type DirectoryUsersClient,
} from './directory-users-api'
import {
  appendRows,
  directoryUserAccount,
  directoryUserName,
  directoryUserStatus,
} from './directory-users-presentation'

import { MatchingExportButton } from '../export/MatchingExportPanel'

type LoadState = 'loading' | 'ready' | 'failed'

const defaultClient = createDirectoryUsersClient()

/** Devices > Assigned users: the way from a person to their devices. */
export function DirectoryUsersPage({
  client = defaultClient,
}: {
  readonly client?: DirectoryUsersClient
}) {
  const { owner, onDenied } = useDirectoryReadOwner()
  return (
    <DirectoryUsersView
      key={owner.key}
      client={client}
      session={owner.canRead ? owner.session : null}
      onDenied={onDenied}
    />
  )
}

function DirectoryUsersView({
  client,
  session,
  onDenied,
}: {
  readonly client: DirectoryUsersClient
  readonly session: object | null
  readonly onDenied: () => void
}) {
  const canOpenDevices = useCapability('fleet.read')
  const canAssign = useCapability('fleet.metadata.manage')
  const canRead = session !== null
  const saved =
    session === null ? undefined : directoryListControls.get(session)
  const [draft, setDraft] = useState(saved?.search ?? '')
  const [search, setSearch] = useState(saved?.search ?? '')
  const [sort, setSort] = useState<TableSort<DirectorySortKey> | null>(
    saved?.sort ?? null,
  )
  useEffect(() => {
    if (session !== null) directoryListControls.set(session, { search, sort })
  }, [session, search, sort])
  const [users, setUsers] = useState<readonly DirectoryUser[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const [message, setMessage] = useState('')

  const read = useCallback(
    async (signal: AbortSignal, after?: string) => {
      setState('loading')
      try {
        const page = await client.search(search, after, signal)
        if (signal.aborted) return
        setUsers((existing) =>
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
        if (after === undefined) {
          setUsers([])
          setCursor(null)
        }
        setMessage(directoryUsersError(error))
        setState('failed')
      }
    },
    [client, onDenied, search],
  )
  const load = useDirectoryPageRead(canRead, read)
  useEffect(() => {
    const next = draft.trim()
    if (next === search) return
    const timer = window.setTimeout(() => setSearch(next), 250)
    return () => window.clearTimeout(timer)
  }, [draft, search])

  return (
    <ListPage
      eyebrow="Devices"
      title="Assigned users"
      description="Find a directory user and the devices assigned to them."
      about={
        <p>
          The list holds the directory users who have, or have had, a device
          assigned. A custodian label is not a directory user and is not listed.
          Sorting applies to loaded users only.
        </p>
      }
      filters={
        canRead ? (
          <FilterBar label="Assigned user filters">
            <Field id="directory-users-search" label="Search users">
              <Input
                type="search"
                value={draft}
                autoComplete="off"
                onChange={(event) => setDraft(event.target.value)}
              />
            </Field>
          </FilterBar>
        ) : undefined
      }
      toolbarActions={
        canRead ? (
          <>
            <MatchingExportButton
              input={{
                model: 'people',
                peopleSearch: search,
                columns: directoryUserColumns.map(({ key }) => key),
              }}
            />
            <RefreshButton onClick={() => load()} />
          </>
        ) : undefined
      }
    >
      {canRead ? (
        <>
          {state === 'failed' ? (
            <ErrorState
              message={`Assigned users could not be loaded. ${message}`}
              action={
                <Button variant="outline" size="sm" onClick={() => load()}>
                  Try again
                </Button>
              }
            />
          ) : null}
          {state === 'loading' && users.length === 0 ? (
            <Skeleton label="Loading assigned users" />
          ) : null}
          {state === 'ready' && users.length === 0 ? (
            <EmptyState
              action={
                search && search === draft.trim() ? (
                  <Button variant="secondary" onClick={() => setDraft('')}>
                    Clear search
                  </Button>
                ) : search === '' && canOpenDevices ? (
                  <Link to={consoleHref('fleet')}>Open All devices</Link>
                ) : undefined
              }
              title={
                search === ''
                  ? 'No assigned users'
                  : 'No matching assigned users'
              }
              description={
                search === ''
                  ? canAssign && canOpenDevices
                    ? 'Assign a device to a directory user from its device record.'
                    : 'Directory users appear here after a device has been assigned to them.'
                  : 'No directory user with an assignment matches this search.'
              }
            />
          ) : null}
          {users.length > 0 ? (
            <Table
              caption="Assigned users"
              columns={directoryUserColumns}
              rows={
                sort === null
                  ? users
                  : [...users].sort(
                      (left, right) =>
                        (sort.direction === 'ascending' ? 1 : -1) *
                        compareUsers(left, right, sort.key),
                    )
              }
              sort={sort}
              onSortChange={setSort}
              rowKey={(user) => user.id}
              rowHref={(user) =>
                consoleHref('directory-user-detail', {
                  directoryUserId: user.id,
                })
              }
              busy={state === 'loading'}
            />
          ) : null}
          {cursor === null ? null : (
            <Button
              variant="secondary"
              disabled={state === 'loading'}
              onClick={() => load(cursor)}
            >
              Load more users
            </Button>
          )}
        </>
      ) : (
        <PermissionState capability="fleet.metadata.read" />
      )}
    </ListPage>
  )
}

function compareUsers(
  left: DirectoryUser,
  right: DirectoryUser,
  key: DirectorySortKey,
): number {
  switch (key) {
    case 'currentDevices':
      return left.currentDevices - right.currentDevices
    case 'displayName':
      return directoryUserName(left).localeCompare(directoryUserName(right))
    case 'userName':
      return directoryUserAccount(left).localeCompare(
        directoryUserAccount(right),
      )
    case 'directoryActive':
      return directoryUserStatus(left.directoryActive).label.localeCompare(
        directoryUserStatus(right.directoryActive).label,
      )
  }
}

export const directoryUserColumns: readonly TableColumn<
  DirectoryUser,
  DirectorySortKey
>[] = [
  {
    key: 'displayName',
    sortKey: 'displayName',
    header: 'Name',
    primary: true,
    render: (user) => directoryUserName(user),
  },
  {
    key: 'userName',
    sortKey: 'userName',
    header: 'Account',
    render: (user) => directoryUserAccount(user),
  },
  {
    key: 'directoryActive',
    sortKey: 'directoryActive',
    header: 'Directory status',
    render: (user) => {
      const status = directoryUserStatus(user.directoryActive)
      return <Badge tone={status.tone}>{status.label}</Badge>
    },
  },
  {
    key: 'currentDevices',
    sortKey: 'currentDevices',
    header: 'Current devices',
    render: (user) => user.currentDevices,
  },
]

export function directoryUsersError(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'The browser could not complete the request.'
}
