import { Button, Input } from '@m7kni/ui'
import { useContext, useEffect, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { CapabilityContext } from '../../auth/CapabilityContext'
import {
  Badge,
  Field,
  Panel,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  createAccessApiClient,
  type AccessUserPage,
} from '../access/access-api'
import {
  directoryActions,
  directoryEndReason,
  directoryHolderName,
  directorySourceName,
  directoryUserNameInput,
  summariseDirectory,
  type DirectoryAssignment,
  type DirectoryChange,
  type DirectoryView,
} from './device-directory-presentation'

// DeviceDirectoryPanel shows who holds a device according to the directory.
// An operator who may manage the device can assign it to a directory user,
// mark it shared or clear it. A typed custodian label is a separate, advisory
// panel and never replaces a verified directory assignment.
export function DeviceDirectoryPanel({
  directory,
  canManage = false,
  onChange,
  message = '',
}: {
  readonly directory: DirectoryView
  /** Shows the assign, share and clear controls. */
  readonly canManage?: boolean
  readonly onChange?: (change: DirectoryChange) => Promise<boolean>
  /** A failure from the last change, shown beside the controls. */
  readonly message?: string
}) {
  const capabilities = useContext(CapabilityContext)
  const mayOpenUser =
    capabilities !== null &&
    consoleLinkVisible('directory-user-detail', capabilities)
  const [userName, setUserName] = useState('')
  const [busy, setBusy] = useState(false)
  const actions = directoryActions(directory)
  const typed = directoryUserNameInput(userName)
  async function submit(change: DirectoryChange) {
    if (onChange === undefined) return
    setBusy(true)
    try {
      const saved = await onChange(change)
      if (saved && change.action === 'assign') setUserName('')
    } finally {
      setBusy(false)
    }
  }
  function assign(event: FormEvent) {
    event.preventDefault()
    if (typed !== null) void submit({ action: 'assign', userName: typed })
  }
  const summary = summariseDirectory(directory)
  const columns: readonly TableColumn<DirectoryAssignment>[] = [
    {
      key: 'kind',
      header: 'Holder',
      render: (item) =>
        mayOpenUser ? (
          <DirectoryHolder assignment={item} />
        ) : (
          directoryHolderName(item)
        ),
    },
    {
      key: 'source',
      header: 'Source',
      render: (item) => directorySourceName(item.source),
    },
    {
      key: 'startedAt',
      header: 'From',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.startedAt }} />
      ),
    },
    {
      key: 'endedAt',
      header: 'Until',
      render: (item) =>
        item.endedAt === null ? (
          'Current'
        ) : (
          <Timestamp value={{ kind: 'rfc3339', value: item.endedAt }} />
        ),
    },
    {
      key: 'endReason',
      header: 'Ended by',
      render: (item) => directoryEndReason(item),
    },
  ]
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Directory</p>
          <h2 className="ui-panel__title">Assigned user</h2>
        </div>
      </header>
      <p data-testid="device-directory-holder">
        <Badge tone={summary.tone}>{summary.title}</Badge>
      </p>
      <p data-testid="device-directory-detail">{summary.detail}</p>
      {mayOpenUser && directory.current?.directoryUserId ? (
        <p>
          <Link
            to={consoleHref('directory-user-detail', {
              directoryUserId: directory.current.directoryUserId,
            })}
          >
            Show this user's devices
          </Link>
        </p>
      ) : null}
      {!canManage && message !== '' ? <p>{message}</p> : null}
      {canManage && onChange !== undefined ? (
        <>
          {actions.assign &&
          capabilities?.hasCapability('access.read', 'fleet') &&
          !capabilities.deviceGroupScoped ? (
            <DirectoryUserSearch
              session={capabilities.sessionIdentity}
              busy={busy}
              onChoose={setUserName}
            />
          ) : null}
          <form onSubmit={assign}>
            <Field id="device-directory-user-name" label="Directory user name">
              <Input
                value={userName}
                disabled={busy}
                onChange={(event) => setUserName(event.target.value)}
                autoComplete="off"
              />
            </Field>
            <Button
              type="submit"
              disabled={busy || !actions.assign || typed === null}
            >
              Assign to user
            </Button>
            {actions.shared ? (
              <Button
                variant="outline"
                type="button"
                disabled={busy}
                onClick={() => void submit({ action: 'shared' })}
              >
                Mark as shared
              </Button>
            ) : null}
            {actions.clear ? (
              <Button
                variant="outline"
                type="button"
                disabled={busy}
                onClick={() => void submit({ action: 'clear' })}
              >
                Clear assignment
              </Button>
            ) : null}
            {message === '' ? null : (
              <p role="alert" data-testid="device-directory-error">
                {message}
              </p>
            )}
          </form>
        </>
      ) : null}
      {directory.history.length > 0 ? (
        <Table
          caption="Earlier directory assignments"
          columns={columns}
          rows={directory.history}
          rowKey={(item) => item.id}
        />
      ) : null}
    </Panel>
  )
}

function DirectoryHolder({
  assignment,
}: {
  readonly assignment: DirectoryAssignment
}) {
  const name = directoryHolderName(assignment)
  return assignment.directoryUserId === null ? (
    name
  ) : (
    <Link
      to={consoleHref('directory-user-detail', {
        directoryUserId: assignment.directoryUserId,
      })}
    >
      {name}
    </Link>
  )
}

interface DirectorySearch {
  readonly session: object
  readonly query: string
  readonly cursor?: string
}

// A search result supplies only the spelling. The assignment writer resolves
// the user name again and refuses a missing or ambiguous match.
function DirectoryUserSearch({
  session,
  busy,
  onChoose,
}: {
  readonly session: object
  readonly busy: boolean
  readonly onChoose: (userName: string) => void
}) {
  const [search, setSearch] = useState<DirectorySearch>()
  const [result, setResult] = useState<{
    readonly request: DirectorySearch
    readonly page: AccessUserPage | null
  }>()
  const request = search?.session === session ? search : undefined
  useEffect(() => {
    if (!request?.query.trim()) return
    let current = true
    const timer = setTimeout(() => {
      void createAccessApiClient()
        .listUsers({
          directory: 'active',
          state: 'active',
          search: request.query.trim(),
          cursor: request.cursor,
        })
        .then(
          (page) => {
            if (current) setResult({ request, page })
          },
          () => {
            if (current) setResult({ request, page: null })
          },
        )
    }, 250)
    return () => {
      current = false
      clearTimeout(timer)
    }
  }, [request])

  if (!request)
    return (
      <Button
        type="button"
        variant="outline"
        disabled={busy}
        onClick={() => setSearch({ session, query: '' })}
      >
        Find directory user
      </Button>
    )
  const page = result?.request === request ? result.page : undefined
  const choices = page?.items.flatMap(
    ({ id, displayName, directoryUsername }) => {
      if (
        !directoryUsername ||
        directoryUserNameInput(directoryUsername) !== directoryUsername
      )
        return []
      return [
        <li key={id}>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onClick={() => {
              onChoose(directoryUsername)
              setSearch(undefined)
            }}
          >
            {displayName
              ? `${displayName} (${directoryUsername})`
              : directoryUsername}
          </Button>
        </li>,
      ]
    },
  )
  const next = page?.nextCursor
  return (
    <div>
      <Field id="device-directory-search" label="Search directory">
        <Input
          autoComplete="off"
          value={request.query}
          onChange={(event) =>
            setSearch({ session, query: event.target.value })
          }
        />
      </Field>
      <Button
        type="button"
        variant="outline"
        onClick={() => setSearch(undefined)}
      >
        Close search
      </Button>
      {page === null ? (
        <>
          <p role="alert">
            Directory search failed. Enter a user name or try again.
          </p>
          <Button
            type="button"
            variant="outline"
            onClick={() => setSearch({ ...request })}
          >
            Try again
          </Button>
        </>
      ) : page === undefined ? (
        request.query.trim() ? (
          <p>Searching the directory…</p>
        ) : null
      ) : choices?.length ? (
        <ul>{choices}</ul>
      ) : (
        <p>No matching directory users.</p>
      )}
      {request.cursor ? (
        <Button
          type="button"
          variant="outline"
          onClick={() => setSearch({ session, query: request.query })}
        >
          First results
        </Button>
      ) : null}
      {next ? (
        <Button
          type="button"
          variant="outline"
          onClick={() => setSearch({ ...request, cursor: next })}
        >
          Next results
        </Button>
      ) : null}
    </div>
  )
}
