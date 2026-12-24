import { AssignProfileToGroup } from './AssignProfileToGroup'
import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { NotFoundPage } from '../../app/NotFoundPage'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, DetailPage, Table, Timestamp } from '../../components'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { SavedProfileDownloadButton } from '../mdm-profiles/ProfileDownloadButton'
import { readProfileRevisions, type ProfileRevisions } from './builder-client'

type ReadState =
  | { readonly kind: 'loading' | 'failed' | 'missing' }
  | { readonly kind: 'loaded'; readonly value: ProfileRevisions }

export function ProfileRevisionHistory({
  profileId,
  standalone = false,
}: {
  readonly profileId: string
  readonly standalone?: boolean
}) {
  const { hasCapability } = useCapabilities()
  const [state, setState] = useState<ReadState>({ kind: 'loading' })
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    readProfileRevisions(profileId, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setState({ kind: 'loaded', value })
      })
      .catch((error: unknown) => {
        if (controller.signal.aborted) return
        const cause = toConsoleAPIError(error)?.cause
        setState({
          kind:
            cause?.kind === 'http-status' &&
            (cause.status === 404 || cause.status === 400)
              ? 'missing'
              : 'failed',
        })
      })
    return () => controller.abort()
  }, [profileId, attempt])
  if (state.kind === 'loading') return <p role="status">Loading revisions</p>
  if (state.kind === 'missing')
    return standalone ? (
      <NotFoundPage subject="page" />
    ) : (
      <p className="font-mono text-sm">{profileId}</p>
    )
  if (state.kind !== 'loaded')
    return (
      <div className="flex flex-col items-start gap-2">
        <p role="alert">Profile revisions could not be read.</p>
        <Button
          variant="secondary"
          onClick={() => {
            setState({ kind: 'loading' })
            setAttempt((value) => value + 1)
          }}
        >
          Retry revisions read
        </Button>
      </div>
    )
  const { profile, identifier, revisions, status } = state.value
  const history = (
    <div className="flex flex-col gap-2">
      <p className="m-0 break-all font-mono text-sm">
        Profile record: {profile.id}
      </p>
      <p className="m-0 text-sm text-ink-muted">
        Recorded{' '}
        <Timestamp value={{ kind: 'rfc3339', value: profile.createdAt }} />.
        Every numbered library revision appears here, including a rollback that
        re-uploads earlier bytes; unnumbered delivery copies of the same file
        appear once, at their first recorded time. These dates show when the
        server stored the files, not when a device received them.
      </p>
      {status === 'partial' ? (
        <p role="status">Only part of the recorded history is shown.</p>
      ) : null}
      <Table
        caption="Recorded profile files"
        columns={[
          {
            key: 'id',
            header: 'Revision',
            render: (row) =>
              row.id === profile.id ? (
                <code>{row.id}</code>
              ) : (
                <Link
                  className="ui-inline-link font-mono"
                  to={`/library/configuration/profile/${row.id}`}
                >
                  {row.id}
                </Link>
              ),
          },
          {
            key: 'createdAt',
            header: 'First recorded',
            render: (row) => (
              <Timestamp value={{ kind: 'rfc3339', value: row.createdAt }} />
            ),
          },
          {
            key: 'author',
            header: 'Author',
            render: (row) => row.author ?? 'Unavailable',
          },
          {
            key: 'reinstall',
            header: 'Devices that have it',
            render: (row) =>
              row.reinstall === null
                ? 'Not a library revision'
                : row.reinstall
                  ? 'Reinstall'
                  : 'Keep earlier revision',
          },
        ]}
        rows={revisions}
        rowKey={(row) => row.id}
      />
    </div>
  )
  return standalone ? (
    <DetailPage
      eyebrow={
        <Button variant="ghost" href="/library">
          ‹ Configuration
        </Button>
      }
      title={identifier}
      actions={
        hasCapability('operations.read') ? (
          <>
            {profile.reinstall !== null ? (
              <AssignProfileToGroup profileId={profile.id} name={identifier} />
            ) : null}
            <SavedProfileDownloadButton profileId={profile.id} />
          </>
        ) : undefined
      }
    >
      <div className="flex flex-col gap-2 px-6 py-4">{history}</div>
    </DetailPage>
  ) : (
    history
  )
}
