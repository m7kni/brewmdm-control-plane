import { RestoreVersion } from './RestoreVersion'
import { VersionComparison } from './VersionComparison'
import { AssignProfileToGroup } from './AssignProfileToGroup'
import { Link } from 'react-router'
import { NotFoundPage } from '../../app/NotFoundPage'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, DetailPage, Table, Timestamp } from '../../components'
import { SavedProfileDownloadButton } from '../mdm-profiles/ProfileDownloadButton'
import { readProfileRevisions, type ProfileRevision } from './builder-client'
import {
  RevisionPageButtons,
  useRevisionPages,
  useSelectedRevisions,
} from './revision-pages'

type ProfileChoice = ProfileRevision & {
  readonly page: number
  readonly index: number
}

export function ProfileRevisionHistory({
  profileId,
  standalone = false,
  libraryRevision,
  onSaved,
}: {
  readonly profileId: string
  readonly standalone?: boolean
  readonly libraryRevision?: number
  readonly onSaved?: (profileId: string) => void
}) {
  const { hasCapability } = useCapabilities()
  const historyPages = useRevisionPages(profileId, readProfileRevisions)
  const { state } = historyPages
  const { selected, select } = useSelectedRevisions<ProfileChoice>(profileId)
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
        {historyPages.newer ? (
          <Button variant="secondary" onClick={historyPages.newer}>
            Newer revisions
          </Button>
        ) : null}
        <Button variant="secondary" onClick={historyPages.retry}>
          Retry revisions read
        </Button>
      </div>
    )
  const { profile, identifier, revisions } = state.value
  const canCompare =
    revisions.length > 1 ||
    historyPages.older !== undefined ||
    historyPages.newer !== undefined
  const pair = [...selected].sort(
    (a, b) => a.page - b.page || a.index - b.index,
  )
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
      {state.value.status === 'partial' ? (
        <p role="status" className="m-0 text-sm text-ink-muted">
          Only part of the revision history is shown. Open older revisions to
          see more.
        </p>
      ) : null}
      <RevisionPageButtons {...historyPages} selected={selected.length} />
      <Table
        caption="Recorded profile files"
        columns={[
          ...(canCompare
            ? [
                {
                  key: 'compare' as const,
                  header: 'Compare',
                  render: (row: ProfileChoice) => (
                    <input
                      type="checkbox"
                      aria-label={'Compare revision ' + row.id}
                      checked={selected.some((choice) => choice.id === row.id)}
                      onChange={() => select(row)}
                    />
                  ),
                },
              ]
            : []),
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
            header: 'Reinstall policy',
            render: (row) =>
              row.reinstall === null
                ? 'Not a library revision'
                : row.reinstall
                  ? 'Reinstall'
                  : 'Keep earlier revision',
          },
        ]}
        rows={revisions.map((row, index) => ({
          ...row,
          compare: row.id,
          page: historyPages.page,
          index,
        }))}
        rowKey={(row) => row.id}
      />
      {pair[0] && pair[1] ? (
        <>
          {' '}
          <VersionComparison
            key={pair[1].id + pair[0].id}
            kind="profile"
            id={profileId}
            from={pair[1].id}
            to={pair[0].id}
          />
          {libraryRevision !== undefined &&
          onSaved &&
          pair[0].id === profileId ? (
            <RestoreVersion
              key={pair[1].id}
              id={profileId}
              source={pair[1].id}
              current={profileId}
              libraryRevision={libraryRevision}
              onSaved={onSaved}
            />
          ) : null}
        </>
      ) : canCompare ? (
        <p className="m-0 text-sm">
          Select two revisions to compare their settings.
        </p>
      ) : (
        <p className="m-0 text-sm text-ink-muted">
          Only one revision is available.
        </p>
      )}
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
