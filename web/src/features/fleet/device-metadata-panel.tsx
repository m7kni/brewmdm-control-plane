import { NativeSelect, NativeSelectOption, Textarea, Input } from '@m7kni/ui'
import { useCallback, useEffect, useRef, useState, type FormEvent } from 'react'
import {
  Button,
  ConfirmWithBlastRadius,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  Panel,
  Skeleton,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { accessFieldHint } from './device-details-api'
import { DeviceDirectoryPanel } from './device-directory-panel'
import type {
  DirectoryChange,
  DirectoryView,
} from './device-directory-presentation'
import {
  createDeviceMetadataClient,
  type DeviceCustodian,
  type ExternalDeviceMetadata,
  type ExternalMetadataProviderSummary,
  type DeviceMetadataClient,
  type DeviceNote,
} from './device-metadata-api'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'

type LoadState = 'loading' | 'ready' | 'failed' | 'partial-failed'

const defaultClient = createDeviceMetadataClient()

export function ImportedDeviceMetadata({
  metadata,
}: {
  readonly metadata: ExternalDeviceMetadata
}) {
  const { imported, provider } = metadata
  return (
    <>
      <h3>Imported Intune metadata</h3>
      <p>These values do not decide sign-in or change access policy.</p>
      {provider.state === 'failed' ? (
        <p>
          The last provider sync failed.
          {imported === null
            ? ''
            : ' The values below are from an earlier import.'}
        </p>
      ) : provider.state === 'stale' && imported !== null ? (
        <p>
          The provider sync is stale. The values below are from an earlier
          import.
        </p>
      ) : null}
      {imported === null ? (
        <p>No imported snapshot is matched to this device.</p>
      ) : null}
      <dl className="ui-definition-list">
        <div>
          <dt>Intune reported compliance</dt>
          <dd>{imported?.complianceState || 'Unknown'}</dd>
        </div>
        <div>
          <dt>Last device check-in</dt>
          <dd>
            <ImportedTimestamp value={imported?.lastCheckInAt ?? null} />
          </dd>
        </div>
        <div>
          <dt>Fetched from Intune</dt>
          <dd>
            <ImportedTimestamp value={imported?.observedAt ?? null} />
          </dd>
        </div>
        <div>
          <dt>Snapshot imported</dt>
          <dd>
            <ImportedTimestamp value={imported?.publishedAt ?? null} />
          </dd>
        </div>
      </dl>
    </>
  )
}

function ImportedTimestamp({ value }: { readonly value: string | null }) {
  return value === null ? (
    'Unknown'
  ) : (
    <Timestamp value={{ kind: 'rfc3339', value }} />
  )
}

type ExternalSourceResult = { readonly sourceId: string } & (
  { readonly metadata: ExternalDeviceMetadata } | { readonly error: string }
)

export function DeviceExternalMetadataSources({
  client,
  deviceId,
  sources,
}: {
  readonly client: DeviceMetadataClient
  readonly deviceId: string
  readonly sources: readonly ExternalMetadataProviderSummary[]
}) {
  const [choice, setChoice] = useState('')
  const [attempt, setAttempt] = useState(0)
  const [result, setResult] = useState<ExternalSourceResult | null>(null)
  const sourceId =
    sources.length === 1
      ? sources[0]?.id
      : sources.find((source) => source.id === choice)?.id
  useEffect(() => {
    if (sourceId === undefined) return
    let active = true
    void (async () => {
      try {
        const metadata = await client.getExternalDeviceMetadata(
          deviceId,
          sourceId,
        )
        if (active) setResult({ sourceId, metadata })
      } catch (error) {
        if (active) setResult({ sourceId, error: metadataError(error) })
      }
    })()
    return () => {
      active = false
    }
  }, [client, deviceId, sourceId, attempt])

  if (sources.length === 0)
    return (
      <EmptyState
        title="No external metadata"
        description="No active Intune connection."
      />
    )
  const read = result?.sourceId === sourceId ? result : null
  return (
    <>
      {sources.length > 1 ? (
        <Field id="device-metadata-source" label="Intune source">
          <NativeSelect
            value={sourceId ?? ''}
            onChange={(event) => {
              const next = event.target.value
              if (next === choice) return
              setChoice(next)
              setResult(null)
            }}
          >
            <NativeSelectOption value="">Select a source</NativeSelectOption>
            {sources.map((source) => (
              <NativeSelectOption key={source.id} value={source.id}>
                {source.id}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
      ) : null}
      {sourceId !== undefined &&
        (read === null ? (
          <Skeleton label="Loading external metadata status" />
        ) : 'error' in read ? (
          <ErrorState
            message={`External metadata status unavailable. ${read.error}`}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => {
                  setResult(null)
                  setAttempt((current) => current + 1)
                }}
              >
                Try again
              </Button>
            }
          />
        ) : (
          <ExternalMetadataSourceStatus metadata={read.metadata} />
        ))}
    </>
  )
}

function ExternalMetadataSourceStatus({
  metadata,
}: {
  readonly metadata: ExternalDeviceMetadata
}) {
  const { provider } = metadata
  return (
    <>
      <dl className="ui-definition-list">
        <div>
          <dt>State</dt>
          <dd>{provider.state}</dd>
        </div>
        <div>
          <dt>Last successful sync</dt>
          <dd>
            {provider.lastSuccessfulAt === null ? (
              'Never'
            ) : (
              <Timestamp
                value={{ kind: 'rfc3339', value: provider.lastSuccessfulAt }}
              />
            )}
          </dd>
        </div>
        <div>
          <dt>Last attempt</dt>
          <dd>
            {provider.lastAttemptAt === null ? (
              'Never'
            ) : (
              <Timestamp
                value={{ kind: 'rfc3339', value: provider.lastAttemptAt }}
              />
            )}
          </dd>
        </div>
        <div>
          <dt>Last outcome</dt>
          <dd>
            {provider.lastAttemptAt === null
              ? 'Not attempted'
              : (provider.failureClass ??
                (provider.state === 'failed' ? 'Failed' : 'Succeeded'))}
          </dd>
        </div>
      </dl>
      <ImportedDeviceMetadata metadata={metadata} />
    </>
  )
}

export function DeviceMetadataPanel({
  linux,
  deviceId,
  canManage,
  canRedact,
  client = defaultClient,
}: {
  readonly deviceId: string
  readonly canManage: boolean
  readonly linux: boolean
  readonly canRedact: boolean
  readonly client?: DeviceMetadataClient
}) {
  const [custodians, setCustodians] = useState<readonly DeviceCustodian[]>([])
  const custodiansRef = useRef<readonly DeviceCustodian[]>([])
  const custodianRequest = useRef(0)
  const [custodianCursor, setCustodianCursor] = useState<string | null>(null)
  const [custodianState, setCustodianState] = useState<LoadState>('loading')
  const [custodianMessage, setCustodianMessage] = useState('')
  const [readOnlyFields, setReadOnlyFields] = useState<
    readonly string[] | null
  >(null)
  const notesLocked = readOnlyFields?.includes('notes')
  const directoryLocked = readOnlyFields?.includes('directory')
  const [directory, setDirectory] = useState<DirectoryView | null>(null)
  const [directoryMessage, setDirectoryMessage] = useState('')
  const [custodianSort, setCustodianSort] = useState<
    TableSort<'label' | 'effectiveFrom'>
  >({ key: 'effectiveFrom', direction: 'descending' })
  const [label, setLabel] = useState('')
  const [notes, setNotes] = useState<readonly DeviceNote[]>([])
  const notesRef = useRef<readonly DeviceNote[]>([])
  const noteRequest = useRef(0)
  const [noteCursor, setNoteCursor] = useState<string | null>(null)
  const [noteState, setNoteState] = useState<LoadState>('loading')
  const [noteMessage, setNoteMessage] = useState('')
  const [noteSort, setNoteSort] = useState<TableSort<'createdAt' | 'redacted'>>(
    { key: 'createdAt', direction: 'descending' },
  )
  const [pendingRedaction, setPendingRedaction] = useState<DeviceNote | null>(
    null,
  )
  const [searchDraft, setSearchDraft] = useState('')
  const [search, setSearch] = useState('')
  const searchRef = useRef(search)
  searchRef.current = search
  const [draft, setDraft] = useState('')
  const [revisionDrafts, setRevisionDrafts] = useState<
    Readonly<Record<string, string>>
  >({})
  const [externalSources, setExternalSources] = useState<
    readonly ExternalMetadataProviderSummary[]
  >([])
  const [externalState, setExternalState] = useState<LoadState>('loading')
  const [externalMessage, setExternalMessage] = useState('')
  const [externalAttempt, setExternalAttempt] = useState(0)
  // A refused save says nothing about the history already shown, so it is kept
  // apart from the read state and its retry.
  const [custodianSaveMessage, setCustodianSaveMessage] = useState('')
  const [noteSaveMessage, setNoteSaveMessage] = useState('')
  const [saving, setSaving] = useState<'custodian' | 'note' | null>(null)

  const loadCustodians = useCallback(
    async (append = false, cursor?: string) => {
      const generation = ++custodianRequest.current
      setCustodianState('loading')
      try {
        const page = await client.listCustodians(deviceId, cursor)
        if (generation !== custodianRequest.current) return
        setCustodians((existing) => {
          const next = append ? [...existing, ...page.items] : page.items
          custodiansRef.current = next
          return next
        })
        setDirectory(page.directory)
        setReadOnlyFields(page.readOnlyFields ?? [])
        setCustodianCursor(page.nextCursor)
        setCustodianState('ready')
        setCustodianMessage('')
      } catch (error) {
        if (generation !== custodianRequest.current) return
        const message = metadataError(error)
        if (append && custodiansRef.current.length > 0) {
          setCustodianState('partial-failed')
          setCustodianMessage(
            `More custodian history could not be loaded. ${message} The assignments already shown remain available.`,
          )
        } else {
          setCustodianState('failed')
          setCustodianMessage(
            `Custodian history could not be loaded. ${message}`,
          )
        }
      }
    },
    [client, deviceId],
  )

  const loadNotes = useCallback(
    async (
      append = false,
      cursor?: string,
      activeSearch = searchRef.current,
    ) => {
      const generation = ++noteRequest.current
      setNoteState('loading')
      try {
        const page = await client.listNotes(deviceId, {
          search: activeSearch,
          cursor,
        })
        if (generation !== noteRequest.current) return
        setNotes((existing) => {
          const next = append ? [...existing, ...page.items] : page.items
          notesRef.current = next
          return next
        })
        setNoteCursor(page.nextCursor)
        setNoteState('ready')
        setNoteMessage('')
      } catch (error) {
        if (generation !== noteRequest.current) return
        const message = metadataError(error)
        if (append && notesRef.current.length > 0) {
          setNoteState('partial-failed')
          setNoteMessage(
            `More notes could not be loaded. ${message} The notes already shown remain available.`,
          )
        } else {
          setNoteState('failed')
          setNoteMessage(`Notes could not be loaded. ${message}`)
        }
      }
    },
    [client, deviceId],
  )

  useEffect(() => {
    void loadCustodians()
  }, [loadCustodians])
  useEffect(() => {
    void loadNotes(false, undefined, search)
  }, [loadNotes, search])
  useEffect(() => {
    const next = searchDraft.trim()
    if (next === search) return
    const timer = window.setTimeout(() => setSearch(next), 250)
    return () => window.clearTimeout(timer)
  }, [search, searchDraft])
  useEffect(() => {
    if (linux) return
    let active = true
    void (async () => {
      setExternalState('loading')
      try {
        const providers = await client.listExternalMetadataProviders()
        if (!active) return
        setExternalSources(
          providers.filter(
            (entry) => entry.enabled && entry.secretReferenceConfigured,
          ),
        )
        setExternalState('ready')
        setExternalMessage('')
      } catch (error) {
        if (!active) return
        setExternalSources([])
        setExternalState('failed')
        setExternalMessage(metadataError(error))
      }
    })()
    return () => {
      active = false
    }
  }, [client, externalAttempt, linux])

  async function changeDirectory(change: DirectoryChange) {
    try {
      await client.setDirectoryAssignment(deviceId, change)
      setDirectoryMessage('')
      await loadCustodians()
      return true
    } catch (error) {
      setDirectoryMessage(directoryChangeError(error))
      return false
    }
  }
  async function submitCustodian(event: FormEvent) {
    event.preventDefault()
    setSaving('custodian')
    setCustodianSaveMessage('')
    try {
      await client.assignCustodian(deviceId, label)
      setLabel('')
      await loadCustodians()
    } catch (error) {
      setCustodianSaveMessage(
        `Custodian assignment could not be saved. ${metadataError(error)}`,
      )
    } finally {
      setSaving(null)
    }
  }
  async function submitNote(event: FormEvent) {
    event.preventDefault()
    setSaving('note')
    setNoteSaveMessage('')
    try {
      await client.createNote(deviceId, draft)
      setDraft('')
      await loadNotes()
    } catch (error) {
      setNoteSaveMessage(`Note could not be saved. ${metadataError(error)}`)
    } finally {
      setSaving(null)
    }
  }
  async function redact(note: DeviceNote) {
    setSaving('note')
    setNoteSaveMessage('')
    try {
      await client.redactNote(deviceId, note.id)
      await loadNotes()
    } catch (error) {
      setNoteSaveMessage(
        notesLocked &&
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 403
          ? 'If redaction changes a device access rule, ask someone with fleet-wide access and permission to redact notes.'
          : `Note could not be redacted. ${metadataError(error)}`,
      )
    } finally {
      setSaving(null)
    }
  }
  async function supersede(note: DeviceNote, event: FormEvent) {
    event.preventDefault()
    const body = revisionDrafts[note.id] ?? ''
    setSaving('note')
    setNoteSaveMessage('')
    try {
      await client.supersedeNote(deviceId, note.id, body)
      setRevisionDrafts((current) => ({ ...current, [note.id]: '' }))
      await loadNotes()
    } catch (error) {
      setNoteSaveMessage(`Note could not be replaced. ${metadataError(error)}`)
    } finally {
      setSaving(null)
    }
  }

  const sortedCustodians = [...custodians].sort((left, right) => {
    const comparison = left[custodianSort.key].localeCompare(
      right[custodianSort.key],
    )
    return custodianSort.direction === 'ascending' ? comparison : -comparison
  })
  const custodianColumns: TableColumn<
    DeviceCustodian,
    'label' | 'effectiveFrom'
  >[] = [
    {
      key: 'label',
      header: 'Custodian',
      render: (item) => item.label,
      sortKey: 'label',
    },
    {
      key: 'id',
      header: 'Assignment ID',
      render: (item) => (
        <IdentifierCopy variant="ghost" label="assignment ID" value={item.id} />
      ),
    },
    {
      key: 'assignedByUserId',
      header: 'Assigned by',
      render: (item) => (
        <IdentifierCopy
          variant="ghost"
          label="user ID"
          value={item.assignedByUserId}
        />
      ),
    },
    {
      key: 'effectiveFrom',
      header: 'Effective from',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.effectiveFrom }} />
      ),
      sortKey: 'effectiveFrom',
      initialDirection: 'descending',
    },
    {
      key: 'effectiveUntil',
      header: 'Effective until',
      render: (item) =>
        item.effectiveUntil === null ? (
          'Current'
        ) : (
          <Timestamp value={{ kind: 'rfc3339', value: item.effectiveUntil }} />
        ),
    },
  ]

  const sortedNotes = [...notes].sort((left, right) => {
    const comparison =
      noteSort.key === 'redacted'
        ? Number(left.redacted) - Number(right.redacted)
        : left.createdAt.localeCompare(right.createdAt)
    return noteSort.direction === 'ascending' ? comparison : -comparison
  })
  const noteColumns: TableColumn<DeviceNote, 'createdAt' | 'redacted'>[] = [
    {
      key: 'body',
      header: 'Note',
      render: (note) =>
        note.redacted ? 'This note has been redacted.' : note.body,
    },
    {
      key: 'id',
      header: 'Note ID',
      render: (note) => (
        <IdentifierCopy variant="ghost" label="note ID" value={note.id} />
      ),
    },
    {
      key: 'createdByUserId',
      header: 'Created by',
      render: (note) => (
        <IdentifierCopy
          variant="ghost"
          label="user ID"
          value={note.createdByUserId}
        />
      ),
    },
    {
      key: 'redacted',
      header: 'State',
      render: (note) => (note.redacted ? 'Note: redacted' : 'Note: active'),
      sortKey: 'redacted',
    },
    {
      key: 'createdAt',
      header: 'Created',
      render: (note) => (
        <Timestamp value={{ kind: 'rfc3339', value: note.createdAt }} />
      ),
      sortKey: 'createdAt',
      initialDirection: 'descending',
    },
    {
      key: 'currentRevision',
      header: 'Latest revision',
      render: (note) => (
        <>
          {note.currentRevision.revisionNumber} · {note.currentRevision.action}
          {' by '}
          <IdentifierCopy
            variant="ghost"
            label="user ID"
            value={note.currentRevision.actedByUserId}
          />{' '}
          <Timestamp
            value={{
              kind: 'rfc3339',
              value: note.currentRevision.actedAt,
            }}
          />
        </>
      ),
    },
    {
      key: 'deviceId',
      header: 'Actions',
      render: (note) => (
        <>
          {canManage &&
          readOnlyFields !== null &&
          !notesLocked &&
          !note.redacted ? (
            <form onSubmit={(event) => void supersede(note, event)}>
              <Field
                id={`device-metadata-supersede-${note.id}`}
                label="Replace note"
              >
                <Textarea
                  value={revisionDrafts[note.id] ?? ''}
                  onChange={(event) =>
                    setRevisionDrafts((current) => ({
                      ...current,
                      [note.id]: event.target.value,
                    }))
                  }
                  required
                />
              </Field>
              <Button
                variant="secondary"
                type="submit"
                disabled={
                  saving !== null || (revisionDrafts[note.id] ?? '') === ''
                }
              >
                Replace note
              </Button>
            </form>
          ) : null}
          {canRedact && readOnlyFields !== null && !note.redacted ? (
            <Button
              variant="destructive"
              disabled={saving !== null}
              onClick={() => setPendingRedaction(note)}
            >
              Redact note
            </Button>
          ) : null}
        </>
      ),
    },
  ]

  return (
    <section aria-label="Device custodian and operator notes">
      {linux ? null : (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <p className="ui-panel__eyebrow">External metadata</p>
              <h2 className="ui-panel__title">Intune device metadata</h2>
            </div>
            <Button
              variant="outline"
              size="sm"
              disabled={externalState === 'loading'}
              onClick={() => {
                setExternalState('loading')
                setExternalAttempt((current) => current + 1)
              }}
            >
              Refresh Intune metadata
            </Button>
          </header>
          {externalState === 'loading' ? (
            <Skeleton label="Loading external metadata status" />
          ) : null}
          {externalState === 'failed' ? (
            <ErrorState
              message={`External metadata status unavailable. ${externalMessage}`}
            />
          ) : null}
          {externalState === 'ready' ? (
            <DeviceExternalMetadataSources
              key={deviceId}
              client={client}
              deviceId={deviceId}
              sources={externalSources}
            />
          ) : null}
        </Panel>
      )}
      {directory === null ? null : (
        <DeviceDirectoryPanel
          directory={directory}
          canManage={canManage && !directoryLocked}
          onChange={changeDirectory}
          message={
            canManage && directoryLocked ? accessFieldHint : directoryMessage
          }
        />
      )}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Non-authoritative assignment</p>
            <h2 className="ui-panel__title">Custodian</h2>
          </div>
        </header>
        {canManage && readOnlyFields?.includes('custodian') ? (
          <p>{accessFieldHint}</p>
        ) : canManage && readOnlyFields !== null ? (
          <form onSubmit={(event) => void submitCustodian(event)}>
            <Field id="device-metadata-custodian-label" label="Custodian label">
              <Input
                value={label}
                onChange={(event) => setLabel(event.target.value)}
                required
              />
            </Field>
            <Button
              variant="primary"
              type="submit"
              disabled={label === '' || saving !== null}
            >
              Assign custodian
            </Button>
          </form>
        ) : null}
        {custodianSaveMessage === '' ? null : (
          <ErrorState message={custodianSaveMessage} />
        )}
        {custodianState === 'loading' && custodians.length === 0 ? (
          <Skeleton label="Loading custodian history" />
        ) : null}
        {custodianState === 'failed' ? (
          <ErrorState
            message={'Custodian history unavailable' + '. ' + custodianMessage}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void loadCustodians()}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {custodianState === 'partial-failed' ? (
          <ErrorState
            message={'Custodian history is partial' + '. ' + custodianMessage}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void loadCustodians()}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {custodianState === 'ready' && custodians.length === 0 ? (
          <EmptyState
            title="No custodian assignment"
            description="Assign a current external label when an operator needs one; it does not confer authority."
          />
        ) : null}
        {custodians.length > 0 ? (
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                downloadVisiblePageCSV(
                  `device-${deviceId}-custodians.csv`,
                  visiblePageCSV(
                    [
                      'Custodian',
                      'Assignment ID',
                      'Assigned by user ID',
                      'Effective from',
                      'Effective until',
                    ],
                    sortedCustodians.map((item) => [
                      item.label,
                      item.id,
                      item.assignedByUserId,
                      item.effectiveFrom,
                      item.effectiveUntil,
                    ]),
                  ),
                )
              }
            >
              Export visible assignments CSV
            </Button>
            <Table
              caption="Custodian history"
              columns={custodianColumns}
              rows={sortedCustodians}
              rowKey={(item) => item.id}
              sort={custodianSort}
              onSortChange={setCustodianSort}
            />
          </>
        ) : null}
        {custodianCursor !== null ? (
          <Button
            variant="secondary"
            disabled={custodianState === 'loading'}
            onClick={() => void loadCustodians(true, custodianCursor)}
          >
            {custodianState === 'loading'
              ? 'Loading assignments…'
              : 'Load more assignments'}
          </Button>
        ) : null}
      </Panel>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">
              Console-only operational history
            </p>
            <h2 className="ui-panel__title">Operator notes</h2>
          </div>
        </header>
        <FilterBar
          label="Operator note list controls"
          activeFilters={
            searchDraft.trim() === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${searchDraft.trim()}`,
                    onRemove: () => setSearchDraft(''),
                  },
                ]
          }
          onClear={
            searchDraft.trim() === '' ? undefined : () => setSearchDraft('')
          }
        >
          <Field id="device-metadata-search" label="Search notes">
            <Input
              value={searchDraft}
              onChange={(event) => setSearchDraft(event.target.value)}
            />
          </Field>
        </FilterBar>
        {(canManage || canRedact) && notesLocked ? (
          <p>
            {accessFieldHint}{' '}
            {canRedact &&
              'You can redact a note if the result of every access rule stays the same.'}
          </p>
        ) : canManage && readOnlyFields !== null ? (
          <form onSubmit={(event) => void submitNote(event)}>
            <Field id="device-metadata-draft" label="New note">
              <Textarea
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                required
              />
            </Field>
            <Button
              variant="primary"
              type="submit"
              disabled={draft === '' || saving !== null}
            >
              Add note
            </Button>
          </form>
        ) : null}
        {noteSaveMessage === '' ? null : (
          <ErrorState message={noteSaveMessage} />
        )}
        {noteState === 'loading' && notes.length === 0 ? (
          <Skeleton label="Loading notes" />
        ) : null}
        {noteState === 'failed' ? (
          <ErrorState
            message={'Notes unavailable' + '. ' + noteMessage}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void loadNotes()}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {noteState === 'partial-failed' ? (
          <ErrorState
            message={'Notes are partial' + '. ' + noteMessage}
            action={
              <Button
                variant="outline"
                size="sm"
                onClick={() => void loadNotes()}
              >
                Try again
              </Button>
            }
          />
        ) : null}
        {noteState === 'ready' && notes.length === 0 ? (
          <EmptyState
            title="No matching notes"
            description="Create a console-only note or change the search text."
          />
        ) : null}
        {notes.length > 0 ? (
          <>
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                downloadVisiblePageCSV(
                  `device-${deviceId}-operator-notes.csv`,
                  visiblePageCSV(
                    [
                      'Note ID',
                      'Body',
                      'Created by user ID',
                      'Created at',
                      'Redacted',
                      'Revision',
                      'Revision action',
                      'Revision user ID',
                      'Revision time',
                    ],
                    sortedNotes.map((note) => [
                      note.id,
                      note.body,
                      note.createdByUserId,
                      note.createdAt,
                      note.redacted,
                      note.currentRevision.revisionNumber,
                      note.currentRevision.action,
                      note.currentRevision.actedByUserId,
                      note.currentRevision.actedAt,
                    ]),
                  ),
                )
              }
            >
              Export visible notes CSV
            </Button>
            <Table
              caption="Operator notes"
              columns={noteColumns}
              rows={sortedNotes}
              rowKey={(note) => note.id}
              sort={noteSort}
              onSortChange={setNoteSort}
            />
          </>
        ) : null}
        <ConfirmWithBlastRadius
          open={pendingRedaction !== null}
          title="Redact device note?"
          actionLabel="Redact note"
          object={{
            kind: 'Device note',
            name: pendingRedaction?.id ?? 'Unknown note',
          }}
          blastRadius="This one console-only note and its retained revisions."
          impact={{
            kind: 'irreversible',
            description:
              'The note body is redacted from the operator surface while the audit record remains.',
            notUndone:
              'The original note body cannot be restored through the console.',
          }}
          onCancel={() => setPendingRedaction(null)}
          onConfirm={() => {
            if (pendingRedaction === null) return
            const note = pendingRedaction
            setPendingRedaction(null)
            void redact(note)
          }}
        />
        {noteCursor !== null ? (
          <Button
            variant="secondary"
            disabled={noteState === 'loading'}
            onClick={() => void loadNotes(true, noteCursor)}
          >
            {noteState === 'loading' ? 'Loading notes…' : 'Load more notes'}
          </Button>
        ) : null}
      </Panel>
    </section>
  )
}

function directoryChangeError(error: unknown): string {
  if (
    error instanceof ConsoleAPIError &&
    error.cause.kind === 'http-status' &&
    error.cause.status === 422
  )
    return 'No single active directory user matches that name. Check the name, and that the user has been provisioned.'
  return `The directory assignment could not be changed. ${metadataError(error)}`
}

function metadataError(error: unknown): string {
  return error instanceof ConsoleAPIError
    ? consoleAPIErrorMessage(error)
    : 'The browser could not complete the request.'
}
