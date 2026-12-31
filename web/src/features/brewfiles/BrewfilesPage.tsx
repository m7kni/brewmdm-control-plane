import { FleetScope, type Scope } from '../library-assignments/FleetScope'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { tablePage, TablePageControls } from '../../components/local-table-page'
import { NativeSelect } from '@m7kni/ui'
import { LegacyPublicationCutover } from './LegacyPublicationCutover'
import { OwnershipSummary } from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { useEffect, useMemo, useState, type FormEvent } from 'react'
import { CreateDrawer } from '../../components/create-drawer'
import { TargetPicker } from '../../components/target-picker'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import { groupDetailPath } from '../fleet-groups/group-model'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  EmptyState,
  ErrorState,
  Field,
  ListPage,
  Panel,
  Skeleton,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
} from '../../components'
import { FilterBar } from '../../components/filter-bar'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import { countsText } from '../library-assignments/assigned-groups'
import { brewfileCounts, type BrewfileCounts } from './brewfile-counts'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  createBrewfilesApi,
  type Brewfile,
  type BrewfileHistory,
} from './brewfiles-api'
import {
  appendBrewfileRow,
  editBrewfileRow,
  parseBrewfileRows,
  removeBrewfileRow,
  type BrewfileRowKind,
} from './brewfile-source'
import { downloadVisibleCSV, visibleCSV } from '../packages/software-surface'
import { useUnsavedChanges } from '../../components/unsaved-changes'

export function BrewfilesPage() {
  const [parameters, setParameters] = useSearchParams()
  const { hasCapability } = useCapabilities()
  const mayManage = hasCapability('brewfiles.manage')
  const api = useMemo(() => createBrewfilesApi(), [])
  const [items, setItems] = useState<readonly Brewfile[] | null>(null)
  const [histories, setHistories] = useState<
    Record<string, readonly BrewfileHistory[]>
  >({})
  // Library columns: the target group's name and the deployed, pending and
  // failed device counts, read from the groups list and each delivery history.
  const [groupNames, setGroupNames] = useState<
    ReadonlyMap<string, string> | 'failed' | null
  >(null)
  const [counts, setCounts] = useState<{
    readonly page: readonly Brewfile[]
    readonly values: Readonly<Record<string, BrewfileCounts | 'failed'>>
  } | null>(null)
  const [message, setMessage] = useState<string | null>(null)
  // Apart from `message`: opening the drawer clears that, and a list that has
  // not been read must not go back to loading.
  const [loadFailure, setLoadFailure] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const [editing, setEditing] = useState<Brewfile | null>(null)
  const [groupRevisions, setGroupRevisions] = useState<ReadonlyMap<
    string,
    number
  > | null>(null)
  // Closing a drawer does not discard creation work. Saved edits have a
  // separate draft, initialized from the selected configuration revision.
  const creationDraft = useBrewfileDraft()
  const revisionDraft = useBrewfileDraft()
  const {
    name,
    setName,
    source,
    setSource,
    authoritative,
    setAuthoritative,
    scope,
    setScope,
    groupID,
    setGroupID,
    groupRevision,
    setGroupRevision,
    groupPriority,
    setGroupPriority,
    deviceID,
    setDeviceID,
    visualKind,
    setVisualKind,
    visualValue,
    setVisualValue,
  } = editing ? revisionDraft : creationDraft
  const currentGroupRevision = editing
    ? groupRevision
    : String(groupRevisions?.get(groupID) ?? '')
  const missingTarget =
    (scope === 'device' && deviceID === '') ||
    (scope === 'group' &&
      (groupID === '' || currentGroupRevision === '' || groupPriority === ''))
  function openEditor(item: Brewfile | null) {
    if (item?.ownership?.state === 'code-owned') return
    if (item) revisionDraft.initialize(item)
    setGroupRevisions(null)
    setEditing(item)
    setMessage(null)
    setCreateOpen(true)
  }
  const [pendingActivation, setPendingActivation] = useState<Brewfile | null>(
    null,
  )
  // A new Brewfile draft stays when its drawer closes; reopening a saved one
  // reads it again, so those edits are lost.
  const revising =
    createOpen &&
    editing !== null &&
    (revisionDraft.name !== editing.name ||
      revisionDraft.source !== editing.source ||
      revisionDraft.authoritative !== editing.authoritative ||
      revisionDraft.groupID !== (editing.targetGroup?.groupId ?? '') ||
      revisionDraft.groupPriority !==
        String(editing.targetGroup?.priority ?? '') ||
      revisionDraft.groupRevision !==
        String(editing.targetGroup?.revision ?? '') ||
      revisionDraft.deviceID !== (editing.targetDeviceId ?? '') ||
      revisionDraft.visualValue !== '')
  useUnsavedChanges(
    mayManage &&
      (creationDraft.name !== '' ||
        creationDraft.source !== '# Developer tools\n\n' ||
        creationDraft.authoritative ||
        creationDraft.groupID !== '' ||
        creationDraft.groupPriority !== '' ||
        creationDraft.deviceID !== '' ||
        creationDraft.visualValue !== ''),
  )
  async function load() {
    setMessage(null)
    setLoadFailure(null)
    try {
      setItems(await api.list())
    } catch (error) {
      setLoadFailure(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Brewfiles could not be loaded.',
      )
    }
  }
  useEffect(() => {
    if (mayManage) void load()
  }, [mayManage])
  useEffect(() => {
    if (items === null) return
    let live = true
    // Group names are only read when a Brewfile targets a group, so a page
    // with none (or a closed drawer) makes no device-group read.
    if (items.some((item) => item.targetGroup !== null))
      createDeviceGroupsAPI()
        .list()
        .then((page) => {
          if (live)
            setGroupNames(
              new Map(page.items.map((group) => [group.id, group.name])),
            )
        })
        .catch(() => {
          if (live) setGroupNames('failed')
        })
    return () => {
      live = false
    }
  }, [items])
  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy) return
    if (
      missingTarget ||
      (groupID === '') !== (currentGroupRevision === '') ||
      (groupID === '') !== (groupPriority === '') ||
      (deviceID !== '' && groupID !== '') ||
      (currentGroupRevision !== '' &&
        (!Number.isSafeInteger(Number(currentGroupRevision)) ||
          Number(currentGroupRevision) < 1)) ||
      (groupID !== '' &&
        (!Number.isSafeInteger(Number(groupPriority)) || groupPriority === ''))
    ) {
      setMessage(
        'Choose a device or select a saved group with a positive revision and a priority. To target the fleet, select Fleet default.',
      )
      return
    }
    setBusy(true)
    setMessage(null)
    try {
      const input = {
        name,
        source,
        authoritative,
        ...(groupID === ''
          ? {}
          : {
              targetGroup: {
                groupId: groupID,
                revision: Number(currentGroupRevision),
                priority: Number(groupPriority),
              },
            }),
        ...(deviceID === '' ? {} : { targetDeviceId: deviceID }),
      }
      if (editing)
        await api.revise(editing.id, {
          ...input,
          expectedConfigurationRevision: editing.configurationRevision,
        })
      else await api.create(input)
      if (!editing) creationDraft.initialize(null)
      setCreateOpen(false)
      setEditing(null)
      await load()
      setMessage(
        'Brewfile saved. Activate it when its target and contents are ready.',
      )
    } catch (error) {
      setMessage(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Brewfile could not be saved. Unsupported directives must be removed or corrected.',
      )
    } finally {
      setBusy(false)
    }
  }
  function addVisualEntry() {
    const value = visualValue.trim()
    if (value === '' || value.includes('"') || value.includes('\n')) {
      setMessage(
        'Enter one non-empty Brewfile value without quotes or a line break.',
      )
      return
    }
    setSource((current) => appendBrewfileRow(current, visualKind, value))
    setVisualValue('')
    setMessage(
      'Entry appended. Existing source bytes, comments, blank lines, and order were not rewritten.',
    )
  }
  async function activate(item: Brewfile) {
    if (item.ownership?.state === 'code-owned') return
    if (busy) return
    setBusy(true)
    setMessage(null)
    try {
      await api.activate(item.id, item.currentPolicyRevision)
      await load()
      setMessage(`Brewfile activation was recorded for ${item.name}.`)
    } catch (error) {
      if (
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'http-status' &&
        error.cause.status === 409 &&
        error.cause.code === 'resource-conflict'
      ) {
        // Refresh the next confirmation's head; never retry a stale write.
        await load()
      }
      setMessage(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Brewfile activation could not be completed.',
      )
    } finally {
      setBusy(false)
      setPendingActivation(null)
    }
  }
  async function loadHistory(item: Brewfile) {
    setMessage(null)
    try {
      const history = await api.history(item.id)
      setHistories((current) => ({ ...current, [item.id]: history }))
    } catch (error) {
      setMessage(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'Delivery history could not be loaded.',
      )
    }
  }
  const search = parameters.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const sortKey =
    parameters.get('sort') === 'createdAt' ||
    parameters.get('sort') === 'status'
      ? (parameters.get('sort') as 'createdAt' | 'status')
      : 'name'
  const sortDirection =
    parameters.get('direction') === 'desc' ? 'descending' : 'ascending'
  const update = (
    next: Record<string, string | null>,
    options?: NavigateOptions,
  ) => {
    const values = new URLSearchParams(parameters)
    if (!('page' in next)) values.delete('page')
    for (const [key, value] of Object.entries(next))
      if (value === null || value === '') values.delete(key)
      else values.set(key, value)
    setParameters(values, options)
  }
  const displayedItems = useMemo(() => {
    const compare = new Intl.Collator(undefined, { numeric: true }).compare
    const needle = search.toLocaleLowerCase()
    const value = (item: Brewfile) =>
      sortKey === 'status'
        ? String(item.compiledPolicyRevision ?? '')
        : item[sortKey]
    return (items ?? [])
      .filter(
        (item) =>
          needle === '' ||
          item.name.toLocaleLowerCase().includes(needle) ||
          item.id.toLocaleLowerCase().includes(needle),
      )
      .sort((left, right) => {
        const comparison = compare(value(left), value(right))
        return sortDirection === 'ascending' ? comparison : -comparison
      })
  }, [items, search, sortKey, sortDirection])
  const page = tablePage(displayedItems.length, parameters.get('page'))
  const visible = useMemo(
    () => displayedItems.slice(page.start, page.end),
    [displayedItems, page.start, page.end],
  )
  useEffect(() => {
    if (!mayManage || !visible.length) return
    const controller = new AbortController()
    const { signal } = controller
    // A delivery history can cover the whole fleet. Bound the outstanding
    // reads and stop work on the old page as soon as the filter changes.
    async function loadCounts() {
      const batchSize = 6
      for (
        let start = 0;
        start < visible.length && !signal.aborted;
        start += batchSize
      ) {
        const batch = visible.slice(start, start + batchSize)
        const results = await Promise.all(
          batch.map(async (item) => {
            try {
              const history = await api.history(item.id, signal)
              return [
                item.id,
                brewfileCounts(history, item.compiledPolicyRevision),
              ] as const
            } catch {
              return [item.id, 'failed'] as const
            }
          }),
        )
        if (!signal.aborted)
          setCounts((current) => ({
            page: visible,
            values: {
              ...(current?.page === visible ? current.values : {}),
              ...Object.fromEntries(results),
            },
          }))
      }
    }
    void loadCounts()
    return () => controller.abort()
  }, [api, mayManage, visible])
  if (!mayManage)
    return (
      <ErrorState message="Brewfiles unavailable. This session is not permitted to manage Brewfile policy inputs." />
    )
  if (items === null && loadFailure === null)
    return (
      <section aria-label="Loading Brewfiles">
        <Skeleton label="Loading Brewfiles" />
      </section>
    )
  // A refresh that fails keeps the list, so it says so above it.
  const notice = message ?? (items === null ? null : loadFailure)
  const columns: readonly TableColumn<
    Brewfile,
    'name' | 'createdAt' | 'status'
  >[] = [
    {
      key: 'name',
      header: 'Brewfile',
      sortKey: 'name',
      render: (item) => (
        <>
          <strong>{item.name}</strong>
          <br />
          <IdentifierCopy value={item.id} label="Brewfile ID" />
        </>
      ),
    },
    {
      key: 'targetGroup',
      header: 'Target',
      render: (item) =>
        item.targetGroup === null ? (
          item.targetDeviceId === null ? (
            'Fleet target'
          ) : (
            <>
              Device{' '}
              <IdentifierCopy value={item.targetDeviceId} label="device ID" />
            </>
          )
        ) : (
          <>
            Saved group{' '}
            {groupNames instanceof Map &&
            groupNames.has(item.targetGroup.groupId) ? (
              <Link to={groupDetailPath(item.targetGroup.groupId)}>
                {groupNames.get(item.targetGroup.groupId)}
              </Link>
            ) : null}{' '}
            <IdentifierCopy value={item.targetGroup.groupId} label="group ID" />
            , revision {item.targetGroup.revision}, priority{' '}
            {item.targetGroup.priority}
          </>
        ),
    },
    {
      key: 'id',
      header: 'Deployment',
      render: (item) => {
        const count =
          counts?.page === visible ? counts.values[item.id] : undefined
        return count === undefined
          ? 'Loading deployment'
          : count === 'failed'
            ? 'Deployment could not be loaded'
            : countsText(count)
      },
    },
    {
      key: 'authoritative',
      header: 'Mode',
      render: (item) =>
        item.authoritative ? (
          <Badge tone="warn" dot>
            Admission: authoritative
          </Badge>
        ) : (
          <Badge tone="neutral" dot>
            Admission: additive
          </Badge>
        ),
    },
    {
      key: 'createdAt',
      header: 'Created',
      sortKey: 'createdAt',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.createdAt }} />
      ),
    },
    {
      key: 'compiledPolicyRevision',
      header: 'Activation',
      sortKey: 'status',
      render: (item) =>
        item.compiledPolicyRevision === null ? (
          <Badge tone="neutral" dot>
            Activation: not activated
          </Badge>
        ) : (
          <Badge tone="success" dot>
            Activation: signed revision {item.compiledPolicyRevision}
          </Badge>
        ),
    },
    {
      key: 'source',
      header: 'Source and actions',
      render: (item) => (
        <div>
          <OwnershipSummary ownership={item.ownership} />
          <OwnershipSuspension
            key={item.id}
            resourceClass="brewfile"
            resourceId={item.id}
            ownership={item.ownership}
            onSuspended={async (ownership) => {
              setItems(
                (current) =>
                  current?.map((row) =>
                    row.id === item.id ? { ...row, ownership } : row,
                  ) ?? null,
              )
              await load()
            }}
          />
          <pre>{item.source}</pre>
          {item.compiledPolicyRevision !== null && (
            <LegacyPublicationCutover
              key={`legacy-publication-${item.id}`}
              id={item.id}
              disabled={busy || item.ownership?.state === 'code-owned'}
            />
          )}
          <p>Configuration revision {item.configurationRevision}</p>
          <Button
            onClick={() => openEditor(item)}
            disabled={busy || item.ownership?.state === 'code-owned'}
          >
            Edit Brewfile
          </Button>{' '}
          <Button
            onClick={() => setPendingActivation(item)}
            disabled={busy || item.ownership?.state === 'code-owned'}
          >
            Compile and activate
          </Button>{' '}
          <Button
            type="button"
            variant="secondary"
            onClick={() => void loadHistory(item)}
          >
            Show delivery history
          </Button>
          {histories[item.id] ? (
            histories[item.id]!.length === 0 ? (
              <p>
                No signed policy delivery has been observed for this Brewfile.
              </p>
            ) : (
              <ul aria-label={`${item.name} delivery history`}>
                {histories[item.id]!.map((entry) => (
                  <li key={`${entry.endpointId}-${entry.policyRevision}`}>
                    <IdentifierCopy
                      value={entry.endpointId}
                      label="device ID"
                    />{' '}
                    received policy {entry.policyRevision} as effective revision{' '}
                    {entry.effectiveRevision} via {entry.selectorKind} selection{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: entry.recordedAt }}
                    />
                    . Application: <strong>{entry.applicationState}</strong>
                    {entry.applicationReason === null
                      ? null
                      : ` — ${entry.applicationReason}`}
                    {entry.applicationAt === null ? (
                      '.'
                    ) : (
                      <>
                        {' '}
                        <Timestamp
                          value={{
                            kind: 'rfc3339',
                            value: entry.applicationAt,
                          }}
                        />
                        .
                      </>
                    )}
                  </li>
                ))}
              </ul>
            )
          ) : null}
        </div>
      ),
    },
  ]
  return (
    <ListPage
      eyebrow="Signed policy input"
      title="Brewfiles"
      description="Declarative package sets, assigned to groups and installed as a single operation."
      about="Comments, blank lines, and authored order are retained exactly. Brewfiles are additive by default; authoritative mode is an explicit package-admission choice."
      filters={
        <FilterBar
          label="Brewfile filters"
          activeFilters={
            search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => update({ search: null }),
                  },
                ]
          }
          onClear={() => update({ search: null })}
        >
          <Field id="brewfile-search" label="Search Brewfiles">
            <input
              value={searchDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                update(
                  { search: next },
                  { replace: true, ...writeSearch(next) },
                )
              }}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <Button
            variant="secondary"
            disabled={displayedItems.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                'brewfiles-visible.csv',
                visibleCSV(
                  [
                    'Brewfile ID',
                    'Name',
                    'Target',
                    'Mode',
                    'Created',
                    'Activation',
                  ],
                  displayedItems.map((item) => [
                    item.id,
                    item.name,
                    item.targetGroup?.groupId ?? item.targetDeviceId ?? 'Fleet',
                    item.authoritative ? 'Authoritative' : 'Additive',
                    item.createdAt,
                    item.compiledPolicyRevision === null
                      ? 'Not activated'
                      : `Signed revision ${item.compiledPolicyRevision}`,
                  ]),
                ),
              )
            }
          >
            {page.last > 1
              ? 'Download all matching Brewfiles CSV'
              : 'Download visible CSV'}
          </Button>
          <Button
            variant="secondary"
            disabled={busy}
            onClick={() => {
              setCreateOpen(false)
              setEditing(null)
              void load()
            }}
          >
            Refresh Brewfiles
          </Button>
          <Button onClick={() => openEditor(null)}>New Brewfile</Button>
        </>
      }
    >
      {notice && !createOpen ? <p role="status">{notice}</p> : null}
      <CreateDrawer
        open={createOpen}
        title={editing ? 'Edit Brewfile' : 'New Brewfile'}
        dirty={revising}
        busy={busy}
        onClose={() => setCreateOpen(false)}
      >
        <Panel>
          <h2>{editing ? `Edit ${editing.name}` : 'Create Brewfile'}</h2>
          {editing ? (
            <p>
              Saving configuration revision {editing.configurationRevision}.
              Published policy is unchanged until activation. If a save
              conflicts, close this editor and refresh before reopening; your
              draft will not be retried automatically.
            </p>
          ) : null}
          <form
            onSubmit={(event) => {
              void submit(event)
            }}
          >
            <label>
              Name
              <input
                value={name}
                onChange={(event) => setName(event.target.value)}
                required
              />
            </label>
            <fieldset>
              <legend>Visual entries</legend>
              <p>
                Append an entry without rewriting the raw source. Use raw source
                for edits that must preserve comments and formatting
                byte-for-byte.
              </p>
              <ul>
                {parseBrewfileRows(source).map((entry) => (
                  <li key={`${entry.rowStart}-${entry.line}`}>
                    <label>
                      Line {entry.line} kind{' '}
                      <NativeSelect
                        value={entry.kind}
                        onChange={(event) =>
                          setSource((current) =>
                            editBrewfileRow(
                              current,
                              parseBrewfileRows(current).find(
                                (row) => row.rowStart === entry.rowStart,
                              ) ?? entry,
                              event.target.value as BrewfileRowKind,
                              entry.value,
                            ),
                          )
                        }
                      >
                        <option value="brew">Formula</option>
                        <option value="cask">Cask</option>
                        <option value="tap">Tap</option>
                      </NativeSelect>
                    </label>
                    <label>
                      Line {entry.line} value{' '}
                      <input
                        value={entry.value}
                        onChange={(event) =>
                          setSource((current) =>
                            editBrewfileRow(
                              current,
                              parseBrewfileRows(current).find(
                                (row) => row.rowStart === entry.rowStart,
                              ) ?? entry,
                              entry.kind,
                              event.target.value,
                            ),
                          )
                        }
                      />
                    </label>
                    <Button
                      type="button"
                      variant="secondary"
                      onClick={() =>
                        setSource((current) =>
                          removeBrewfileRow(
                            current,
                            parseBrewfileRows(current).find(
                              (row) => row.rowStart === entry.rowStart,
                            ) ?? entry,
                          ),
                        )
                      }
                    >
                      Remove line {entry.line}
                    </Button>
                  </li>
                ))}
              </ul>
              <label>
                Kind
                <NativeSelect
                  value={visualKind}
                  onChange={(event) =>
                    setVisualKind(event.target.value as 'brew' | 'cask' | 'tap')
                  }
                >
                  <option value="brew">Formula</option>
                  <option value="cask">Cask</option>
                  <option value="tap">Tap</option>
                </NativeSelect>
              </label>
              <label>
                Value
                <input
                  value={visualValue}
                  onChange={(event) => setVisualValue(event.target.value)}
                />
              </label>
              <Button
                type="button"
                variant="secondary"
                onClick={addVisualEntry}
              >
                Append entry
              </Button>
            </fieldset>
            <label>
              Raw Brewfile source
              <textarea
                value={source}
                onChange={(event) => setSource(event.target.value)}
                required
                rows={12}
              />
            </label>
            <FleetScope
              scope={scope}
              allowDevice
              disabled={busy}
              onChange={(next) => {
                setScope(next)
                setDeviceID('')
                setGroupID('')
                setGroupRevision('')
                setGroupPriority('')
              }}
            />
            {scope === 'device' ? (
              <TargetPicker
                label="Target device"
                kind="device"
                single
                active={createOpen}
                selected={deviceID === '' ? [] : [deviceID]}
                onChange={(ids) => setDeviceID(ids[0] ?? '')}
              />
            ) : null}
            {scope === 'group' ? (
              <>
                <TargetPicker
                  label="Saved group"
                  kind="group"
                  single
                  active={createOpen}
                  selected={groupID === '' ? [] : [groupID]}
                  onChange={(ids) => setGroupID(ids[0] ?? '')}
                  onRevisions={setGroupRevisions}
                  onRevision={
                    editing
                      ? (revision) =>
                          setGroupRevision(
                            revision === null ? '' : String(revision),
                          )
                      : undefined
                  }
                />
                <label>
                  Saved group priority
                  <input
                    type="number"
                    value={groupPriority}
                    onChange={(event) => setGroupPriority(event.target.value)}
                  />
                </label>
                <label>
                  Saved group revision
                  <input
                    type="number"
                    min="1"
                    value={currentGroupRevision}
                    readOnly={!editing}
                    onChange={
                      editing
                        ? (event) => setGroupRevision(event.target.value)
                        : undefined
                    }
                  />
                </label>
                <p className="m-0 text-sm">
                  Device targets take precedence. Among groups, higher priority
                  wins.
                </p>
              </>
            ) : null}
            <label>
              <input
                type="checkbox"
                checked={authoritative}
                onChange={(event) => setAuthoritative(event.target.checked)}
              />{' '}
              Authoritative package admission (explicit)
            </label>
            <p>
              Supported directives: <code>brew</code>, <code>cask</code>, and{' '}
              <code>tap</code>. Saving creates a draft. Activation is a separate
              step.
            </p>
            <Button type="submit" disabled={busy || missingTarget}>
              {busy ? 'Saving…' : 'Save Brewfile'}
            </Button>
          </form>
          {message ? <p role="status">{message}</p> : null}
        </Panel>
      </CreateDrawer>
      <Panel>
        <h2>Saved Brewfiles</h2>
        {items === null ? (
          <ErrorState
            message={loadFailure ?? 'Brewfiles could not be loaded.'}
            action={<Button onClick={() => void load()}>Retry</Button>}
          />
        ) : items.length === 0 ? (
          <EmptyState
            title="No Brewfiles yet"
            description="Create a saved Brewfile to compile it through the signed policy service."
          />
        ) : (
          <>
            <TablePageControls
              page={page}
              label="Brewfile pages"
              onChange={(n) => update({ page: String(n) })}
            />
            <Table
              caption="Saved Brewfiles"
              columns={columns}
              rows={visible}
              rowKey={(item) => item.id}
              sort={{ key: sortKey, direction: sortDirection }}
              onSortChange={(sort) =>
                update({
                  sort: sort.key,
                  direction: sort.direction === 'ascending' ? 'asc' : 'desc',
                })
              }
            />
          </>
        )}
      </Panel>
      {pendingActivation === null ? null : (
        <ConfirmWithBlastRadius
          open
          title="Compile and activate Brewfile?"
          actionLabel="Compile and activate"
          object={{ kind: 'Brewfile', name: pendingActivation.name }}
          blastRadius={brewfileActivationBlastRadius(pendingActivation)}
          impact={{
            kind: 'fleet-change',
            description:
              'The saved source will be compiled and the resulting signed policy will become active for this target.',
          }}
          busy={busy}
          onCancel={() => setPendingActivation(null)}
          onConfirm={() => void activate(pendingActivation)}
        />
      )}
    </ListPage>
  )
}

function useBrewfileDraft() {
  const [name, setName] = useState('')
  const [source, setSource] = useState('# Developer tools\n\n')
  const [authoritative, setAuthoritative] = useState(false)
  const [scope, setScope] = useState<Scope>('fleet')
  const [groupID, setGroupID] = useState('')
  const [groupRevision, setGroupRevision] = useState('')
  const [groupPriority, setGroupPriority] = useState('')
  const [deviceID, setDeviceID] = useState('')
  const [visualKind, setVisualKind] = useState<'brew' | 'cask' | 'tap'>('brew')
  const [visualValue, setVisualValue] = useState('')
  function initialize(item: Brewfile | null) {
    setName(item?.name ?? '')
    setSource(item?.source ?? '# Developer tools\n\n')
    setAuthoritative(item?.authoritative ?? false)
    setScope(
      item?.targetGroup ? 'group' : item?.targetDeviceId ? 'device' : 'fleet',
    )
    setGroupID(item?.targetGroup?.groupId ?? '')
    setGroupRevision(item?.targetGroup ? String(item.targetGroup.revision) : '')
    setGroupPriority(item?.targetGroup ? String(item.targetGroup.priority) : '')
    setDeviceID(item?.targetDeviceId ?? '')
    setVisualKind('brew')
    setVisualValue('')
  }
  return {
    name,
    setName,
    source,
    setSource,
    authoritative,
    setAuthoritative,
    scope,
    setScope,
    groupID,
    setGroupID,
    groupRevision,
    setGroupRevision,
    groupPriority,
    setGroupPriority,
    deviceID,
    setDeviceID,
    visualKind,
    setVisualKind,
    visualValue,
    setVisualValue,
    initialize,
  }
}

export function brewfileActivationBlastRadius(
  item: Pick<Brewfile, 'targetGroup' | 'targetDeviceId'>,
): string {
  if (item.targetGroup !== null)
    return `saved group ${item.targetGroup.groupId} at revision ${item.targetGroup.revision}`
  if (item.targetDeviceId !== null) return `1 device (${item.targetDeviceId})`
  return 'the entire fleet, including new devices that converge through the active signed baseline'
}
