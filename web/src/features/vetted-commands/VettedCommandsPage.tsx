import { useSearchParams } from 'react-router'
import { LibrarySections } from '../mdm-configuration/LibrarySections'
import { UnsavedQuery } from '../../components/unsaved-changes'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import { NativeSelect } from '@m7kni/ui'
import { useEffect, useMemo, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DataEmptyState,
  Dialog,
  DevicePicker,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  agentDeviceSource,
  useDeviceNames,
  type TableColumn,
  type TableSort,
  validateUUIDIdentifier,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { allLeftOutText, leftOutText } from '../../lib/left-out-macs'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createVettedCommandsApiClient,
  type VettedCheck,
  type VettedResult,
} from './vetted-commands-api'
import { latestRunText } from './latest-run-counts'
import { GroupLinks } from '../library-assignments/AssignedGroups'
import { assignedFromIds } from '../library-assignments/group-directory'
import { GroupChecklist } from '../library-assignments/GroupChecklist'
import {
  useGroupDirectory,
  type GroupDirectoryState,
} from '../library-assignments/use-group-directory'
import { downloadVisibleCSV } from '../operations/operations-surface-utils'

/** A check's assigned groups, named where the directory is readable. */
export function CheckGroupLinks({
  check,
  directory,
}: {
  readonly check: VettedCheck
  readonly directory: GroupDirectoryState
}) {
  if (check.groups.length === 0)
    return <span className="text-ink-muted">No groups</span>
  if (directory.kind !== 'loaded')
    return (
      <span className="text-ink-muted">
        {check.groups.length} {check.groups.length === 1 ? 'group' : 'groups'}
      </span>
    )
  return (
    <GroupLinks
      groups={assignedFromIds(
        check.groups.map((group) => group.groupId),
        directory.directory,
      )}
    />
  )
}

/** The check's group assignment, edited on the check. */
export function CheckAssignment({
  check,
  directory,
  canManage,
  onSaved,
}: {
  readonly check: VettedCheck
  readonly directory: GroupDirectoryState
  readonly canManage: boolean
  readonly onSaved: () => void
}) {
  const assigned = check.groups.map((group) => group.groupId)
  return (
    <section aria-label={`${check.name} assignment`}>
      <h3>Assigned groups</h3>
      <p>
        A run reaches the devices chosen when the check was saved and the
        devices each assigned group held when it was assigned
        {check.groups.length === 0
          ? '.'
          : ` (${check.groups
              .map((group) => `revision ${group.revision}`)
              .join(', ')}).`}{' '}
        Saving the assignment again takes up each group&apos;s newest
        membership. Counts above are the newest run&apos;s per-device results.
      </p>
      {check.skippedTargets ? (
        <p>{skippedTargetsNotice(check.skippedTargets)}</p>
      ) : null}
      <GroupChecklist
        key={assigned.join(',')}
        directory={directory}
        assigned={assigned}
        canEdit={canManage}
        cannotEditReason="Your role cannot change a saved check."
        refresh="Refresh membership"
        withdrawal="Unticking every group leaves only the devices chosen when the check was saved."
        onSave={async (groupIds) => {
          await createVettedCommandsApiClient().setGroups(check.id, groupIds)
          onSaved()
        }}
      />
    </section>
  )
}

const checkIdentity = (params: URLSearchParams) => params.get('check') ?? ''

export function VettedCommandsPage() {
  const { hasOperation, hasFleetCapability, administrativeAuthority } =
    useCapabilities()
  // Only the server can check each default device and pinned group revision.
  const canRun = hasOperation(
    'vetted-commands.run',
    'commands.run',
    'commands.read',
  )
  const canManage =
    administrativeAuthority && hasFleetCapability('vetted-commands.manage')
  const directory = useGroupDirectory()
  const pickerClient = useMemo(() => createOwnerApiClient(), [])
  // The server refuses these operations on Linux.
  const deviceSource = useMemo(
    () =>
      agentDeviceSource(pickerClient, { status: 'active', platform: 'macos' }),
    [pickerClient],
  )
  const { state, reload } = useConsoleQuery<readonly VettedCheck[]>({
    key: 'vetted-commands',
    load: async (signal) =>
      (await createVettedCommandsApiClient().list(signal)).items,
    missing: 'The latest saved checks',
  })
  const checks =
    state.status === 'ready' || state.status === 'partial' ? state.data : []
  const [failure, setFailure] = useState<string | null>(null)
  const [params, setParams] = useSearchParams()
  const selectedId = checkIdentity(params)
  const setSelectedId = (id: string | null) => {
    const updated = new URLSearchParams(params)
    if (id) updated.set('check', id)
    else updated.delete('check')
    setParams(updated, { replace: true, preventScrollReset: true })
  }
  const check = checks.find((item) => item.id === selectedId)
  const [runHistory, setRunHistory] = useState('')
  const [running, setRunning] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)
  const [saving, setSaving] = useState(false)
  const [saveFailure, setSaveFailure] = useState<string | null>(null)
  if (!canManage && creating) setCreating(false)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [endpointIDs, setEndpointIDs] = useState<readonly string[]>([])
  const [targetPasteDraft, setTargetPasteDraft] = useState('')
  const clearDraft = () => {
    setName('')
    setDescription('')
    setEndpointIDs([])
    setTargetPasteDraft('')
    setCreating(false)
    setSaveFailure(null)
  }
  const [scheduleDraft, setScheduleDraft] = useState({ id: '', value: '' })
  const scheduleID = scheduleDraft.id === selectedId ? scheduleDraft.value : ''
  const setScheduleID = (value: string) =>
    setScheduleDraft({ id: selectedId, value })

  const [searchDraft, setSearchDraft] = useState('')
  const [search, setSearch] = useState('')
  const [pendingRun, setPendingRun] = useState<VettedCheck | null>(null)
  if (pendingRun !== null && (!canRun || pendingRun.id !== selectedId))
    setPendingRun(null)
  const [checkSort, setCheckSort] = useState<TableSort<'name' | 'createdAt'>>({
    key: 'createdAt',
    direction: 'descending',
  })
  const load = () => {
    setFailure(null)
    reload()
  }
  useEffect(() => {
    const next = searchDraft.trim()
    if (next === search) return
    const timer = window.setTimeout(() => setSearch(next), 250)
    return () => window.clearTimeout(timer)
  }, [search, searchDraft])
  const run = (check: VettedCheck) => {
    setFailure(null)
    setRunning(check.id)
    void createVettedCommandsApiClient()
      .run(check.id)
      .then((started) => {
        load()
        setFailure(leftOutText(started.leftOut))
      })
      .catch((error: unknown) =>
        setFailure(
          allLeftOutText(error) ??
            (error instanceof ConsoleAPIError
              ? consoleAPIErrorMessage(error)
              : 'The saved check could not be started.'),
        ),
      )
      .finally(() => setRunning(null))
  }
  const save = () => {
    if (!canManage || saving) return
    const targetEndpointIds = [...endpointIDs]
    if (name.trim() === '' || targetEndpointIds.length === 0) {
      setSaveFailure('A check name and at least one device ID are required.')
      return
    }
    setSaveFailure(null)
    setSaving(true)
    void createVettedCommandsApiClient()
      .save({
        name: name.trim(),
        description,
        subcommand: 'doctor',
        targetEndpointIds,
      })
      .then(() => {
        clearDraft()
        load()
      })
      .catch((error: unknown) =>
        setSaveFailure(
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'The saved check could not be created.',
        ),
      )
      .finally(() => setSaving(false))
  }
  const associate = (check: VettedCheck) => {
    setFailure(null)
    if (scheduleID.trim() === '') {
      setFailure('Enter an existing schedule ID.')
      return
    }
    void createVettedCommandsApiClient()
      .associateSchedule(check.id, scheduleID.trim())
      .then(() => {
        setScheduleID('')
        load()
      })
      .catch((error: unknown) =>
        setFailure(
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'The existing schedule could not be associated.',
        ),
      )
  }
  const deviceNames = useDeviceNames(
    pickerClient,
    check?.runs.flatMap((run) =>
      run.results.map((result) => result.endpointId),
    ) ?? [],
  )
  const columns: readonly TableColumn<VettedResult>[] = [
    {
      key: 'endpointId',
      header: 'Device',
      render: (result) => (
        <IdentifierCopy
          variant="ghost"
          label="device ID"
          value={result.endpointId}
        >
          {deviceNames.get(result.endpointId) ?? result.endpointId}
        </IdentifierCopy>
      ),
    },
    {
      key: 'outcome',
      header: 'Outcome',
      render: (result) => (
        <Badge
          dot
          tone={
            result.outcome === 'passed'
              ? 'success'
              : result.outcome === 'unreachable'
                ? 'warn'
                : 'danger'
          }
        >
          Outcome:{' '}
          {result.outcome === 'unreachable'
            ? 'Unreachable (did not run)'
            : result.outcome}
        </Badge>
      ),
    },
    {
      key: 'change',
      header: 'Change from previous run',
      render: (result) => result.change.replaceAll('_', ' '),
    },
    {
      key: 'exitStatus',
      header: 'Exit status',
      render: (result) =>
        result.exitStatus === null ? '—' : result.exitStatus,
    },
  ]
  const clearFilters = () => {
    setSearchDraft('')
    setSearch('')
    setRunHistory('')
  }
  const visibleChecks = checks.filter(
    (check) =>
      (runHistory === '' ||
        check.runs.length > 0 === (runHistory === 'has-run')) &&
      [check.id, check.name, check.description, check.subcommand]
        .join(' ')
        .toLowerCase()
        .includes(search.toLowerCase()),
  )
  const sortedChecks = [...visibleChecks].sort((left, right) => {
    const compared = left[checkSort.key].localeCompare(right[checkSort.key])
    return checkSort.direction === 'ascending' ? compared : -compared
  })
  const checkColumns: readonly TableColumn<
    VettedCheck,
    'name' | 'createdAt'
  >[] = [
    {
      key: 'name',
      header: 'Check',
      sortKey: 'name',
      primary: true,
      render: (check) => (
        <Button
          variant="ghost"
          size="sm"
          aria-haspopup="dialog"
          onClick={() => {
            setFailure(null)
            setScheduleID('')
            setSelectedId(check.id)
          }}
        >
          {check.name}
        </Button>
      ),
    },
    {
      key: 'groups',
      header: 'Assigned groups',
      render: (check) => (
        <CheckGroupLinks check={check} directory={directory} />
      ),
    },
    {
      key: 'runs',
      header: 'Latest run',
      render: (check) => latestRunText(check),
    },
    {
      key: 'createdAt',
      header: 'Created',
      sortKey: 'createdAt',
      initialDirection: 'descending',
      render: (check) => (
        <Timestamp value={{ kind: 'rfc3339', value: check.createdAt }} />
      ),
    },
  ]
  return (
    <ListPage
      eyebrow="Library"
      title="Vetted commands"
      description="Read-only checks run on a schedule or on demand, diffed against their previous result."
      about="Unreachable devices are never reported as failed checks."
      actions={<RefreshButton onClick={load} />}
      filters={
        <FilterBar
          label="Vetted command controls"
          activeFilters={[
            ...(search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => {
                      setSearchDraft('')
                      setSearch('')
                    },
                  },
                ]),
            ...(runHistory === ''
              ? []
              : [
                  {
                    key: 'run-history',
                    label: runHistory === 'has-run' ? 'Has run' : 'Never run',
                    onRemove: () => setRunHistory(''),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <Field id="vetted-command-search" label="Search saved checks">
            <input
              type="search"
              value={searchDraft}
              onChange={(event) => setSearchDraft(event.currentTarget.value)}
            />
          </Field>
          <Field id="vetted-command-run-history" label="Run history">
            <NativeSelect
              value={runHistory}
              onChange={(event) => setRunHistory(event.currentTarget.value)}
            >
              <option value="">All checks</option>
              <option value="has-run">Has run</option>
              <option value="never-run">Never run</option>
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <Button
            variant="secondary"
            disabled={sortedChecks.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                'vetted-commands-visible.csv',
                [
                  'Check ID',
                  'Name',
                  'Description',
                  'Subcommand',
                  'Schedule IDs',
                ],
                sortedChecks.map((check) => [
                  check.id,
                  check.name,
                  check.description,
                  check.subcommand,
                  check.scheduleIds.join(' '),
                ]),
              )
            }
          >
            Download visible CSV
          </Button>
          {canManage ? (
            <Button
              type="button"
              icon="plus"
              disabled={saving}
              onClick={() => setCreating(true)}
            >
              Save a vetted command
            </Button>
          ) : null}
        </>
      }
    >
      {check === undefined && failure !== null ? (
        <ErrorState message={failure} />
      ) : null}
      <QueryBoundary
        state={state}
        subject="saved checks"
        capability="commands.read"
        onRetry={load}
        empty={{
          when: (items) => items.length === 0,
          view: (
            <DataEmptyState
              kind="no-data"
              subject="saved checks"
              description="Create a vetted command to retain comparable per-device results."
            />
          ),
        }}
      >
        {() =>
          sortedChecks.length === 0 ? (
            <DataEmptyState
              kind="no-matches"
              subject="saved checks"
              description="Change the search or run history filter to see more checks."
              clearFiltersAction={
                <Button variant="secondary" onClick={clearFilters}>
                  Show every check
                </Button>
              }
            />
          ) : (
            <Table
              caption="Saved vetted commands"
              columns={checkColumns}
              rows={sortedChecks}
              rowKey={(check) => check.id}
              sort={checkSort}
              onSortChange={setCheckSort}
              density="dense"
              stickyHeader
            />
          )
        }
      </QueryBoundary>
      {selectedId && state.status === 'ready' && !check ? (
        <p role="status">
          This saved check is unavailable.{' '}
          <Button variant="secondary" onClick={() => setSelectedId(null)}>
            Return to saved checks
          </Button>
        </p>
      ) : null}
      {check === undefined ? null : (
        <UnsavedQuery value={checkIdentity}>
          <Dialog
            key={check.id}
            open
            closesByQuery
            dirty={scheduleID !== ''}
            title={check.name}
            onClose={() => setSelectedId(null)}
          >
            {failure === null ? null : <ErrorState message={failure} />}
            <div>
              <LibrarySections
                label="Check sections"
                items={{
                  'check-schedules': 'Schedules',
                  'check-assignments': 'Assigned groups',
                  'check-runs': 'Run history',
                }}
              />
              <header>
                <p>
                  Created{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: check.createdAt }}
                  />
                </p>
                <p>Latest run: {latestRunText(check)}</p>
                <p>{check.description || 'No description.'}</p>
                <p>
                  <code>{check.subcommand}</code>
                </p>
                <p>
                  <IdentifierCopy
                    variant="ghost"
                    label="check ID"
                    value={check.id}
                  />
                </p>
                {canRun ? (
                  <Button
                    type="button"
                    disabled={running === check.id}
                    onClick={() => setPendingRun(check)}
                  >
                    {running === check.id ? 'Starting…' : 'Run now'}
                  </Button>
                ) : null}
              </header>
              <section
                id="check-schedules"
                className="scroll-mt-16"
                tabIndex={-1}
              >
                <h3>Schedules</h3>
                {canManage ? (
                  <>
                    <label>
                      Existing schedule ID
                      <input
                        value={scheduleID}
                        onChange={(event) =>
                          setScheduleID(event.currentTarget.value)
                        }
                      />
                    </label>
                    <Button type="button" onClick={() => associate(check)}>
                      Associate schedule
                    </Button>
                  </>
                ) : null}
                {check.scheduleIds.length === 0 ? (
                  <p>No schedule association.</p>
                ) : (
                  <div>
                    <p>Scheduled operation windows:</p>
                    <ul>
                      {check.scheduleIds.map((id) => (
                        <li key={id}>
                          <IdentifierCopy
                            variant="ghost"
                            label="schedule ID"
                            value={id}
                          />
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </section>
              <div
                id="check-assignments"
                className="scroll-mt-16"
                tabIndex={-1}
              >
                <CheckAssignment
                  check={check}
                  directory={directory}
                  canManage={canManage}
                  onSaved={load}
                />
              </div>
              <section id="check-runs" className="scroll-mt-16" tabIndex={-1}>
                <h3>Run history</h3>
                {check.runs.length === 0 ? (
                  <p>No runs yet.</p>
                ) : (
                  check.runs.map((run, index) => (
                    <section
                      key={run.id}
                      aria-label={`${check.name} run ${index + 1}`}
                    >
                      <h3>{index === 0 ? 'Latest run' : 'Previous run'}</h3>
                      <p>
                        {run.trigger === 'scheduled'
                          ? `Scheduled receipt (${run.scheduleId ?? 'unknown window'})`
                          : 'On-demand receipt'}{' '}
                        · actor{' '}
                        <IdentifierCopy
                          variant="ghost"
                          label="user ID"
                          value={run.actorUserId}
                        />
                      </p>
                      <p>
                        <IdentifierCopy
                          variant="ghost"
                          label="run ID"
                          value={run.id}
                        />
                      </p>
                      <p>
                        <Timestamp
                          value={{ kind: 'rfc3339', value: run.createdAt }}
                        />
                      </p>
                      <Table
                        caption={`${check.name} per-device outcomes`}
                        columns={columns}
                        rows={run.results}
                        rowKey={(result) => result.endpointId}
                        empty={
                          <EmptyState
                            title="No device outcomes yet"
                            description="The command runner has not recorded a terminal result."
                          />
                        }
                      />
                    </section>
                  ))
                )}
              </section>
            </div>
          </Dialog>
        </UnsavedQuery>
      )}
      <Dialog
        open={canManage && creating}
        title="Save a vetted command"
        busy={saving}
        dirty={
          name !== '' ||
          description !== '' ||
          endpointIDs.length > 0 ||
          targetPasteDraft !== ''
        }
        onClose={() => {
          if (!saving) clearDraft()
        }}
        actions={
          <Button type="button" disabled={saving} onClick={save}>
            {saving ? 'Saving…' : 'Save check'}
          </Button>
        }
      >
        <p>
          Save a read-only <code>doctor</code> check for macOS. Saving does not
          run it or set a schedule. Use Scripts for executable code.
        </p>
        <h3>Check settings</h3>
        <Field id="vetted-command-name" label="Name">
          <input
            value={name}
            maxLength={160}
            disabled={saving}
            onChange={(event) => setName(event.currentTarget.value)}
          />
        </Field>
        <Field id="vetted-command-description" label="Description">
          <input
            value={description}
            maxLength={2000}
            disabled={saving}
            onChange={(event) => setDescription(event.currentTarget.value)}
          />
        </Field>
        <h3>Scope</h3>
        <DevicePicker
          id="vetted-command-endpoints"
          label="Target devices"
          source={deviceSource}
          selectedIdentifiers={endpointIDs}
          onChange={setEndpointIDs}
          pasteDraft={{
            value: targetPasteDraft,
            onChange: setTargetPasteDraft,
          }}
          disabled={saving}
          validateIdentifier={validateUUIDIdentifier}
          emptyMessage="No devices are available. Paste identifiers if the device list is unavailable."
        />
        <div className="rounded border border-border p-3 text-sm" role="status">
          <strong>Review</strong>
          <p className="m-0">
            {name.trim() || 'Unnamed check'} · doctor · {endpointIDs.length}{' '}
            selected · No schedule
          </p>
        </div>
        {saveFailure === null ? null : (
          <ErrorState
            message={saveFailure}
            action={
              <Button
                variant="secondary"
                type="button"
                onClick={() => {
                  setSaveFailure(null)
                  load()
                }}
              >
                Refresh saved checks
              </Button>
            }
          />
        )}
      </Dialog>
      <ConfirmWithBlastRadius
        open={canRun && pendingRun !== null}
        title="Run vetted command"
        actionLabel="Run now"
        object={{
          kind: 'Saved check',
          name: pendingRun?.name ?? 'Unknown check',
        }}
        blastRadius="Every device retained by the saved check target snapshot."
        impact={{
          kind: 'fleet-change',
          description:
            'This starts a recorded read-only command on every device in the saved check.',
        }}
        busy={pendingRun !== null && running === pendingRun.id}
        onCancel={() => setPendingRun(null)}
        onConfirm={() => {
          const check = pendingRun
          setPendingRun(null)
          if (canRun && check !== null) run(check)
        }}
      />
    </ListPage>
  )
}
