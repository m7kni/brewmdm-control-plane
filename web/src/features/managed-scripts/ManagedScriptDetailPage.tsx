import { LibrarySections } from '../mdm-configuration/LibrarySections'
import { useId, useMemo, useState } from 'react'
import { NativeSelect, Input } from '@m7kni/ui'
import { Link, useParams } from 'react-router'
import { createOwnerApiClient, type OwnerApiClient } from '../../admin-api'
import { NotFoundPage } from '../../app/NotFoundPage'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  DevicePicker,
  Dialog,
  FactList,
  Field,
  Panel,
  PermissionState,
  RefreshButton,
  Table,
  type TableColumn,
  Timestamp,
  agentDeviceSource,
  validateUUIDIdentifier,
} from '../../components'
import { durationUnits, exactSeconds } from '../../components/duration-picker'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import { ScriptRevisionContent } from './ScriptRevisionContent'
import { useConsoleQuery } from '../../lib/use-console-query'
import { useGroupDirectory } from '../library-assignments/use-group-directory'
import {
  agentUpdateNotice,
  canRunNowAs,
  createManagedScriptsApiClient,
  defaultScriptDraft,
  executionContextLabel,
  formatDurationMilliseconds,
  frequencyLabel,
  managedScriptLimits,
  parseFutureStartTime,
  runNowNotice,
  runRequestSummary,
  runsOnMacs,
  undeliverableReason,
  validateAssignmentInputs,
  scriptDraftIssue,
  type ManagedScriptAssignment,
  type ManagedScriptAssignmentInput,
  type ManagedScriptDetail,
  type ManagedScriptDraftInput,
  type ManagedScriptExecutionContext,
  type ManagedScriptFrequency,
  type ManagedScriptRunRequest,
  type ManagedScriptsApiClient,
} from './managed-scripts-api'
import {
  AgentFactGroupsWarning,
  HomebrewPathWarning,
} from './RootScriptWarnings'
import { RunTimingFields, type RunTimingMode } from './RunScriptNowDialog'
import { ScheduledRunsPanel } from './ScheduledRunsPanel'
import { ScriptDraftFields } from './ScriptDraftFields'
import { SignedInUserNote } from './ScriptRunAsField'
import { ScriptRunsPanel } from './ScriptRunsPanel'

const defaultClient = createManagedScriptsApiClient()

type AssignmentDraft = Omit<
  ManagedScriptAssignmentInput,
  'intervalSeconds' | 'approvedRevision'
> & {
  readonly amount: string
  readonly unit: keyof typeof durationUnits
}

function intervalDraft(
  seconds: number,
): Pick<AssignmentDraft, 'amount' | 'unit'> {
  const unit =
    (['days', 'hours', 'minutes'] as const).find(
      (name) => seconds % durationUnits[name] === 0,
    ) ?? 'seconds'
  return { amount: String(seconds / durationUnits[unit]), unit }
}

const defaultIntervalDraft = intervalDraft(
  Math.max(
    durationUnits.hours,
    managedScriptLimits.protocol.intervalSecondsMinimum,
  ),
)

function toAssignmentDrafts(
  list: readonly ManagedScriptAssignment[],
): AssignmentDraft[] {
  return list.map((item) => ({
    groupId: item.groupId,
    frequency: item.frequency,
    ...(item.intervalSeconds === null
      ? defaultIntervalDraft
      : intervalDraft(item.intervalSeconds)),
    retryCount: item.retryCount,
  }))
}

export function ScriptAssignmentsEditor({
  scriptId,
  archived,
  canEdit = true,
  scopedRunner = false,
  approvedForRun = false,
  libraryOnly = false,
  runAs,
  approvedRevision,
  assignments,
  previousAssignments = [],
  client,
  onSaved,
}: {
  readonly scriptId: string
  readonly archived: boolean
  readonly canEdit?: boolean
  readonly scopedRunner?: boolean
  readonly approvedForRun?: boolean
  readonly libraryOnly?: boolean
  readonly runAs: ManagedScriptExecutionContext
  readonly approvedRevision: number
  readonly assignments: readonly ManagedScriptAssignment[]
  readonly previousAssignments?: readonly ManagedScriptAssignment[]
  readonly client: Pick<ManagedScriptsApiClient, 'setAssignments'>
  readonly onSaved: (notice: string) => void
}) {
  const headingId = useId()
  const session = useCapabilities()
  const canOpenGroup = consoleLinkVisible('fleet-group-detail', session)
  const directory = useGroupDirectory()
  const [editing, setEditing] = useState(false)
  const [prefilledFromPrevious, setPrefilledFromPrevious] = useState(false)
  const [rows, setRows] = useState<AssignmentDraft[]>(() =>
    toAssignmentDrafts(assignments),
  )
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const knownGroups =
    directory.kind === 'loaded' ? directory.directory.groups : []
  const groupNames = new Map<string, string>([
    ...knownGroups.map((group) => [group.id, group.name] as const),
    ...previousAssignments.map(
      (item) => [item.groupId, item.groupName] as const,
    ),
    ...assignments.map((item) => [item.groupId, item.groupName] as const),
  ])
  const canPrefillPrevious =
    canEdit &&
    !archived &&
    !libraryOnly &&
    assignments.length === 0 &&
    previousAssignments.length > 0

  function openEditor() {
    setRows(toAssignmentDrafts(assignments))
    setError('')
    setPrefilledFromPrevious(false)
    setEditing(true)
  }

  function loadPreviousAssignments() {
    setRows(toAssignmentDrafts(previousAssignments))
    setError('')
    setPrefilledFromPrevious(true)
    setEditing(true)
  }

  function addRow() {
    if (rows.length >= managedScriptLimits.assignmentGroups) return
    const taken = new Set(rows.map((item) => item.groupId))
    const nextGroup = knownGroups.find((group) => !taken.has(group.id))
    setRows([
      ...rows,
      {
        groupId: nextGroup?.id ?? '',
        frequency: 'once',
        ...defaultIntervalDraft,
        retryCount: 0,
      },
    ])
  }

  function updateRow(index: number, patch: Partial<AssignmentDraft>) {
    setRows((current) =>
      current.map((item, position) => {
        if (position !== index) return item
        const next = { ...item, ...patch }
        if (next.frequency === 'on-demand') {
          return { ...next, ...defaultIntervalDraft, retryCount: 0 }
        }
        return next.frequency === 'once'
          ? { ...next, ...defaultIntervalDraft }
          : next
      }),
    )
  }

  async function save() {
    const inputs = rows.map(({ amount, unit, ...row }) => ({
      ...row,
      approvedRevision,
      intervalSeconds:
        row.frequency === 'recurring'
          ? Number(exactSeconds(amount, durationUnits[unit]) ?? Number.NaN)
          : 0,
    }))
    const validation = validateAssignmentInputs(inputs)
    if (validation !== null) {
      setError(validation)
      return
    }
    setSaving(true)
    setError('')
    try {
      await client.setAssignments(scriptId, inputs)
      setEditing(false)
      setPrefilledFromPrevious(false)
      onSaved(
        rows.length === 0
          ? 'Cleared all group assignments.'
          : `Saved ${rows.length} group ${rows.length === 1 ? 'assignment' : 'assignments'}.`,
      )
    } catch (failure: unknown) {
      setError(
        failure instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(failure)
          : 'Assignments could not be saved.',
      )
    } finally {
      setSaving(false)
    }
  }

  return (
    <Panel>
      <section
        aria-labelledby={headingId}
        style={{ display: 'grid', gap: 'var(--space-3)' }}
      >
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 'var(--space-2)',
          }}
        >
          <div>
            <h2 id={headingId}>Group assignments</h2>
            <p className="ui-text-secondary" style={{ margin: 0 }}>
              {archived
                ? 'Archiving withdrew all group assignments.'
                : !canEdit
                  ? 'An Owner or Admin approves revisions and assigns groups.'
                  : libraryOnly
                    ? 'This revision does not run on Macs. Publish a new revision and choose who it runs as.'
                    : `${assignments.length === 0 ? 'No Mac runs this revision until you approve it. ' : ''}Approve revision ${approvedRevision} for each group. A new revision needs its own approval. When a Mac is in several recurring groups, the shortest interval applies.`}
            </p>
          </div>
          {canEdit &&
          !archived &&
          libraryOnly &&
          assignments.length > 0 &&
          !editing ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => {
                setRows([])
                setError('')
                setEditing(true)
              }}
            >
              Clear assignments
            </Button>
          ) : null}
          {canEdit && !archived && !libraryOnly && !editing ? (
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                gap: 'var(--space-2)',
              }}
            >
              {canPrefillPrevious ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={loadPreviousAssignments}
                >
                  Load previous assignments
                </Button>
              ) : null}
              <Button variant="secondary" size="sm" onClick={openEditor}>
                Review assignments
              </Button>
            </div>
          ) : null}
        </div>

        {canEdit && !archived && !libraryOnly ? (
          <AgentFactGroupsWarning
            runAs={runAs}
            groupIds={
              editing
                ? rows.map((row) => row.groupId)
                : assignments.map((item) => item.groupId)
            }
            nameOf={(id) => groupNames.get(id) ?? id}
          />
        ) : null}

        {!editing ? (
          assignments.length === 0 ? (
            <div style={{ display: 'grid', gap: 'var(--space-2)' }}>
              <p className="ui-text-secondary" style={{ margin: 0 }}>
                {archived
                  ? 'No active assignments.'
                  : scopedRunner && approvedForRun
                    ? 'No groups in your scope are scheduled to run this script automatically. This revision is approved for Run now on Macs in your scope.'
                    : 'No groups are assigned yet.'}
              </p>
              {canPrefillPrevious ? (
                <p
                  role="note"
                  className="ui-text-secondary"
                  style={{ margin: 0 }}
                >
                  {`Publishing ended ${previousAssignments.length} group ${previousAssignments.length === 1 ? 'assignment' : 'assignments'} (${previousAssignments.map((item) => item.groupName || groupNames.get(item.groupId) || item.groupId).join(', ')}). Load them to review before approving revision ${approvedRevision}.`}
                </p>
              ) : null}
            </div>
          ) : (
            <ul style={{ display: 'grid', gap: 'var(--space-2)', margin: 0 }}>
              {assignments.map((assignment) => {
                const { groupId } = assignment
                const name =
                  assignment.groupName || groupNames.get(groupId) || groupId
                return (
                  <li key={assignment.id}>
                    {canOpenGroup ? (
                      <Link to={consoleHref('fleet-group-detail', { groupId })}>
                        {name}
                      </Link>
                    ) : (
                      <span>{name}</span>
                    )}{' '}
                    —{' '}
                    <Badge tone="neutral">
                      {frequencyLabel(
                        assignment.frequency,
                        assignment.intervalSeconds,
                      )}
                    </Badge>{' '}
                    {assignment.frequency === 'on-demand' ? null : (
                      <span className="ui-text-secondary">
                        Retries on failure: {assignment.retryCount}
                      </span>
                    )}
                    {assignment.skippedTargets ? (
                      <p className="ui-text-secondary">
                        {skippedTargetsNotice(assignment.skippedTargets)}
                      </p>
                    ) : null}
                  </li>
                )
              })}
            </ul>
          )
        ) : (
          <div style={{ display: 'grid', gap: 'var(--space-3)' }}>
            {prefilledFromPrevious ? (
              <p
                role="note"
                className="ui-text-secondary"
                style={{ margin: 0 }}
              >
                {`Prefilled ${previousAssignments.length} previous ${previousAssignments.length === 1 ? 'assignment' : 'assignments'}. Nothing is saved or approved until you click Approve revision ${approvedRevision}.`}
              </p>
            ) : null}
            {directory.kind === 'failed' ? (
              <p role="alert">
                Could not load groups. Reload to choose more groups.
              </p>
            ) : directory.kind === 'loaded' && !directory.directory.complete ? (
              <p>Only part of the group list is available.</p>
            ) : null}
            {rows.map((row, index) => (
              <div
                key={index}
                style={{
                  display: 'grid',
                  gridTemplateColumns:
                    'repeat(auto-fit, minmax(min(100%, 8rem), 1fr))',
                  gap: 'var(--space-2)',
                  alignItems: 'end',
                }}
              >
                <Field id={`assign-group-${index}`} label="Group">
                  <NativeSelect
                    value={row.groupId}
                    disabled={saving}
                    onChange={(event) =>
                      updateRow(index, { groupId: event.target.value })
                    }
                  >
                    <option value="">Choose a group</option>
                    {knownGroups.map((group) => (
                      <option key={group.id} value={group.id}>
                        {group.name}
                      </option>
                    ))}
                    {row.groupId !== '' &&
                    !knownGroups.some((group) => group.id === row.groupId) ? (
                      <option value={row.groupId}>
                        {groupNames.get(row.groupId) ?? row.groupId}
                      </option>
                    ) : null}
                  </NativeSelect>
                </Field>

                <Field id={`assign-freq-${index}`} label="Frequency">
                  <NativeSelect
                    value={row.frequency}
                    disabled={saving}
                    onChange={(event) =>
                      updateRow(index, {
                        frequency: event.target.value as ManagedScriptFrequency,
                      })
                    }
                  >
                    <option value="once">Once</option>
                    <option value="recurring">Recurring</option>
                    <option value="on-demand">On demand</option>
                  </NativeSelect>
                </Field>

                <Field id={`assign-interval-${index}`} label="Interval">
                  <Input
                    type="number"
                    step="any"
                    min={
                      managedScriptLimits.protocol.intervalSecondsMinimum /
                      durationUnits[row.unit]
                    }
                    max={
                      managedScriptLimits.protocol.intervalSecondsMaximum /
                      durationUnits[row.unit]
                    }
                    disabled={saving || row.frequency !== 'recurring'}
                    value={row.frequency === 'recurring' ? row.amount : ''}
                    onChange={(event) =>
                      updateRow(index, { amount: event.target.value })
                    }
                  />
                </Field>
                <Field id={`assign-unit-${index}`} label="Interval unit">
                  <NativeSelect
                    disabled={saving || row.frequency !== 'recurring'}
                    value={row.unit}
                    onChange={(event) =>
                      updateRow(index, {
                        unit: event.target.value as AssignmentDraft['unit'],
                      })
                    }
                  >
                    {Object.keys(durationUnits).map((unit) => (
                      <option key={unit} value={unit}>
                        {unit}
                      </option>
                    ))}
                  </NativeSelect>
                </Field>

                <Field id={`assign-retry-${index}`} label="Retries">
                  <Input
                    type="number"
                    min={0}
                    max={managedScriptLimits.retryCountMaximum}
                    disabled={saving || row.frequency === 'on-demand'}
                    value={row.frequency === 'on-demand' ? 0 : row.retryCount}
                    onChange={(event) => {
                      const parsed = Number.parseInt(event.target.value, 10)
                      updateRow(index, {
                        retryCount: Number.isFinite(parsed) ? parsed : 0,
                      })
                    }}
                  />
                </Field>

                <Button
                  variant="ghost"
                  size="sm"
                  disabled={saving}
                  onClick={() =>
                    setRows((current) =>
                      current.filter((_, position) => position !== index),
                    )
                  }
                >
                  Remove
                </Button>
              </div>
            ))}

            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                gap: 'var(--space-2)',
              }}
            >
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  libraryOnly ||
                  saving ||
                  rows.length >= managedScriptLimits.assignmentGroups
                }
                onClick={addRow}
              >
                Add group
              </Button>
              {canPrefillPrevious && rows.length === 0 ? (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={saving}
                  onClick={loadPreviousAssignments}
                >
                  Load previous assignments
                </Button>
              ) : null}
              <Button
                variant="primary"
                size="sm"
                loading={saving}
                onClick={() => void save()}
              >
                {rows.length > 0
                  ? `Approve revision ${approvedRevision}`
                  : 'Save assignments'}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                disabled={saving}
                onClick={() => {
                  setEditing(false)
                  setPrefilledFromPrevious(false)
                  setError('')
                }}
              >
                Cancel
              </Button>
            </div>
            {error === '' ? null : (
              <p className="ui-text-danger" role="alert">
                {error}
              </p>
            )}
          </div>
        )}
      </section>
    </Panel>
  )
}

export function RunRequestReceipts({
  requests,
}: {
  readonly requests: readonly ManagedScriptRunRequest[]
}) {
  const hasScheduled = requests.some(
    (request) => request.startsAt !== undefined && request.startsAt !== null,
  )
  const columns: TableColumn<ManagedScriptRunRequest>[] = [
    {
      key: 'deviceId',
      header: 'Mac',
      primary: true,
      render: (request) => (
        <Link to={`/devices/${encodeURIComponent(request.deviceId)}`}>
          {request.deviceId}
        </Link>
      ),
    },
    {
      key: 'scriptRevision',
      header: 'Revision',
      render: (request) => `r${request.scriptRevision}`,
    },
    {
      key: 'id',
      header: 'Request ID',
      render: (request) => <code>{request.id}</code>,
    },
  ]
  if (hasScheduled) {
    columns.push({
      key: 'startsAt',
      header: 'Starts',
      render: (request) =>
        request.startsAt !== undefined && request.startsAt !== null ? (
          <Timestamp value={{ kind: 'rfc3339', value: request.startsAt }} />
        ) : (
          'Now'
        ),
    })
  }
  columns.push(
    {
      key: 'expiresAt',
      header: 'Expires',
      render: (request) => (
        <Timestamp value={{ kind: 'rfc3339', value: request.expiresAt }} />
      ),
    },
    {
      key: 'agentUpdateNeeded',
      header: 'Agent',
      render: (request) =>
        request.agentUpdateNeeded ? (
          <Badge tone="warn">Update the agent to run scripts</Badge>
        ) : (
          'Has a script runner'
        ),
    },
  )
  return (
    <Panel>
      <h2>Run now receipts</h2>
      <p className="ui-text-secondary">
        A repeat immediate request can keep its original expiry. These receipts
        show what the server accepted, not the current status.
      </p>
      <Table<ManagedScriptRunRequest>
        caption="Run now receipts"
        rows={requests}
        rowKey={(request) => request.id}
        columns={columns}
      />
    </Panel>
  )
}

export function ManagedScriptDetailPage({
  client = defaultClient,
  ownerApi,
}: {
  readonly client?: ManagedScriptsApiClient
  readonly ownerApi?: Pick<OwnerApiClient, 'listDevices' | 'getDevice'>
} = {}) {
  const { scriptId } = useParams()
  return (
    <ScriptDetail
      key={scriptId}
      scriptId={scriptId}
      client={client}
      ownerApi={ownerApi}
    />
  )
}

function ScriptDetail({
  scriptId,
  client,
  ownerApi,
}: {
  readonly scriptId: string | undefined
  readonly client: ManagedScriptsApiClient
  readonly ownerApi:
    Pick<OwnerApiClient, 'listDevices' | 'getDevice'> | undefined
}) {
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const canRead = hasCapability('scripts.run')
  const deviceGroupScoped = !hasFleetCapability('scripts.run')
  const canManage = hasFleetCapability('scripts.manage')
  const macSource = useMemo(
    () =>
      agentDeviceSource(ownerApi ?? createOwnerApiClient(), {
        status: 'active',
        platform: 'macos',
      }),
    [ownerApi],
  )

  const [notice, setNotice] = useState('')
  const [receipts, setReceipts] = useState<readonly ManagedScriptRunRequest[]>(
    [],
  )
  const [runsRefresh, setRunsRefresh] = useState(0)

  const [published, setPublished] = useState<ManagedScriptDetail | null>(null)
  const [revising, setRevising] = useState(false)
  const [reviseDraft, setReviseDraft] =
    useState<ManagedScriptDraftInput>(defaultScriptDraft)
  const [reviseBusy, setReviseBusy] = useState(false)
  const [reviseError, setReviseError] = useState('')
  const [triedRevision, setTriedRevision] = useState(false)

  const [archiving, setArchiving] = useState(false)
  const [archiveConfirmed, setArchiveConfirmed] = useState(false)
  const [archiveBusy, setArchiveBusy] = useState(false)
  const [archiveError, setArchiveError] = useState('')

  const [runNowOpen, setRunNowOpen] = useState(false)
  const [selectedDeviceIds, setSelectedDeviceIds] = useState<readonly string[]>(
    [],
  )
  const [pasteDraft, setPasteDraft] = useState('')
  const [runTimingMode, setRunTimingMode] = useState<RunTimingMode>('now')
  const [runStartAtLocal, setRunStartAtLocal] = useState('')
  const [runNowBusy, setRunNowBusy] = useState(false)
  const [runNowError, setRunNowError] = useState('')

  const { state, reload } = useConsoleQuery<ManagedScriptDetail>({
    key: `managed-script:${scriptId ?? ''}:${canRead}`,
    load: async (signal) => {
      if (!canRead || scriptId === undefined) {
        throw ConsoleAPIError.fromHTTPStatus(404)
      }
      return client.get(scriptId, signal)
    },
    missing: 'This script',
  })

  if (!canRead) {
    return <PermissionState capability="scripts.run" />
  }
  if (scriptId === undefined) return <NotFoundPage subject="page" />

  if (state.status === 'loading') {
    return (
      <DetailPage title="Script detail">
        <DataLoadingState label="Loading script" />
      </DetailPage>
    )
  }

  if (state.status === 'error') {
    if (
      state.failure.cause.kind === 'http-status' &&
      state.failure.cause.status === 404
    ) {
      return <NotFoundPage subject="page" />
    }
    return (
      <DetailPage title="Script detail">
        <DataErrorState
          subject="script"
          failure={state.failure}
          capability="scripts.run"
          unchanged="Nothing on the server was changed."
          action={
            <Button variant="outline" size="sm" onClick={() => void reload()}>
              Try again
            </Button>
          }
        />
      </DetailPage>
    )
  }

  // A failed refresh retains the pre-save detail. Use the publish response
  // until a read catches up, then prefer its current assignments and history.
  const script =
    published !== null && published.latestRevision > state.data.latestRevision
      ? published
      : state.data
  // Archive withdraws assignments in the same transaction and returns 204.
  // A delayed or failed read must not bring the live controls back.
  const archived = archiveConfirmed || script.archivedAt !== null
  const latest = script.revisions[0]
  const runnable = !archived && canRunNowAs(script, canManage)
  const undeliverable =
    latest === undefined ? null : undeliverableReason(latest)

  function openRevise() {
    if (latest !== undefined) {
      setReviseDraft({
        interpreter: latest.interpreter,
        executionContext: latest.executionContext,
        body: latest.body ?? '',
        parameters: latest.parameters,
        timeoutMilliseconds: latest.timeoutMilliseconds,
        outputBytesPerStream: latest.outputBytesPerStream,
      })
    } else {
      setReviseDraft(defaultScriptDraft())
    }
    setReviseError('')
    setTriedRevision(false)
    setRevising(true)
  }

  async function submitRevise() {
    setTriedRevision(true)
    setReviseError('')
    if (scriptDraftIssue(reviseDraft) !== null) return
    setReviseBusy(true)
    try {
      const updated = await client.revise(script.id, reviseDraft)
      setPublished(updated)
      setRevising(false)
      setNotice(`Published immutable revision r${updated.latestRevision}.`)
      void reload()
    } catch (error: unknown) {
      setReviseError(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The new revision could not be saved.',
      )
    } finally {
      setReviseBusy(false)
    }
  }

  async function submitArchive() {
    setArchiveBusy(true)
    setArchiveError('')
    try {
      await client.archive(script.id)
      setArchiveConfirmed(true)
      setArchiving(false)
      setNotice(
        'Script archived. Live assignments and pending requests were withdrawn; revisions and run history remain.',
      )
      void reload()
    } catch (error: unknown) {
      setArchiveError(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The script could not be archived.',
      )
    } finally {
      setArchiveBusy(false)
    }
  }

  async function submitRunNow() {
    if (!runnable || selectedDeviceIds.length === 0 || runNowBusy) return
    let startsAt: string | undefined
    if (runTimingMode === 'scheduled') {
      const parsed = parseFutureStartTime(runStartAtLocal)
      if ('error' in parsed) {
        setRunNowError(parsed.error)
        return
      }
      startsAt = parsed.iso
    }
    setRunNowBusy(true)
    setRunNowError('')
    try {
      const response = await client.runNow(
        script.id,
        selectedDeviceIds,
        script.latestRevision,
        startsAt,
      )
      setRunNowOpen(false)
      setSelectedDeviceIds([])
      setPasteDraft('')
      setRunTimingMode('now')
      setRunStartAtLocal('')
      setReceipts(response.requests)
      setNotice(runRequestSummary(script, response.requests))
      if (response.requests[0]?.scriptRevision !== script.latestRevision)
        void reload()
      setRunsRefresh((value) => value + 1)
    } catch (error: unknown) {
      setRunNowError(
        error instanceof ConsoleAPIError
          ? consoleAPIErrorMessage(error)
          : 'The script run could not be queued.',
      )
    } finally {
      setRunNowBusy(false)
    }
  }

  return (
    <DetailPage
      eyebrow={
        <Link to="/library/scripts" className="ui-inline-link">
          ‹ Scripts
        </Link>
      }
      title={script.name}
      description={script.description === '' ? undefined : script.description}
      actions={
        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            gap: 'var(--space-2)',
          }}
        >
          {archived ? <Badge tone="warn">Archived</Badge> : null}
          {!archived ? (
            <>
              {runnable ? (
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => {
                    setRunNowError('')
                    setRunNowOpen(true)
                  }}
                >
                  Run now
                </Button>
              ) : null}
              {canManage ? (
                <>
                  <Button variant="secondary" size="sm" onClick={openRevise}>
                    New revision
                  </Button>
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={() => {
                      setArchiveError('')
                      setArchiving(true)
                    }}
                  >
                    Archive
                  </Button>
                </>
              ) : null}
            </>
          ) : null}
          <RefreshButton
            disabled={state.refreshing}
            onClick={() => {
              void reload()
              setRunsRefresh((value) => value + 1)
            }}
          />
        </div>
      }
      facts={
        <FactList
          label="Script summary"
          items={[
            {
              label: 'Latest revision',
              value: (
                <span className="ui-machine-value">
                  r{script.latestRevision}
                </span>
              ),
            },
            { label: 'Interpreter', value: <code>{script.interpreter}</code> },
            {
              label: 'Runs as',
              value: executionContextLabel(script.executionContext),
            },
            {
              label: 'Assigned groups',
              value: archived ? 0 : script.assignments,
            },
            {
              label: 'Recorded runs',
              value:
                script.failedRuns > 0 ? (
                  <span>
                    {script.runs}{' '}
                    <Badge tone="danger">{script.failedRuns} failed</Badge>
                  </span>
                ) : (
                  script.runs
                ),
            },
            {
              label: 'Created',
              value: (
                <Timestamp
                  value={{ kind: 'rfc3339', value: script.createdAt }}
                />
              ),
            },
          ]}
        />
      }
    >
      <div style={{ display: 'grid', gap: 'var(--space-4)' }}>
        <LibrarySections
          label="Script sections"
          items={{
            'script-assignments': 'Assigned groups',
            'script-revisions': 'Revisions',
            ...(archived ? {} : { 'script-schedules': 'Scheduled work' }),
            'script-runs': 'Run history',
          }}
        />
        {notice === '' ? null : (
          <p role="status" aria-live="polite" className="ui-text-secondary">
            {notice}
          </p>
        )}

        {state.status === 'partial' ? (
          <p role="alert">
            The script could not be refreshed. Showing the last confirmed
            details. Use Refresh to try again.
          </p>
        ) : null}

        {undeliverable === null ? null : (
          <p className="ui-text-danger" role="alert">
            {undeliverable}
          </p>
        )}

        {!archived && !runsOnMacs(script) ? (
          <p role="note">
            Macs no longer run this script. Publish a new revision and choose
            who it runs as.
          </p>
        ) : null}

        {!archived && script.agentUpdateNeeded > 0 ? (
          <p role="note">
            <strong>{agentUpdateNotice}</strong>{' '}
            {script.agentUpdateNeeded === 1
              ? 'One assigned Mac has an agent that cannot run scripts.'
              : `${script.agentUpdateNeeded} assigned Macs have an agent that cannot run scripts.`}
          </p>
        ) : null}

        {!archived && script.waitingForRoom > 0 ? (
          <p role="note">
            <strong>Left out for now.</strong>{' '}
            {script.waitingForRoom === 1
              ? 'One assigned Mac does'
              : `${script.waitingForRoom} assigned Macs do`}{' '}
            not have this script yet.{' '}
            {latest?.parameters.some(
              (parameter) => parameter.source === 'user_email',
            )
              ? "Either the server cannot read the assigned user's email address, and tries again by itself, or the Mac has too many scripts. Then it is sent when others finish or are withdrawn."
              : 'The Mac has too many scripts to take this one now. It is sent when others finish or are withdrawn.'}
          </p>
        ) : null}

        {!archived && script.executionContext === 'signed-in-user' ? (
          <SignedInUserNote />
        ) : null}

        {latest !== undefined && runsOnMacs(script) ? (
          <HomebrewPathWarning
            runAs={script.executionContext}
            texts={[
              ...(latest.body === undefined ? [] : [latest.body]),
              ...latest.parameters.map((parameter) => parameter.value),
            ]}
          />
        ) : null}

        {!archived && runsOnMacs(script) && !runnable ? (
          <p>
            Revision {script.latestRevision} is not approved, so you cannot run
            it yet. An Owner or Admin can approve it.
          </p>
        ) : null}

        {!archived && receipts.length > 0 ? (
          <RunRequestReceipts requests={receipts} />
        ) : null}

        <div id="script-assignments" className="scroll-mt-16" tabIndex={-1}>
          <ScriptAssignmentsEditor
            key={[
              archived,
              script.executionContext,
              script.latestRevision,
              ...script.assignmentList.map(
                (item) =>
                  `${item.groupId}:${item.frequency}:${item.intervalSeconds ?? ''}:${item.retryCount}`,
              ),
              ...(archived ? [] : (script.previousAssignments ?? [])).map(
                (item) =>
                  `prev:${item.groupId}:${item.frequency}:${item.intervalSeconds ?? ''}:${item.retryCount}`,
              ),
            ].join(',')}
            canEdit={canManage}
            scopedRunner={deviceGroupScoped && !canManage}
            approvedForRun={script.latestRevisionApproved}
            libraryOnly={!runsOnMacs(script)}
            runAs={script.executionContext}
            approvedRevision={script.latestRevision}
            scriptId={script.id}
            archived={archived}
            assignments={archived ? [] : script.assignmentList}
            previousAssignments={
              archived ? [] : (script.previousAssignments ?? [])
            }
            client={client}
            onSaved={(message) => {
              setNotice(message)
              void reload()
            }}
          />
        </div>
        <Panel>
          <section
            id="script-revisions"
            className="scroll-mt-16"
            tabIndex={-1}
            aria-label="Immutable revisions"
            style={{ display: 'grid', gap: 'var(--space-3)' }}
          >
            <h2>Immutable revisions</h2>
            <p className="ui-text-secondary" style={{ margin: 0 }}>
              Every change creates a new revision. Prior revisions stay
              unchanged for audit and run provenance.
            </p>
            {script.revisions.map((revision, index) => (
              <details
                key={revision.revision}
                open={revision.revision === script.latestRevision}
                style={{
                  border: 'var(--border-width) solid var(--color-border)',
                  borderRadius: 'var(--radius-md)',
                  padding: 'var(--space-3)',
                }}
              >
                <summary style={{ cursor: 'pointer' }}>
                  <strong>Revision {revision.revision}</strong>
                  {revision.revision === script.latestRevision ? (
                    <>
                      {' '}
                      <Badge tone="info">Latest</Badge>
                    </>
                  ) : null}{' '}
                  · <code>{revision.interpreter}</code> ·{' '}
                  {executionContextLabel(revision.executionContext)} · time-out{' '}
                  {formatDurationMilliseconds(revision.timeoutMilliseconds)} ·
                  output cap {revision.outputBytesPerStream} B ·{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: revision.createdAt }}
                  />
                </summary>
                <ScriptRevisionContent
                  revision={revision}
                  previousRevision={script.revisions[index + 1]}
                />
              </details>
            ))}
          </section>
        </Panel>

        {!archived ? (
          <div id="script-schedules" className="scroll-mt-16" tabIndex={-1}>
            <ScheduledRunsPanel
              scriptId={script.id}
              client={client}
              refreshToken={runsRefresh}
              onCancelled={(message) => {
                setNotice(message)
                setRunsRefresh((value) => value + 1)
              }}
            />
          </div>
        ) : null}

        <div id="script-runs" className="scroll-mt-16" tabIndex={-1}>
          <ScriptRunsPanel
            scope={{ kind: 'script', scriptId: script.id }}
            client={client}
            script={
              archived
                ? { ...script, archivedAt: script.archivedAt ?? 'archived' }
                : script
            }
            canRun={runnable}
            refreshToken={runsRefresh}
            onQueued={(message, requests) => {
              setReceipts(requests)
              setNotice(message)
            }}
          />
        </div>
        <CreateDialog
          open={revising}
          title={`New revision for ${script.name}`}
          description="Saves a new immutable revision. Approval never carries over, so review the new revision before you approve it for a group."
          submitLabel="Publish revision"
          busy={reviseBusy}
          error={reviseError || undefined}
          onClose={() => setRevising(false)}
          onSubmit={() => void submitRevise()}
        >
          <div
            role="note"
            style={{
              display: 'grid',
              gap: 'var(--space-2)',
              padding: 'var(--space-3)',
              borderRadius: 'var(--radius-md)',
              border: 'var(--border-width) solid var(--color-border)',
              background:
                script.assignmentList.length > 0
                  ? 'var(--color-warn-light)'
                  : 'var(--surface-inset)',
            }}
          >
            {script.assignmentList.length === 0 ? (
              <p style={{ margin: 0 }}>
                No live group assignments will end on publish.
              </p>
            ) : (
              <>
                <strong style={{ margin: 0 }}>
                  {`Publishing ends ${script.assignmentList.length} live group ${script.assignmentList.length === 1 ? 'assignment' : 'assignments'}:`}
                </strong>
                <ul style={{ margin: 0, paddingLeft: 'var(--space-4)' }}>
                  {script.assignmentList.map((assignment) => (
                    <li key={assignment.id}>
                      {assignment.groupName || assignment.groupId} (
                      {frequencyLabel(
                        assignment.frequency,
                        assignment.intervalSeconds,
                      )}
                      {assignment.frequency === 'on-demand'
                        ? ''
                        : `, retries: ${assignment.retryCount}`}
                      )
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
          <ScriptDraftFields
            draft={reviseDraft}
            issue={triedRevision ? scriptDraftIssue(reviseDraft) : null}
            busy={reviseBusy}
            onChange={setReviseDraft}
          />
        </CreateDialog>

        <ConfirmWithBlastRadius
          open={archiving}
          title={`Archive "${script.name}"?`}
          actionLabel="Archive script"
          object={{ kind: 'Managed script', name: script.name }}
          blastRadius={`Ends ${script.assignments} live group ${script.assignments === 1 ? 'assignment' : 'assignments'} and withdraws pending Run now requests.`}
          impact={{
            kind: 'irreversible',
            description:
              'Archived scripts are no longer delivered to Macs. Revisions and recorded runs remain in history.',
            notUndone: 'Archiving a script cannot be undone.',
          }}
          busy={archiveBusy}
          onCancel={() => setArchiving(false)}
          onConfirm={() => void submitArchive()}
        >
          {archiveError === '' ? null : (
            <p className="ui-text-danger" role="alert">
              {archiveError}
            </p>
          )}
        </ConfirmWithBlastRadius>

        <Dialog
          open={runNowOpen && runnable}
          title={
            runTimingMode === 'scheduled'
              ? `Schedule "${script.name}" (r${script.latestRevision})`
              : `Run "${script.name}" (r${script.latestRevision}) now`
          }
          busy={runNowBusy}
          dirty={
            selectedDeviceIds.length > 0 ||
            pasteDraft !== '' ||
            runTimingMode === 'scheduled'
          }
          onClose={() => {
            setSelectedDeviceIds([])
            setPasteDraft('')
            setRunTimingMode('now')
            setRunStartAtLocal('')
            setRunNowError('')
            setRunNowOpen(false)
          }}
          actions={(requestClose) => (
            <>
              <Button
                variant="secondary"
                disabled={runNowBusy}
                onClick={requestClose}
              >
                Cancel
              </Button>
              <Button
                variant="primary"
                loading={runNowBusy}
                disabled={selectedDeviceIds.length === 0}
                onClick={() => void submitRunNow()}
              >
                {runTimingMode === 'scheduled'
                  ? `Schedule run (${selectedDeviceIds.length})`
                  : `Run now (${selectedDeviceIds.length})`}
              </Button>
            </>
          )}
        >
          <div style={{ display: 'grid', gap: 'var(--space-3)' }}>
            <p className="ui-text-secondary" style={{ margin: 0 }}>
              Choose one or more active Macs (up to{' '}
              {managedScriptLimits.runNowDevices}).{' '}
              {runNowNotice(canManage, script.executionContext)}
            </p>
            <RunTimingFields
              mode={runTimingMode}
              startAt={runStartAtLocal}
              disabled={runNowBusy}
              onModeChange={(nextMode) => {
                setRunTimingMode(nextMode)
                setRunNowError('')
              }}
              onStartAtChange={(nextValue) => {
                setRunStartAtLocal(nextValue)
                setRunNowError('')
              }}
            />
            <DevicePicker
              label="Target Macs"
              source={macSource}
              selectedIdentifiers={selectedDeviceIds}
              onChange={setSelectedDeviceIds}
              validateIdentifier={validateUUIDIdentifier}
              disabled={runNowBusy}
              selectionLimit={managedScriptLimits.runNowDevices}
              allowPaste
              pasteDraft={{ value: pasteDraft, onChange: setPasteDraft }}
              emptyMessage="No active Macs are available."
            />
            {runNowError === '' ? null : (
              <p className="ui-text-danger" role="alert">
                {runNowError}
              </p>
            )}
          </div>
        </Dialog>
      </div>
    </DetailPage>
  )
}
