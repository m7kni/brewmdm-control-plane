import {
  useCallback,
  useContext,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link } from 'react-router'
import { CapabilityContext } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  Dialog,
  FactList,
  FilterBar,
  Panel,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  canRunNowAs,
  createManagedScriptsApiClient,
  formatDurationMilliseconds,
  managedScriptLimits,
  runAsLabel,
  runEndedAt,
  runOutcomeDetail,
  runStatusSummary,
  triggerLabel,
  type ClosedScriptRequest,
  type ManagedScriptRun,
  type ManagedScriptRunPage,
  type ManagedScriptRunRequest,
  type ManagedScriptWaitingRun,
  type ManagedScriptsApiClient,
} from './managed-scripts-api'
import { RunScriptNowDialog, type FixedRunScript } from './RunScriptNowDialog'
import { StreamBlock } from './StreamBlock'

const defaultClient = createManagedScriptsApiClient()

function deviceLink(run: Pick<ManagedScriptRun, 'deviceId' | 'deviceName'>) {
  return (
    <Link to={`/devices/${encodeURIComponent(run.deviceId)}`}>
      {run.deviceName || run.deviceId}
    </Link>
  )
}

function scriptLink(run: Pick<ManagedScriptRun, 'scriptId' | 'scriptName'>) {
  return (
    <Link to={`/library/scripts/${encodeURIComponent(run.scriptId)}`}>
      {run.scriptName}
    </Link>
  )
}

function closureReason(reason: string) {
  switch (reason) {
    case 'requester-ended':
      return 'The requester lost permission to run this script on this Mac.'
    case 'expired':
      return 'The request expired before delivery.'
    case 'scope-ended':
      return 'This Mac left the groups covered by the request.'
    case 'approval-ended':
      return 'Approval for this revision ended.'
    case 'archived':
      return 'The script was archived.'
    case 'cancelled':
      return 'The scheduled run was cancelled.'
    default:
      return 'The request ended.'
  }
}

function ClosedRequests({
  scope,
  rows,
}: {
  readonly scope: 'script' | 'device'
  readonly rows: readonly ClosedScriptRequest[]
}) {
  if (rows.length === 0) return null
  return (
    <>
      <Table<ClosedScriptRequest>
        caption="Withdrawn Run now requests"
        rows={rows}
        rowKey={(row) => row.id}
        columns={[
          scope === 'script'
            ? {
                key: 'deviceName',
                header: 'Device',
                primary: true,
                render: deviceLink,
              }
            : {
                key: 'scriptName',
                header: 'Script',
                primary: true,
                render: scriptLink,
              },
          {
            key: 'scriptRevision',
            header: 'Revision',
            render: (row) => `r${row.scriptRevision}`,
          },
          {
            key: 'closedReason',
            header: 'Reason',
            render: (row) => closureReason(row.closedReason),
          },
          {
            key: 'closedAt',
            header: 'Withdrawn',
            render: (row) => (
              <Timestamp value={{ kind: 'rfc3339', value: row.closedAt }} />
            ),
          },
        ]}
      />
      <p className="ui-text-secondary">
        A Mac that had already started the script can still report a result.
        {rows.length === managedScriptLimits.pageSize
          ? ` Only the latest ${rows.length} withdrawals are shown.`
          : null}
      </p>
    </>
  )
}

/** Scripts that Macs hold until someone signs in. None of them has run. */
function WaitingRuns({
  scope,
  runs,
}: {
  readonly scope: 'script' | 'device'
  readonly runs: readonly ManagedScriptWaitingRun[]
}) {
  if (runs.length === 0) return null
  return (
    <>
      <Table<ManagedScriptWaitingRun>
        caption="Waiting for someone to sign in"
        rows={runs}
        rowKey={(run) => `${run.deviceId}:${run.scriptId}:${run.trigger}`}
        columns={[
          scope === 'script'
            ? {
                key: 'deviceName',
                header: 'Device',
                primary: true,
                render: deviceLink,
              }
            : {
                key: 'scriptName',
                header: 'Script',
                primary: true,
                render: scriptLink,
              },
          {
            key: 'scriptRevision',
            header: 'Revision',
            render: (run) => (
              <span className="ui-machine-value">r{run.scriptRevision}</span>
            ),
          },
          {
            key: 'trigger',
            header: 'Trigger',
            render: (run) => triggerLabel(run.trigger),
          },
          {
            key: 'deviceId',
            header: 'Status',
            render: () => (
              <Badge tone="neutral">Waiting for someone to sign in</Badge>
            ),
          },
          {
            key: 'reportedAt',
            header: 'Reported by the Mac',
            render: (run) => (
              <Timestamp value={{ kind: 'rfc3339', value: run.reportedAt }} />
            ),
          },
        ]}
      />
      {runs.length === managedScriptLimits.pageSize ? (
        <p className="ui-text-secondary">
          Only the first {runs.length} waiting scripts are listed.
        </p>
      ) : null}
    </>
  )
}

type ScriptRunsPanelProps = {
  readonly scope:
    | { readonly kind: 'script'; readonly scriptId: string }
    | { readonly kind: 'device'; readonly deviceId: string }
  readonly client?: Pick<ManagedScriptsApiClient, 'scriptRuns' | 'deviceRuns'> &
    Partial<Pick<ManagedScriptsApiClient, 'get' | 'list' | 'runNow'>>
  readonly script?: FixedRunScript & { readonly archivedAt?: string | null }
  readonly canRun?: boolean
  readonly heading?: string
  readonly actions?: ReactNode
  readonly refreshToken?: number
  readonly onQueued?: (
    message: string,
    requests: readonly ManagedScriptRunRequest[],
  ) => void
}

type RunBoundary = {
  readonly before: string
  readonly beforeRunId: string
  readonly beforeDeviceId: string
}

export function ScriptRunsPanel(props: ScriptRunsPanelProps) {
  const { scope } = props
  const id = scope.kind === 'script' ? scope.scriptId : scope.deviceId
  return <ScopedScriptRunsPanel key={`${scope.kind}:${id}`} {...props} />
}

function ScopedScriptRunsPanel({
  scope,
  client = defaultClient,
  script,
  canRun = true,
  heading = 'Script runs',
  actions,
  refreshToken = 0,
  onQueued,
}: ScriptRunsPanelProps) {
  const headingId = useId()
  const filterId = useId()
  const capabilities = useContext(CapabilityContext)
  const hasScriptsRun = capabilities?.hasCapability('scripts.run') ?? true
  const canManage = capabilities?.hasFleetCapability('scripts.manage') ?? false
  const canRerunRow =
    canRun &&
    hasScriptsRun &&
    (script === undefined ||
      ((script.archivedAt ?? null) === null && canRunNowAs(script, canManage)))
  const [failedOnly, setFailedOnly] = useState(false)
  const [history, setHistory] = useState<{
    refreshToken: number
    boundaries: readonly RunBoundary[]
  }>({ refreshToken, boundaries: [] })
  const [selection, setSelection] = useState<{
    queryKey: string
    run: ManagedScriptRun
  } | null>(null)
  const [rerunState, setRerunState] = useState<{
    readonly run: ManagedScriptRun
    readonly script: FixedRunScript
  } | null>(null)
  const [loadingRunKey, setLoadingRunKey] = useState<string | null>(null)
  const [rerunError, setRerunError] = useState('')
  const [rerunNotice, setRerunNotice] = useState<{
    readonly message: string
    readonly href: string
    readonly linkLabel: string
  } | null>(null)
  const rerunRequestRef = useRef(0)

  useEffect(() => {
    const requestCounter = rerunRequestRef
    return () => {
      requestCounter.current += 1
    }
  }, [])

  const limit = managedScriptLimits.pageSize
  const boundaries =
    history.refreshToken === refreshToken ? history.boundaries : []
  const boundary = boundaries.at(-1)
  const queryKey = JSON.stringify([failedOnly, refreshToken, boundary])
  const inspected = selection?.queryKey === queryKey ? selection.run : null

  function goTo(nextBoundaries: readonly RunBoundary[]) {
    setHistory({ refreshToken, boundaries: nextBoundaries })
    setSelection(null)
  }

  function changeFilter(failed: boolean) {
    setFailedOnly(failed)
    goTo([])
  }

  const { state, reload } = useConsoleQuery<ManagedScriptRunPage>({
    key: queryKey,
    load: async (signal) => {
      const query = { failed: failedOnly, limit, ...boundary }
      return scope.kind === 'script'
        ? client.scriptRuns(scope.scriptId, query, signal)
        : client.deviceRuns(scope.deviceId, query, signal)
    },
    count: (page) => page.items.length,
    missing: 'The latest script runs on this page',
  })

  const openRerun = useCallback(
    async (run: ManagedScriptRun) => {
      if (!canRerunRow || loadingRunKey !== null) return
      setRerunError('')
      setRerunNotice(null)
      if (script !== undefined && script.id === run.scriptId) {
        setRerunState({ run, script })
        return
      }
      const requestId = ++rerunRequestRef.current
      const rowKey = `${run.deviceId}:${run.runId}`
      setLoadingRunKey(rowKey)
      try {
        let resolved:
          (FixedRunScript & { readonly archivedAt?: string | null }) | undefined
        if (client.get !== undefined) {
          resolved = await client.get(run.scriptId)
        } else if (client.list !== undefined) {
          const listed = await client.list()
          resolved = listed.items.find((item) => item.id === run.scriptId)
        } else {
          resolved = await defaultClient.get(run.scriptId)
        }
        if (requestId !== rerunRequestRef.current) return
        if (resolved === undefined) {
          setRerunError('This script is no longer available.')
          return
        }
        setRerunState({ run, script: resolved })
      } catch (error: unknown) {
        if (requestId !== rerunRequestRef.current) return
        setRerunError(
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error, 'read')
            : 'Script details could not be loaded.',
        )
      } finally {
        if (requestId === rerunRequestRef.current) setLoadingRunKey(null)
      }
    },
    [canRerunRow, client, loadingRunKey, script],
  )

  const last =
    state.status === 'ready' &&
    !state.refreshing &&
    state.data.items.length === limit
      ? state.data.items.at(-1)
      : undefined

  const columns = useMemo<readonly TableColumn<ManagedScriptRun>[]>(() => {
    const identityColumn: TableColumn<ManagedScriptRun> =
      scope.kind === 'script'
        ? {
            key: 'deviceName',
            header: 'Device',
            primary: true,
            render: deviceLink,
          }
        : {
            key: 'scriptName',
            header: 'Script',
            primary: true,
            render: scriptLink,
          }

    return [
      identityColumn,
      {
        key: 'scriptRevision',
        header: 'Revision',
        render: (run) => (
          <span className="ui-machine-value">r{run.scriptRevision}</span>
        ),
      },
      {
        key: 'trigger',
        header: 'Trigger',
        render: (run) => triggerLabel(run.trigger),
      },
      {
        key: 'runAs',
        header: 'Ran as',
        render: (run) => runAsLabel(run),
      },
      {
        key: 'startedAt',
        header: 'Started',
        render: (run) => (
          <Timestamp value={{ kind: 'rfc3339', value: run.startedAt }} />
        ),
      },
      {
        key: 'endedAt',
        header: 'Ended',
        render: (run) => (
          <span>
            <Timestamp value={{ kind: 'rfc3339', value: runEndedAt(run) }} />{' '}
            <span className="ui-text-secondary">
              ({formatDurationMilliseconds(run.durationMilliseconds)})
            </span>
          </span>
        ),
      },
      {
        key: 'outcome',
        header: 'Exit status',
        render: (run) => {
          const status = runStatusSummary(run)
          return <Badge tone={status.tone}>{status.label}</Badge>
        },
      },
      {
        key: 'runId',
        header: 'Actions',
        hideable: false,
        render: (run) => {
          const rowKey = `${run.deviceId}:${run.runId}`
          return (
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
                onClick={() => setSelection({ queryKey, run })}
              >
                View output
              </Button>
              {canRerunRow && run.failed ? (
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={loadingRunKey !== null}
                  onClick={() => void openRerun(run)}
                >
                  {loadingRunKey === rowKey ? 'Loading…' : 'Run again'}
                </Button>
              ) : null}
            </div>
          )
        },
      },
    ]
  }, [canRerunRow, loadingRunKey, openRerun, queryKey, scope.kind])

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
          <h2 id={headingId}>{heading}</h2>
          <div
            style={{
              display: 'flex',
              flexWrap: 'wrap',
              alignItems: 'center',
              gap: 'var(--space-2)',
            }}
          >
            {actions}
            <RefreshButton
              disabled={state.status === 'loading'}
              onClick={() => void reload()}
            />
          </div>
        </div>

        <FilterBar
          label="Filter script runs"
          activeFilters={
            failedOnly
              ? [
                  {
                    key: 'failed',
                    label: 'Failures only',
                    onRemove: () => changeFilter(false),
                  },
                ]
              : []
          }
          onClear={failedOnly ? () => changeFilter(false) : undefined}
        >
          <label
            htmlFor={filterId}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 'var(--space-2)',
            }}
          >
            <input
              id={filterId}
              type="checkbox"
              checked={failedOnly}
              onChange={(event) => changeFilter(event.target.checked)}
            />
            <span>Failures only</span>
          </label>
        </FilterBar>

        {rerunNotice === null ? null : (
          <p role="status" aria-live="polite" className="ui-text-secondary">
            {rerunNotice.message}{' '}
            <Link to={rerunNotice.href}>{rerunNotice.linkLabel}</Link>
          </p>
        )}

        {rerunError === '' ? null : (
          <p className="ui-text-danger" role="alert">
            {rerunError}
          </p>
        )}

        {'data' in state ? (
          <>
            <WaitingRuns scope={scope.kind} runs={state.data.waitingForUser} />
            <ClosedRequests
              scope={scope.kind}
              rows={state.data.closedRequests ?? []}
            />
          </>
        ) : null}

        <QueryBoundary
          state={state}
          subject="script runs"
          capability="scripts.run"
          onRetry={() => void reload()}
          empty={{
            when: ({ items }) => items.length === 0,
            view:
              boundary !== undefined ? (
                <DataEmptyState
                  kind="no-data"
                  subject="older script runs"
                  description="No older script runs match this view."
                />
              ) : failedOnly ? (
                <DataEmptyState
                  kind="no-matches"
                  subject="script runs"
                  description={
                    scope.kind === 'device'
                      ? 'No failed runs have been reported for this Mac.'
                      : 'No failed script runs have been recorded.'
                  }
                  clearFiltersAction={
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => changeFilter(false)}
                    >
                      Show all runs
                    </Button>
                  }
                />
              ) : (
                <DataEmptyState
                  kind="no-data"
                  subject={
                    scope.kind === 'device'
                      ? 'reported script runs'
                      : 'script runs'
                  }
                  description={
                    scope.kind === 'device'
                      ? 'Only results received by the server appear here.'
                      : 'Runs appear here after assigned or on-demand Macs report back.'
                  }
                />
              ),
          }}
        >
          {({ items }) => (
            <Table
              caption={heading}
              columns={columns}
              rows={items}
              rowKey={(run) => `${run.deviceId}:${run.runId}`}
            />
          )}
        </QueryBoundary>

        {boundary !== undefined || last !== undefined ? (
          <div style={{ display: 'flex', gap: 'var(--space-2)' }}>
            {boundary !== undefined ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() => goTo(boundaries.slice(0, -1))}
              >
                Newer runs
              </Button>
            ) : null}
            {last !== undefined ? (
              <Button
                variant="secondary"
                size="sm"
                onClick={() =>
                  goTo([
                    ...boundaries,
                    {
                      before: last.receivedAt,
                      beforeRunId: last.runId,
                      beforeDeviceId: last.deviceId,
                    },
                  ])
                }
              >
                Older runs
              </Button>
            ) : null}
          </div>
        ) : null}

        <Dialog
          open={inspected !== null}
          title={
            inspected === null
              ? 'Script run output'
              : `${inspected.scriptName} (r${inspected.scriptRevision})`
          }
          onClose={() => setSelection(null)}
          actions={
            <Button variant="secondary" onClick={() => setSelection(null)}>
              Close
            </Button>
          }
        >
          {inspected === null ? null : (
            <div style={{ display: 'grid', gap: 'var(--space-4)' }}>
              <FactList
                label="Run summary"
                items={[
                  {
                    label: 'Device',
                    value: (
                      <Link
                        to={`/devices/${encodeURIComponent(inspected.deviceId)}`}
                      >
                        {inspected.deviceName || inspected.deviceId}
                      </Link>
                    ),
                  },
                  {
                    label: 'Script',
                    value: (
                      <Link
                        to={`/library/scripts/${encodeURIComponent(inspected.scriptId)}`}
                      >
                        {inspected.scriptName} (r{inspected.scriptRevision})
                      </Link>
                    ),
                  },
                  { label: 'Run ID', value: <code>{inspected.runId}</code> },
                  {
                    label: 'Received by server',
                    value: (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: inspected.receivedAt }}
                      />
                    ),
                  },
                  { label: 'Trigger', value: triggerLabel(inspected.trigger) },
                  { label: 'Ran as', value: runAsLabel(inspected) },
                  {
                    label: 'Exit status',
                    value: (
                      <Badge tone={runStatusSummary(inspected).tone}>
                        {runStatusSummary(inspected).label}
                      </Badge>
                    ),
                  },
                  {
                    label: 'Started',
                    value: (
                      <Timestamp
                        value={{ kind: 'rfc3339', value: inspected.startedAt }}
                      />
                    ),
                  },
                  {
                    label: 'Ended',
                    value: (
                      <span>
                        <Timestamp
                          value={{
                            kind: 'rfc3339',
                            value: runEndedAt(inspected),
                          }}
                        />{' '}
                        (
                        {formatDurationMilliseconds(
                          inspected.durationMilliseconds,
                        )}
                        )
                      </span>
                    ),
                  },
                ]}
              />
              {runOutcomeDetail(inspected) === null ? null : (
                <p>{runOutcomeDetail(inspected)}</p>
              )}
              {inspected.runAs === 'signed-in-user' &&
              inspected.outcome !== 'not-started' ? (
                <p>
                  The signed-in user could not change this script, but could
                  stop it or alter its output, so its result is not proof.
                </p>
              ) : null}
              <StreamBlock label="Standard output" stream={inspected.stdout} />
              <StreamBlock label="Standard error" stream={inspected.stderr} />
            </div>
          )}
        </Dialog>

        <RunScriptNowDialog
          open={rerunState !== null}
          devices={
            rerunState === null
              ? []
              : [
                  {
                    id: rerunState.run.deviceId,
                    name: rerunState.run.deviceName || rerunState.run.deviceId,
                  },
                ]
          }
          fixedScript={rerunState?.script}
          sourceRevision={rerunState?.run.scriptRevision}
          client={{
            list: client.list ?? defaultClient.list,
            runNow: client.runNow ?? defaultClient.runNow,
          }}
          onClose={() => setRerunState(null)}
          onQueued={(message, details) => {
            if (rerunState !== null) {
              const { run, script: queuedScript } = rerunState
              const href =
                scope.kind === 'device'
                  ? `/library/scripts/${encodeURIComponent(queuedScript.id)}`
                  : `/devices/${encodeURIComponent(run.deviceId)}`
              const linkLabel =
                scope.kind === 'device'
                  ? `Open ${queuedScript.name}`
                  : `Open ${run.deviceName || run.deviceId}`
              setRerunNotice({ message, href, linkLabel })
              onQueued?.(message, details?.requests ?? [])
            }
            void reload()
          }}
        />
      </section>
    </Panel>
  )
}
