import { NativeSelect } from '@m7kni/ui'
import { useMemo, useState } from 'react'
import { Link, useLocation } from 'react-router'
import { consoleHref } from '../../lib/console-links'
import {
  Button,
  CreateDialog,
  DataRefreshState,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  PageHeader,
  Panel,
  PermissionState,
  QueryBoundary,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { downloadBlob } from '../../lib/download'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createExportApiClient,
  type ExportApiClient,
  type ExportHistoryItem,
  type ExportModel,
  type MaterializedExport,
  matchingExportModels,
  createErrorMessage,
} from './export-api'
import { MatchingExportAction } from './MatchingExportPanel'
import { getMatchingExportHandoff } from './matching-export-handoff'
import './export.css'

type ExportHistorySort = 'createdAt' | 'model' | 'rowCount' | 'expiresAt'

function compareExportTime(left: string, right: string): number {
  const milliseconds = Date.parse(left) - Date.parse(right)
  if (milliseconds !== 0) return milliseconds
  // The server can return instants closer than one millisecond.
  const fraction = (value: string) =>
    (value.match(/\.(\d+)/u)?.[1] ?? '').slice(3, 9).padEnd(6, '0')
  return Number(fraction(left)) - Number(fraction(right))
}

function compareExportJobs(
  left: ExportHistoryItem,
  right: ExportHistoryItem,
  key: ExportHistorySort,
): number {
  switch (key) {
    case 'createdAt':
    case 'expiresAt':
      return compareExportTime(left[key], right[key])
    case 'model':
      return left.model.localeCompare(right.model)
    case 'rowCount':
      return left.rowCount - right.rowCount
  }
}

/** The history table: the console Table, with downloads disabled while one runs. */
export function ExportHistory({
  items,
  busy,
  onDownload,
  search = '',
}: {
  readonly search?: string
  readonly items: readonly ExportHistoryItem[]
  readonly busy: boolean
  readonly onDownload: (item: ExportHistoryItem, format: 'json' | 'csv') => void
}) {
  const [sort, setSort] = useState<TableSort<ExportHistorySort>>({
    key: 'createdAt',
    direction: 'descending',
  })
  const historyColumns: readonly TableColumn<
    ExportHistoryItem,
    ExportHistorySort
  >[] = [
    {
      key: 'createdAt',
      header: 'Created',
      primary: true,
      sortKey: 'createdAt',
      initialDirection: 'descending',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.createdAt }} />
      ),
    },
    {
      key: 'requestedByUserId',
      header: 'Details',
      render: (item) => (
        <details>
          <summary>Identifiers</summary>
          <p>
            Requester:{' '}
            <IdentifierCopy
              value={item.requestedByUserId}
              label="requester ID"
            />
          </p>
          <p>
            Export: <IdentifierCopy value={item.id} label="export ID" />
          </p>
        </details>
      ),
    },
    {
      key: 'model',
      header: 'Model',
      sortKey: 'model',
      render: (item) => item.model,
    },
    {
      key: 'rowCount',
      header: 'Rows',
      sortKey: 'rowCount',
      render: (item) => item.rowCount,
    },
    {
      key: 'state',
      header: 'State and expiry',
      sortKey: 'expiresAt',
      render: (item) =>
        item.state === 'expired' ? (
          <>
            Expired{' '}
            <Timestamp value={{ kind: 'rfc3339', value: item.expiresAt }} />
          </>
        ) : (
          <>
            Available until{' '}
            <Timestamp value={{ kind: 'rfc3339', value: item.expiresAt }} />
          </>
        ),
    },
    {
      key: 'id',
      header: 'Downloads',
      render: (item) => (
        <>
          <Button
            variant="secondary"
            disabled={busy || item.state === 'expired'}
            onClick={() => onDownload(item, 'json')}
          >
            JSON
          </Button>{' '}
          <Button
            variant="secondary"
            disabled={busy || item.state === 'expired'}
            onClick={() => onDownload(item, 'csv')}
          >
            CSV
          </Button>
        </>
      ),
    },
  ]
  const term = search.trim().toLowerCase()
  const direction = sort.direction === 'ascending' ? 1 : -1
  const rows = items
    .filter((item) =>
      [item.model, item.requestedByUserId, item.id, item.state].some((value) =>
        value.toLowerCase().includes(term),
      ),
    )
    .sort((left, right) => direction * compareExportJobs(left, right, sort.key))
  return (
    <Table
      caption="Saved export history"
      columns={historyColumns}
      sort={sort}
      onSortChange={setSort}
      rows={rows}
      empty="No export jobs match your search."
      rowKey={(item) => item.id}
      stickyHeader
      layout="cards"
    />
  )
}

export function ExportPage() {
  const api = useMemo(() => createExportApiClient(), [])
  const history = useConsoleQuery({
    key: 'export-history',
    load: () => api.list(),
    missing: 'The export history',
  })
  return <ExportWorkspace api={api} history={history} />
}

export function ExportWorkspace({
  api,
  history,
}: {
  readonly api: ExportApiClient
  readonly history: ReturnType<
    typeof useConsoleQuery<readonly ExportHistoryItem[]>
  >
}) {
  const location = useLocation()
  const {
    hasCapability,
    hasOperation,
    hasFleetCapability,
    deviceGroupScoped,
    sessionIdentity,
  } = useCapabilities()
  const incoming = (location.state as { matchingExport?: unknown } | null)
    ?.matchingExport
  const handoff =
    typeof incoming === 'string'
      ? getMatchingExportHandoff(sessionIdentity, incoming)
      : undefined
  const matchingExport =
    handoff &&
    hasOperation('fleet.read', matchingExportModels[handoff.model].capability)
      ? handoff
      : undefined
  const access = Object.values(matchingExportModels)
    .filter(({ capability }) => hasOperation('fleet.read', capability))
    .map(({ path }) => path)
    .join(',')
  const [matchingScope, setMatchingScope] = useState({
    sessionIdentity,
    access,
    generation: 0,
  })
  const currentMatchingScope =
    matchingScope.sessionIdentity === sessionIdentity &&
    matchingScope.access === access
      ? matchingScope
      : { sessionIdentity, access, generation: matchingScope.generation + 1 }
  if (currentMatchingScope !== matchingScope)
    setMatchingScope(currentMatchingScope)
  const [job, setJob] = useState<MaterializedExport | null>(null)
  const [model, setModel] = useState<ExportModel>('devices')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [search, setSearch] = useState('')
  const { state: historyState } = history
  const populatedHistory =
    (historyState.status === 'ready' || historyState.status === 'partial') &&
    historyState.data.length > 0
      ? historyState
      : null
  // A refused create is shown in the open dialog, not behind it.
  const [createError, setCreateError] = useState('')
  if (!hasCapability('fleet.read'))
    return (
      <div className="console-page">
        <PageHeader eyebrow="Activity" title="Saved exports" />
        <PermissionState capability="fleet.read" />
      </div>
    )
  async function create(): Promise<boolean> {
    setBusy(true)
    setMessage('')
    setCreateError('')
    try {
      const created = await api.create(model)
      setJob(created)
      history.reload()
      return true
    } catch (error) {
      setCreateError(createErrorMessage(error))
      return false
    } finally {
      setBusy(false)
    }
  }
  async function download(
    item: { readonly id: string },
    format: 'json' | 'csv',
  ) {
    setBusy(true)
    setMessage('')
    try {
      const blob = await api.download(item.id, format)
      downloadBlob(blob, `inventory-export-${item.id}.${format}`)
    } catch (error) {
      setMessage(
        error instanceof ConsoleAPIError
          ? `${consoleAPIErrorMessage(error)} Try again.`
          : 'The export could not be downloaded. Try again.',
      )
    } finally {
      setBusy(false)
    }
  }
  const models: ReadonlyArray<{
    value: ExportModel
    label: string
    allowed: boolean
  }> = [
    {
      value: 'devices',
      label: 'Devices',
      allowed: hasCapability('fleet.read'),
    },
    {
      value: 'installed-packages',
      label: 'Installed packages',
      allowed: hasCapability('fleet.read'),
    },
    {
      value: 'package-rollups',
      label: 'Package rollups',
      allowed: hasCapability('fleet.read'),
    },
    {
      value: 'licences',
      label: 'Licences',
      allowed: hasFleetCapability('fleet.read'),
    },
    {
      value: 'operations-outcomes',
      label: 'Operations and outcomes',
      allowed: hasOperation('fleet.read', 'operations.read'),
    },
    {
      value: 'policy-revisions',
      label: 'Policy revisions',
      allowed: hasFleetCapability('fleet.read', 'policy.read'),
    },
    {
      value: 'vulnerability-findings',
      label: 'Vulnerability findings',
      allowed: hasOperation('fleet.read', 'vulnerabilities.read'),
    },
    {
      value: 'compliance-posture-devices',
      label: 'Compliance posture (managed devices)',
      allowed: hasOperation('fleet.read', 'reports.read'),
    },
  ]
  return (
    <ListPage
      eyebrow="Activity"
      title="Saved exports"
      description="Download matching list rows or save a fixed snapshot of a fleet read model."
      actions={
        <div className="export-page__links">
          {hasCapability('reports.read') ? (
            <Link to={consoleHref('reports')}>Fleet reports</Link>
          ) : null}
          {hasFleetCapability('reports.read') ? (
            <Link to={consoleHref('reports', undefined, { view: 'schedules' })}>
              Scheduled digests
            </Link>
          ) : null}
          {hasCapability('audit.read') && hasCapability('audit.export') ? (
            <Link
              to={consoleHref('audit-export', undefined, { view: 'history' })}
            >
              Audit export history
            </Link>
          ) : null}
        </div>
      }
      about={
        <>
          <p>
            Saved snapshot downloads use the rows captured at creation, not
            today's list filters. Rows carry their source observation ID where
            the model has one. Artifacts expire seven days after creation.
          </p>
          <p>
            History shows the latest 100 jobs you can access. You cannot
            download expired exports.
          </p>
          {deviceGroupScoped ? (
            <p>
              Each download checks that you still have access to every device in
              the saved export.
            </p>
          ) : null}
        </>
      }
      filters={
        <FilterBar label="Export history filters">
          <Field id="export-history-search" label="Search export history">
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.currentTarget.value)}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <MatchingExportAction
          key={`${location.key}:${currentMatchingScope.generation}`}
          api={api}
          initial={matchingExport}
          expired={incoming !== undefined && matchingExport === undefined}
        />
      }
      create={{
        label: 'Create export',
        dialog: ({ open, close }) => (
          <CreateDialog
            open={open}
            title="Create export"
            description="Capture a fresh snapshot of the selected read model across your permitted scope. Active list filters are ignored. CSV dates are in UTC. Saved files expire after seven days. Creation fails if the snapshot does not fit within the server’s artifact size limit."
            submitLabel="Create export"
            busy={busy}
            error={createError === '' ? undefined : createError}
            onSubmit={() => {
              void create().then((created) => {
                if (created) close()
              })
            }}
            onClose={() => {
              setCreateError('')
              setModel('devices')
              close()
            }}
          >
            <Field id="export-model" label="Read model">
              <NativeSelect
                value={model}
                disabled={busy}
                onChange={(event) =>
                  setModel(event.target.value as ExportModel)
                }
              >
                {models
                  .filter((item) => item.allowed)
                  .map((item) => (
                    <option key={item.value} value={item.value}>
                      {item.label}
                    </option>
                  ))}
              </NativeSelect>
            </Field>
          </CreateDialog>
        ),
      }}
    >
      {job !== null || message !== '' ? (
        <Panel>
          {job !== null ? (
            <section className="export-page__job">
              <p>
                {job.rowCount} {job.model} rows from{' '}
                <Timestamp value={{ kind: 'rfc3339', value: job.sourceAt }} />.
              </p>
              <p>
                Available until{' '}
                <Timestamp value={{ kind: 'rfc3339', value: job.expiresAt }} />.
              </p>
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => void download(job, 'json')}
              >
                Download JSON
              </Button>
              <Button
                variant="secondary"
                disabled={busy}
                disabledReason="Wait for the current export operation to finish."
                onClick={() => void download(job, 'csv')}
              >
                Download CSV
              </Button>
            </section>
          ) : null}
          {message !== '' ? <p role="alert">{message}</p> : null}
        </Panel>
      ) : null}
      <Panel>
        <h2>Export history</h2>
        {deviceGroupScoped ? (
          <p>
            Exports cover your permitted groups. Licences and Policy revisions
            require fleet-wide access.
          </p>
        ) : null}
        {populatedHistory === null ? (
          <QueryBoundary
            state={historyState}
            subject="export history"
            capability="fleet.read"
            onRetry={history.reload}
            empty={{
              when: (items) => items.length === 0,
              view: (
                <EmptyState
                  title="No export jobs yet"
                  description="Use Create export in the toolbar and it will be listed here."
                />
              ),
            }}
          >
            {() => null}
          </QueryBoundary>
        ) : (
          // Keep the table mounted so sorting and open identifiers survive
          // a failed refresh and its retry.
          <DataRefreshState
            refreshing={populatedHistory.refreshing}
            label="Refreshing export history"
          >
            {populatedHistory.status === 'partial' ? (
              <ErrorState
                title="Refresh is partial"
                message={`Showing jobs from the last successful read (${populatedHistory.retainedCount} shown).`}
                failure={populatedHistory.failure}
                capability="fleet.read"
                operation="read"
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={populatedHistory.refreshing}
                    onClick={history.reload}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            <ExportHistory
              items={populatedHistory.data}
              search={search}
              busy={busy}
              onDownload={(item, format) => void download(item, format)}
            />
          </DataRefreshState>
        )}
      </Panel>
    </ListPage>
  )
}
