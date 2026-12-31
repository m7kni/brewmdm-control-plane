import { useRef, useState } from 'react'
import { Input } from '@m7kni/ui'
import { Link } from 'react-router'
import { consoleLinkVisible } from '../../lib/console-links'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { useCapability, useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ErrorState,
  Field,
  FilterBar,
  PageHeader,
  Panel,
  Table,
  type TableColumn,
} from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { downloadCSV } from '../../lib/download'
import {
  createDeviceDetailsClient,
  type DeviceDetailsClient,
  type ImportCounts,
  type ImportPreview,
  type ImportRow,
} from './device-details-api'
import { detailsError } from './device-details-panel'
import {
  detailFieldLabels,
  exportFileName,
  importOutcomeLabels,
  importProblemMessage,
  importRowReason,
} from './device-details-presentation'

const defaultClient = createDeviceDetailsClient()

interface Plan {
  readonly csv: string
  readonly preview: ImportPreview
  // One plan is applied under one key, so a retry never applies it twice.
  readonly idempotencyKey: string
}

export function DeviceDetailsImportPage({
  client = defaultClient,
}: {
  readonly client?: DeviceDetailsClient
}) {
  const canOpenFleet = consoleLinkVisible('fleet', useCapabilities())
  const canManage = useCapability('fleet.metadata.manage')
  const [plan, setPlan] = useState<Plan | null>(null)
  const [applied, setApplied] = useState<ImportCounts | null>(null)
  const [files, setFiles] = useState<readonly string[]>([])
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const generation = useRef(0)

  async function download() {
    setBusy(true)
    setFiles([])
    try {
      const parts = await client.exportParts()
      // A browser can block several downloads from one click, so each of
      // several files has its own button.
      if (parts.length === 1) downloadFile(parts, 0)
      setFiles(parts)
      setMessage('')
    } catch (error) {
      setMessage(`The export could not be downloaded. ${detailsError(error)}`)
    } finally {
      setBusy(false)
    }
  }
  async function choose(file: File | undefined) {
    const current = ++generation.current
    setPlan(null)
    setApplied(null)
    setMessage('')
    if (file === undefined) return
    setBusy(true)
    try {
      const csv = await file.text()
      const preview = await client.previewImport(csv)
      if (current === generation.current)
        setPlan({ csv, preview, idempotencyKey: crypto.randomUUID() })
    } catch (error) {
      if (current === generation.current)
        setMessage(`The file could not be checked. ${detailsError(error)}`)
    } finally {
      if (current === generation.current) setBusy(false)
    }
  }
  async function apply() {
    if (plan === null) return
    setBusy(true)
    try {
      const receipt = await client.applyImport(
        plan.csv,
        plan.preview.planDigest,
        plan.idempotencyKey,
      )
      setApplied(receipt.counts)
      setPlan(null)
      setMessage('')
    } catch (error) {
      setMessage(
        error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 409
          ? 'A device changed after this preview, so nothing was applied. Choose the file again to check it against the fleet as it is now.'
          : `The import could not be applied. ${detailsError(error)}`,
      )
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="console-page">
      <PageHeader
        eyebrow="Devices"
        title="Device details"
        description="Export every device's details as CSV, edit a file, and import it."
        actions={
          canOpenFleet ? (
            <Button href="/devices" variant="ghost">
              All devices
            </Button>
          ) : null
        }
      />
      {message === '' ? null : <ErrorState message={message} />}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <h2 className="ui-panel__title">Export</h2>
          </div>
        </header>
        <p>
          The export lists every active device with its custodian, asset tag,
          department, location, latest note and purchasing details. It is one
          file, or several when one import could not take it all; import each
          file on its own. A device with no serial number, or with one an import
          cannot match, has an empty serialNumber cell, and an import skips its
          row.
        </p>
        <Button
          variant="secondary"
          disabled={busy}
          onClick={() => void download()}
        >
          Export CSV
        </Button>
        <ExportFiles files={files} />
      </Panel>
      {canManage ? (
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <h2 className="ui-panel__title">Import</h2>
            </div>
          </header>
          <p>
            Each row is matched by serialNumber. An empty cell leaves a field
            alone and (clear) removes its value. A new note is added to the
            device's notes; earlier notes stay. Use YYYY-MM-DD for purchase,
            warranty and lease dates, and a decimal amount without a currency
            symbol for price.
          </p>
          <Field id="device-details-file" label="CSV file">
            <input
              type="file"
              accept=".csv,text/csv"
              disabled={busy}
              onChange={(event) => void choose(event.target.files?.[0])}
            />
          </Field>
          {applied === null ? null : (
            <p role="status">
              {applied.changed === 1
                ? '1 device was changed.'
                : `${applied.changed} devices were changed.`}{' '}
              {canOpenFleet && <Link to="/devices">Show all devices</Link>}
            </p>
          )}
          {plan === null ? null : (
            <ImportPlan
              key={plan.idempotencyKey}
              plan={plan.preview}
              busy={busy}
              onApply={apply}
            />
          )}
        </Panel>
      ) : null}
    </div>
  )
}

function downloadFile(files: readonly string[], index: number) {
  downloadCSV(exportFileName(index, files.length), files[index] ?? '')
}

export function ExportFiles({ files }: { readonly files: readonly string[] }) {
  if (files.length < 2) return null
  return (
    <section aria-label="Export files">
      <p role="status">
        The export is too large for one import, so it is {files.length} files.
      </p>
      {files.map((_, index) => (
        <Button
          key={exportFileName(index, files.length)}
          variant="outline"
          onClick={() => downloadFile(files, index)}
        >
          {`Download file ${index + 1} of ${files.length}`}
        </Button>
      ))}
    </section>
  )
}

export function ImportPlan({
  plan,
  busy,
  onApply,
}: {
  readonly plan: ImportPreview
  readonly busy: boolean
  readonly onApply: () => Promise<void>
}) {
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  if (plan.problem !== null)
    return <ErrorState message={importProblemMessage(plan.problem)} />
  const { counts } = plan
  const size = 25
  const term = search.trim().toLowerCase()
  const matches =
    term === ''
      ? plan.rows
      : plan.rows.filter((row) =>
          [
            row.line,
            row.serialNumber,
            row.deviceName,
            importOutcomeLabels[row.outcome],
            importRowReason(row),
          ]
            .join(' ')
            .toLowerCase()
            .includes(term),
        )
  const start = page * size
  const rows = matches.slice(start, start + size)
  const skipped = counts.unmatched + counts.conflict + counts.invalid
  return (
    <section aria-label="Import preview">
      <p data-testid="device-details-import-summary">
        {counts.changed} to change, {counts.unchanged} unchanged,{' '}
        {counts.unmatched} not matched, {counts.conflict} in conflict,{' '}
        {counts.invalid} invalid.
        {skipped > 0 ? ' Rows with a problem are skipped.' : ''}
      </p>
      <Button
        variant="primary"
        disabled={busy || counts.changed === 0}
        onClick={() => void onApply()}
      >
        {counts.changed === 1
          ? 'Apply to 1 device'
          : `Apply to ${counts.changed} devices`}
      </Button>
      {plan.rows.length > size ? (
        <>
          <p>
            The change count applies to the whole file. Searching only changes
            which rows you see.
          </p>
          <FilterBar label="Import preview controls">
            <Field
              id="device-details-import-search"
              label="Search preview"
              hint="Search by line, serial number, device, result or reason."
            >
              <Input
                type="search"
                value={search}
                onChange={(event) => {
                  setSearch(event.target.value)
                  setPage(0)
                }}
              />
            </Field>
            {matches.length > 0 ? (
              <span>
                {start + 1}–{start + rows.length} of {matches.length}
              </span>
            ) : null}
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={page === 0}
              onClick={() => setPage(page - 1)}
            >
              Previous page
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={start + size >= matches.length}
              onClick={() => setPage(page + 1)}
            >
              Next page
            </Button>
          </FilterBar>
        </>
      ) : null}
      {term !== '' && matches.length === 0 ? (
        <p>No rows match your search.</p>
      ) : (
        <Table
          caption="Import preview"
          columns={importColumns}
          rows={rows}
          rowKey={(row) => String(row.line)}
        />
      )}
    </section>
  )
}

function PreviewDevice({ row }: { row: ImportRow }) {
  const canOpen = consoleLinkVisible('fleet-device', useCapabilities())
  if (row.deviceId === null) return <>None</>
  return canOpen ? (
    <Link to={deviceRecordHref('agent', row.deviceId)}>{row.deviceName}</Link>
  ) : (
    <span>{row.deviceName}</span>
  )
}

const importColumns: readonly TableColumn<ImportRow>[] = [
  { key: 'line', header: 'Line', render: (row) => row.line },
  {
    key: 'serialNumber',
    header: 'Serial number',
    render: (row) => row.serialNumber,
  },
  {
    key: 'deviceName',
    header: 'Device',
    render: (row) => <PreviewDevice row={row} />,
  },
  {
    key: 'outcome',
    header: 'Result',
    render: (row) => (
      <Badge
        tone={
          row.outcome === 'change'
            ? 'success'
            : row.outcome === 'unchanged'
              ? 'neutral'
              : 'warn'
        }
      >
        {importOutcomeLabels[row.outcome]}
      </Badge>
    ),
  },
  {
    key: 'changes',
    header: 'Details',
    render: (row) =>
      importRowReason(row) ??
      row.changes
        .map(
          (change) =>
            `${detailFieldLabels[change.field]}: ${change.from ?? 'not set'} to ${change.to ?? 'not set'}`,
        )
        .join('; '),
  },
]
