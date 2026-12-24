import { DeviceResultsTable } from '../../components/device-results-table'
import type { TableColumn } from '../../components'
import type { AddDevicesResult } from './migration-waves-api'
import { invalidCauseLabels } from './migration-waves-text'

interface ReportRow {
  readonly line: number
  readonly serialNumber: string
  readonly outcome: string
}

function reportRows(result: AddDevicesResult): readonly ReportRow[] {
  return [
    ...result.added.map((row) => ({ ...row, outcome: 'Added' })),
    ...result.alreadyInWave.map((row) => ({
      ...row,
      outcome: 'Already in this wave',
    })),
    ...result.inOtherWave.map((row) => ({
      ...row,
      outcome: `Not added: already in the open wave ${row.waveName}`,
    })),
    ...result.invalid.map((row) => ({
      ...row,
      outcome: `Not added: ${invalidCauseLabels[row.cause]}`,
    })),
  ].sort((left, right) => left.line - right.line)
}

const columns: readonly TableColumn<ReportRow>[] = [
  { key: 'line', header: 'Line', render: (row) => row.line },
  {
    key: 'serialNumber',
    header: 'Serial number',
    primary: true,
    render: (row) => row.serialNumber,
  },
  { key: 'outcome', header: 'Result', render: (row) => row.outcome },
]

/** What became of each line, in the order they were sent. */
export function AddDevicesReport({
  result,
}: {
  readonly result: AddDevicesResult
}) {
  const { applied, added, alreadyInWave, inOtherWave, invalid } = result
  return (
    <div>
      <p role="status">
        {applied
          ? `Added: ${added.length}. Already in this wave: ${alreadyInWave.length}. Not added: ${inOtherWave.length + invalid.length}.`
          : 'Nothing was added, because some lines are not valid. Correct them, or skip them and add the rest.'}
      </p>
      <DeviceResultsTable
        searchText={(row) =>
          [row.line, row.serialNumber, row.outcome].join(' ')
        }
        caption="Result by line"
        columns={columns}
        rows={reportRows(result)}
        rowKey={(row) => String(row.line)}
      />
    </div>
  )
}
