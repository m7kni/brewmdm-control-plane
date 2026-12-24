import { createRoot } from 'react-dom/client'
import { Table } from '../../src/components/table'
import '../../src/style.css'
import '../../src/features/fleet/fleet.css'
import '../../src/features/packages/packages.css'

// The columns are keyed by their headers, so any string names a column.
type Row = Record<string, unknown> & { id: string; values: string[] }

function columns(headers: string[], sortable: boolean) {
  return headers.map((header, index) => ({
    key: header,
    header,
    primary: index === 0,
    sortKey: sortable ? header : undefined,
    render: (row: Row) => row.values[index],
  }))
}

const fleetHeaders = [
  'Name',
  'Platform',
  'Management',
  'Compliance',
  'OS version',
  'Last observation',
  'Enrolment',
  'Supervision',
  'Department',
]
const packageHeaders = [
  'Package',
  'Devices installed',
  'Version spread',
  'Current',
  'Installation',
  'Outdated devices',
  'Dependencies',
  'Dependents',
  'Latest observation',
]

function rows(...values: string[][]): Row[] {
  return values.map((value, index) => ({ id: String(index), values: value }))
}

function Fixture() {
  const view = new URLSearchParams(location.search).get('view')
  if (view === 'devices') {
    return (
      <div className="fleet-table">
        <Table
          caption="All devices"
          columns={columns(fleetHeaders, true)}
          rows={rows([
            'Build workstation',
            'macOS',
            'Automated',
            'Compliant',
            '26.2',
            'Yesterday afternoon',
            'Supervised',
            'Supervised',
            'Engineering',
          ])}
          rowKey={(row) => row.id}
          onSortChange={() => {}}
        />
      </div>
    )
  }
  if (view === 'wide' || view === 'wide-cards') {
    const headers = [...fleetHeaders, 'Assignment', 'Requested by', 'Digest']
    return (
      <Table
        caption="Wide table"
        columns={headers.map((header, index) => ({
          key: header,
          header,
          primary: index === 0,
          render: (row: Row) =>
            header === 'Digest' ? (
              <code>{row.values[index]}</code>
            ) : (
              row.values[index]
            ),
        }))}
        rows={rows([
          'Build workstation',
          'macOS',
          'Automated',
          'Compliant',
          'A long explanation of what happened that asks for most of the width of the table and leaves little for the rest',
          'Yesterday afternoon',
          'A second long explanation that also asks for far more than its share of the width of the table',
          'Supervised',
          'Engineering',
          'Unassigned',
          'Administrator',
          '3f1c'.repeat(16),
        ])}
        rowKey={(row) => row.id}
        layout={view === 'wide-cards' ? 'cards' : 'scroll'}
      />
    )
  }
  const description =
    'Command line interpreter and runtime with a long description that asks for most of the width of the table'
  const record = (name: string) => [
    `${name}: ${description}`,
    '128 devices',
    'Several versions',
    'Unavailable',
    'Requested',
    'Seventeen',
    'Fourteen',
    'Nineteen',
    'Yesterday afternoon',
  ]
  return (
    <div className="packages-page">
      <Table
        caption="Fleet packages"
        columns={columns(packageHeaders, true)}
        rows={rows(record('python'), record('openssl'), record('sqlite'))}
        rowKey={(row) => row.id}
        stickyHeader
        layout="cards"
        onSortChange={() => {}}
      />
    </div>
  )
}

createRoot(document.getElementById('root')!).render(<Fixture />)
