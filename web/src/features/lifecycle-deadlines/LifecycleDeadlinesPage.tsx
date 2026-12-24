import { useState } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { Link } from 'react-router'
import {
  Badge,
  Button,
  EmptyState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  Panel,
  QueryBoundary,
  RefreshButton,
  StatusWord,
  Table,
  Timestamp,
  type StatusWordStatus,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createLifecycleDeadlineApi,
  type HomebrewPrefixObservations,
  type LifecycleDeadline,
  type LifecycleDeadlineDevice,
  type LifecycleDeadlinePackage,
  type LifecycleDeadlineReport,
  type LifecycleDeadlineStatus,
  type PrefixDrift,
  type PrefixDriftDevice,
} from './lifecycle-deadline-api'

type DeadlineSort = 'title' | 'deadlineMonth' | 'affected' | 'unknown'

// LifecycleDeadlinesPage reports current observations and incomplete evidence;
// it does not infer a package signature, and it flags a second Homebrew prefix
// only from a current report of both prefixes.
export function LifecycleDeadlinesPage() {
  const { state, reload } = useConsoleQuery<LifecycleDeadlineReport>({
    key: 'lifecycle-deadlines',
    load: () => createLifecycleDeadlineApi().report(),
    missing: 'The latest lifecycle deadline evidence',
    count: (report) => report.deadlines.length,
  })
  const [query, setQuery] = useState('')
  const [evidence, setEvidence] = useState<LifecycleDeadlineStatus | ''>('')
  const [sort, setSort] = useState<TableSort<DeadlineSort>>({
    key: 'deadlineMonth',
    direction: 'ascending',
  })
  const [selectedId, setSelectedId] = useState<LifecycleDeadline['id'] | null>(
    null,
  )
  const search = query.trim().toLowerCase()
  const clearFilters = () => {
    setQuery('')
    setEvidence('')
  }
  const refreshing =
    state.status === 'loading' ||
    ((state.status === 'ready' || state.status === 'partial') &&
      state.refreshing)
  return (
    <ListPage
      eyebrow="Software"
      title="Homebrew lifecycle deadlines"
      description="Current inventory exposure against published deadline months."
      about={
        <p>
          A month is shown where no exact day is part of the published deadline.
          Open a deadline to see its inventory evidence. Search also checks
          device and package evidence; the evidence filter applies only to
          deadlines, not to the prefix reports below.
        </p>
      }
      actions={<RefreshButton disabled={refreshing} onClick={reload} />}
      filters={
        <FilterBar
          label="Lifecycle deadline list controls"
          activeFilters={[
            ...(search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${query.trim()}`,
                    onRemove: () => setQuery(''),
                  },
                ]),
            ...(evidence === ''
              ? []
              : [
                  {
                    key: 'evidence',
                    label: `Deadline evidence: ${evidence}`,
                    onRemove: () => setEvidence(''),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <Field
            id="lifecycle-deadline-search"
            label="Search deadlines, devices and packages"
          >
            <input
              type="search"
              value={query}
              onChange={(event) => setQuery(event.currentTarget.value)}
            />
          </Field>
          <Field id="lifecycle-deadline-evidence" label="Deadline evidence">
            <NativeSelect
              value={evidence}
              onChange={(event) => {
                const next = event.currentTarget.value
                setEvidence(
                  next === 'supported' || next === 'unknown' ? next : '',
                )
              }}
            >
              <option value="">All evidence</option>
              <option value="supported">Supported</option>
              <option value="unknown">Unknown</option>
            </NativeSelect>
          </Field>
        </FilterBar>
      }
    >
      <QueryBoundary
        state={state}
        subject="lifecycle deadlines"
        capability="fleet.read"
        onRetry={reload}
        empty={{ when: () => false, view: null }}
      >
        {(report) => {
          const now = new Date()
          const selected = report.deadlines.find(
            (item) => item.id === selectedId,
          )
          return (
            <>
              <DeadlineOverview
                deadlines={report.deadlines}
                now={now}
                query={search}
                evidence={evidence}
                sort={sort}
                onSortChange={setSort}
                onSelect={setSelectedId}
              />
              <PrefixDriftPanel drift={report.prefixDrift} query={search} />
              {selected === undefined ? null : (
                <CreateDrawer
                  open
                  title="Deadline evidence"
                  onClose={() => setSelectedId(null)}
                >
                  {state.status === 'partial' ? (
                    <p role="status">
                      Showing evidence from the last successful report.
                    </p>
                  ) : null}
                  <DeadlinePanel
                    deadline={selected}
                    now={now}
                    query={
                      matchesDeadlineHeading(selected, search) ? '' : search
                    }
                  />
                  <IdentifierCopy value={selected.id} label="deadline ID" />
                </CreateDrawer>
              )}
            </>
          )
        }}
      </QueryBoundary>
    </ListPage>
  )
}

export interface DeadlineStanding {
  readonly status: StatusWordStatus
  readonly daysUntilMonthStart: number
  readonly label: string
}

const dayMilliseconds = 24 * 60 * 60 * 1000
// A published month carries no day, so the only day the console can be sure of
// is the first: the deadline is no earlier than that. It escalates to FAIL
// from fourteen days before it, and it never states a day it was not given.
const escalationDays = 14

export function deadlineStanding(
  deadlineMonth: string,
  now: Date,
): DeadlineStanding {
  const [year, month] = deadlineMonth.split('-').map(Number)
  const monthStart = Date.UTC(year ?? 0, (month ?? 1) - 1, 1)
  if (monthStart <= now.getTime())
    return {
      status: 'fail',
      daysUntilMonthStart: 0,
      label: 'Deadline month has begun',
    }
  const days = Math.ceil((monthStart - now.getTime()) / dayMilliseconds)
  return {
    status: days <= escalationDays ? 'fail' : 'info',
    daysUntilMonthStart: days,
    label: `Deadline month begins in ${days} day${days === 1 ? '' : 's'}`,
  }
}

function deadlineCounts(deadline: LifecycleDeadline): {
  readonly affected: number
  readonly unknown: number
} {
  const isCaskDeadline = deadline.id === 'unsigned-cask-removal'
  return {
    affected: isCaskDeadline
      ? deadline.affectedPackages.length
      : deadline.affectedDevices.length,
    unknown: isCaskDeadline
      ? deadline.unknownPackages.length
      : deadline.unknownDevices.length,
  }
}

function DeadlineTiming({
  deadline,
  now,
}: {
  readonly deadline: LifecycleDeadline
  readonly now: Date
}) {
  const standing = deadlineStanding(deadline.deadlineMonth, now)
  const { affected, unknown } = deadlineCounts(deadline)
  // An imminent date alone is not evidence that a device or package failed.
  const status =
    standing.status !== 'fail' || affected > 0
      ? standing.status
      : unknown > 0 || deadline.status === 'unknown'
        ? 'warn'
        : 'info'
  return <StatusWord status={status} note={standing.label} />
}

function DeadlineEvidence({
  status,
}: {
  readonly status: LifecycleDeadlineStatus
}) {
  return (
    <Badge tone={status === 'supported' ? 'success' : 'warn'}>
      Evidence: {status}
    </Badge>
  )
}

function matchesDeadlineHeading(deadline: LifecycleDeadline, query: string) {
  return matchesSearch(
    query,
    deadline.title,
    deadline.deadlineMonth,
    deadline.status,
    deadline.summary,
  )
}

function matchesDeadline(deadline: LifecycleDeadline, query: string) {
  if (matchesDeadlineHeading(deadline, query)) return true
  if (deadline.id === 'unsigned-cask-removal') {
    return [deadline.affectedPackages, deadline.unknownPackages].some((group) =>
      group.some((item) => matchesSearch(query, item.identity)),
    )
  }
  return [deadline.affectedDevices, deadline.unknownDevices].some((group) =>
    group.some((item) => matchesSearch(query, item.name, item.architecture)),
  )
}

export function DeadlineOverview({
  deadlines,
  now,
  query = '',
  evidence = '',
  sort = { key: 'deadlineMonth', direction: 'ascending' },
  onSortChange,
  onSelect,
}: {
  readonly deadlines: readonly LifecycleDeadline[]
  readonly now: Date
  readonly query?: string
  readonly evidence?: LifecycleDeadlineStatus | ''
  readonly sort?: TableSort<DeadlineSort>
  readonly onSortChange?: (sort: TableSort<DeadlineSort>) => void
  readonly onSelect?: (id: LifecycleDeadline['id']) => void
}) {
  const rows = deadlines
    .filter(
      (deadline) =>
        (evidence === '' || deadline.status === evidence) &&
        matchesDeadline(deadline, query),
    )
    .sort((left, right) => {
      const key = sort.key
      const compared =
        key === 'title' || key === 'deadlineMonth'
          ? left[key].localeCompare(right[key])
          : deadlineCounts(left)[key] - deadlineCounts(right)[key]
      return sort.direction === 'ascending' ? compared : -compared
    })
  return (
    <Table<LifecycleDeadline, DeadlineSort>
      caption="Homebrew lifecycle deadlines by month"
      columns={[
        {
          key: 'title',
          header: 'Deadline',
          sortKey: 'title',
          primary: true,
          render: (deadline) =>
            onSelect === undefined ? (
              deadline.title
            ) : (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => onSelect(deadline.id)}
              >
                {deadline.title}
              </Button>
            ),
        },
        {
          key: 'deadlineMonth',
          header: 'Deadline month',
          sortKey: 'deadlineMonth',
          render: (deadline) => (
            <span className="ui-machine-value">{deadline.deadlineMonth}</span>
          ),
        },
        {
          key: 'id',
          header: 'Time to deadline month',
          label: 'Time to deadline month',
          render: (deadline) => (
            <DeadlineTiming deadline={deadline} now={now} />
          ),
        },
        {
          key: 'affectedDevices',
          header: 'Affected',
          sortKey: 'affected',
          initialDirection: 'descending',
          render: (deadline) => deadlineCounts(deadline).affected,
        },
        {
          key: 'unknownDevices',
          header: 'Not classified',
          sortKey: 'unknown',
          initialDirection: 'descending',
          render: (deadline) => deadlineCounts(deadline).unknown,
        },
        {
          key: 'status',
          header: 'Evidence',
          render: (deadline) => <DeadlineEvidence status={deadline.status} />,
        },
      ]}
      rows={rows}
      rowKey={(deadline) => deadline.id}
      sort={sort}
      onSortChange={onSortChange}
      empty="No deadlines match these filters."
      density="dense"
      layout="cards"
    />
  )
}

export function PrefixDriftPanel({
  drift,
  query = '',
}: {
  readonly drift: PrefixDrift
  /** Lower-case search text; the empty string keeps every row. */
  readonly query?: string
}) {
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Prefix drift</p>
          <h2 className="ui-panel__title">Dual Homebrew prefixes</h2>
        </div>
      </header>
      <p>{drift.summary}</p>
      <p>
        <Badge tone={drift.affectedDevices.length > 0 ? 'warn' : 'neutral'}>
          {drift.affectedDevices.length} affected
        </Badge>{' '}
        {drift.unknownDevices.length} not classified · evaluated{' '}
        <Timestamp value={{ kind: 'rfc3339', value: drift.evaluatedAt }} />,
        reports collected since{' '}
        <Timestamp value={{ kind: 'rfc3339', value: drift.staleCutoff }} /> are
        current (policy revision {drift.policyRevision})
      </p>
      <PrefixDeviceTable
        title="Devices reporting both prefixes"
        devices={drift.affectedDevices}
        empty="No listed device currently reports both prefixes. This is not a fleet-wide clean result."
        showReason={false}
        query={query}
      />
      <PrefixDeviceTable
        title="Devices with unknown prefix state"
        devices={drift.unknownDevices}
        empty="No listed device lacks a current, determinate prefix report."
        showReason
        query={query}
      />
      {drift.truncated ? (
        <p role="status">Only the first matching devices are shown.</p>
      ) : null}
    </Panel>
  )
}

function prefixStates(pair: HomebrewPrefixObservations | undefined): string {
  if (pair === undefined) return 'Not collected'
  return `/opt/homebrew ${pair.optHomebrew} · /usr/local ${pair.usrLocal}`
}

function unknownReason(device: PrefixDriftDevice): string {
  const observation = device.observation
  if (observation === null) return 'No facts reported'
  if (observation.freshness === 'stale') return 'Latest report is stale'
  if (observation.freshness === 'future')
    return 'Latest report is dated after evaluation'
  const pair = observation.homebrewPrefixObservations
  if (pair === undefined) return 'Latest report does not include prefixes'
  return 'A prefix could not be determined'
}

interface PrefixDeviceRow {
  readonly id: string
  readonly device: PrefixDriftDevice
  readonly prefixes: string
  readonly reason: string
  readonly report: PrefixDriftDevice['observation']
}

function PrefixDeviceTable({
  title,
  devices,
  empty,
  showReason,
  query,
}: {
  readonly title: string
  readonly devices: readonly PrefixDriftDevice[]
  readonly empty: string
  readonly showReason: boolean
  readonly query: string
}) {
  if (devices.length === 0)
    return <EmptyState title={title} description={empty} />
  const found = devices.filter((device) => matchesSearch(query, device.name))
  if (found.length === 0) return <NoMatch title={title} />
  const rows: PrefixDeviceRow[] = found.map((device) => ({
    id: device.id,
    device,
    prefixes:
      device.observation === null
        ? 'Not reported'
        : prefixStates(device.observation.homebrewPrefixObservations),
    reason: unknownReason(device),
    report: device.observation,
  }))
  return (
    <Table
      caption={title}
      columns={[
        {
          key: 'device',
          header: 'Device',
          render: (row) => (
            <Link to={`/devices/${row.id}`}>{row.device.name}</Link>
          ),
        },
        {
          key: 'prefixes',
          header: 'Observed prefixes',
          render: (row) => row.prefixes,
        },
        ...(showReason
          ? [
              {
                key: 'reason' as const,
                header: 'Reason',
                render: (row: PrefixDeviceRow) => row.reason,
              },
            ]
          : []),
        {
          key: 'report',
          header: 'Report',
          render: (row) =>
            row.report === null ? (
              'None'
            ) : (
              <>
                <Timestamp
                  value={{ kind: 'rfc3339', value: row.report.collectedAt }}
                />{' '}
                <code>{row.report.observationId}</code>
              </>
            ),
        },
      ]}
      rows={rows}
      rowKey={(row) => row.id}
    />
  )
}

export function DeadlinePanel({
  deadline,
  now,
  query = '',
}: {
  readonly deadline: LifecycleDeadline
  readonly now?: Date
  /** Lower-case search text; the empty string keeps every row. */
  readonly query?: string
}) {
  const [mountedAt] = useState(() => new Date())
  const isCaskDeadline = deadline.id === 'unsigned-cask-removal'
  const { affected, unknown } = deadlineCounts(deadline)
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">
            Deadline month {deadline.deadlineMonth}
          </p>
          <h2 className="ui-panel__title">{deadline.title}</h2>
        </div>
      </header>
      <p>{deadline.summary}</p>
      <p>
        <DeadlineTiming deadline={deadline} now={now ?? mountedAt} />
      </p>
      <p>
        <DeadlineEvidence status={deadline.status} /> {affected} affected item
        {affected === 1 ? '' : 's'} · {unknown} item
        {unknown === 1 ? '' : 's'} not classified
      </p>
      {isCaskDeadline ? (
        <>
          <PackageTable
            title="Affected packages"
            packages={deadline.affectedPackages}
            empty="No package-level exposure is asserted from the current facts."
            query={query}
          />
          <PackageTable
            title="Packages needing classification"
            packages={deadline.unknownPackages}
            empty="No installed casks are currently reported."
            query={query}
          />
        </>
      ) : (
        <>
          <DeviceTable
            title="Affected devices"
            devices={deadline.affectedDevices}
            empty="No currently reported Intel devices."
            query={query}
          />
          <DeviceTable
            title="Devices with unknown architecture"
            devices={deadline.unknownDevices}
            empty="Every listed device has a current architecture fact."
            query={query}
          />
        </>
      )}
      {deadline.truncated ? (
        <p role="status">Only the first matching items are shown.</p>
      ) : null}
    </Panel>
  )
}

function NoMatch({ title }: { readonly title: string }) {
  return (
    <EmptyState
      title={title}
      description="Nothing here matches this search. Clear the search to see every row."
    />
  )
}

function matchesSearch(query: string, ...fields: readonly string[]): boolean {
  return query === '' || fields.join(' ').toLowerCase().includes(query)
}

function DeviceTable({
  title,
  devices: all,
  empty,
  query,
}: {
  readonly title: string
  readonly devices: readonly LifecycleDeadlineDevice[]
  readonly empty: string
  readonly query: string
}) {
  if (all.length === 0) return <EmptyState title={title} description={empty} />
  const devices = all.filter((item) =>
    matchesSearch(query, item.name, item.architecture),
  )
  if (devices.length === 0) return <NoMatch title={title} />
  return (
    <Table
      caption={title}
      columns={[
        {
          key: 'name',
          header: 'Device',
          render: (item) => <Link to={`/devices/${item.id}`}>{item.name}</Link>,
        },
        {
          key: 'architecture',
          header: 'Architecture',
          render: (item) =>
            item.architecture === '' ? 'Not reported' : item.architecture,
        },
      ]}
      rows={devices}
      rowKey={(item) => item.id}
    />
  )
}

function PackageTable({
  title,
  packages: all,
  empty,
  query,
}: {
  readonly title: string
  readonly packages: readonly LifecycleDeadlinePackage[]
  readonly empty: string
  readonly query: string
}) {
  if (all.length === 0) return <EmptyState title={title} description={empty} />
  const packages = all.filter((item) => matchesSearch(query, item.identity))
  if (packages.length === 0) return <NoMatch title={title} />
  return (
    <Table
      caption={title}
      columns={[
        {
          key: 'identity',
          header: 'Package',
          render: (item) => (
            <Link
              to={`/software/packages/${item.kind}~${encodeURIComponent(item.identity)}`}
            >
              {item.identity}
            </Link>
          ),
        },
      ]}
      rows={packages}
      rowKey={(item) => `${item.kind}:${item.identity}`}
    />
  )
}
