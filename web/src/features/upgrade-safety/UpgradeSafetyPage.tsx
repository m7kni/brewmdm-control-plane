import { NativeSelect } from '@m7kni/ui'
import { useState } from 'react'
import { useSearchParams, type NavigateOptions } from 'react-router'
import {
  Button,
  EmptyState,
  FactList,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { useConsoleQuery } from '../../lib/use-console-query'
import { UpgradeSafetyEditor } from './UpgradeSafetyEditor'
import {
  blockingProcessEvidenceLabels,
  createUpgradeSafetyApi,
  upgradeDeadlineDispositions,
  upgradeSafetyStates,
  type UpgradeDeferral,
  type UpgradeDeferralPage,
} from './upgrade-safety-api'

type ReportSort = 'deviceName' | 'acceptedAt' | 'deadlineAt'

const deadlineTimings = {
  upcoming: 'Upcoming at read',
  elapsed: 'Elapsed at read',
  unreported: 'No deadline reported',
} as const

type DeadlineTiming = keyof typeof deadlineTimings

function reportedDeadlineTiming(
  deadlineAt: string | null,
  asOf: string,
): DeadlineTiming {
  if (deadlineAt === null) return 'unreported'
  return Date.parse(deadlineAt) <= Date.parse(asOf) ? 'elapsed' : 'upcoming'
}

const packageLabel = (report: UpgradeDeferral) =>
  `${report.packageIdentity} (${report.packageKind}) → ${report.targetVersion}`

export function UpgradeSafetyPage() {
  const { state, reload } = useConsoleQuery<UpgradeDeferralPage>({
    key: 'upgrade-safety-deferrals',
    load: (signal) => createUpgradeSafetyApi().deferrals(signal),
    missing: 'The latest upgrade safety reports',
    count: (page) => page.items.length,
  })
  const [params, setParams] = useSearchParams()
  const search = params.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const status = params.get('state') ?? ''
  const reportState = Object.hasOwn(upgradeSafetyStates, status) ? status : ''
  const timing = params.get('deadline') ?? ''
  const deadlineTiming = Object.hasOwn(deadlineTimings, timing) ? timing : ''
  const setFilter = (key: string, value: string, options?: NavigateOptions) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        if (value === '') next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: true, preventScrollReset: true, ...options },
    )
  const [sort, setSort] = useState<TableSort<ReportSort>>({
    key: 'acceptedAt',
    direction: 'descending',
  })
  // The retained table remounts under the partial-refresh notice. Keep the
  // open report at page scope so that transition does not close it.
  const [selected, setSelected] = useState<{
    report: UpgradeDeferral
    asOf: string
  } | null>(null)
  const latest =
    selected !== null && state.status === 'ready'
      ? state.data.items.find(
          (report) => report.deferralId === selected.report.deferralId,
        )
      : undefined
  // The API parser builds flat reports in a fixed field order. Compare all
  // facts, since the same ID (or acceptance time) can still have changed evidence.
  const stale =
    latest === undefined ||
    JSON.stringify(latest) !== JSON.stringify(selected?.report)
  if (
    selected !== null &&
    state.status === 'ready' &&
    !state.refreshing &&
    !stale &&
    selected.asOf !== state.data.asOf
  ) {
    // Keep the last server read time that confirmed this evidence, including
    // when a subsequent refresh cannot confirm it.
    setSelected({ ...selected, asOf: state.data.asOf })
  }
  const refreshing =
    state.status === 'loading' ||
    ((state.status === 'ready' || state.status === 'partial') &&
      state.refreshing)
  return (
    <ListPage
      eyebrow="Software"
      title="Upgrade safety"
      description="The last accepted device report for each upgrade offer."
      about={
        <p>
          Blocking-app evidence is not live. Report age is measured from when
          the server received the report, not when the device began deferring.
          Age and deadline timing are shown as of the last successful read.
          Neither the deadline nor the offer lease shows whether the upgrade
          started or succeeded.
        </p>
      }
      filters={
        <FilterBar label="Upgrade safety list controls">
          <Field
            id="upgrade-safety-search"
            label="Search upgrade safety reports"
          >
            <input
              type="search"
              value={searchDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                setFilter('search', next, writeSearch(next))
              }}
            />
          </Field>
          <Field id="upgrade-safety-state" label="Reported state">
            <NativeSelect
              value={reportState}
              onChange={(event) =>
                setFilter('state', event.currentTarget.value)
              }
            >
              <option value="">All states</option>
              {Object.entries(upgradeSafetyStates).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id="upgrade-safety-deadline" label="Reported deadline timing">
            <NativeSelect
              value={deadlineTiming}
              onChange={(event) =>
                setFilter('deadline', event.currentTarget.value)
              }
            >
              <option value="">All deadlines</option>
              {Object.entries(deadlineTimings).map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <RefreshButton disabled={refreshing} onClick={reload} />
          <UpgradeSafetyEditor />
        </>
      }
    >
      <QueryBoundary
        state={state}
        subject="upgrade safety reports"
        capability="policy.activate"
        onRetry={reload}
        empty={{
          when: (page) => page.items.length === 0 && !page.truncated,
          view: (
            <EmptyState
              title="No upgrade safety reports"
              description="No reports have been accepted from active devices."
            />
          ),
        }}
      >
        {(page) => (
          <UpgradeSafetyReports
            page={page}
            search={search}
            reportState={reportState}
            deadlineTiming={deadlineTiming}
            sort={sort}
            onSortChange={setSort}
            onSelect={(report) => setSelected({ report, asOf: page.asOf })}
          />
        )}
      </QueryBoundary>
      {selected !== null && (
        <UpgradeReportDrawer
          selected={selected.report}
          asOf={selected.asOf}
          stale={stale}
          onClose={() => setSelected(null)}
        />
      )}
    </ListPage>
  )
}

export function UpgradeSafetyReports({
  page,
  search,
  reportState,
  deadlineTiming,
  sort,
  onSortChange,
  onSelect,
}: {
  readonly page: UpgradeDeferralPage
  readonly search: string
  readonly reportState: string
  readonly deadlineTiming: string
  readonly sort: TableSort<ReportSort>
  readonly onSortChange: (sort: TableSort<ReportSort>) => void
  readonly onSelect: (report: UpgradeDeferral) => void
}) {
  const needle = search.trim().toLowerCase()
  const rows = page.items
    .filter(
      (report) =>
        (reportState === '' || report.state === reportState) &&
        (deadlineTiming === '' ||
          reportedDeadlineTiming(report.deadlineAt, page.asOf) ===
            deadlineTiming) &&
        (needle === '' ||
          [
            report.deviceName,
            report.packageIdentity,
            report.targetVersion,
          ].some((value) => value.toLowerCase().includes(needle))),
    )
    .sort((first, second) => {
      let order: number
      if (sort.key === 'deadlineAt') {
        // Missing evidence stays last in either direction. It is not a date.
        if (first.deadlineAt === null) return second.deadlineAt === null ? 0 : 1
        if (second.deadlineAt === null) return -1
        order = Date.parse(first.deadlineAt) - Date.parse(second.deadlineAt)
      } else {
        order =
          sort.key === 'deviceName'
            ? first.deviceName.localeCompare(second.deviceName)
            : Date.parse(first.acceptedAt) - Date.parse(second.acceptedAt)
      }
      return sort.direction === 'ascending' ? order : -order
    })
  return (
    <>
      {page.items.length > 0 && (
        <Table<UpgradeDeferral, ReportSort>
          caption="Last accepted upgrade safety reports"
          rows={rows}
          rowKey={(report) => report.deferralId}
          rowHref={(report) => `/devices/${report.deviceId}`}
          density="dense"
          stickyHeader
          sort={sort}
          onSortChange={onSortChange}
          empty="No returned reports match these filters."
          columns={[
            {
              key: 'deviceName',
              header: 'Device',
              primary: true,
              sortKey: 'deviceName',
              render: (report) => report.deviceName,
            },
            { key: 'packageIdentity', header: 'Package', render: packageLabel },
            {
              key: 'state',
              header: 'Reported state',
              render: (report) => upgradeSafetyStates[report.state],
            },
            {
              key: 'deadlineAt',
              header: 'Reported deadline',
              sortKey: 'deadlineAt',
              initialDirection: 'ascending',
              render: (report) => (
                <ReportedDeadline report={report} asOf={page.asOf} />
              ),
            },
            {
              key: 'acceptedAt',
              header: 'Report received',
              sortKey: 'acceptedAt',
              initialDirection: 'descending',
              render: (report) => (
                <ReportReceived
                  acceptedAt={report.acceptedAt}
                  asOf={page.asOf}
                />
              ),
            },
            {
              key: 'deferralId',
              header: 'Details',
              render: (report) => (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => onSelect(report)}
                >
                  Report details
                </Button>
              ),
            },
          ]}
        />
      )}
      {page.items.length > 0 && (
        <p>
          Read at{' '}
          <Timestamp
            preserveWireTime
            value={{ kind: 'rfc3339', value: page.asOf }}
          />
        </p>
      )}
      {page.truncated && (
        <p>
          {page.items.length === 0
            ? 'Reports exist but do not fit within the response limit.'
            : 'Only the newest reports within the response limit are shown. Search and filters apply to these reports.'}
        </p>
      )}
    </>
  )
}

function ReportedDeadline({
  report,
  asOf,
}: {
  readonly report: UpgradeDeferral
  readonly asOf: string
}) {
  const timing =
    deadlineTimings[reportedDeadlineTiming(report.deadlineAt, asOf)]
  if (report.deadlineAt === null) return timing
  return (
    <>
      <Timestamp
        preserveWireTime
        value={{ kind: 'rfc3339', value: report.deadlineAt }}
      />{' '}
      {timing}
      <br />
      {upgradeDeadlineDispositions[report.deadlineDisposition]}
    </>
  )
}

function ReportReceived({
  acceptedAt,
  asOf,
}: {
  readonly acceptedAt: string
  readonly asOf: string
}) {
  const now = new Date(asOf)
  if (Date.parse(acceptedAt) > now.getTime()) {
    return (
      <>
        <Timestamp
          preserveWireTime
          value={{ kind: 'rfc3339', value: acceptedAt }}
        />{' '}
        (age unavailable)
      </>
    )
  }
  return <Timestamp value={{ kind: 'rfc3339', value: acceptedAt }} now={now} />
}

function UpgradeReportDrawer({
  selected,
  asOf,
  stale,
  onClose,
}: {
  readonly selected: UpgradeDeferral
  readonly asOf: string
  readonly stale: boolean
  readonly onClose: () => void
}) {
  return (
    <CreateDrawer open title="Upgrade report" onClose={onClose}>
      {stale && (
        <p role="status">
          Stale report snapshot. These details are not confirmed by the latest
          refresh.
        </p>
      )}
      <FactList
        items={[
          { label: 'Device', value: selected.deviceName },
          { label: 'Package', value: packageLabel(selected) },
          {
            label: 'Read at',
            value: (
              <Timestamp
                preserveWireTime
                value={{ kind: 'rfc3339', value: asOf }}
              />
            ),
          },
          {
            label: 'Reported state',
            value: upgradeSafetyStates[selected.state],
          },
          {
            label: 'Report received',
            value: (
              <ReportReceived acceptedAt={selected.acceptedAt} asOf={asOf} />
            ),
          },
          {
            label: 'Blocking-app evidence',
            value:
              blockingProcessEvidenceLabels[selected.blockingProcessEvidence],
          },
          {
            label: 'Blocking-app deferrals',
            value: selected.deferralCount,
          },
          {
            label: 'Reported deadline',
            value: <ReportedDeadline report={selected} asOf={asOf} />,
          },
          {
            label: 'Ordinary offer lease',
            value:
              selected.offerLeaseElapsed === null
                ? 'Unknown - offer record unavailable'
                : selected.offerLeaseElapsed
                  ? 'Elapsed'
                  : 'Not elapsed',
          },
          {
            label: 'Report ID',
            value: (
              <IdentifierCopy value={selected.deferralId} label="report ID" />
            ),
          },
          {
            label: 'Device ID',
            value: (
              <IdentifierCopy value={selected.deviceId} label="device ID" />
            ),
          },
        ]}
      />
    </CreateDrawer>
  )
}
