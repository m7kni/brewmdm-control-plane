import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router'
import { type ConsoleListQuery, type DeviceTimelineItem } from '../../admin-api'
import type {
  OperationListSort,
  OperationState,
} from '../operations/operations-api'
import { operationStatePresentation } from '../operations/operation-presentation'
import { OperationTargetOutcome } from '../operations/operation-view'
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  Panel,
  Skeleton,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import {
  detailHistoryRefreshFailureMessage,
  detailListRequestIdentity,
  detailListResponseMatchesQuery,
  listErrorMessage,
  loadOperationForDevice,
  operationLabel,
  operationQueryFromSearchParams,
  operationQueryToSearchParams,
  ownerApi,
  operationsApi,
  presentation,
  scopedQueryKey,
  scopedQueryToSearchParams,
  timelineQueryFromSearchParams,
  type Direction,
  type DeviceOperation,
  type LoadState,
  collectDeviceOperationDetails,
  mergeDeviceOperations,
  withFilter,
} from './device-detail-shared'
import {
  chronologicalRange,
  groupCheckIns,
  type TimelineGroup,
} from './device-detail-presentation'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'

const operationStateFilterLabels: Readonly<Record<OperationState, string>> = {
  active: 'Active',
  cancelled: 'Cancelled',
  terminal: 'Terminal',
}

type DeviceOperationRow = {
  readonly operationId: string
  readonly packageIdentity: string
  readonly createdAt: number
  readonly state: string
  readonly detail: DeviceOperation
}

export function TimelineSection({ deviceId }: { readonly deviceId: string }) {
  const [parameters, setParameters] = useSearchParams()
  const queryKey = scopedQueryKey(parameters, 'deviceTimeline', [
    'Search',
    'Kind',
    'Sort',
    'Direction',
  ])
  const query = useMemo(
    () => timelineQueryFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const requestKey = detailListRequestIdentity(deviceId, queryKey)
  const [items, setItems] = useState<readonly DeviceTimelineItem[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const [message, setMessage] = useState('')
  const [searchDraft, setSearchDraft] = useState(query.search ?? '')
  const generation = useRef(0)
  const responseKey = useRef<string | null>(null)
  const itemsRef = useRef(items)
  itemsRef.current = items

  const load = useCallback(
    async (append = false, cursor?: string) => {
      const requestGeneration = ++generation.current
      setState('loading')
      setMessage('')
      try {
        const page = await ownerApi.getDeviceTimeline(deviceId, {
          ...query,
          ...(cursor === undefined ? {} : { cursor }),
        })
        if (requestGeneration !== generation.current) return
        setItems((current) =>
          append ? [...current, ...page.items] : page.items,
        )
        setNextCursor(page.nextCursor)
        responseKey.current = requestKey
        setState('ready')
      } catch (error) {
        if (requestGeneration !== generation.current) return
        const cause = listErrorMessage(error)
        const retainsActiveItems =
          detailListResponseMatchesQuery(responseKey.current, requestKey) &&
          itemsRef.current.length > 0
        if (append && retainsActiveItems) {
          setState('partial-failed')
          setMessage(
            `More device activity could not be loaded. ${cause} The events already shown remain available; retry when ready.`,
          )
        } else if (retainsActiveItems) {
          setState('partial-failed')
          setMessage(
            detailHistoryRefreshFailureMessage(
              'Device activity timeline',
              true,
              cause,
            ),
          )
        } else {
          // The failure answers this query, so it is shown for it.
          setItems([])
          setNextCursor(null)
          responseKey.current = requestKey
          setState('failed')
          setMessage(
            detailHistoryRefreshFailureMessage(
              'Device activity timeline',
              false,
              cause,
            ),
          )
        }
      }
    },
    [deviceId, query, requestKey],
  )

  useEffect(() => {
    void load()
  }, [deviceId, queryKey]) // eslint-disable-line react-hooks/exhaustive-deps -- device and query keys intentionally own reloads
  function change(next: ConsoleListQuery) {
    setParameters(
      scopedQueryToSearchParams('deviceTimeline', next, parameters, {
        sort: 'occurredAt',
        direction: 'desc',
      }),
    )
  }
  useEffect(() => {
    const timer = window.setTimeout(() => setSearchDraft(query.search ?? ''), 0)
    return () => window.clearTimeout(timer)
  }, [query.search])
  useEffect(() => {
    const search = searchDraft.trim() || undefined
    if (search === query.search) return
    const timer = window.setTimeout(() => change({ ...query, search }), 250)
    return () => window.clearTimeout(timer)
  }, [query, searchDraft]) // eslint-disable-line react-hooks/exhaustive-deps -- URL query identity owns change
  const showingCurrentQuery = detailListResponseMatchesQuery(
    responseKey.current,
    requestKey,
  )
  const displayedItems = showingCurrentQuery ? items : []
  const displayedGroups = groupCheckIns(displayedItems)
  const displayedState = showingCurrentQuery ? state : 'idle'
  const timelineColumns: readonly TableColumn<TimelineGroup, 'firstAt'>[] = [
    {
      key: 'kind',
      header: 'Activity',
      render: (item) =>
        item.kind === 'enrollment'
          ? 'Enrolled'
          : item.count === 1
            ? 'Checked in'
            : `Checked in ${item.count} times`,
    },
    {
      key: 'firstAt',
      header: 'Occurred',
      render: (item) => {
        if (item.count === 1)
          return <Timestamp value={{ kind: 'rfc3339', value: item.firstAt }} />
        const [start, end] = chronologicalRange(item.firstAt, item.lastAt)
        return (
          <>
            <Timestamp value={{ kind: 'rfc3339', value: start }} />
            {' to '}
            <Timestamp value={{ kind: 'rfc3339', value: end }} />
          </>
        )
      },
      sortKey: 'firstAt',
      initialDirection: 'descending',
    },
  ]
  const timelineSort: TableSort<'firstAt'> = {
    key: 'firstAt',
    direction: query.direction === 'asc' ? 'ascending' : 'descending',
  }

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Enrolment and check-in activity</p>
          <h2 className="ui-panel__title">Device timeline</h2>
        </div>
        <div className="ui-panel__actions">
          {
            <Button
              variant="secondary"
              disabled={state === 'loading'}
              onClick={() => void load()}
            >
              Refresh timeline
            </Button>
          }
        </div>
      </header>
      <FilterBar
        label="Device timeline list controls"
        activeFilters={[
          ...(searchDraft.trim() === ''
            ? []
            : [
                {
                  key: 'search',
                  label: `Search: ${searchDraft.trim()}`,
                  onRemove: () => setSearchDraft(''),
                },
              ]),
          ...(query.filters?.kind === undefined
            ? []
            : [
                {
                  key: 'kind',
                  label: `Activity: ${query.filters.kind === 'enrollment' ? 'Enrolment' : 'Check-in'}`,
                  onRemove: () =>
                    change({
                      ...query,
                      filters: withFilter(query.filters, 'kind', ''),
                    }),
                },
              ]),
        ]}
        onClear={() => {
          setSearchDraft('')
          change({ ...query, search: undefined, filters: undefined })
        }}
      >
        <Field id="device-timeline-search" label="Search device activity">
          <input
            id="device-timeline-search"
            type="search"
            value={searchDraft}
            onChange={(event) => setSearchDraft(event.target.value)}
          />
        </Field>
        <Field id="device-timeline-kind" label="Activity">
          <NativeSelect
            id="device-timeline-kind"
            value={query.filters?.kind ?? ''}
            onChange={(event) =>
              change({
                ...query,
                filters: withFilter(query.filters, 'kind', event.target.value),
              })
            }
          >
            <NativeSelectOption value="">All activity</NativeSelectOption>
            <NativeSelectOption value="enrollment">
              Enrolment
            </NativeSelectOption>
            <NativeSelectOption value="check-in">Check-in</NativeSelectOption>
          </NativeSelect>
        </Field>
      </FilterBar>
      <Button
        variant="secondary"
        size="sm"
        disabled={displayedItems.length === 0}
        onClick={() =>
          downloadVisiblePageCSV(
            'device-timeline-visible.csv',
            visiblePageCSV(
              ['Activity', 'Count', 'First occurred', 'Last occurred'],
              displayedGroups.map((item) => {
                const [start, end] = chronologicalRange(
                  item.firstAt,
                  item.lastAt,
                )
                return [item.kind, String(item.count), start, end]
              }),
            ),
          )
        }
      >
        Download visible timeline CSV
      </Button>
      {state === 'loading' && displayedItems.length === 0 ? (
        <Skeleton label="Loading device timeline" />
      ) : null}
      {displayedState === 'failed' ? (
        <ErrorState
          message={'Timeline unavailable' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedState === 'partial-failed' ? (
        <ErrorState
          message={'Timeline partly loaded' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedState === 'ready' && displayedItems.length === 0 ? (
        <EmptyState
          title="No matching device activity"
          description="No enrolment or authenticated check-in event matches these controls. Clear the filters or wait for the device to check in."
        />
      ) : null}
      {displayedItems.length > 0 ? (
        <Table
          caption="Device timeline"
          columns={timelineColumns}
          rows={displayedGroups}
          rowKey={(item) => `${item.kind}:${item.firstAt}:${item.lastAt}`}
          sort={timelineSort}
          onSortChange={(next) =>
            change({
              ...query,
              sort: 'occurredAt',
              direction: next.direction === 'ascending' ? 'asc' : 'desc',
            })
          }
          busy={state === 'loading'}
        />
      ) : null}
      {showingCurrentQuery && nextCursor !== null ? (
        <Button
          variant="secondary"
          disabled={state === 'loading'}
          onClick={() => void load(true, nextCursor)}
        >
          {state === 'loading'
            ? 'Loading more activity…'
            : 'Load more activity'}
        </Button>
      ) : null}
    </Panel>
  )
}

export function OperationsSection({ deviceId }: { readonly deviceId: string }) {
  const [parameters, setParameters] = useSearchParams()
  const queryKey = scopedQueryKey(parameters, 'deviceOperations', [
    'Search',
    'State',
    'Sort',
    'Direction',
  ])
  const query = useMemo(
    () => operationQueryFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const requestKey = detailListRequestIdentity(deviceId, queryKey)
  const [operations, setOperations] = useState<readonly DeviceOperation[]>([])
  const [state, setState] = useState<LoadState>('loading')
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [message, setMessage] = useState('')
  const [searchDraft, setSearchDraft] = useState(query.search ?? '')
  const [detailPartial, setDetailPartial] = useState(false)
  const generation = useRef(0)
  const responseKey = useRef<string | null>(null)
  const operationsRef = useRef(operations)
  operationsRef.current = operations

  const load = useCallback(
    async (append = false, cursor?: string) => {
      const requestGeneration = ++generation.current
      setState('loading')
      setMessage('')
      setDetailPartial(false)
      try {
        const page = await operationsApi.listOperations({
          endpointId: deviceId,
          ...query,
          ...(cursor === undefined ? {} : { cursor }),
        })
        const details = await Promise.allSettled(
          page.items.map((item) =>
            loadOperationForDevice(item.operationId, deviceId),
          ),
        )
        if (requestGeneration !== generation.current) return
        const loaded = collectDeviceOperationDetails(details)
        setOperations((current) =>
          append
            ? mergeDeviceOperations(current, loaded.operations)
            : loaded.operations,
        )
        setNextCursor(page.nextCursor)
        responseKey.current = requestKey
        if (loaded.failure === null) {
          setState('ready')
        } else {
          setState('partial-failed')
          setDetailPartial(true)
          setMessage(
            `Some operation details could not be loaded. ${loaded.failure} The operations whose details loaded remain available; refresh when ready.`,
          )
        }
      } catch (error) {
        if (requestGeneration !== generation.current) return
        const cause =
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'Unexpected client failure.'
        const retainsActiveOperations =
          detailListResponseMatchesQuery(responseKey.current, requestKey) &&
          operationsRef.current.length > 0
        if (append && retainsActiveOperations) {
          setState('partial-failed')
          setMessage(
            `More operations could not be loaded. ${cause} The loaded operation history remains available; retry when ready.`,
          )
        } else if (retainsActiveOperations) {
          setState('partial-failed')
          setMessage(
            detailHistoryRefreshFailureMessage(
              'This device’s operations',
              true,
              cause,
            ),
          )
        } else {
          setOperations([])
          setNextCursor(null)
          responseKey.current = requestKey
          setState('failed')
          setMessage(
            detailHistoryRefreshFailureMessage(
              'This device’s operations',
              false,
              cause,
            ),
          )
        }
      }
    },
    [deviceId, query, requestKey],
  )

  useEffect(() => {
    void load()
  }, [deviceId, queryKey]) // eslint-disable-line react-hooks/exhaustive-deps -- device and query keys intentionally own reloads
  function change(next: {
    readonly search?: string
    readonly state?: OperationState
    readonly sort?: OperationListSort
    readonly direction?: Direction
  }) {
    setParameters(operationQueryToSearchParams(next, parameters))
  }
  useEffect(() => {
    const timer = window.setTimeout(() => setSearchDraft(query.search ?? ''), 0)
    return () => window.clearTimeout(timer)
  }, [query.search])
  useEffect(() => {
    const search = searchDraft.trim() || undefined
    if (search === query.search) return
    const timer = window.setTimeout(() => change({ ...query, search }), 250)
    return () => window.clearTimeout(timer)
  }, [query, searchDraft]) // eslint-disable-line react-hooks/exhaustive-deps -- URL query identity owns change
  const showingCurrentQuery = detailListResponseMatchesQuery(
    responseKey.current,
    requestKey,
  )
  const displayedOperations = showingCurrentQuery ? operations : []
  const displayedState = showingCurrentQuery ? state : 'idle'
  const operationRows: readonly DeviceOperationRow[] = displayedOperations.map(
    (detail) => ({
      operationId: detail.operation.operationId,
      packageIdentity: detail.operation.operation.target.identity,
      createdAt: detail.operation.createdAt,
      state: detail.operation.state,
      detail,
    }),
  )
  const operationColumns: readonly TableColumn<
    DeviceOperationRow,
    OperationListSort
  >[] = [
    {
      key: 'packageIdentity',
      header: 'Package',
      render: (row) => (
        <Link
          to={consoleHref('operation-detail', { operationId: row.operationId })}
        >
          {operationLabel(row.detail.operation.operation.kind)}{' '}
          {row.packageIdentity}
        </Link>
      ),
      sortKey: 'packageIdentity',
    },
    {
      key: 'operationId',
      header: 'Operation ID',
      render: (row) => (
        <IdentifierCopy
          variant="ghost"
          label="operation ID"
          value={row.operationId}
        />
      ),
    },
    {
      key: 'createdAt',
      header: 'Created',
      render: (row) => (
        <Timestamp value={{ kind: 'unix-seconds', value: row.createdAt }} />
      ),
      sortKey: 'createdAt',
      initialDirection: 'descending',
    },
    {
      key: 'state',
      header: 'Status',
      render: (row) => (
        <Badge
          tone={
            row.detail.operation.state === 'terminal'
              ? row.detail.operation.targetCounts.failed > 0
                ? 'danger'
                : 'neutral'
              : row.detail.operation.state === 'cancelled'
                ? 'warn'
                : 'info'
          }
          dot
        >
          Operation: {operationStatePresentation(row.detail.operation)}
        </Badge>
      ),
    },
    {
      key: 'detail',
      header: 'Targets',
      render: (row) => (
        <OperationTargets
          operationId={row.operationId}
          packageRef={row.detail.operation.operation.target}
          targets={row.detail.targets}
        />
      ),
    },
  ]
  const operationSort: TableSort<OperationListSort> = {
    key: query.sort ?? 'createdAt',
    direction: query.direction === 'asc' ? 'ascending' : 'descending',
  }

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Operation history</p>
          <h2 className="ui-panel__title">This device’s operations</h2>
        </div>
        <div className="ui-panel__actions">
          {
            <Button
              variant="secondary"
              disabled={state === 'loading'}
              onClick={() => void load()}
            >
              {state === 'loading'
                ? 'Refreshing operations…'
                : 'Refresh operations'}
            </Button>
          }
        </div>
      </header>
      <FilterBar
        label="Device operation list controls"
        activeFilters={[
          ...(searchDraft.trim() === ''
            ? []
            : [
                {
                  key: 'search',
                  label: `Search: ${searchDraft.trim()}`,
                  onRemove: () => setSearchDraft(''),
                },
              ]),
          ...(query.state === undefined
            ? []
            : [
                {
                  key: 'state',
                  label: `State: ${operationStateFilterLabels[query.state]}`,
                  onRemove: () => change({ ...query, state: undefined }),
                },
              ]),
        ]}
        onClear={() => {
          setSearchDraft('')
          change({ ...query, search: undefined, state: undefined })
        }}
      >
        <Field id="device-operation-search" label="Search operations">
          <input
            id="device-operation-search"
            type="search"
            value={searchDraft}
            onChange={(event) => setSearchDraft(event.target.value)}
          />
        </Field>
        <Field id="device-operation-state" label="State">
          <NativeSelect
            id="device-operation-state"
            value={query.state ?? ''}
            onChange={(event) =>
              change({
                ...query,
                state:
                  event.target.value === ''
                    ? undefined
                    : (event.target.value as OperationState),
              })
            }
          >
            <NativeSelectOption value="">All states</NativeSelectOption>
            <NativeSelectOption value="active">Active</NativeSelectOption>
            <NativeSelectOption value="cancelled">Cancelled</NativeSelectOption>
            <NativeSelectOption value="terminal">Terminal</NativeSelectOption>
          </NativeSelect>
        </Field>
      </FilterBar>
      <Button
        variant="secondary"
        size="sm"
        disabled={operationRows.length === 0}
        onClick={() =>
          downloadVisiblePageCSV(
            'device-operations-visible.csv',
            visiblePageCSV(
              ['Package', 'Operation ID', 'Created', 'Status', 'Target count'],
              operationRows.map((row) => [
                row.packageIdentity,
                row.operationId,
                row.createdAt,
                row.state,
                row.detail.targets.length,
              ]),
            ),
          )
        }
      >
        Download visible operations CSV
      </Button>
      {state === 'loading' && displayedOperations.length === 0 ? (
        <Skeleton label="Loading device operations" />
      ) : null}
      {displayedState === 'failed' ? (
        <ErrorState
          message={'Operations unavailable' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedState === 'partial-failed' ? (
        <ErrorState
          message={'Operations partly loaded' + '. ' + message}
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                void (detailPartial
                  ? load()
                  : load(true, nextCursor ?? undefined))
              }
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedState === 'ready' && displayedOperations.length === 0 ? (
        <EmptyState
          title="No matching operations for this device"
          description="No recorded operation targets match this device and these controls. Clear the search or wait for an operation."
        />
      ) : null}
      {operationRows.length > 0 ? (
        <Table
          caption="Operations for this device"
          columns={operationColumns}
          rows={operationRows}
          rowKey={(row) => row.operationId}
          sort={operationSort}
          onSortChange={(next) =>
            change({
              ...query,
              sort: next.key,
              direction: next.direction === 'ascending' ? 'asc' : 'desc',
            })
          }
          busy={state === 'loading'}
        />
      ) : null}
      {showingCurrentQuery && nextCursor !== null ? (
        <Button
          variant="secondary"
          disabled={state === 'loading'}
          onClick={() => void load(true, nextCursor)}
        >
          {state === 'loading'
            ? 'Loading more operations…'
            : 'Load more operations'}
        </Button>
      ) : null}
    </Panel>
  )
}
export function OperationTargets({
  operationId,
  packageRef,
  targets,
}: {
  readonly operationId: string
  readonly packageRef: DeviceOperation['operation']['operation']['target']
  readonly targets: DeviceOperation['targets']
}) {
  return (
    <ul
      className="fleet-operation__targets"
      aria-label={`Targets for ${operationId}`}
    >
      {targets.map((target) => (
        <li className="fleet-operation__target" key={target.endpointId}>
          <OperationTargetOutcome target={target} />
          <Link
            to={consoleHref(
              'fleet-device',
              { deviceId: target.endpointId },
              {
                tab: 'software',
                inventorySearch: packageRef.identity,
                inventoryKind: packageRef.kind,
              },
            )}
          >
            Check observed state in device software
          </Link>
          <span>
            {target.attemptCount}{' '}
            {target.attemptCount === 1 ? 'attempt' : 'attempts'}
          </span>
          <span>
            {target.terminalDisposition === null
              ? 'No terminal disposition'
              : presentation(target.terminalDisposition)}
          </span>
        </li>
      ))}
    </ul>
  )
}
