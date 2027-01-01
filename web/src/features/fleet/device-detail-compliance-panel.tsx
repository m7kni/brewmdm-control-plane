import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import {
  type ConsoleListQuery,
  type HomebrewCompliance,
  type HomebrewComplianceHistoryItem,
  type DeviceWorkspace,
} from '../../admin-api'
import {
  Badge,
  Button,
  EmptyState,
  Field,
  FilterBar,
  Panel,
  QueryBoundary,
  Skeleton,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import { ReviewHomebrewBreach } from './homebrew-breach-review'
import { deviceRecordTabSearch } from '../device-record/device-record-tabs'
import {
  complianceHistoryQueryFromSearchParams,
  complianceOutcomes,
  outcomeHint,
  detailFilterChipLabel,
  detailListRequestIdentity,
  detailListResponseMatchesQuery,
  mergeBy,
  ownerApi,
  presentation,
  scopedQueryKey,
  scopedQueryToSearchParams,
  SummaryItem,
  type LoadState,
  withFilter,
} from './device-detail-shared'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'

export function ComplianceSection({
  deviceId,
  workspace,
  onRefresh,
}: {
  readonly deviceId: string
  readonly workspace: DeviceWorkspace
  readonly onRefresh: () => Promise<void>
}) {
  const [parameters, setParameters] = useSearchParams()
  const { hash } = useLocation()
  const historyHeading = useRef<HTMLHeadingElement>(null)
  const queryKey = scopedQueryKey(parameters, 'complianceHistory', [
    'Search',
    'Operation',
    'Status',
    'Outcome',
    'Sort',
    'Direction',
  ])
  const query = useMemo(
    () => complianceHistoryQueryFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const requestKey = detailListRequestIdentity(deviceId, queryKey)
  const [response, setResponse] = useState<{
    key: string | null
    items: readonly HomebrewComplianceHistoryItem[]
  }>({ key: null, items: [] })
  const latestResponse = useRef(response)
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const [historyFailure, setHistoryFailure] = useState<{
    requestKey: string
    error: ConsoleAPIError
    cursor?: string
  } | null>(null)
  const [searchDraft, setSearchDraft] = useState(query.search ?? '')
  const generation = useRef(0)
  useLayoutEffect(
    () => () => {
      generation.current++
    },
    [requestKey],
  )

  const load = useCallback(
    async (append = false, cursor?: string) => {
      const requestGeneration = ++generation.current
      setState('loading')
      setHistoryFailure(null)
      try {
        const page = await ownerApi.getHomebrewComplianceHistory(deviceId, {
          ...query,
          ...(cursor === undefined ? {} : { cursor }),
        })
        if (requestGeneration !== generation.current) return
        const next = {
          key: requestKey,
          items: append
            ? mergeBy(
                latestResponse.current.items,
                page.items,
                (item) => item.executionId,
              )
            : page.items,
        }
        latestResponse.current = next
        setResponse(next)
        setNextCursor(page.nextCursor)
        setState('ready')
      } catch (error) {
        if (requestGeneration !== generation.current) return
        const retainsActiveItems =
          detailListResponseMatchesQuery(
            latestResponse.current.key,
            requestKey,
          ) && latestResponse.current.items.length > 0
        setState(retainsActiveItems ? 'partial-failed' : 'failed')
        setHistoryFailure({
          requestKey,
          error: toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse(),
          cursor: append ? cursor : undefined,
        })
      }
    },
    [deviceId, query, requestKey],
  )

  useEffect(() => {
    void load()
  }, [load])
  function change(next: ConsoleListQuery) {
    setParameters(
      scopedQueryToSearchParams('complianceHistory', next, parameters, {
        sort: 'acceptedAt',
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
    response.key,
    requestKey,
  )
  const displayedItems = showingCurrentQuery ? response.items : []
  const displayedState = showingCurrentQuery ? state : 'idle'
  useEffect(() => {
    if (hash === '#homebrew-compliance-history')
      historyHeading.current?.scrollIntoView({ block: 'start' })
  }, [hash, displayedState])
  const complianceColumns: readonly TableColumn<
    HomebrewComplianceHistoryItem,
    'acceptedAt' | 'targetIdentity' | 'status'
  >[] = [
    {
      key: 'operation',
      header: 'Operation',
      render: (item) => presentation(item.operation),
    },
    {
      key: 'targetIdentity',
      header: 'Package',
      render: (item) => item.targetIdentity,
      sortKey: 'targetIdentity',
    },
    {
      key: 'status',
      header: 'Status',
      render: (item) => (
        <Badge tone={item.status === 'compliant' ? 'success' : 'danger'} dot>
          Compliance: {presentation(item.status)}
        </Badge>
      ),
      sortKey: 'status',
    },
    {
      key: 'outcome',
      header: 'Outcome',
      render: (item) => {
        const hint = outcomeHint(
          item.outcome,
          workspace.device?.platform,
          item.targetKind,
        )
        return (
          <>
            {presentation(item.outcome)}
            {hint === null ? null : <p>{hint}</p>}
            {item.clearance === undefined ? null : (
              <p>
                Cleared{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: item.clearance.clearedAt }}
                />
                {' by '}
                <IdentifierCopy
                  variant="ghost"
                  label="administrator ID"
                  value={item.clearance.actorUserId}
                />
                {' · '}
                {item.clearance.reason}
              </p>
            )}
          </>
        )
      },
    },
    {
      key: 'executionId',
      header: 'Execution ID',
      render: (item) => (
        <IdentifierCopy
          variant="ghost"
          label="execution ID"
          value={item.executionId}
        />
      ),
    },
    {
      key: 'acceptedAt',
      header: 'Accepted',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.acceptedAt }} />
      ),
      sortKey: 'acceptedAt',
      initialDirection: 'descending',
    },
  ]
  const complianceSort: TableSort<'acceptedAt' | 'targetIdentity' | 'status'> =
    {
      key:
        query.sort === 'targetIdentity' || query.sort === 'status'
          ? query.sort
          : 'acceptedAt',
      direction: query.direction === 'asc' ? 'ascending' : 'descending',
    }

  const activeFailure =
    historyFailure?.requestKey === requestKey ? historyFailure : null
  const historyTable =
    displayedItems.length === 0 ? null : (
      <Table
        caption="Compliance history"
        columns={complianceColumns}
        rows={displayedItems}
        rowKey={(item) => item.executionId}
        sort={complianceSort}
        onSortChange={(next) =>
          change({
            ...query,
            sort: next.key,
            direction: next.direction === 'ascending' ? 'asc' : 'desc',
          })
        }
        busy={state === 'loading'}
      />
    )

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Homebrew operation boundary</p>
          <h2 className="ui-panel__title">Compliance</h2>
        </div>
        <div className="ui-panel__actions">
          {workspace.device?.platform === 'linux' ? null : (
            <Link
              to={{
                search: deviceRecordTabSearch(
                  parameters.toString(),
                  'compliance',
                ),
                hash: '#device-posture',
              }}
            >
              View device posture
            </Link>
          )}
          {
            <Button
              variant="secondary"
              onClick={() => {
                void onRefresh()
                void load()
              }}
            >
              Refresh compliance
            </Button>
          }
        </div>
      </header>
      {workspace.complianceState === 'failed' ? (
        <QueryBoundary
          state={{
            status: 'error',
            failure:
              workspace.complianceFailureStatus === null
                ? ConsoleAPIError.invalidResponse()
                : ConsoleAPIError.fromHTTPStatus(
                    workspace.complianceFailureStatus,
                  ),
          }}
          subject="latest compliance state"
          empty={{ when: () => false, view: null }}
          onRetry={() => void onRefresh()}
        >
          {() => null}
        </QueryBoundary>
      ) : null}
      {workspace.complianceState === 'ready' &&
      workspace.compliance !== null ? (
        <>
          <ComplianceSummary compliance={workspace.compliance} />
          {workspace.compliance.status === 'non-compliant' ? (
            <>
              <HomebrewBreachExplanation />
              <ReviewHomebrewBreach
                key={deviceId}
                deviceId={deviceId}
                onRefresh={async () => {
                  await Promise.all([onRefresh(), load()])
                  historyHeading.current?.focus()
                }}
              />
            </>
          ) : null}
        </>
      ) : null}
      <h3 id="homebrew-compliance-history" ref={historyHeading} tabIndex={-1}>
        Homebrew run history
      </h3>
      <FilterBar
        label="Compliance history list controls"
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
          ...Object.entries(query.filters ?? {}).map(([key, value]) => ({
            key,
            label: detailFilterChipLabel(key, value),
            onRemove: () =>
              change({
                ...query,
                filters: withFilter(query.filters, key, ''),
              }),
          })),
        ]}
        onClear={() => {
          setSearchDraft('')
          change({ ...query, search: undefined, filters: undefined })
        }}
      >
        <Field id="compliance-history-search" label="Search history">
          <input
            id="compliance-history-search"
            type="search"
            value={searchDraft}
            onChange={(event) => setSearchDraft(event.target.value)}
          />
        </Field>
        <Field id="compliance-history-operation" label="Operation">
          <NativeSelect
            id="compliance-history-operation"
            value={query.filters?.operation ?? ''}
            onChange={(event) =>
              change({
                ...query,
                filters: withFilter(
                  query.filters,
                  'operation',
                  event.target.value,
                ),
              })
            }
          >
            <NativeSelectOption value="">All operations</NativeSelectOption>
            <NativeSelectOption value="install">Install</NativeSelectOption>
            <NativeSelectOption value="upgrade">Upgrade</NativeSelectOption>
            <NativeSelectOption value="uninstall">Uninstall</NativeSelectOption>
          </NativeSelect>
        </Field>
        <Field id="compliance-history-status" label="Status">
          <NativeSelect
            id="compliance-history-status"
            value={query.filters?.status ?? ''}
            onChange={(event) =>
              change({
                ...query,
                filters: withFilter(
                  query.filters,
                  'status',
                  event.target.value,
                ),
              })
            }
          >
            <NativeSelectOption value="">All statuses</NativeSelectOption>
            <NativeSelectOption value="compliant">Compliant</NativeSelectOption>
            <NativeSelectOption value="non-compliant">
              Non-compliant
            </NativeSelectOption>
          </NativeSelect>
        </Field>
        <Field id="compliance-history-outcome" label="Outcome">
          <NativeSelect
            id="compliance-history-outcome"
            value={query.filters?.outcome ?? ''}
            onChange={(event) =>
              change({
                ...query,
                filters: withFilter(
                  query.filters,
                  'outcome',
                  event.target.value,
                ),
              })
            }
          >
            <NativeSelectOption value="">All outcomes</NativeSelectOption>
            {complianceOutcomes.map((outcome) => (
              <NativeSelectOption key={outcome} value={outcome}>
                {presentation(outcome)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </Field>
      </FilterBar>
      <Button
        variant="secondary"
        size="sm"
        disabled={displayedItems.length === 0}
        onClick={() =>
          downloadVisiblePageCSV(
            'device-compliance-visible.csv',
            visiblePageCSV(
              [
                'Operation',
                'Package',
                'Status',
                'Outcome',
                'Execution ID',
                'Accepted',
              ],
              displayedItems.map((item) => [
                item.operation,
                item.targetIdentity,
                item.status,
                item.outcome,
                item.executionId,
                item.acceptedAt,
              ]),
            ),
          )
        }
      >
        Download visible compliance CSV
      </Button>
      {activeFailure === null &&
      (state === 'loading' || !showingCurrentQuery) &&
      displayedItems.length === 0 ? (
        <Skeleton label="Loading compliance history" />
      ) : null}
      {displayedState === 'ready' && displayedItems.length === 0 ? (
        <EmptyState
          title="No matching compliance history"
          description="No completed containment result matches these controls. Clear the filters or wait for an operation result."
        />
      ) : null}
      {activeFailure !== null ? (
        <QueryBoundary
          state={
            displayedItems.length === 0
              ? { status: 'error', failure: activeFailure.error }
              : {
                  status: 'partial',
                  data: displayedItems,
                  failure: activeFailure.error,
                  missing:
                    activeFailure.cursor === undefined
                      ? 'The latest compliance history'
                      : 'More compliance history',
                  retainedCount: displayedItems.length,
                  refreshing: false,
                }
          }
          subject="compliance history"
          empty={{ when: () => false, view: null }}
          onRetry={() =>
            void load(activeFailure.cursor !== undefined, activeFailure.cursor)
          }
        >
          {() => historyTable}
        </QueryBoundary>
      ) : (
        historyTable
      )}
      {showingCurrentQuery && activeFailure === null && nextCursor !== null ? (
        <Button
          variant="secondary"
          disabled={state === 'loading'}
          onClick={() => void load(true, nextCursor)}
        >
          {state === 'loading'
            ? 'Loading more compliance history…'
            : 'Load more compliance history'}
        </Button>
      ) : null}
    </Panel>
  )
}
export function HomebrewBreachExplanation() {
  return (
    <p>
      A breach means a Homebrew run changed something outside its approved plan
      or could not prove it stayed within the plan. Later clean runs do not
      clear it.
    </p>
  )
}

export function ComplianceSummary({
  compliance,
}: {
  readonly compliance: HomebrewCompliance
}) {
  return (
    <dl className="fleet-summary">
      <SummaryItem
        label="Status"
        value={
          <Badge
            tone={
              compliance.status === 'compliant'
                ? 'success'
                : compliance.status === 'non-compliant'
                  ? 'danger'
                  : 'neutral'
            }
          >
            {presentation(compliance.status)}
          </Badge>
        }
      />
      <SummaryItem
        label="First violation"
        value={
          compliance.firstViolationAt === null ? (
            'No violation recorded'
          ) : (
            <Timestamp
              value={{ kind: 'rfc3339', value: compliance.firstViolationAt }}
            />
          )
        }
      />
      <SummaryItem
        label="Latest violation"
        value={
          compliance.lastViolationAt === null ? (
            'No violation recorded'
          ) : (
            <Timestamp
              value={{ kind: 'rfc3339', value: compliance.lastViolationAt }}
            />
          )
        }
      />
      <SummaryItem
        label="Latest execution"
        value={
          compliance.latestExecutionId === null ? (
            'No execution recorded'
          ) : (
            <IdentifierCopy
              variant="ghost"
              label="execution ID"
              value={compliance.latestExecutionId}
            />
          )
        }
      />
      <SummaryItem
        label="Latest outcome"
        value={
          compliance.latestOutcome === null
            ? 'No outcome recorded'
            : presentation(compliance.latestOutcome)
        }
      />
    </dl>
  )
}
