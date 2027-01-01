import { listQueryKey } from '../../lib/url-parameters'
import { useConsolePoll } from '../../lib/use-console-poll'
import {
  Button as PublishedButton,
  buttonVariants,
  cn,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@m7kni/ui'
import { ArrowsClockwiseIcon, PlusIcon } from '@phosphor-icons/react'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CreateDrawer } from '../../components/create-drawer'
import { Link, useLocation, useSearchParams } from 'react-router'
import {
  ConfirmWithBlastRadius,
  DataEmptyState,
  EmptyState,
  ListPage,
  QueryBoundary,
  Timestamp,
} from '../../components'
import { BrowserSavedViewsMenu } from '../../components/saved-views-menu'
import { createOwnerApiClient, type DeviceSummary } from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleLinkVisible } from '../../lib/console-links'
import {
  createOperationsApiClient,
  operationListFiltersFromSearchParams,
  operationListFiltersToSearchParams,
  withOperationFilters,
  type ClosedTap,
  type OperationListFilters,
  type OperationListSort,
  type OperationSummaryV1,
} from './operations-api'
import {
  canCancelOperationSummary,
  operationErrorMessage,
} from './operation-presentation'
import { CampaignsPage } from './CampaignsPage'
import { OperationSchedulesPanel } from './operation-schedules-panel'
import {
  completeOperationListMutation,
  OperationColumnsMenu,
  OperationCreatePanel,
  operationColumnLabels,
  operationLabel,
  operationColumnsFromSearchParams,
  operationColumnsToSearchParams,
  OperationFilters,
  renderedOperationColumnKeys,
  OperationsPermissionDenied,
  ClosedTaps,
  OperationsTable,
  type OperationColumnKey,
  type EndpointSelectionState,
} from './operation-view'
import {
  listFailure,
  listQueryState,
  type ListLoadState,
} from './list-query-state'
import { downloadVisibleCSV } from './operations-surface-utils'
import { MatchingExportMenuItem } from '../export/MatchingExportPanel'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { mergePolledFirstPage } from '../../lib/poll-refresh'
import './operations.css'

function matchingOperationColumns(
  columns: readonly OperationColumnKey[],
): readonly string[] {
  return renderedOperationColumnKeys(columns).flatMap((column) => {
    switch (column) {
      case 'operationId':
        return [
          'operationId',
          'operation.kind',
          'operation.target.kind',
          'operation.target.identity',
        ]
      case 'creator':
        return [] // The on-screen column holds actions, not data.
      case 'targetCounts':
        return [
          'queued',
          'offered',
          'acknowledged',
          'running',
          'succeeded',
          'failed',
          'cancelled',
          'expired',
          'targetAuthorityRevoked',
        ].map((state) => `targetCounts.${state}`)
      default:
        return [column]
    }
  })
}

type OperationListLoadState = ListLoadState
const exportChoiceClassName = 'flex-col items-start gap-0'

export function OperationsPage() {
  const [parameters] = useSearchParams()
  const { hasCapability } = useCapabilities()
  if (parameters.get('list') === 'campaigns')
    return hasCapability('operations.read') ? (
      <CampaignsPage cursor={parameters.get('cursor') ?? undefined} />
    ) : (
      <OperationsPermissionDenied />
    )
  return <OperationLists />
}

function OperationLists() {
  const capabilities = useCapabilities()
  const { hasCapability, hasFleetCapability } = capabilities
  const api = useMemo(() => createOperationsApiClient(), [])
  const adminApi = useMemo(() => createOwnerApiClient(), [])
  const mayRead = hasCapability('operations.read')
  const mayCreate = hasCapability('operations.create')
  const mayAddTap = hasFleetCapability('software.manage', 'operations.create')
  const mayCancel = hasCapability('operations.cancel')
  const [parameters, setParameters] = useSearchParams()
  const queryKey = operationListQueryKey(parameters)
  const operationRequest = useRef({ generation: 0, queryKey })
  const operationResponseQueryKey = useRef<string | null>(null)
  const readsInFlight = useRef(0)
  const operationRows = useRef<readonly OperationSummaryV1[]>([])
  const operationsExtended = useRef(false)
  // A load failure is on screen: the next good read clears it, though a
  // cancellation notice is not one.
  const refreshFailureShown = useRef(false)
  if (operationRequest.current.queryKey !== queryKey) {
    operationRequest.current = {
      generation: operationRequest.current.generation + 1,
      queryKey,
    }
  }
  const filters = useMemo(
    () => operationListFiltersFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const filtersRef = useRef(filters)
  filtersRef.current = filters
  const endpointSearch = parameters.get('endpointSearch')?.trim() ?? ''
  const prefilledTargetEndpointIDs =
    operationPrefillTargetEndpointIDs(parameters)
  // Keep package details in navigation state, out of copied URLs. A bulk
  // selection or another device must never inherit an inventory suggestion.
  const candidate = useLocation().state?.inventoryUpgrade
  const upgrade =
    prefilledTargetEndpointIDs.length === 1 &&
    candidate?.deviceId === prefilledTargetEndpointIDs[0] &&
    (candidate.kind === 'formula' || candidate.kind === 'cask') &&
    typeof candidate.identity === 'string' &&
    typeof candidate.installed === 'string' &&
    typeof candidate.target === 'string'
      ? candidate
      : undefined
  const visibleColumnKeys = operationColumnsFromSearchParams(parameters)
  const [state, setState] = useState<OperationListLoadState>('loading')
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const [closedTaps, setClosedTaps] = useState<readonly ClosedTap[]>([])
  const [items, setItems] = useState<readonly OperationSummaryV1[]>([])
  const [devices, setDevices] = useState<readonly DeviceSummary[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [incrementalLoading, setIncrementalLoading] = useState(false)
  const [endpointState, setEndpointState] =
    useState<EndpointSelectionState>('idle')
  const [endpointNextCursor, setEndpointNextCursor] = useState<string | null>(
    null,
  )
  const [endpointIncrementalLoading, setEndpointIncrementalLoading] =
    useState(false)
  const [endpointMessage, setEndpointMessage] = useState<string | null>(null)
  const endpointRequest = useRef(0)
  const [message, setMessage] = useState('')
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [pendingCancellation, setPendingCancellation] =
    useState<OperationSummaryV1 | null>(null)
  const [cancelling, setCancelling] = useState(false)
  const [createOpen, setCreateOpen] = useState(
    () => parameters.get('create') === '1',
  )
  const createRequested = parameters.get('create') === '1'

  const load = useCallback(
    async (
      nextFilters: OperationListFilters = filtersRef.current,
      requestedMode: 'replace' | 'append' | 'poll' = 'replace',
      activeQueryKey = operationRequest.current.queryKey,
      options?: ConsoleReadOptions,
    ) => {
      if (!mayRead) return
      if (
        requestedMode === 'poll' &&
        (readsInFlight.current > 0 ||
          operationRequest.current.queryKey !== activeQueryKey)
      )
        return
      // The timer has nothing to merge into while no response has loaded for
      // this query (a failed first load), so it retries as a foreground read.
      const mode =
        requestedMode === 'poll' &&
        operationResponseQueryKey.current !== activeQueryKey
          ? 'replace'
          : requestedMode
      const request = ++operationRequest.current.generation
      readsInFlight.current++
      if (mode === 'append') setIncrementalLoading(true)
      else if (mode === 'replace') setState('loading')
      if (mode !== 'poll') setMessage('')
      try {
        const operations = await api.listOperations(nextFilters, options)
        if (
          !operationListRequestIsCurrent(
            request,
            operationRequest.current.generation,
          )
        )
          return
        if (mode !== 'append') setClosedTaps(operations.closedTaps ?? [])
        const currentRows =
          operationResponseQueryKey.current === activeQueryKey
            ? operationRows.current
            : []
        const polled =
          mode === 'poll'
            ? mergePolledFirstPage(
                currentRows,
                operations.items,
                (item) => item.operationId,
                operationsExtended.current,
              )
            : null
        const next =
          mode === 'append'
            ? mergeOperations(currentRows, operations.items)
            : (polled?.items ?? operations.items)
        operationRows.current = next
        if (mode === 'append') operationsExtended.current = true
        else if (mode === 'replace') operationsExtended.current = false
        operationResponseQueryKey.current = activeQueryKey
        setItems(next)
        if (!polled?.keepCursor) setNextCursor(operations.nextCursor)
        setState('ready')
        setFailure(null)
        if (refreshFailureShown.current) {
          refreshFailureShown.current = false
          setMessage('')
        }
        setLastUpdated(new Date())
      } catch (error) {
        if (
          !operationListRequestIsCurrent(
            request,
            operationRequest.current.generation,
          )
        )
          return
        refreshFailureShown.current = true
        setFailure(listFailure(error))
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 403
        ) {
          setState('failed')
          return
        }
        const cause =
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error)
            : 'Unexpected client failure.'
        if (mode === 'append') {
          setState('ready')
          setMessage(
            `More operations could not be loaded. ${cause} The loaded records remain available; retry when ready.`,
          )
        } else if (
          operationListResponseMatchesQuery(
            operationResponseQueryKey.current,
            activeQueryKey,
          ) &&
          operationRows.current.length > 0
        ) {
          setState('partial-failed')
        } else {
          setState('failed')
        }
      } finally {
        readsInFlight.current--
        if (
          operationListRequestIsCurrent(
            request,
            operationRequest.current.generation,
          )
        )
          setIncrementalLoading(false)
      }
    },
    [api, mayRead],
  )

  useEffect(() => {
    void load(filters, 'replace', queryKey)
  }, [filters, load, queryKey])

  useConsolePoll(
    (options) => load(filtersRef.current, 'poll', undefined, options),
    !incrementalLoading,
  )

  const reloadActiveOperations = useCallback(
    () => load(filtersRef.current),
    [load],
  )

  const loadEndpoints = useCallback(
    async (cursor?: string, append = false) => {
      if (!mayCreate) return
      const request = ++endpointRequest.current
      if (append) setEndpointIncrementalLoading(true)
      else {
        setEndpointState('loading')
        setEndpointMessage(null)
      }
      try {
        const result = await adminApi.listDevices(
          endpointListQuery(endpointSearch, cursor),
        )
        if (request !== endpointRequest.current) return
        setDevices((current) =>
          append ? mergeDevices(current, result.items) : result.items,
        )
        setEndpointNextCursor(result.nextCursor)
        setEndpointState('ready')
        setEndpointMessage(null)
      } catch (error) {
        if (request !== endpointRequest.current) return
        const cause = endpointErrorMessage(error)
        if (append) {
          setEndpointState('partial-failed')
          setEndpointMessage(
            `More devices could not be loaded. ${cause} The devices already shown remain available; retry when ready.`,
          )
        } else {
          setDevices([])
          setEndpointNextCursor(null)
          setEndpointState('failed')
          setEndpointMessage(
            `Device selection could not be loaded. ${cause} Try again.`,
          )
        }
      } finally {
        if (request === endpointRequest.current)
          setEndpointIncrementalLoading(false)
      }
    },
    [adminApi, endpointSearch, mayCreate],
  )

  useEffect(() => {
    if (!mayCreate) {
      setEndpointState('idle')
      setEndpointMessage(null)
      return
    }
    void loadEndpoints()
  }, [loadEndpoints, mayCreate])

  const activeList =
    parameters.get('list') === 'schedules' ? 'schedules' : 'operations'
  function setActiveList(list: 'operations' | 'schedules') {
    if (list === activeList) return
    const next = operationListParameters(parameters)
    if (list === 'schedules') next.set('list', list)
    else next.delete('list')
    setParameters(next)
  }

  if (!mayRead) return <OperationsPermissionDenied />
  const showingOperationQuery = operationListResponseMatchesQuery(
    operationResponseQueryKey.current,
    queryKey,
  )
  const displayedItems = showingOperationQuery ? items : []

  async function cancelInline() {
    if (pendingCancellation === null || !mayCancel) return
    setCancelling(true)
    setMessage('')
    refreshFailureShown.current = false
    try {
      await completeOperationListMutation(
        () => api.cancelOperation(pendingCancellation.operationId),
        reloadActiveOperations,
      )
      setPendingCancellation(null)
      setMessage('Cancellation was recorded.')
    } catch (error) {
      setPendingCancellation(null)
      setMessage(operationErrorMessage(error, 'cancel'))
    } finally {
      setCancelling(false)
    }
  }

  function applyFilters(nextFilters: OperationListFilters) {
    const nextParameters = operationListFiltersToSearchParams(nextFilters)
    if (endpointSearch !== '')
      nextParameters.set('endpointSearch', endpointSearch)
    for (const key of [
      'scheduleSearch',
      'scheduleState',
      'scheduleSort',
      'scheduleDirection',
      'columns',
    ]) {
      const value = parameters.get(key)
      if (value !== null) nextParameters.set(key, value)
    }
    setParameters(nextParameters)
  }

  function applyEndpointSearch(nextSearch: string) {
    const nextParameters = new URLSearchParams(parameters)
    if (nextSearch === '') nextParameters.delete('endpointSearch')
    else nextParameters.set('endpointSearch', nextSearch)
    setParameters(nextParameters)
  }

  function setVisibleColumns(columns: readonly OperationColumnKey[]) {
    setParameters(operationColumnsToSearchParams(columns, parameters))
  }

  const sort = {
    key: filters.sort ?? 'createdAt',
    direction:
      (filters.direction ?? 'desc') === 'asc'
        ? ('ascending' as const)
        : ('descending' as const),
  }

  const showCreate = mayCreate
  const operationsActive = activeList === 'operations'
  const operationListQuery = operationListParameters(parameters).toString()
  const queryState = listQueryState({
    state,
    items: displayedItems,
    failure,
    refreshing: incrementalLoading,
    missing: 'The latest operations',
  })
  const hasFilters =
    filters.state !== undefined ||
    filters.endpointId !== undefined ||
    filters.from !== undefined ||
    filters.to !== undefined ||
    filters.search !== undefined
  const emptyView = hasFilters ? (
    <DataEmptyState
      kind="no-matches"
      subject="operations"
      description="No recorded operations match these filters. Clear a filter to see more."
      clearFiltersAction={
        <PublishedButton
          variant="outline"
          onClick={() => applyFilters({ sort: 'createdAt', direction: 'desc' })}
        >
          Clear filters
        </PublishedButton>
      }
    />
  ) : (
    <EmptyState
      title="No operations yet"
      description={
        showCreate
          ? 'Choose active Macs here. For Linux, open the device’s Software tab to change one formula.'
          : 'Recorded package operations will appear here when they are created.'
      }
      action={
        showCreate ? (
          <PublishedButton
            onClick={() => setCreateOpen(true)}
            variant="outline"
          >
            New operation
          </PublishedButton>
        ) : consoleLinkVisible('fleet', capabilities) ? (
          <Link
            to="/devices"
            className={cn(buttonVariants({ variant: 'outline' }))}
          >
            Review devices
          </Link>
        ) : undefined
      }
    />
  )
  const listSwitcher = (
    <div
      className="ui-action-row operations-page__list-switcher"
      aria-label="Operation lists"
    >
      <PublishedButton
        variant="outline"
        aria-pressed={operationsActive}
        onClick={() => setActiveList('operations')}
      >
        Operations<span className="sr-only"> list</span>
      </PublishedButton>
      <PublishedButton
        variant="outline"
        aria-pressed={!operationsActive}
        onClick={() => setActiveList('schedules')}
      >
        Scheduled<span className="sr-only"> operations</span>
      </PublishedButton>
      <Link
        to="/activity?list=campaigns"
        className={cn(buttonVariants({ variant: 'outline' }))}
      >
        Campaigns
      </Link>
      <Link
        to="/activity/ubuntu-security-updates"
        className={cn(buttonVariants({ variant: 'outline' }))}
      >
        Ubuntu security updates
      </Link>
    </div>
  )
  return (
    <>
      <ListPage
        eyebrow="Activity"
        title="Operations"
        description="Package operations and server-selected target outcomes."
        actions={
          <>
            {listSwitcher}
            {operationsActive ? (
              <>
                <DropdownMenu>
                  <DropdownMenuTrigger
                    render={<PublishedButton variant="outline" type="button" />}
                  >
                    Export
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-80">
                    <DropdownMenuItem
                      className={exportChoiceClassName}
                      disabled={displayedItems.length === 0}
                      onClick={() =>
                        downloadVisibleCSV(
                          'operations-visible.csv',
                          renderedOperationColumnKeys(visibleColumnKeys).map(
                            (key) => operationColumnLabels[key],
                          ),
                          displayedItems.map((operation) =>
                            renderedOperationColumnKeys(visibleColumnKeys).map(
                              (key) =>
                                operationVisibleCSVValue(
                                  operation,
                                  key,
                                  mayCancel,
                                ),
                            ),
                          ),
                        )
                      }
                    >
                      Download visible CSV
                      <span
                        id="operations-visible-export-scope"
                        className="operations-page__muted"
                      >
                        CSV of the loaded rows and visible columns only. It does
                        not fetch more rows or save a copy in Exports.
                      </span>
                    </DropdownMenuItem>
                    <MatchingExportMenuItem
                      className={exportChoiceClassName}
                      input={{
                        model: 'operations',
                        query: withOperationFilters('', {
                          ...filters,
                          cursor: undefined,
                        }).slice(1),
                        columns: matchingOperationColumns(visibleColumnKeys),
                      }}
                    >
                      Export all matching rows
                      <span className="operations-page__muted">
                        Exports prepares a fresh CSV using these filters, not a
                        saved snapshot or scheduled report.
                      </span>
                    </MatchingExportMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>
                <PublishedButton
                  variant="ghost"
                  size="sm"
                  onClick={() => void load()}
                  focusableWhenDisabled
                  disabled={state === 'loading' || incrementalLoading}
                >
                  <ArrowsClockwiseIcon aria-hidden="true" />
                  Refresh
                </PublishedButton>
              </>
            ) : null}
          </>
        }
        filters={
          operationsActive ? (
            <OperationFilters
              filters={filters}
              busy={state === 'loading' || incrementalLoading}
              onApply={applyFilters}
            />
          ) : undefined
        }
        toolbarActions={
          operationsActive ? (
            <>
              <BrowserSavedViewsMenu
                id="operations-saved-view-name"
                storageKey="brewmdm.operations.saved-views.v1"
                query={operationListParameters(parameters).toString()}
                onOpen={(query) =>
                  setParameters(
                    operationListParameters(new URLSearchParams(query)),
                  )
                }
              />
              <OperationColumnsMenu
                visibleColumnKeys={visibleColumnKeys}
                onChange={setVisibleColumns}
              />
              {showCreate ? (
                <PublishedButton onClick={() => setCreateOpen(true)}>
                  <PlusIcon aria-hidden="true" />
                  New operation
                </PublishedButton>
              ) : null}
            </>
          ) : undefined
        }
      >
        {operationsActive ? (
          <>
            {message && state !== 'failed' ? (
              <p
                className="operations-page__status"
                role={
                  message === 'Cancellation was recorded.' ? 'status' : 'alert'
                }
                aria-live="polite"
              >
                {message}
              </p>
            ) : null}
            {showingOperationQuery && state !== 'failed' ? (
              <ClosedTaps items={closedTaps} />
            ) : null}
            <QueryBoundary
              state={queryState}
              subject="operations"
              capability="operations.read"
              onRetry={() => void load()}
              empty={{ when: (rows) => rows.length === 0, view: emptyView }}
            >
              {(rows) => (
                <>
                  <OperationsTable
                    items={rows}
                    mayCancel={mayCancel}
                    busy={
                      cancelling || state === 'loading' || incrementalLoading
                    }
                    onCancel={setPendingCancellation}
                    sort={sort}
                    visibleColumnKeys={visibleColumnKeys}
                    operationListQuery={operationListQuery}
                    onSortChange={(next) =>
                      applyFilters({
                        ...filters,
                        sort: next.key as OperationListSort,
                        direction:
                          next.direction === 'ascending' ? 'asc' : 'desc',
                      })
                    }
                  />
                  {nextCursor && showingOperationQuery ? (
                    <PublishedButton
                      variant="outline"
                      onClick={() =>
                        void load({ ...filters, cursor: nextCursor }, 'append')
                      }
                      disabled={incrementalLoading}
                    >
                      {incrementalLoading ? 'Loading more…' : 'Load more'}
                    </PublishedButton>
                  ) : null}
                </>
              )}
            </QueryBoundary>
            {lastUpdated === null ? null : (
              <p className="operations-page__status" role="status">
                Last updated{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: lastUpdated.toISOString() }}
                />
              </p>
            )}
          </>
        ) : (
          <OperationSchedulesPanel
            devices={devices}
            mayCreate={mayCreate}
            mayAddTap={mayAddTap}
            mayCancel={mayCancel}
            mayOverride={mayCreate}
            endpointSearch={endpointSearch}
            endpointState={endpointState}
            endpointLoadingMore={endpointIncrementalLoading}
            endpointMessage={endpointMessage}
            hasMoreEndpoints={endpointNextCursor !== null}
            onEndpointSearch={applyEndpointSearch}
            onRetryEndpoints={() =>
              void loadEndpoints(
                endpointState === 'partial-failed'
                  ? (endpointNextCursor ?? undefined)
                  : undefined,
                endpointState === 'partial-failed',
              )
            }
            onLoadMoreEndpoints={() => {
              if (endpointNextCursor !== null)
                void loadEndpoints(endpointNextCursor, true)
            }}
          />
        )}
      </ListPage>
      {showCreate ? (
        <CreateDrawer
          open={activeList === 'operations' && (createOpen || createRequested)}
          title="New operation"
          onClose={() => {
            setCreateOpen(false)
            if (parameters.has('create') || parameters.has('targetEndpointId'))
              setParameters(operationListParameters(parameters), {
                replace: true,
              })
          }}
        >
          <div id="new-operation">
            {!hasFleetCapability('operations.create') && (
              <p role="note">
                You can run operations only in your assigned groups. You may see
                other devices. The server checks every target and refuses the
                whole request if any target is outside your operation scope.
              </p>
            )}
            <OperationCreatePanel
              api={api}
              enabled={mayCreate}
              mayAddTap={mayAddTap}
              busy={state === 'loading'}
              open={
                activeList === 'operations' && (createOpen || createRequested)
              }
              onCreate={reloadActiveOperations}
              operationListQuery={operationListQuery}
              initialTargetEndpointIDs={prefilledTargetEndpointIDs}
              inventoryUpgrade={upgrade}
            />
          </div>
        </CreateDrawer>
      ) : null}
      <ConfirmWithBlastRadius
        open={pendingCancellation !== null}
        title="Cancel operation"
        actionLabel={cancelling ? 'Cancelling…' : 'Cancel operation'}
        object={{
          kind: 'Operation',
          name: pendingCancellation
            ? operationLabel(pendingCancellation.operation.kind) +
              ' ' +
              pendingCancellation.operation.target.identity
            : 'Unknown operation',
        }}
        blastRadius="Every target in this operation that has not started."
        impact={{
          kind: 'fleet-change',
          description:
            'Targets already in progress remain governed by their current operation state.',
        }}
        busy={cancelling}
        onCancel={() => {
          if (!cancelling) setPendingCancellation(null)
        }}
        onConfirm={() => void cancelInline()}
      />
    </>
  )
}

export function operationVisibleCSVValue(
  operation: OperationSummaryV1,
  key: OperationColumnKey,
  mayCancel = false,
): string | number {
  switch (key) {
    case 'operationId':
      return `${operation.operation.kind} ${operation.operation.target.identity} (${operation.operationId})`
    case 'state':
      return operation.state
    case 'createdAt':
      return new Date(operation.createdAt * 1_000).toISOString()
    case 'targetCounts':
      return Object.values(operation.targetCounts).reduce(
        (total, value) => total + value,
        0,
      )
    case 'creator':
      return mayCancel && canCancelOperationSummary(operation) ? 'Cancel' : '—'
  }
}

export function operationListQueryKey(parameters: URLSearchParams): string {
  return listQueryKey(parameters, [
    'state',
    'completedBy',
    'endpointId',
    'from',
    'to',
    'search',
    'sort',
    'direction',
  ])
}

export function operationListRequestIsCurrent(
  request: number,
  current: number,
): boolean {
  return request === current
}

export function operationListResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

function mergeOperations(
  current: readonly OperationSummaryV1[],
  next: readonly OperationSummaryV1[],
): readonly OperationSummaryV1[] {
  const byID = new Map(current.map((item) => [item.operationId, item]))
  for (const item of next) byID.set(item.operationId, item)
  return [...byID.values()]
}

function mergeDevices(
  current: readonly DeviceSummary[],
  next: readonly DeviceSummary[],
): readonly DeviceSummary[] {
  const byID = new Map(current.map((device) => [device.id, device]))
  for (const device of next) byID.set(device.id, device)
  return [...byID.values()]
}

function endpointErrorMessage(error: unknown): string {
  const failure = toConsoleAPIError(error)
  return failure === null
    ? 'The request was cancelled.'
    : consoleAPIErrorMessage(failure, 'read')
}

export function endpointListQuery(search: string, cursor?: string) {
  return {
    ...(search === '' ? {} : { search }),
    sort: 'name',
    direction: 'asc' as const,
    ...(cursor === undefined ? {} : { cursor }),
    filters: { status: 'active', platform: 'macos' },
  }
}

export function operationPrefillTargetEndpointIDs(
  parameters: URLSearchParams,
): readonly string[] {
  if (parameters.get('create') !== '1') return []
  return [...new Set(parameters.getAll('targetEndpointId'))]
    .filter((value) =>
      /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(value),
    )
    .sort()
}

function operationListParameters(parameters: URLSearchParams): URLSearchParams {
  const next = new URLSearchParams(parameters)
  next.delete('create')
  next.delete('targetEndpointId')
  return next
}
