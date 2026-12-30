import { NativeSelect, Input } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import {
  createOwnerApiClient,
  type ConsoleListQuery,
  type PackageCurrentDevice,
  type PackageCurrentDevicePage,
  type PackageHistoryEvent,
  type PackageHistoryEventPage,
  type PackageKind,
} from '../../admin-api'
import {
  Badge,
  Button,
  DataEmptyState,
  Panel,
  QueryBoundary,
  IdentifierCopy,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { actionClassName } from '../../components/action-class-name'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import type { QueryState } from '../../lib/use-console-query'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from '../fleet/fleet-surface-contracts'
import '../fleet/fleet.css'

const ownerApi = createOwnerApiClient()

type PackageRead =
  | { readonly status: 'idle' | 'loading' | 'ready' }
  | {
      readonly status: 'failed'
      readonly failure: ConsoleAPIError
      readonly cursor: string | undefined
    }
type PackageReads = {
  readonly current: PackageRead
  readonly history: PackageRead
}
const idlePackageReads: PackageReads = {
  current: { status: 'idle' },
  history: { status: 'idle' },
}

function packageBoundaryState<T>(
  read: PackageRead,
  rows: readonly T[],
  subject: string,
): QueryState<readonly T[]> {
  if (read.status === 'failed') {
    return rows.length === 0
      ? { status: 'error', failure: read.failure }
      : {
          status: 'partial',
          failure: read.failure,
          data: rows,
          missing:
            read.cursor === undefined
              ? `The latest ${subject}`
              : `More ${subject}`,
          retainedCount: rows.length,
          refreshing: false,
        }
  }
  return read.status === 'loading' && rows.length === 0
    ? { status: 'loading' }
    : { status: 'ready', data: rows, refreshing: read.status === 'loading' }
}

export function PackageFleetHistory({
  linked = false,
}: {
  /** The page opened from a link that names a package: read it at once. */
  readonly linked?: boolean
}) {
  const [searchParameters, setSearchParameters] = useSearchParams()
  const packageKind: PackageKind =
    searchParameters.get('packageKind') === 'cask' ? 'cask' : 'formula'
  const packageIdentity = searchParameters.get('packageIdentity') ?? ''
  const [identityDraft, writeIdentity] = useAddressDraft(packageIdentity)
  const [packageDevices, setPackageDevices] = useState<
    readonly PackageCurrentDevice[]
  >([])
  const [packageEvents, setPackageEvents] = useState<
    readonly PackageHistoryEvent[]
  >([])
  const [packageDeviceCursor, setPackageDeviceCursor] = useState<string | null>(
    null,
  )
  const [packageEventCursor, setPackageEventCursor] = useState<string | null>(
    null,
  )
  const [packageReads, setPackageReads] = useState<{
    key: string
    reads: PackageReads
  } | null>(null)
  const packageSearch = searchParameters.get('packageSearch') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(packageSearch)
  const packageCurrentSort =
    searchParameters.get('packageCurrentSort') === 'deviceName'
      ? 'deviceName'
      : 'firstObservedAt'
  const packageCurrentDirection =
    searchParameters.get('packageCurrentDirection') === 'asc' ? 'asc' : 'desc'
  const packageEventSort: 'occurredAt' | 'deviceName' | 'changeKind' =
    searchParameters.get('packageEventSort') === 'deviceName'
      ? 'deviceName'
      : searchParameters.get('packageEventSort') === 'changeKind'
        ? 'changeKind'
        : 'occurredAt'
  const packageEventDirection =
    searchParameters.get('packageEventDirection') === 'asc' ? 'asc' : 'desc'
  const packageEventChangeKind =
    searchParameters.get('packageEventChangeKind') ?? ''
  const packageQueryKey = [
    packageKind,
    packageIdentity.trim(),
    packageSearch,
    packageCurrentSort,
    packageCurrentDirection,
    packageEventSort,
    packageEventDirection,
    packageEventChangeKind,
  ].join('\u0000')
  const packageRequest = useRef({ generation: 0, queryKey: packageQueryKey })

  const setPackageParameter = useCallback(
    (key: string, value: string, options?: NavigateOptions) => {
      setSearchParameters(
        (current) => {
          const next = new URLSearchParams(current)
          if (value === '') next.delete(key)
          else next.set(key, value)
          return next
        },
        { replace: true, ...options },
      )
    },
    [setSearchParameters],
  )

  const setPackageSort = useCallback(
    (
      sortKey: 'packageCurrentSort' | 'packageEventSort',
      sort: string,
      directionKey: 'packageCurrentDirection' | 'packageEventDirection',
      direction: 'asc' | 'desc',
    ) => {
      setSearchParameters((current) =>
        packageSortToSearchParams(
          sortKey,
          sort,
          directionKey,
          direction,
          current,
        ),
      )
    },
    [setSearchParameters],
  )

  useLayoutEffect(() => {
    if (packageRequest.current.queryKey !== packageQueryKey) {
      packageRequest.current = {
        generation: packageRequest.current.generation + 1,
        queryKey: packageQueryKey,
      }
      setPackageDevices([])
      setPackageEvents([])
      setPackageDeviceCursor(null)
      setPackageEventCursor(null)
      setPackageReads(null)
    }
    return () => {
      packageRequest.current.generation++
    }
  }, [packageQueryKey])

  const packageReadKey = packageReads?.key ?? null
  const activePackageReads =
    packageReads?.key === packageQueryKey
      ? packageReads.reads
      : idlePackageReads
  const packageLoading =
    activePackageReads.current.status === 'loading' ||
    activePackageReads.history.status === 'loading'
  const packageFailed =
    activePackageReads.current.status === 'failed' ||
    activePackageReads.history.status === 'failed'

  async function loadPackage(
    deviceCursor?: string,
    eventCursor?: string,
    append = false,
    only?: keyof PackageReads,
  ) {
    const identity = packageIdentity.trim()
    if (
      identity === '' ||
      packageLoading ||
      packageRequest.current.queryKey !== packageQueryKey
    )
      return
    const requestCurrent =
      only !== 'history' && (!append || deviceCursor !== undefined)
    const requestHistory =
      only !== 'current' && (!append || eventCursor !== undefined)
    if (!requestCurrent && !requestHistory) return
    const request = ++packageRequest.current.generation
    setPackageReads({
      key: packageQueryKey,
      reads: {
        current: requestCurrent
          ? { status: 'loading' }
          : activePackageReads.current,
        history: requestHistory
          ? { status: 'loading' }
          : activePackageReads.history,
      },
    })
    const currentQuery: ConsoleListQuery = {
      search: packageSearch || undefined,
      sort: packageCurrentSort,
      direction: packageCurrentDirection,
      cursor: deviceCursor,
    }
    const eventQuery: ConsoleListQuery = {
      search: packageSearch || undefined,
      sort: packageEventSort,
      direction: packageEventDirection,
      cursor: eventCursor,
      filters:
        packageEventChangeKind === ''
          ? {}
          : { changeKind: packageEventChangeKind },
    }
    const [currentResult, historyResult] = await Promise.allSettled([
      requestCurrent
        ? ownerApi.getPackageCurrentDevices(packageKind, identity, currentQuery)
        : Promise.resolve({
            kind: packageKind,
            identity,
            items: [],
            nextCursor: null,
          } satisfies PackageCurrentDevicePage),
      requestHistory
        ? ownerApi.getPackageHistory(packageKind, identity, eventQuery)
        : Promise.resolve({
            kind: packageKind,
            identity,
            items: [],
            nextCursor: null,
          } satisfies PackageHistoryEventPage),
    ])
    if (!packageRequestIsCurrent(request, packageRequest.current.generation))
      return
    const retainActivePackageRows = packageResponseMatchesQuery(
      packageReadKey,
      packageQueryKey,
    )
    const current = resolvePackageStream(
      { items: packageDevices, cursor: packageDeviceCursor },
      currentResult,
      append,
      requestCurrent,
      retainActivePackageRows,
    )
    const history = resolvePackageStream(
      { items: packageEvents, cursor: packageEventCursor },
      historyResult,
      append,
      requestHistory,
      retainActivePackageRows,
    )
    setPackageDevices(current.items)
    setPackageDeviceCursor(current.cursor)
    setPackageEvents(history.items)
    setPackageEventCursor(history.cursor)
    function settled(
      previous: PackageRead,
      requested: boolean,
      result: PromiseSettledResult<unknown>,
      cursor?: string,
    ): PackageRead {
      if (!requested) return previous
      return result.status === 'fulfilled'
        ? { status: 'ready' }
        : {
            status: 'failed',
            failure:
              toConsoleAPIError(result.reason) ??
              ConsoleAPIError.invalidResponse(),
            cursor,
          }
    }
    setPackageReads({
      key: packageQueryKey,
      reads: {
        current: settled(
          activePackageReads.current,
          requestCurrent,
          currentResult,
          deviceCursor,
        ),
        history: settled(
          activePackageReads.history,
          requestHistory,
          historyResult,
          eventCursor,
        ),
      },
    })
  }

  useEffect(() => {
    if (!linked) return
    let active = true
    void Promise.resolve().then(() => {
      if (active) return loadPackage()
    })
    return () => {
      active = false
    }
    // Reads the linked package once: later edits wait for Find package.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [linked])

  const showingPackageQuery = packageResponseMatchesQuery(
    packageReadKey,
    packageQueryKey,
  )
  const displayedPackageDevices = showingPackageQuery ? packageDevices : []
  const displayedPackageEvents = showingPackageQuery ? packageEvents : []
  const currentPackageRead = activePackageReads.current
  const historyPackageRead = activePackageReads.history
  const morePackageDevices =
    currentPackageRead.status === 'ready'
      ? (packageDeviceCursor ?? undefined)
      : undefined
  const morePackageEvents =
    historyPackageRead.status === 'ready'
      ? (packageEventCursor ?? undefined)
      : undefined
  const packageCurrentColumns: readonly TableColumn<
    PackageCurrentDevice,
    'firstObservedAt' | 'deviceName'
  >[] = [
    {
      key: 'deviceName',
      header: 'Device',
      primary: true,
      render: (item) => (
        <span>
          <Link
            className="fleet-table__device-link"
            to={`/devices/${encodeURIComponent(item.deviceId)}`}
          >
            {item.deviceName}
          </Link>{' '}
          <IdentifierCopy
            variant="ghost"
            label="device ID"
            value={item.deviceId}
          />
        </span>
      ),
      sortKey: 'deviceName',
    },
    {
      key: 'firstObservedAt',
      header: 'Present since',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.firstObservedAt }} />
      ),
      sortKey: 'firstObservedAt',
      initialDirection: 'descending',
    },
  ]
  const packageEventColumns: readonly TableColumn<
    PackageHistoryEvent,
    'occurredAt' | 'deviceName' | 'changeKind'
  >[] = [
    {
      key: 'deviceName',
      header: 'Device',
      primary: true,
      render: (event) => (
        <span>
          <Link
            className="fleet-table__device-link"
            to={`/devices/${encodeURIComponent(event.deviceId)}`}
          >
            {event.deviceName}
          </Link>{' '}
          <IdentifierCopy
            variant="ghost"
            label="device ID"
            value={event.deviceId}
          />
        </span>
      ),
      sortKey: 'deviceName',
    },
    {
      key: 'changeKind',
      header: 'Change',
      render: (event) => (
        <Badge
          tone={
            event.changeKind === 'added'
              ? 'success'
              : event.changeKind === 'removed'
                ? 'warn'
                : 'info'
          }
          dot
        >
          Package: {event.changeKind}
        </Badge>
      ),
      sortKey: 'changeKind',
    },
    {
      key: 'occurredAt',
      header: 'Occurred',
      render: (event) => (
        <Timestamp value={{ kind: 'rfc3339', value: event.occurredAt }} />
      ),
      sortKey: 'occurredAt',
      initialDirection: 'descending',
    },
    {
      key: 'beforeInstalledVersions',
      header: 'Versions',
      render: (event) => (
        <span>
          {formatVersions(
            event.beforeInstalledVersions,
            event.beforeInstalledVersionCount,
            event.versionsComplete,
          )}{' '}
          →{' '}
          {formatVersions(
            event.afterInstalledVersions,
            event.afterInstalledVersionCount,
            event.versionsComplete,
          )}
        </span>
      ),
    },
  ]

  return (
    <details className="fleet-package-lookup" open={linked || undefined}>
      <summary className={actionClassName({ variant: 'ghost', size: 'sm' })}>
        Package across the fleet
      </summary>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">
              Current presence and retained changes
            </p>
            <h2 className="ui-panel__title">Package across the fleet</h2>
          </div>
        </header>
        <div
          className="fleet-actions"
          aria-label="Find one package across the fleet"
        >
          <label>
            Kind{' '}
            <NativeSelect
              value={packageKind}
              onChange={(event) =>
                setPackageParameter(
                  'packageKind',
                  event.target.value as PackageKind,
                )
              }
            >
              <option value="formula">Formula</option>
              <option value="cask">Cask</option>
            </NativeSelect>
          </label>
          <label>
            Canonical package identity{' '}
            <Input
              value={identityDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                setPackageParameter(
                  'packageIdentity',
                  next,
                  writeIdentity(next),
                )
              }}
              placeholder={
                packageKind === 'formula'
                  ? 'homebrew/core/tree'
                  : 'homebrew/cask/example'
              }
            />
          </label>
          <label>
            Search results{' '}
            <Input
              value={searchDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                setPackageParameter('packageSearch', next, writeSearch(next))
              }}
            />
          </label>
          <label>
            Event change{' '}
            <NativeSelect
              value={packageEventChangeKind}
              onChange={(event) =>
                setPackageParameter(
                  'packageEventChangeKind',
                  event.target.value,
                )
              }
            >
              <option value="">All changes</option>
              <option value="added">Added</option>
              <option value="removed">Removed</option>
              <option value="changed">Changed</option>
            </NativeSelect>
          </label>
          <Button
            variant="secondary"
            disabled={
              packageLoading || packageFailed || packageIdentity.trim() === ''
            }
            onClick={() => void loadPackage()}
          >
            {packageLoading ? 'Searching…' : 'Find package'}
          </Button>
        </div>
        {!showingPackageQuery ? (
          <p className="fleet-muted">
            Enter one canonical package identity to see which devices carry it
            and its retained change history.
          </p>
        ) : null}
        {currentPackageRead.status === 'idle' ? null : (
          <QueryBoundary
            subject="package presence"
            state={packageBoundaryState(
              currentPackageRead,
              displayedPackageDevices,
              'package presence',
            )}
            empty={{
              when: (rows) => rows.length === 0,
              view: (
                <DataEmptyState
                  kind="no-data"
                  subject="package presence"
                  description="No enrolled device currently reports this package."
                />
              ),
            }}
            onRetry={
              !packageLoading && currentPackageRead.status === 'failed'
                ? () =>
                    void loadPackage(
                      currentPackageRead.cursor,
                      undefined,
                      currentPackageRead.cursor !== undefined,
                      'current',
                    )
                : undefined
            }
          >
            {() => (
              <div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    downloadVisiblePageCSV(
                      'fleet-package-presence-visible.csv',
                      visiblePageCSV(
                        ['Endpoint', 'Endpoint ID', 'Present since'],
                        displayedPackageDevices.map((item) => [
                          item.deviceName,
                          item.deviceId,
                          item.firstObservedAt,
                        ]),
                      ),
                    )
                  }
                >
                  Download visible package presence CSV
                </Button>
                <Table
                  caption="Current package presence"
                  columns={packageCurrentColumns}
                  rows={displayedPackageDevices}
                  rowKey={(item) => item.deviceId}
                  layout="cards"
                  sort={{
                    key: packageCurrentSort,
                    direction:
                      packageCurrentDirection === 'asc'
                        ? 'ascending'
                        : 'descending',
                  }}
                  onSortChange={(next) => {
                    setPackageSort(
                      'packageCurrentSort',
                      next.key,
                      'packageCurrentDirection',
                      next.direction === 'ascending' ? 'asc' : 'desc',
                    )
                  }}
                  busy={currentPackageRead.status === 'loading'}
                />
              </div>
            )}
          </QueryBoundary>
        )}
        {historyPackageRead.status === 'idle' ? null : (
          <QueryBoundary
            subject="package history"
            state={packageBoundaryState(
              historyPackageRead,
              displayedPackageEvents,
              'package history',
            )}
            empty={{
              when: (rows) => rows.length === 0,
              view: (
                <p className="fleet-muted">
                  No retained gain, loss, or version-change event is available
                  inside the current retention window.
                </p>
              ),
            }}
            onRetry={
              !packageLoading && historyPackageRead.status === 'failed'
                ? () =>
                    void loadPackage(
                      undefined,
                      historyPackageRead.cursor,
                      historyPackageRead.cursor !== undefined,
                      'history',
                    )
                : undefined
            }
          >
            {() => (
              <div>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() =>
                    downloadVisiblePageCSV(
                      'fleet-package-events-visible.csv',
                      visiblePageCSV(
                        ['Endpoint', 'Endpoint ID', 'Change', 'Occurred'],
                        displayedPackageEvents.map((event) => [
                          event.deviceName,
                          event.deviceId,
                          event.changeKind,
                          event.occurredAt,
                        ]),
                      ),
                    )
                  }
                >
                  Download visible package changes CSV
                </Button>
                <Table
                  caption="Retained package changes"
                  columns={packageEventColumns}
                  rows={displayedPackageEvents}
                  rowKey={(event) => `${event.deviceId}:${event.observationId}`}
                  layout="cards"
                  sort={{
                    key: packageEventSort,
                    direction:
                      packageEventDirection === 'asc'
                        ? 'ascending'
                        : 'descending',
                  }}
                  onSortChange={(next) => {
                    setPackageSort(
                      'packageEventSort',
                      next.key,
                      'packageEventDirection',
                      next.direction === 'ascending' ? 'asc' : 'desc',
                    )
                  }}
                  busy={historyPackageRead.status === 'loading'}
                />
              </div>
            )}
          </QueryBoundary>
        )}
        {!packageLoading &&
        (morePackageDevices !== undefined ||
          morePackageEvents !== undefined) ? (
          <Button
            variant="secondary"
            onClick={() =>
              void loadPackage(morePackageDevices, morePackageEvents, true)
            }
          >
            Load more package history
          </Button>
        ) : null}
      </Panel>
    </details>
  )
}

export function packageRequestIsCurrent(
  request: number,
  current: number,
): boolean {
  return request === current
}

export function packageResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

export function packageSortToSearchParams(
  sortKey: 'packageCurrentSort' | 'packageEventSort',
  sort: string,
  directionKey: 'packageCurrentDirection' | 'packageEventDirection',
  direction: 'asc' | 'desc',
  current = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  parameters.set(sortKey, sort)
  parameters.set(directionKey, direction)
  return parameters
}

export function packageRefreshFailureMessage(
  hasDisplayedRows: boolean,
  cause: string,
): string {
  if (hasDisplayedRows)
    return `Package refresh could not be completed. ${cause} The package results already shown remain available; retry when ready.`
  return `The fleet package view could not be loaded. ${cause} Check the identity and try again.`
}

type PackageStreamPage<T> = {
  readonly items: readonly T[]
  readonly nextCursor: string | null
}
type PackageStreamState<T> = {
  readonly items: readonly T[]
  readonly cursor: string | null
}

export function resolvePackageStream<T>(
  existing: PackageStreamState<T>,
  result: PromiseSettledResult<PackageStreamPage<T>>,
  append: boolean,
  requested: boolean,
  retainOnFreshFailure = false,
): PackageStreamState<T> & { readonly failed: boolean } {
  if (!requested) return { ...existing, failed: false }
  if (result.status === 'rejected')
    return append || retainOnFreshFailure
      ? { ...existing, failed: true }
      : { items: [], cursor: null, failed: true }
  return {
    items: append
      ? [...existing.items, ...result.value.items]
      : result.value.items,
    cursor: result.value.nextCursor,
    failed: false,
  }
}

function formatVersions(
  versions: readonly string[],
  count: number,
  complete: boolean,
): string {
  if (count === 0) return 'Not installed'
  return complete
    ? versions.join(', ')
    : `${count} installed versions (details exceed this page's byte budget)`
}
