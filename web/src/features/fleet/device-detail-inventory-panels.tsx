import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import {
  LinuxInstall,
  LinuxInventoryActions,
} from '../operations/linux-formula-actions'
import { Link, useSearchParams } from 'react-router'
import {
  OwnerApiError,
  type ConsoleListQuery,
  type DevicePlatform,
  type DeviceSummary,
  type HomebrewInventory,
  type HomebrewInventoryCatalogueMetadata,
  type HomebrewInventoryHistoryDiff,
  type HomebrewInventoryHistoryItem,
  type HomebrewInventoryItem,
  type HomebrewInventoryPackageChange,
} from '../../admin-api'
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
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import {
  detailFilterChipLabel,
  detailHistoryRefreshFailureMessage,
  detailListRequestIdentity,
  detailListResponseMatchesQuery,
  formatVersions,
  inventoryChangeKey,
  inventoryItemKey,
  inventoryQueryFromSearchParams,
  inventoryQueryToSearchParams,
  inventoryQueryWithSearchDraft,
  inventoryPointLabel,
  inventoryRequestIdentity,
  inventoryResponseMatchesQuery,
  inventoryUpgradeHref,
  inventoryHistoryQueryFromSearchParams,
  inventoryDiffQueryFromSearchParams,
  listErrorMessage,
  mergeBy,
  mergeHomebrewInventoryPages,
  ownerApi,
  presentation,
  reportedText,
  scopedQueryKey,
  scopedQueryToSearchParams,
  type LoadState,
  withFilter,
} from './device-detail-shared'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'

export function InventorySection({
  deviceId,
  platform,
  mayOperate = false,
  linuxDevice,
}: {
  readonly deviceId: string
  readonly platform: DevicePlatform
  /** Whether this session may start the operation an update needs. */
  readonly mayOperate?: boolean
  readonly linuxDevice?: DeviceSummary
}) {
  const [parameters, setParameters] = useSearchParams()
  const controlsQueryKey = scopedQueryKey(parameters, 'inventory', [
    'Search',
    'Kind',
    'Outdated',
    'Sort',
    'Direction',
  ])
  const query = useMemo(
    () => inventoryQueryFromSearchParams(new URLSearchParams(controlsQueryKey)),
    [controlsQueryKey],
  )
  const queryKey = inventoryRequestIdentity(deviceId, controlsQueryKey)
  const [inventory, setInventory] = useState<HomebrewInventory | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const [message, setMessage] = useState('')
  const [searchDraft, setSearchDraft] = useState(query.search ?? '')
  const [inventoryQueryKey, setInventoryQueryKey] = useState<string | null>(
    null,
  )
  const request = useRef({ generation: 0, queryKey })
  if (request.current.queryKey !== queryKey) {
    request.current = { generation: request.current.generation + 1, queryKey }
  }
  const usedContinuationCursors = useRef(new Set<string>())
  const inventoryRef = useRef(inventory)
  const inventoryQueryKeyRef = useRef(inventoryQueryKey)
  inventoryRef.current = inventory
  inventoryQueryKeyRef.current = inventoryQueryKey

  const loadPage = useCallback(
    async (current: HomebrewInventory | null, cursor?: string) => {
      const requestGeneration = ++request.current.generation
      setState('loading')
      setMessage('')
      if (cursor === undefined && current === null) setInventory(null)
      try {
        if (cursor !== undefined && usedContinuationCursors.current.has(cursor))
          throw ConsoleAPIError.invalidResponse()
        const page = await ownerApi.getHomebrewInventory(deviceId, {
          ...query,
          ...(cursor === undefined ? {} : { cursor }),
        })
        if (requestGeneration !== request.current.generation) return
        const loaded =
          cursor === undefined
            ? page
            : mergeHomebrewInventoryPages(current, page)
        if (cursor !== undefined) usedContinuationCursors.current.add(cursor)
        setInventory(loaded)
        setInventoryQueryKey(queryKey)
        setState('ready')
      } catch (error) {
        if (requestGeneration !== request.current.generation) return
        const cause = listErrorMessage(error)
        if (current !== null) {
          setState('partial-failed')
          setMessage(
            `${cursor === undefined ? 'Current inventory could not be refreshed.' : 'More current inventory could not be loaded.'} ${cause} The packages and catalogue details already loaded remain available; retry the inventory when ready.`,
          )
        } else if (error instanceof OwnerApiError && error.status === 404) {
          setInventoryQueryKey(queryKey)
          setState('ready')
          setMessage('This device has not reported a Homebrew inventory yet.')
        } else {
          setState('failed')
          setMessage(
            `The current inventory could not be loaded. ${cause} Check the controls and try again.`,
          )
        }
      }
    },
    [deviceId, query], // eslint-disable-line react-hooks/exhaustive-deps -- query identity is handled by the request key and reload callback
  )

  const loadInitialPage = useCallback(async () => {
    usedContinuationCursors.current.clear()
    const current =
      inventoryQueryKeyRef.current === queryKey ? inventoryRef.current : null
    await loadPage(current)
  }, [loadPage, queryKey])

  const loadMore = useCallback(async () => {
    if (inventory?.nextCursor === null || inventory === null) return
    await loadPage(inventory, inventory.nextCursor)
  }, [inventory, loadPage])

  useEffect(() => {
    void loadInitialPage()
    return () => {
      request.current.generation++
    }
  }, [loadInitialPage])

  useEffect(() => {
    setSearchDraft(query.search ?? '')
  }, [query.search])

  function change(next: ConsoleListQuery) {
    setParameters(inventoryQueryToSearchParams(next, parameters))
  }

  useEffect(() => {
    const next = inventoryQueryWithSearchDraft(query, searchDraft)
    if (next.search === query.search) return
    const timer = window.setTimeout(() => change(next), 250)
    return () => window.clearTimeout(timer)
  }, [query, searchDraft]) // eslint-disable-line react-hooks/exhaustive-deps -- URL query identity owns change

  const sort: TableSort<InventorySort> = {
    key: (query.sort ?? 'identity') as InventorySort,
    direction: query.direction === 'desc' ? 'descending' : 'ascending',
  }
  const showingCurrentQuery = inventoryResponseMatchesQuery(
    inventoryQueryKey,
    queryKey,
  )
  const displayedInventory = showingCurrentQuery ? inventory : null
  const loadingCurrentQuery =
    state === 'loading' || (state === 'ready' && !showingCurrentQuery)
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Current package state</p>
          <h2 className="ui-panel__title">Homebrew inventory</h2>
        </div>
        <div className="ui-panel__actions">
          {
            <Button
              variant="secondary"
              disabled={loadingCurrentQuery}
              onClick={() => void loadInitialPage()}
            >
              Refresh inventory
            </Button>
          }
        </div>
      </header>
      {linuxDevice && (
        <LinuxInstall key={linuxDevice.id} device={linuxDevice} />
      )}
      <FilterBar
        label="Current inventory list controls"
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
                  label: detailFilterChipLabel('kind', query.filters.kind),
                  onRemove: () =>
                    change({
                      ...query,
                      filters: withFilter(query.filters, 'kind', ''),
                    }),
                },
              ]),
          ...(query.filters?.outdated === undefined
            ? []
            : [
                {
                  key: 'state',
                  label:
                    query.filters.outdated === 'true'
                      ? 'State: Outdated'
                      : 'State: Current',
                  onRemove: () =>
                    change({
                      ...query,
                      filters: withFilter(query.filters, 'outdated', ''),
                    }),
                },
              ]),
        ]}
        onClear={() => {
          setSearchDraft('')
          change({ ...query, search: undefined, filters: undefined })
        }}
      >
        <Field id="inventory-search" label="Search packages">
          <input
            id="inventory-search"
            type="search"
            value={searchDraft}
            onChange={(event) => setSearchDraft(event.target.value)}
          />
        </Field>
        <Field id="inventory-kind" label="Kind">
          <NativeSelect
            id="inventory-kind"
            value={query.filters?.kind ?? ''}
            disabled={state === 'loading'}
            onChange={(event) =>
              change({
                ...query,
                filters: withFilter(query.filters, 'kind', event.target.value),
              })
            }
          >
            <NativeSelectOption value="">All kinds</NativeSelectOption>
            <NativeSelectOption value="formula">Formulae</NativeSelectOption>
            {platform === 'linux' ? null : (
              <NativeSelectOption value="cask">Casks</NativeSelectOption>
            )}
          </NativeSelect>
        </Field>
        <Field id="inventory-state" label="State">
          <NativeSelect
            id="inventory-state"
            value={query.filters?.outdated ?? ''}
            disabled={state === 'loading'}
            onChange={(event) =>
              change({
                ...query,
                filters: withFilter(
                  query.filters,
                  'outdated',
                  event.target.value,
                ),
              })
            }
          >
            <NativeSelectOption value="">All states</NativeSelectOption>
            <NativeSelectOption value="false">Current</NativeSelectOption>
            <NativeSelectOption value="true">Outdated</NativeSelectOption>
          </NativeSelect>
        </Field>
      </FilterBar>
      {loadingCurrentQuery && displayedInventory === null ? (
        <Skeleton label="Loading current inventory" />
      ) : null}
      {loadingCurrentQuery && displayedInventory !== null ? (
        <p className="fleet-muted" role="status">
          Loading another current inventory page…
        </p>
      ) : null}
      {state === 'failed' && !loadingCurrentQuery ? (
        <ErrorState
          message={'Inventory unavailable' + '. ' + message}
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadInitialPage()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {state === 'ready' &&
      showingCurrentQuery &&
      displayedInventory === null ? (
        <EmptyState title="No inventory reported" description={message} />
      ) : null}
      {state === 'partial-failed' && showingCurrentQuery ? (
        <ErrorState
          message={'Inventory partly loaded' + '. ' + message}
          action={
            <Button
              variant="outline"
              size="sm"
              onClick={() => void loadInitialPage()}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedInventory !== null ? (
        <InventoryTable
          inventory={displayedInventory}
          platform={platform}
          mayOperate={mayOperate}
          linuxDevice={linuxDevice}
          hasActiveFilters={
            searchDraft.trim() !== '' ||
            query.search !== undefined ||
            query.filters?.kind !== undefined ||
            query.filters?.outdated !== undefined
          }
          sort={sort}
          onSortChange={(next) =>
            change({
              ...query,
              sort: next.key,
              direction: next.direction === 'ascending' ? 'asc' : 'desc',
            })
          }
        />
      ) : null}
      {displayedInventory !== null && displayedInventory.nextCursor !== null ? (
        <Button
          variant="secondary"
          disabled={loadingCurrentQuery}
          onClick={() => void loadMore()}
        >
          {loadingCurrentQuery
            ? 'Loading more inventory…'
            : 'Load more inventory'}
        </Button>
      ) : null}
    </Panel>
  )
}

type InventorySort = 'identity' | 'kind' | 'currentVersion' | 'outdated'

function InventoryTable({
  inventory,
  platform,
  mayOperate,
  linuxDevice,
  hasActiveFilters,
  sort,
  onSortChange,
}: {
  readonly inventory: HomebrewInventory
  readonly platform: DevicePlatform
  readonly mayOperate: boolean
  readonly linuxDevice?: DeviceSummary
  readonly hasActiveFilters: boolean
  readonly sort: TableSort<InventorySort>
  readonly onSortChange: (sort: TableSort<InventorySort>) => void
}) {
  const canOpenPackage = consoleLinkVisible('package-detail', useCapabilities())
  const metadata = new Map(
    inventory.catalogueMetadata.map((entry) => [
      `${entry.kind}:${entry.identity}`,
      entry,
    ]),
  )
  const columns: TableColumn<HomebrewInventoryItem, InventorySort>[] = [
    {
      key: 'kind',
      header: 'Kind',
      render: (item) => item.kind,
      sortKey: 'kind',
    },
    {
      key: 'token',
      header: 'Package',
      primary: true,
      render: (item) => inventoryPackageName(item, metadata),
      sortKey: 'identity',
    },
    {
      key: 'installedVersions',
      header: 'Installed',
      render: (item) =>
        item.installedVersions.length === 0
          ? 'Not installed'
          : item.installedVersions.join(', '),
    },
    {
      key: 'currentVersion',
      header: 'Current',
      render: (item) => reportedText(item.currentVersion),
      sortKey: 'currentVersion',
    },
    {
      key: 'outdated',
      header: 'State',
      render: (item) => (
        <Badge tone={item.outdated ? 'warn' : 'success'} dot>
          Package: {item.outdated ? 'outdated' : 'current'}
        </Badge>
      ),
      sortKey: 'outdated',
    },
    {
      key: 'tap',
      header: 'Action',
      render: (item) =>
        linuxDevice ? (
          <LinuxInventoryActions
            key={item.tap + '/' + item.token}
            item={item}
            device={linuxDevice}
          />
        ) : item.outdated && mayOperate ? (
          <Link
            className="fleet-table__device-link"
            to={inventoryUpgradeHref(inventory.deviceId)}
            state={{
              inventoryUpgrade: {
                deviceId: inventory.deviceId,
                kind: item.kind,
                identity: inventoryPackageIdentity(item),
                installed: item.installedVersions.join(', ') || 'Unknown',
                target: item.currentVersion || 'Unknown',
              },
            }}
          >
            Upgrade
          </Link>
        ) : (
          <span className="fleet-muted">No action</span>
        ),
    },
  ]
  return (
    <>
      <p className="fleet-muted">
        {inventory.items.length} reported package
        {inventory.items.length === 1 ? '' : 's'}. Inventory accepted{' '}
        <Timestamp value={{ kind: 'rfc3339', value: inventory.acceptedAt }} />.
        Catalogue details loaded: {inventory.catalogueMetadata.length}.
        {!inventory.catalogueMetadataComplete
          ? ' More policy terms may load with the next page.'
          : ''}
      </p>
      {platform === 'linux' ? (
        <LinuxInventorySummary inventory={inventory} />
      ) : null}
      <Button
        variant="secondary"
        size="sm"
        disabled={inventory.items.length === 0}
        onClick={() =>
          downloadVisiblePageCSV(
            'device-inventory-visible.csv',
            visiblePageCSV(
              ['Kind', 'Package', 'Installed', 'Current', 'State'],
              inventory.items.map((item) => {
                const identity = inventoryPackageIdentity(item)
                const detail = metadata.get(`${item.kind}:${identity}`)
                const packageName = detail?.displayName ?? identity
                return [
                  item.kind,
                  packageName === identity
                    ? identity
                    : `${packageName} (${identity})`,
                  item.installedVersions.join(', ') || 'Not installed',
                  item.currentVersion,
                  item.outdated ? 'outdated' : 'current',
                ]
              }),
            ),
          )
        }
      >
        Download visible inventory CSV
      </Button>
      <Table
        caption="Homebrew inventory"
        columns={columns}
        rows={inventory.items}
        rowKey={inventoryItemKey}
        rowHref={(item) =>
          !canOpenPackage || item.token === ''
            ? null
            : consoleHref('package-detail', {
                packageId: `${item.kind}~${inventoryPackageIdentity(item)}`,
              })
        }
        empty={
          !inventory.itemsComplete ? (
            'No packages on this page. More inventory may be available; load the next page.'
          ) : hasActiveFilters ? (
            'No packages match these server-side controls. Clear the search or filters to see other packages.'
          ) : (
            <span>
              No Homebrew packages reported; last inventory{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: inventory.collectedAt }}
              />
              .
            </span>
          )
        }
        sort={sort}
        onSortChange={onSortChange}
      />
      {inventory.catalogueMetadata.length > 0 ? (
        <CataloguePolicyTerms inventory={inventory} platform={platform} />
      ) : null}
    </>
  )
}

/** The taps named by the formulae on screen, and what "outdated" is measured
 * against. The report carries no age for the device's package metadata. */
export function LinuxInventorySummary({
  inventory,
}: {
  readonly inventory: HomebrewInventory
}) {
  const taps = [
    ...new Set(
      inventory.items.flatMap((item) => (item.tap === null ? [] : [item.tap])),
    ),
  ].sort()
  return (
    <>
      <p className="fleet-muted">
        Taps of the packages listed:{' '}
        {taps.length === 0 ? 'none reported' : taps.join(', ')}.
      </p>
      <p className="fleet-muted">
        Observed{' '}
        <Timestamp value={{ kind: 'rfc3339', value: inventory.collectedAt }} />.
        Outdated states compare with the package metadata held on the device,
        whose age is not reported.
      </p>
    </>
  )
}

export function cataloguePolicyTermState(
  platform: DevicePlatform,
  entry: HomebrewInventoryCatalogueMetadata,
): {
  readonly status: 'applicable' | 'not-applicable'
  readonly label: string
  readonly reason: string | null
} {
  if (
    platform === 'linux' &&
    entry.kind === 'cask' &&
    entry.availability.platform === 'linux' &&
    entry.availability.status === 'hard-refused'
  )
    return {
      status: 'not-applicable',
      label: 'Not applicable',
      reason: 'This cask is refused on Linux.',
    }
  if (entry.availability.status === 'bottle')
    return { status: 'applicable', label: 'Applicable', reason: null }
  if (entry.availability.status === 'no-bottle')
    return {
      status: 'applicable',
      label: 'No prebuilt binary reported',
      reason: null,
    }
  return { status: 'applicable', label: 'Applicable', reason: null }
}

function CataloguePolicyTerms({
  inventory,
  platform,
}: {
  readonly inventory: HomebrewInventory
  readonly platform: DevicePlatform
}) {
  const columns: TableColumn<HomebrewInventoryCatalogueMetadata>[] = [
    {
      key: 'kind',
      header: 'Kind',
      render: (entry) => entry.kind,
    },
    {
      key: 'identity',
      header: 'Policy term',
      render: (entry) => (
        <span>
          <strong>{entry.displayName}</strong>
          <br />
          <span className="fleet-muted">{entry.identity}</span>
        </span>
      ),
    },
    {
      key: 'availability',
      header: 'Applicability',
      render: (entry) => {
        const state = cataloguePolicyTermState(platform, entry)
        return (
          <span>
            <Badge
              tone={state.status === 'not-applicable' ? 'neutral' : 'info'}
            >
              {state.label}
            </Badge>
            {state.reason === null ? null : (
              <span className="fleet-catalogue-terms__reason">
                {state.reason}
              </span>
            )}
          </span>
        )
      },
    },
  ]
  return (
    <section
      className="fleet-catalogue-terms"
      aria-labelledby="fleet-policy-terms"
    >
      <div>
        <h3 className="fleet-section__title" id="fleet-policy-terms">
          Policy terms
        </h3>
        <p className="fleet-muted">
          Catalogue membership is policy scope, not installation evidence.
          Installed state is shown in reported package rows; membership alone
          does not prove it.
        </p>
      </div>
      <Table
        caption="Homebrew policy terms"
        columns={columns}
        rows={inventory.catalogueMetadata}
        rowKey={(entry) => `${entry.kind}:${entry.identity}`}
        empty="No policy terms were reported."
      />
    </section>
  )
}

// Same identity as the fleet rollup: token alone for a tapless report.
function inventoryPackageIdentity(item: HomebrewInventoryItem): string {
  return item.tap === null ? item.token : `${item.tap}/${item.token}`
}

function inventoryPackageName(
  item: HomebrewInventoryItem,
  metadata: Map<string, HomebrewInventoryCatalogueMetadata>,
): ReactNode {
  const identity = inventoryPackageIdentity(item)
  const detail = metadata.get(`${item.kind}:${identity}`)
  return (
    <span>
      <strong>{detail?.displayName ?? identity}</strong>
      {detail === undefined || detail.displayName === identity ? null : (
        <>
          <br />
          <span className="fleet-muted">{identity}</span>
        </>
      )}
    </span>
  )
}

export function InventoryHistorySection({
  deviceId,
}: {
  readonly deviceId: string
}) {
  const [parameters, setParameters] = useSearchParams()
  const historyKey = scopedQueryKey(parameters, 'inventoryHistory', [
    'Search',
    'ProjectionOutcome',
    'ChangesComplete',
    'Sort',
    'Direction',
  ])
  const diffKey = scopedQueryKey(parameters, 'inventoryDiff', [
    'Search',
    'Kind',
    'ChangeKind',
    'Sort',
    'Direction',
  ])
  const historyQuery = useMemo(
    () =>
      inventoryHistoryQueryFromSearchParams(new URLSearchParams(historyKey)),
    [historyKey],
  )
  const diffQuery = useMemo(
    () => inventoryDiffQueryFromSearchParams(new URLSearchParams(diffKey)),
    [diffKey],
  )
  const historyRequestKey = detailListRequestIdentity(deviceId, historyKey)
  const [items, setItems] = useState<readonly HomebrewInventoryHistoryItem[]>(
    [],
  )
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const [message, setMessage] = useState('')
  const [historySearchDraft, setHistorySearchDraft] = useState(
    historyQuery.search ?? '',
  )
  const [diffSearchDraft, setDiffSearchDraft] = useState(diffQuery.search ?? '')
  const [fromObservationId, setFromObservationId] = useState('')
  const [toObservationId, setToObservationId] = useState('')
  const [diff, setDiff] = useState<HomebrewInventoryHistoryDiff | null>(null)
  const [diffState, setDiffState] = useState<LoadState>('idle')
  const [diffMessage, setDiffMessage] = useState('')
  const historyGeneration = useRef(0)
  const historyResponseKey = useRef<string | null>(null)
  const historyItemsRef = useRef(items)
  historyItemsRef.current = items
  const diffGeneration = useRef(0)
  const diffRequestKey = detailListRequestIdentity(
    deviceId,
    `${fromObservationId}\u0000${toObservationId}\u0000${diffKey}`,
  )
  const diffResponseKey = useRef<string | null>(null)
  const diffRef = useRef(diff)
  diffRef.current = diff

  const load = useCallback(
    async (append = false, cursor?: string) => {
      const requestGeneration = ++historyGeneration.current
      setState('loading')
      setMessage('')
      try {
        const page = await ownerApi.getHomebrewInventoryHistory(deviceId, {
          ...historyQuery,
          ...(cursor === undefined ? {} : { cursor }),
        })
        if (requestGeneration !== historyGeneration.current) return
        setItems((current) =>
          append
            ? mergeBy(current, page.items, (item) => item.observationId)
            : page.items,
        )
        setNextCursor(page.nextCursor)
        historyResponseKey.current = historyRequestKey
        setState('ready')
        if (!append) {
          setFromObservationId(
            page.items.length > 1
              ? page.items[page.items.length - 1].observationId
              : (page.items[0]?.observationId ?? ''),
          )
          setToObservationId(page.items[0]?.observationId ?? '')
        }
      } catch (error) {
        if (requestGeneration !== historyGeneration.current) return
        const cause = listErrorMessage(error)
        const retainsActiveItems =
          detailListResponseMatchesQuery(
            historyResponseKey.current,
            historyRequestKey,
          ) && historyItemsRef.current.length > 0
        if (append && retainsActiveItems) {
          setState('partial-failed')
          setMessage(
            `Older inventory history could not be loaded. ${cause} The retained points already shown remain available; retry when ready.`,
          )
        } else if (retainsActiveItems) {
          setState('partial-failed')
          setMessage(
            detailHistoryRefreshFailureMessage(
              'Inventory history',
              true,
              cause,
            ),
          )
        } else {
          // The failure answers this query, so it is shown for it.
          setItems([])
          setNextCursor(null)
          historyResponseKey.current = historyRequestKey
          setState('failed')
          setMessage(
            detailHistoryRefreshFailureMessage(
              'Inventory history',
              false,
              cause,
            ),
          )
        }
      }
    },
    [deviceId, historyQuery, historyRequestKey],
  )

  useEffect(() => {
    void load()
  }, [deviceId, historyKey]) // eslint-disable-line react-hooks/exhaustive-deps -- device and query keys intentionally own reloads
  useEffect(() => {
    diffGeneration.current++
    setDiff(null)
    setDiffState('idle')
    setDiffMessage('')
  }, [diffKey, fromObservationId, toObservationId])

  const compare = useCallback(
    async (cursor?: string, append = false) => {
      if (fromObservationId === '' || toObservationId === '') return
      const requestGeneration = ++diffGeneration.current
      setDiffState('loading')
      setDiffMessage('')
      try {
        const page = await ownerApi.getHomebrewInventoryHistoryDiff(
          deviceId,
          fromObservationId,
          toObservationId,
          { ...diffQuery, ...(cursor === undefined ? {} : { cursor }) },
        )
        if (requestGeneration !== diffGeneration.current) return
        setDiff((current) =>
          append && current !== null
            ? {
                ...page,
                changes: mergeBy(
                  current.changes,
                  page.changes,
                  inventoryChangeKey,
                ),
              }
            : page,
        )
        diffResponseKey.current = diffRequestKey
        setDiffState('ready')
      } catch (error) {
        if (requestGeneration !== diffGeneration.current) return
        const cause = listErrorMessage(error)
        const retainsActiveDiff =
          detailListResponseMatchesQuery(
            diffResponseKey.current,
            diffRequestKey,
          ) && diffRef.current !== null
        if (append && retainsActiveDiff) {
          setDiffState('partial-failed')
          setDiffMessage(
            `More comparison changes could not be loaded. ${cause} The changes already shown remain available; retry when ready.`,
          )
        } else if (retainsActiveDiff) {
          setDiffState('partial-failed')
          setDiffMessage(
            detailHistoryRefreshFailureMessage(
              'Inventory comparison',
              true,
              cause,
            ),
          )
        } else {
          setDiff(null)
          diffResponseKey.current = diffRequestKey
          setDiffState('failed')
          setDiffMessage(
            detailHistoryRefreshFailureMessage(
              'Inventory comparison',
              false,
              cause,
            ),
          )
        }
      }
    },
    [deviceId, diffQuery, diffRequestKey, fromObservationId, toObservationId],
  )

  function changeHistory(next: ConsoleListQuery) {
    setParameters(
      scopedQueryToSearchParams('inventoryHistory', next, parameters, {
        sort: 'acceptedAt',
        direction: 'desc',
      }),
    )
  }
  function changeDiff(next: ConsoleListQuery) {
    setParameters(
      scopedQueryToSearchParams('inventoryDiff', next, parameters, {
        sort: 'identity',
        direction: 'asc',
      }),
    )
  }
  useEffect(() => {
    const timer = window.setTimeout(
      () => setHistorySearchDraft(historyQuery.search ?? ''),
      0,
    )
    return () => window.clearTimeout(timer)
  }, [historyQuery.search])
  useEffect(() => {
    const search = historySearchDraft.trim() || undefined
    if (search === historyQuery.search) return
    const timer = window.setTimeout(
      () => changeHistory({ ...historyQuery, search }),
      250,
    )
    return () => window.clearTimeout(timer)
  }, [historyQuery, historySearchDraft]) // eslint-disable-line react-hooks/exhaustive-deps -- URL query identity owns change
  useEffect(() => {
    const timer = window.setTimeout(
      () => setDiffSearchDraft(diffQuery.search ?? ''),
      0,
    )
    return () => window.clearTimeout(timer)
  }, [diffQuery.search])
  useEffect(() => {
    const search = diffSearchDraft.trim() || undefined
    if (search === diffQuery.search) return
    const timer = window.setTimeout(
      () => changeDiff({ ...diffQuery, search }),
      250,
    )
    return () => window.clearTimeout(timer)
  }, [diffQuery, diffSearchDraft]) // eslint-disable-line react-hooks/exhaustive-deps -- URL query identity owns change
  const showingHistoryQuery = detailListResponseMatchesQuery(
    historyResponseKey.current,
    historyRequestKey,
  )
  const displayedHistoryItems = showingHistoryQuery ? items : []
  const displayedHistoryState = showingHistoryQuery ? state : 'idle'
  const showingDiffQuery = detailListResponseMatchesQuery(
    diffResponseKey.current,
    diffRequestKey,
  )
  const displayedDiff = showingDiffQuery ? diff : null
  const displayedDiffState = showingDiffQuery ? diffState : 'idle'
  const historyColumns: readonly TableColumn<
    HomebrewInventoryHistoryItem,
    'acceptedAt' | 'collectedAt' | 'lastSeenAcceptedAt' | 'lastSeenCollectedAt'
  >[] = [
    {
      key: 'observationId',
      header: 'Observation ID',
      render: (item) => (
        <IdentifierCopy
          variant="ghost"
          label="observation ID"
          value={item.observationId}
        />
      ),
    },
    {
      key: 'projectionOutcome',
      header: 'Point type',
      render: (item) =>
        item.projectionOutcome === 'baseline'
          ? 'Initial inventory'
          : 'Inventory changed',
    },
    {
      key: 'collectedAt',
      header: 'Collected',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.collectedAt }} />
      ),
      sortKey: 'collectedAt',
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
    {
      key: 'lastSeenAcceptedAt',
      header: 'Last accepted',
      render: (item) => (
        <Timestamp
          value={{ kind: 'rfc3339', value: item.lastSeenAcceptedAt }}
        />
      ),
      sortKey: 'lastSeenAcceptedAt',
      initialDirection: 'descending',
    },
    {
      key: 'lastSeenCollectedAt',
      header: 'Last collected',
      render: (item) => (
        <Timestamp
          value={{ kind: 'rfc3339', value: item.lastSeenCollectedAt }}
        />
      ),
      sortKey: 'lastSeenCollectedAt',
      initialDirection: 'descending',
    },
    {
      key: 'changesComplete',
      header: 'Diff retention',
      render: (item) => (
        <Badge tone={item.changesComplete ? 'info' : 'neutral'} dot>
          Diff: {item.changesComplete ? 'retained' : 'aged out'}
        </Badge>
      ),
    },
  ]
  const historySort: TableSort<
    'acceptedAt' | 'collectedAt' | 'lastSeenAcceptedAt' | 'lastSeenCollectedAt'
  > = {
    key:
      historyQuery.sort === 'collectedAt' ||
      historyQuery.sort === 'lastSeenAcceptedAt' ||
      historyQuery.sort === 'lastSeenCollectedAt'
        ? historyQuery.sort
        : 'acceptedAt',
    direction: historyQuery.direction === 'asc' ? 'ascending' : 'descending',
  }

  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Change-only package timeline</p>
          <h2 className="ui-panel__title">Inventory history</h2>
        </div>
        <div className="ui-panel__actions">
          {
            <Button
              variant="secondary"
              disabled={state === 'loading'}
              onClick={() => void load()}
            >
              Refresh history
            </Button>
          }
        </div>
      </header>
      <FilterBar
        label="Inventory history list controls"
        activeFilters={[
          ...(historySearchDraft.trim() === ''
            ? []
            : [
                {
                  key: 'search',
                  label: `Search: ${historySearchDraft.trim()}`,
                  onRemove: () => setHistorySearchDraft(''),
                },
              ]),
          ...Object.entries(historyQuery.filters ?? {}).map(([key, value]) => ({
            key,
            label: detailFilterChipLabel(key, value),
            onRemove: () =>
              changeHistory({
                ...historyQuery,
                filters: withFilter(historyQuery.filters, key, ''),
              }),
          })),
        ]}
        onClear={() => {
          setHistorySearchDraft('')
          changeHistory({
            ...historyQuery,
            search: undefined,
            filters: undefined,
          })
        }}
      >
        <Field id="inventory-history-search" label="Search history">
          <input
            id="inventory-history-search"
            type="search"
            value={historySearchDraft}
            onChange={(event) => setHistorySearchDraft(event.target.value)}
          />
        </Field>
        <Field id="inventory-history-projection" label="Point type">
          <NativeSelect
            id="inventory-history-projection"
            value={historyQuery.filters?.projectionOutcome ?? ''}
            onChange={(event) =>
              changeHistory({
                ...historyQuery,
                filters: withFilter(
                  historyQuery.filters,
                  'projectionOutcome',
                  event.target.value,
                ),
              })
            }
          >
            <NativeSelectOption value="">All points</NativeSelectOption>
            <NativeSelectOption value="baseline">
              Initial inventories
            </NativeSelectOption>
            <NativeSelectOption value="advanced-changed">
              Changed inventories
            </NativeSelectOption>
          </NativeSelect>
        </Field>
        <Field id="inventory-history-complete" label="Diff retention">
          <NativeSelect
            id="inventory-history-complete"
            value={historyQuery.filters?.changesComplete ?? ''}
            onChange={(event) =>
              changeHistory({
                ...historyQuery,
                filters: withFilter(
                  historyQuery.filters,
                  'changesComplete',
                  event.target.value,
                ),
              })
            }
          >
            <NativeSelectOption value="">Any</NativeSelectOption>
            <NativeSelectOption value="true">Diff retained</NativeSelectOption>
            <NativeSelectOption value="false">Diff aged out</NativeSelectOption>
          </NativeSelect>
        </Field>
      </FilterBar>
      <Button
        variant="secondary"
        size="sm"
        disabled={displayedHistoryItems.length === 0}
        onClick={() =>
          downloadVisiblePageCSV(
            'device-inventory-history-visible.csv',
            visiblePageCSV(
              [
                'Observation ID',
                'Point type',
                'Collected',
                'Accepted',
                'Last accepted',
                'Last collected',
                'Diff retention',
              ],
              displayedHistoryItems.map((item) => [
                item.observationId,
                item.projectionOutcome,
                item.collectedAt,
                item.acceptedAt,
                item.lastSeenAcceptedAt,
                item.lastSeenCollectedAt,
                item.changesComplete ? 'retained' : 'aged out',
              ]),
            ),
          )
        }
      >
        Download visible inventory history CSV
      </Button>
      {state === 'loading' && displayedHistoryItems.length === 0 ? (
        <Skeleton label="Loading inventory history" />
      ) : null}
      {displayedHistoryState === 'failed' ? (
        <ErrorState
          message={'Inventory history unavailable' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedHistoryState === 'partial-failed' ? (
        <ErrorState
          message={'Inventory history partly loaded' + '. ' + message}
          action={
            <Button variant="outline" size="sm" onClick={() => void load()}>
              Try again
            </Button>
          }
        />
      ) : null}
      {displayedHistoryState === 'ready' &&
      displayedHistoryItems.length === 0 ? (
        <EmptyState
          title="No matching inventory changes"
          description="No retained inventory points match these controls. Clear the filters or wait for a changed package report."
        />
      ) : null}
      {displayedHistoryItems.length > 0 ? (
        <Table
          caption="Inventory change timeline"
          columns={historyColumns}
          rows={displayedHistoryItems}
          rowKey={(item) => item.observationId}
          sort={historySort}
          onSortChange={(next) =>
            changeHistory({
              ...historyQuery,
              sort: next.key,
              direction: next.direction === 'ascending' ? 'asc' : 'desc',
            })
          }
          busy={state === 'loading'}
        />
      ) : null}
      {displayedHistoryItems.length > 0 ? (
        <>
          <div
            className="fleet-actions"
            aria-label="Compare inventory history points"
          >
            <label>
              From{' '}
              <NativeSelect
                value={fromObservationId}
                onChange={(event) => setFromObservationId(event.target.value)}
              >
                {displayedHistoryItems.map((item) => (
                  <NativeSelectOption
                    key={item.observationId}
                    value={item.observationId}
                  >
                    {inventoryPointLabel(item)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </label>
            <label>
              To{' '}
              <NativeSelect
                value={toObservationId}
                onChange={(event) => setToObservationId(event.target.value)}
              >
                {displayedHistoryItems.map((item) => (
                  <NativeSelectOption
                    key={item.observationId}
                    value={item.observationId}
                  >
                    {inventoryPointLabel(item)}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </label>
            <Button
              variant="secondary"
              disabled={diffState === 'loading'}
              onClick={() => void compare()}
            >
              {diffState === 'loading' ? 'Comparing…' : 'Compare points'}
            </Button>
          </div>
          <FilterBar
            label="Inventory comparison list controls"
            activeFilters={[
              ...(diffSearchDraft.trim() === ''
                ? []
                : [
                    {
                      key: 'search',
                      label: `Search: ${diffSearchDraft.trim()}`,
                      onRemove: () => setDiffSearchDraft(''),
                    },
                  ]),
              ...Object.entries(diffQuery.filters ?? {}).map(
                ([key, value]) => ({
                  key,
                  label: detailFilterChipLabel(key, value),
                  onRemove: () =>
                    changeDiff({
                      ...diffQuery,
                      filters: withFilter(diffQuery.filters, key, ''),
                    }),
                }),
              ),
            ]}
            onClear={() => {
              setDiffSearchDraft('')
              changeDiff({
                ...diffQuery,
                search: undefined,
                filters: undefined,
              })
            }}
          >
            <Field id="inventory-diff-search" label="Search changes">
              <input
                id="inventory-diff-search"
                type="search"
                value={diffSearchDraft}
                onChange={(event) => setDiffSearchDraft(event.target.value)}
              />
            </Field>
            <Field id="inventory-diff-kind" label="Kind">
              <NativeSelect
                id="inventory-diff-kind"
                value={diffQuery.filters?.kind ?? ''}
                onChange={(event) =>
                  changeDiff({
                    ...diffQuery,
                    filters: withFilter(
                      diffQuery.filters,
                      'kind',
                      event.target.value,
                    ),
                  })
                }
              >
                <NativeSelectOption value="">All kinds</NativeSelectOption>
                <NativeSelectOption value="formula">
                  Formulae
                </NativeSelectOption>
                <NativeSelectOption value="cask">Casks</NativeSelectOption>
              </NativeSelect>
            </Field>
            <Field id="inventory-diff-change" label="Change">
              <NativeSelect
                id="inventory-diff-change"
                value={diffQuery.filters?.changeKind ?? ''}
                onChange={(event) =>
                  changeDiff({
                    ...diffQuery,
                    filters: withFilter(
                      diffQuery.filters,
                      'changeKind',
                      event.target.value,
                    ),
                  })
                }
              >
                <NativeSelectOption value="">All changes</NativeSelectOption>
                <NativeSelectOption value="added">Added</NativeSelectOption>
                <NativeSelectOption value="removed">Removed</NativeSelectOption>
                <NativeSelectOption value="changed">Changed</NativeSelectOption>
              </NativeSelect>
            </Field>
          </FilterBar>
          {displayedDiffState === 'failed' ? (
            <ErrorState
              message={'Inventory comparison unavailable' + '. ' + diffMessage}
              action={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void compare()}
                >
                  Try again
                </Button>
              }
            />
          ) : null}
          {displayedDiffState === 'partial-failed' ? (
            <ErrorState
              message={
                'Inventory comparison partly loaded' + '. ' + diffMessage
              }
              action={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() =>
                    void compare(displayedDiff?.nextCursor ?? undefined, true)
                  }
                >
                  Try again
                </Button>
              }
            />
          ) : null}
          {displayedDiff !== null && !displayedDiff.changesComplete ? (
            <p className="fleet-muted">
              This comparison is outside the complete retained package-diff
              window; the available retained changes are shown.
            </p>
          ) : null}
          {displayedDiff !== null ? (
            <InventoryChanges
              changes={displayedDiff.changes}
              empty="No package changes match these comparison controls."
              label="Inventory comparison"
              sort={{
                key:
                  diffQuery.sort === 'kind' || diffQuery.sort === 'changeKind'
                    ? diffQuery.sort
                    : 'identity',
                direction:
                  diffQuery.direction === 'desc' ? 'descending' : 'ascending',
              }}
              onSortChange={(next) =>
                changeDiff({
                  ...diffQuery,
                  sort: next.key,
                  direction: next.direction === 'ascending' ? 'asc' : 'desc',
                })
              }
            />
          ) : null}
          {displayedDiff !== null && displayedDiff.nextCursor !== null ? (
            <Button
              variant="secondary"
              disabled={diffState === 'loading'}
              onClick={() =>
                void compare(displayedDiff.nextCursor ?? undefined, true)
              }
            >
              Load more comparison changes
            </Button>
          ) : null}
          {nextCursor !== null ? (
            <Button
              variant="secondary"
              disabled={state === 'loading'}
              onClick={() => void load(true, nextCursor)}
            >
              {state === 'loading'
                ? 'Loading older history…'
                : 'Load older history'}
            </Button>
          ) : null}
        </>
      ) : null}
    </Panel>
  )
}
function InventoryChanges({
  changes,
  empty,
  label,
  sort,
  onSortChange,
}: {
  readonly changes: readonly HomebrewInventoryPackageChange[]
  readonly empty: string
  readonly label: string
  readonly sort: TableSort<'identity' | 'kind' | 'changeKind'>
  readonly onSortChange: (
    sort: TableSort<'identity' | 'kind' | 'changeKind'>,
  ) => void
}) {
  if (changes.length === 0) return <p className="fleet-muted">{empty}</p>
  const columns: readonly TableColumn<
    HomebrewInventoryPackageChange,
    'identity' | 'kind' | 'changeKind'
  >[] = [
    {
      key: 'changeKind',
      header: 'Change',
      render: (change) => (
        <Badge
          tone={
            change.changeKind === 'added'
              ? 'success'
              : change.changeKind === 'removed'
                ? 'warn'
                : 'info'
          }
          dot
        >
          Package: {presentation(change.changeKind)}
        </Badge>
      ),
      sortKey: 'changeKind',
    },
    {
      key: 'kind',
      header: 'Kind',
      render: (change) => change.kind,
      sortKey: 'kind',
    },
    {
      key: 'identity',
      header: 'Package',
      render: (change) => change.identity,
      sortKey: 'identity',
    },
    {
      key: 'beforeInstalledVersions',
      header: 'Versions',
      render: (change) => (
        <span>
          {formatVersions(
            change.beforeInstalledVersions,
            change.beforeInstalledVersionCount,
            change.versionsComplete,
          )}{' '}
          →{' '}
          {formatVersions(
            change.afterInstalledVersions,
            change.afterInstalledVersionCount,
            change.versionsComplete,
          )}
        </span>
      ),
    },
  ]
  return (
    <div>
      <Button
        variant="secondary"
        size="sm"
        onClick={() =>
          downloadVisiblePageCSV(
            'device-inventory-comparison-visible.csv',
            visiblePageCSV(
              ['Change', 'Kind', 'Package', 'Before', 'After'],
              changes.map((change) => [
                change.changeKind,
                change.kind,
                change.identity,
                formatVersions(
                  change.beforeInstalledVersions,
                  change.beforeInstalledVersionCount,
                  change.versionsComplete,
                ),
                formatVersions(
                  change.afterInstalledVersions,
                  change.afterInstalledVersionCount,
                  change.versionsComplete,
                ),
              ]),
            ),
          )
        }
      >
        Download visible comparison CSV
      </Button>
      <Table
        caption={label}
        columns={columns}
        rows={changes}
        rowKey={inventoryChangeKey}
        sort={sort}
        onSortChange={onSortChange}
      />
    </div>
  )
}
