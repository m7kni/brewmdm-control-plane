import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataEmptyState,
  EmptyState,
  Field,
  ListPage,
  PageHeader,
  PermissionState,
  QueryBoundary,
  RefreshButton,
  Timestamp,
  type TableSort,
} from '../../components'
import { FilterBar, type FilterBarChip } from '../../components/filter-bar'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { mergeReleasePageItems } from './release-page-state'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { mergePolledFirstPage } from '../../lib/poll-refresh'
import { useAppliedDraft } from '../../lib/use-applied-draft'
import { ReleasesTable } from './release-view'
import {
  createReleasesApiClient,
  releaseFiltersFromSearchParams,
  releaseFiltersToSearchParams,
  type ReleaseListFilters,
  type ReleaseSort,
  type ReleaseSummaryV1,
  type ReleasesApiClient,
} from './releases-api'
import { downloadVisibleCSV } from '../operations/operations-surface-utils'
import {
  listFailure,
  listQueryState,
  type ListLoadState,
} from '../operations/list-query-state'
import './releases.css'

type LoadState = ListLoadState

const defaultReleasesApi = createReleasesApiClient()

export function ReleasesPage({
  api = defaultReleasesApi,
}: {
  readonly api?: ReleasesApiClient
}) {
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('endpoint.update.read')
  const [parameters, setParameters] = useSearchParams()
  const queryKey = parameters.toString()
  const filters = useMemo(
    () => releaseFiltersFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const [items, setItems] = useState<readonly ReleaseSummaryV1[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [state, setState] = useState<LoadState>(mayRead ? 'loading' : 'failed')
  const [incrementalLoading, setIncrementalLoading] = useState(false)
  const [message, setMessage] = useState('')
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const requestGuard = useRef(createReleaseListRequestGuard())
  const requestQueryKey = useRef(queryKey)
  const responseQueryKey = useRef<string | null>(null)
  const readsInFlight = useRef(0)
  const releaseRows = useRef<readonly ReleaseSummaryV1[]>([])
  const releasesExtended = useRef(false)
  if (requestQueryKey.current !== queryKey) {
    requestQueryKey.current = queryKey
    requestGuard.current.begin()
  }

  const load = useCallback(
    async (
      requestedMode: 'replace' | 'append' | 'poll' = 'replace',
      cursor: string | null = null,
      activeQueryKey = requestQueryKey.current,
      options?: ConsoleReadOptions,
    ) => {
      if (!mayRead) return
      if (
        requestedMode === 'poll' &&
        (readsInFlight.current > 0 ||
          requestQueryKey.current !== activeQueryKey)
      )
        return
      // The timer has nothing to merge into while no response has loaded for
      // this query (a failed first load), so it retries as a foreground read.
      const mode =
        requestedMode === 'poll' && responseQueryKey.current !== activeQueryKey
          ? 'replace'
          : requestedMode
      const request = requestGuard.current.begin()
      readsInFlight.current++
      if (mode === 'append') setIncrementalLoading(true)
      else if (mode === 'replace') setState('loading')
      if (mode !== 'poll') setMessage('')
      try {
        const page = await api.listReleases(
          {
            ...filters,
            ...(mode === 'append' && cursor !== null ? { cursor } : {}),
          },
          options,
        )
        if (!requestGuard.current.isCurrent(request)) return
        const currentRows =
          responseQueryKey.current === activeQueryKey ? releaseRows.current : []
        const polled =
          mode === 'poll'
            ? mergePolledFirstPage(
                currentRows,
                page.items,
                (item) => item.id,
                releasesExtended.current,
              )
            : null
        const next =
          polled?.items ??
          mergeReleasePageItems(currentRows, page.items, mode === 'append')
        releaseRows.current = next
        if (mode === 'append') releasesExtended.current = true
        else if (mode === 'replace') releasesExtended.current = false
        responseQueryKey.current = activeQueryKey
        setItems(next)
        if (!polled?.keepCursor) setNextCursor(page.nextCursor)
        setState('ready')
        setFailure(null)
        // The only notices here are load failures, and this read succeeded.
        if (mode === 'poll') setMessage('')
        setLastUpdated(new Date())
      } catch (error) {
        if (!requestGuard.current.isCurrent(request)) return
        const cause =
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error, 'read')
            : 'Unexpected client failure.'
        setFailure(listFailure(error))
        if (mode === 'append') {
          setMessage(`More releases could not be loaded. ${cause} Try again.`)
          setState('ready')
        } else if (
          releaseListResponseMatchesQuery(
            responseQueryKey.current,
            activeQueryKey,
          ) &&
          releaseRows.current.length > 0
        ) {
          setState('partial-failed')
        } else {
          setState('failed')
        }
      } finally {
        readsInFlight.current--
        if (requestGuard.current.isCurrent(request))
          setIncrementalLoading(false)
      }
    },
    [api, filters, mayRead],
  )

  useEffect(() => {
    void load('replace', null, queryKey)
    return () => {
      requestGuard.current.begin()
    }
  }, [load, queryKey])
  useEffect(() => {
    const refreshWhenVisible = (options?: ConsoleReadOptions) => {
      if (!document.hidden && !incrementalLoading)
        void load('poll', null, queryKey, options)
    }
    const refreshOnVisibility = () => refreshWhenVisible()
    const timer = window.setInterval(
      () => refreshWhenVisible({ background: true }),
      30_000,
    )
    document.addEventListener('visibilitychange', refreshOnVisibility)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshOnVisibility)
    }
  }, [load, queryKey, incrementalLoading])

  if (!mayRead)
    return (
      <div className="console-page">
        <PageHeader eyebrow="Activity" title="Agent releases" />
        <PermissionState capability="endpoint.update.read" />
      </div>
    )
  const showingReleaseQuery = releaseListResponseMatchesQuery(
    responseQueryKey.current,
    queryKey,
  )
  const displayedItems = showingReleaseQuery ? items : []
  const queryState = listQueryState({
    state,
    items: displayedItems,
    failure,
    refreshing: incrementalLoading,
    missing: 'The latest releases',
  })

  const sort: TableSort<ReleaseSort> = {
    key: filters.sort ?? 'createdAt',
    direction:
      (filters.direction ?? 'desc') === 'asc' ? 'ascending' : 'descending',
  }
  function applyFilters(next: ReleaseListFilters) {
    setParameters(releaseFiltersToSearchParams(next))
  }
  function sortChanged(next: TableSort<ReleaseSort>) {
    applyFilters({
      ...filters,
      sort: next.key,
      direction: next.direction === 'ascending' ? 'asc' : 'desc',
    })
  }

  return (
    <ListPage
      eyebrow="Activity"
      title="Agent releases"
      description="Agent version rollout by ring."
      about={
        <p>
          Each rollout is gated on a failure ratio against canary and early. A
          row carries the state of its worst ring; per-ring counts, causes and
          the promote and halt actions are on the release record.
        </p>
      }
      actions={
        <>
          <Button
            variant="secondary"
            disabled={displayedItems.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                'releases-visible.csv',
                [
                  'Version',
                  'Endpoint variant',
                  'State',
                  'Created',
                  'Release ID',
                ],
                displayedItems.map((release) => [
                  release.version,
                  release.endpointUpdateVariant,
                  release.state,
                  release.createdAt,
                  release.id,
                ]),
              )
            }
          >
            Download visible CSV
          </Button>
          <RefreshButton
            onClick={() => void load()}
            disabled={state === 'loading' || incrementalLoading}
          />
        </>
      }
      filters={
        <ReleaseFilters
          filters={filters}
          busy={state === 'loading'}
          onApply={applyFilters}
        />
      }
    >
      {message && state !== 'failed' ? (
        <p className="releases-page__partial" role="alert">
          {message}
        </p>
      ) : null}
      <QueryBoundary
        state={queryState}
        subject="releases"
        capability="endpoint.update.read"
        onRetry={() => void load()}
        empty={{
          when: (rows) => rows.length === 0,
          view: releaseListHasFilters(filters) ? (
            <DataEmptyState
              kind="no-matches"
              subject="releases"
              description="No retained agent releases match these controls. Clear the filters or ingest a signed release."
              clearFiltersAction={
                <Button
                  variant="secondary"
                  onClick={() =>
                    applyFilters({ sort: 'createdAt', direction: 'desc' })
                  }
                >
                  Clear filters
                </Button>
              }
            />
          ) : (
            <EmptyState
              title="No releases yet"
              description="A signed agent release will appear here when it is ingested."
              action={
                <Button href="/devices" variant="secondary">
                  View Macs for agent rollout
                </Button>
              }
            />
          ),
        }}
      >
        {(rows) => (
          <>
            <ReleasesTable
              items={rows}
              sort={sort}
              busy={state === 'loading' || incrementalLoading}
              onSortChange={sortChanged}
            />
            {nextCursor === null || !showingReleaseQuery ? null : (
              <Button
                variant="secondary"
                onClick={() => void load('append', nextCursor)}
                disabled={incrementalLoading}
              >
                {incrementalLoading ? 'Loading more…' : 'Load more releases'}
              </Button>
            )}
          </>
        )}
      </QueryBoundary>
      {lastUpdated === null ? null : (
        <p role="status">
          Last updated{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: lastUpdated.toISOString() }}
          />
        </p>
      )}
    </ListPage>
  )
}

export function createReleaseListRequestGuard() {
  let current = 0
  return {
    begin: () => ++current,
    isCurrent: (request: number) => request === current,
  }
}

export function releaseListResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

export function releaseListHasFilters(filters: ReleaseListFilters): boolean {
  return filters.search !== undefined || filters.state !== undefined
}

function ReleaseFilters({
  filters,
  busy,
  onApply,
}: {
  readonly filters: ReleaseListFilters
  readonly busy: boolean
  readonly onApply: (filters: ReleaseListFilters) => void
}) {
  const [search, setSearch] = useAppliedDraft(filters.search ?? '')
  const [state, setState] = useAppliedDraft<
    '' | NonNullable<ReleaseListFilters['state']>
  >(filters.state ?? '')
  useEffect(() => {
    const value = search.trim()
    if (value === (filters.search ?? '')) return
    const timer = window.setTimeout(
      () => onApply({ ...filters, search: value || undefined }),
      250,
    )
    return () => window.clearTimeout(timer)
  }, [filters, onApply, search])
  const activeFilters: readonly FilterBarChip[] = (
    [
      search.trim() === ''
        ? undefined
        : {
            key: 'search',
            label: `Search: ${search.trim()}`,
            onRemove: () => setSearch(''),
          },
      state === ''
        ? undefined
        : {
            key: 'state',
            label: `State: ${state}`,
            onRemove: () => {
              setState('')
              onApply({ ...filters, state: undefined })
            },
          },
    ] as readonly (FilterBarChip | undefined)[]
  ).filter((filter): filter is FilterBarChip => filter !== undefined)
  return (
    <FilterBar
      label="Release list controls"
      activeFilters={activeFilters}
      onClear={() => {
        setSearch('')
        setState('')
        onApply({ sort: filters.sort, direction: filters.direction })
      }}
    >
      <Field id="release-search" label="Search releases">
        <input
          id="release-search"
          type="search"
          value={search}
          onChange={(event) => setSearch(event.target.value)}
          placeholder="Version or release ID"
        />
      </Field>
      <Field id="release-state" label="Rollout state">
        <NativeSelect
          id="release-state"
          value={state}
          disabled={busy}
          onChange={(event) => {
            const next = event.target.value as
              '' | NonNullable<ReleaseListFilters['state']>
            setState(next)
            onApply({ ...filters, state: next || undefined })
          }}
        >
          <option value="">All states</option>
          <option value="active">Active</option>
          <option value="halted">Halted</option>
          <option value="complete">Complete</option>
        </NativeSelect>
      </Field>
    </FilterBar>
  )
}
