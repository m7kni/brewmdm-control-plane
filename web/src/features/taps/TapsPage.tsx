import { useMemo } from 'react'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import { createOwnerApiClient, type OwnerApiClient } from '../../admin-api'
import {
  Button,
  DataEmptyState,
  EmptyState,
  Field,
  ListPage,
  QueryBoundary,
  IdentifierCopy,
  RefreshButton,
  Table,
} from '../../components'
import { FilterBar } from '../../components/filter-bar'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { downloadVisibleCSV, visibleCSV } from '../packages/software-surface'

export interface ObservedTap {
  readonly name: string
  readonly devices: number
  readonly packages: number
}
export interface ObservedTapPage {
  readonly items: readonly ObservedTap[]
  readonly truncated: boolean
}

const defaultClient = createOwnerApiClient()

export function TapsPage({
  client = defaultClient,
}: {
  readonly client?: OwnerApiClient
}) {
  const canReviewAdmission = consoleLinkVisible('policy', useCapabilities())
  const [parameters, setParameters] = useSearchParams()
  const query = useConsoleQuery<ObservedTapPage>({
    key: 'observed-taps',
    load: () => client.listObservedTaps(),
    missing: 'The latest taps',
    count: (result) => result.items.length,
  })
  const page =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data
      : null
  const search = parameters.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const sortKey =
    parameters.get('sort') === 'devices' ||
    parameters.get('sort') === 'packages'
      ? (parameters.get('sort') as 'devices' | 'packages')
      : 'name'
  const sortDirection =
    parameters.get('direction') === 'desc' ? 'descending' : 'ascending'
  const update = (
    next: Record<string, string | null>,
    options?: NavigateOptions,
  ) => {
    const values = new URLSearchParams(parameters)
    for (const [key, value] of Object.entries(next))
      if (value === null || value === '') values.delete(key)
      else values.set(key, value)
    setParameters(values, options)
  }
  const displayedItems = useMemo(() => {
    const needle = search.trim().toLocaleLowerCase()
    return [...(page?.items ?? [])]
      .filter(
        (tap) => needle === '' || tap.name.toLocaleLowerCase().includes(needle),
      )
      .sort((left, right) => {
        const comparison = String(left[sortKey]).localeCompare(
          String(right[sortKey]),
          undefined,
          { numeric: true },
        )
        return sortDirection === 'ascending' ? comparison : -comparison
      })
  }, [page, search, sortDirection, sortKey])
  return (
    <ListPage
      eyebrow="Software"
      title="Taps"
      description="Taps named by a package identity in current inventory."
      about={
        <p>
          This list shows observed package sources.
          {canReviewAdmission && (
            <>
              {' '}
              Review allowed sources in{' '}
              <Link to={consoleHref('policy')}>Admission</Link>.
            </>
          )}
        </p>
      }
      filters={
        <FilterBar
          label="Tap filters"
          activeFilters={
            search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => update({ search: null }),
                  },
                ]
          }
          onClear={() => update({ search: null })}
        >
          <Field id="tap-search" label="Search taps">
            <input
              value={searchDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                update(
                  { search: next },
                  { replace: true, ...writeSearch(next) },
                )
              }}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <Button
            variant="secondary"
            disabled={displayedItems.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                'taps-visible.csv',
                visibleCSV(
                  ['Tap', 'Devices', 'Packages'],
                  displayedItems.map((tap) => [
                    tap.name,
                    tap.devices,
                    tap.packages,
                  ]),
                ),
              )
            }
          >
            Download visible CSV
          </Button>
          <RefreshButton onClick={query.reload} />
        </>
      }
    >
      <QueryBoundary
        state={query.state}
        subject="observed taps"
        capability="fleet.read"
        onRetry={query.reload}
        empty={{
          when: (result) => result.items.length === 0,
          view: (
            <EmptyState
              title="No observed taps"
              description="No package in the current inventory names a tap. Refresh inventory on a managed device to check its packages."
              action={
                <Link to={consoleHref('fleet')}>Review managed devices</Link>
              }
            />
          ),
        }}
      >
        {(result) => (
          <>
            {observedTapTruncationMessage(result) === null ? null : (
              <p role="status">{observedTapTruncationMessage(result)}</p>
            )}
            <Table
              caption="Taps observed in current inventory"
              columns={[
                {
                  key: 'name',
                  header: 'Tap',
                  sortKey: 'name',
                  primary: true,
                  render: (tap) => (
                    <IdentifierCopy value={tap.name} label="tap" />
                  ),
                },
                {
                  key: 'devices',
                  header: 'Devices',
                  sortKey: 'devices',
                  render: (tap) => tap.devices,
                },
                {
                  key: 'packages',
                  header: 'Packages',
                  sortKey: 'packages',
                  render: (tap) => tap.packages,
                },
              ]}
              rows={displayedItems}
              rowKey={(tap) => tap.name}
              stickyHeader
              layout="cards"
              sort={{ key: sortKey, direction: sortDirection }}
              onSortChange={(sort) =>
                update({
                  sort: sort.key,
                  direction: sort.direction === 'ascending' ? 'asc' : 'desc',
                })
              }
              empty={
                <DataEmptyState
                  kind="no-matches"
                  subject="taps"
                  description="The inventory names other taps. Clear the search to see them."
                  clearFiltersAction={
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => update({ search: null })}
                    >
                      Show every tap
                    </Button>
                  }
                />
              }
            />
          </>
        )}
      </QueryBoundary>
    </ListPage>
  )
}

export function observedTapTruncationMessage(
  page: ObservedTapPage,
): string | null {
  return page.truncated
    ? `Only the first ${page.items.length} observed taps are shown.`
    : null
}
