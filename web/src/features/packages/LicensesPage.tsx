import { useMemo } from 'react'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import {
  createOwnerApiClient,
  type LicenseRollup,
  type LicenseRollupPage,
} from '../../admin-api'
import {
  Badge,
  Button,
  DataEmptyState,
  EmptyState,
  Field,
  FilterBar,
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  type TableColumn,
} from '../../components'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { useConsoleQuery } from '../../lib/use-console-query'
import './packages.css'
import {
  CopyableIdentifier,
  downloadVisibleCSV,
  visibleCSV,
} from './software-surface'

function fleetLink(license: string | null): string {
  return license === null
    ? '/devices?licenseUnknown=true'
    : `/devices?license=${encodeURIComponent(license)}`
}
function formulaLink(license: string | null): string {
  return license === null
    ? '/software?kind=formula&licenseUnknown=true'
    : `/software?kind=formula&license=${encodeURIComponent(license)}`
}

const licencesEmpty = (
  <EmptyState
    title="No formula licences reported."
    description="Refresh a managed device's inventory to collect its reported formula licences."
    action={<Link to="/devices">Review managed devices</Link>}
  />
)

export function LicensesPage() {
  const [parameters, setParameters] = useSearchParams()
  const query = useConsoleQuery<LicenseRollupPage>({
    key: 'licence-rollups',
    load: () => createOwnerApiClient().getLicenseRollups(),
    missing: 'The latest licences',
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
    parameters.get('sort') === 'formulae'
      ? (parameters.get('sort') as 'devices' | 'formulae')
      : 'license'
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
      .filter((item) =>
        needle === ''
          ? true
          : (item.license ?? 'unknown').toLocaleLowerCase().includes(needle),
      )
      .sort((left, right) => {
        const leftValue =
          sortKey === 'license' ? (left.license ?? '') : left[sortKey]
        const rightValue =
          sortKey === 'license' ? (right.license ?? '') : right[sortKey]
        const comparison = String(leftValue).localeCompare(
          String(rightValue),
          undefined,
          { numeric: true },
        )
        return sortDirection === 'ascending' ? comparison : -comparison
      })
  }, [page, search, sortDirection, sortKey])
  const columns: readonly TableColumn<
    LicenseRollup,
    'license' | 'devices' | 'formulae'
  >[] = [
    {
      key: 'license',
      header: 'Licence',
      sortKey: 'license',
      primary: true,
      render: (item) =>
        item.license === null ? (
          <Badge tone="warn" dot>
            Unknown: not stated by Homebrew
          </Badge>
        ) : (
          <CopyableIdentifier value={item.license} label="licence" />
        ),
    },
    {
      key: 'devices',
      header: 'Devices',
      sortKey: 'devices',
      render: (item) => (
        <Link to={fleetLink(item.license)}>{item.devices}</Link>
      ),
    },
    {
      key: 'formulae',
      header: 'Formulae',
      sortKey: 'formulae',
      render: (item) => (
        <Link to={formulaLink(item.license)}>{item.formulae}</Link>
      ),
    },
  ]
  return (
    <ListPage
      eyebrow="Software"
      title="Licences"
      description="Formula licences reported by Homebrew."
      about={
        <p>
          SPDX expressions are displayed exactly as reported; they are not split
          or inferred. The unknown row means Homebrew did not state a licence.
        </p>
      }
      filters={
        <FilterBar
          label="Licence filters"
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
          <Field id="licence-search" label="Search licences">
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
                'licences-visible.csv',
                visibleCSV(
                  ['Licence', 'Devices', 'Formulae'],
                  displayedItems.map((item) => [
                    item.license ?? 'Unknown',
                    item.devices,
                    item.formulae,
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
      <div className="packages-page">
        <QueryBoundary
          state={query.state}
          subject="licences"
          capability="fleet.read"
          onRetry={query.reload}
          empty={{
            when: (result) => result.items.length === 0,
            view: licencesEmpty,
          }}
        >
          {() => (
            <Table
              caption="Formula licence exposure"
              columns={columns}
              rows={displayedItems}
              rowKey={(item) => item.license ?? 'unknown'}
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
                  subject="licences"
                  description="Homebrew reports other licences. Clear the search to see them."
                  clearFiltersAction={
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => update({ search: null })}
                    >
                      Show every licence
                    </Button>
                  }
                />
              }
            />
          )}
        </QueryBoundary>
      </div>
    </ListPage>
  )
}
