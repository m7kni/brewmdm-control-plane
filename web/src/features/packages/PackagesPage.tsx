import { useEffect, useId, useMemo, useState, type ReactNode } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import {
  Button as PublishedButton,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@m7kni/ui'
import {
  createOwnerApiClient,
  fleetPackageParameters,
  type FleetPackage,
  type PackageKind,
} from '../../admin-api'
import {
  Badge,
  Button,
  ColumnVisibilityMenu,
  DataEmptyState,
  EmptyState,
  Field,
  FilterBar,
  ListControls,
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type ColumnVisibilityOption,
  type TableColumn,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import type { FleetPackageDevice } from '../../admin-api'
import './packages.css'
import { BrowserSavedViewsMenu } from '../../components/saved-views-menu'
import { PackageFleetHistory } from './PackageFleetHistory'
import { useCapability } from '../../auth/CapabilityContext'
import { SoftwareSourceLinks } from './SoftwareSourceLinks'
import { SoftwareWorkflows } from './SoftwareWorkflows'
import { downloadVisibleCSV, visibleCSV } from './software-surface'
import { MatchingExportMenuItem } from '../export/MatchingExportPanel'
import {
  PackageTaxonomyFilter,
  taxonomyTagFromSearchParams,
  taxonomyTagToSearchParams,
} from '../package-taxonomy/PackageTaxonomyFilter'
import {
  createPackageTaxonomyApi,
  type TaxonomyPackageView,
} from '../package-taxonomy/package-taxonomy-api'
import {
  catalogueEnrichmentKey,
  useCatalogueEnrichment,
} from './catalogue-enrichment'

export interface PackageVersionCount {
  readonly version: string
  readonly endpointCount: number
}

export interface PackageVersionSummary {
  readonly installed: readonly PackageVersionCount[]
  readonly current: readonly PackageVersionCount[]
  readonly unknownCurrentEndpoints: number
  readonly truncated: boolean
}

export function summarizePackageVersions(
  devices: readonly FleetPackageDevice[],
  truncated = false,
): PackageVersionSummary {
  const installed = new Map<string, number>()
  const current = new Map<string, number>()
  let unknownCurrentEndpoints = 0
  for (const device of devices) {
    for (const version of new Set(device.installedVersions))
      installed.set(version, (installed.get(version) ?? 0) + 1)
    if (device.currentVersion === null) unknownCurrentEndpoints += 1
    else
      current.set(
        device.currentVersion,
        (current.get(device.currentVersion) ?? 0) + 1,
      )
  }
  return {
    installed: versionCounts(installed),
    current: versionCounts(current),
    unknownCurrentEndpoints,
    truncated,
  }
}

function versionCounts(values: ReadonlyMap<string, number>) {
  return [...values.entries()]
    .map(([version, endpointCount]) => ({ version, endpointCount }))
    .sort((left, right) => left.version.localeCompare(right.version))
}

// The page renders with or without these optional fields, so an answer that
// leaves one out still shows the package.
type FleetPackageWithDependencyCounts = FleetPackage & {
  dependencyCount?: number
  dependentCount?: number
  versionSpread?: unknown
  currentVersion?: unknown
}

const packageColumnKeys = [
  'identity',
  'devicesInstalled',
  'versionSpread',
  'currentVersion',
  'installation',
  'outdatedDevices',
  'dependencyCount',
  'dependentCount',
  'asOf',
] as const
type PackageColumnKey = (typeof packageColumnKeys)[number]
const defaultPackageColumnKeys: readonly PackageColumnKey[] = [
  'identity',
  'devicesInstalled',
  'currentVersion',
  'outdatedDevices',
  'asOf',
]
type PackageSortKey = PackageColumnKey
const packageColumnLabels: Record<PackageColumnKey, string> = {
  identity: 'Package',
  devicesInstalled: 'Devices installed',
  versionSpread: 'Version spread',
  currentVersion: 'Current',
  installation: 'Installation',
  outdatedDevices: 'Outdated devices',
  dependencyCount: 'Dependencies',
  dependentCount: 'Dependents',
  asOf: 'Latest observation',
}
export function packageColumnsFromSearchParams(
  parameters: URLSearchParams,
): readonly PackageColumnKey[] {
  const raw = parameters.get('columns')
  if (raw === null) return defaultPackageColumnKeys
  const columns = raw
    .split(',')
    .filter((key): key is PackageColumnKey =>
      packageColumnKeys.includes(key as PackageColumnKey),
    )
  return columns.length === 0 ? defaultPackageColumnKeys : [...new Set(columns)]
}

export function packageColumnsToSearchParams(
  columns: readonly PackageColumnKey[],
  current = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  if (
    columns.length === defaultPackageColumnKeys.length &&
    columns.every((column, index) => column === defaultPackageColumnKeys[index])
  )
    parameters.delete('columns')
  else parameters.set('columns', columns.join(','))
  return parameters
}

function togglePackageColumn(
  columns: readonly PackageColumnKey[],
  key: PackageColumnKey,
): readonly PackageColumnKey[] {
  if (columns.includes(key))
    return columns.length === 1
      ? columns
      : columns.filter((column) => column !== key)
  return [...columns, key]
}

/**
 * The list read carries the version summaries, which are asked for only when a
 * visible column, or the current sort, shows them.
 */
export function packageVersionSummariesRequired(
  columns: readonly PackageColumnKey[],
  sortKey: PackageSortKey,
): boolean {
  return (
    columns.includes('versionSpread') ||
    columns.includes('currentVersion') ||
    columns.includes('outdatedDevices') ||
    sortKey === 'versionSpread' ||
    sortKey === 'currentVersion'
  )
}

export function packageVersionSpreads(
  items: readonly FleetPackage[],
): Readonly<Record<string, PackageVersionLoadState>> {
  const byVersion = (values: readonly PackageVersionCount[]) =>
    [...values].sort((left, right) => left.version.localeCompare(right.version))
  return Object.fromEntries(
    items.map((item): [string, PackageVersionLoadState] => {
      const summary = item.versionSummary
      return [
        packageKey(item),
        summary === undefined
          ? { status: 'unavailable' }
          : {
              status: 'ready',
              summary: {
                ...summary,
                installed: byVersion(summary.installed),
                current: byVersion(summary.current),
              },
            },
      ]
    }),
  )
}

function packageHref(
  item: Pick<FleetPackage, 'kind' | 'identity'>,
  outdatedOnly: boolean,
  returnTo: string,
): string {
  return consoleHref(
    'package-detail',
    { packageId: `${item.kind}~${item.identity}` },
    { outdated: outdatedOnly ? 'true' : undefined, returnTo },
  )
}

export function packagesListQueryKey(
  kind: PackageKind,
  search: string | undefined,
  outdatedOnly: boolean,
  license: string | null | undefined,
  hideDependencies: boolean,
  includeVersionSummaries: boolean,
): string {
  // JSON.stringify turns both undefined and null into null inside an array, so
  // the unfiltered and unknown-licence states are named explicitly.
  const licenseFilter =
    license === undefined
      ? { any: true }
      : license === null
        ? { unknown: true }
        : { named: license }
  return JSON.stringify([
    kind,
    search,
    outdatedOnly,
    licenseFilter,
    hideDependencies,
    includeVersionSummaries,
  ])
}

export function PackagesPage() {
  const canReadFleet = useCapability('fleet.read')
  const catalogueEnrichment = useCatalogueEnrichment()
  const api = useMemo(() => createOwnerApiClient(), [])
  const taxonomyApi = useMemo(() => createPackageTaxonomyApi(), [])
  const [parameters, setParameters] = useSearchParams()
  const { pathname, search: addressSearch, hash } = useLocation()
  const returnTo = `${pathname}${addressSearch}${hash}`
  const kind: PackageKind =
    parameters.get('kind') === 'cask' ? 'cask' : 'formula'
  const outdatedOnly = parameters.get('outdated') === 'true'
  const hideDependencies = parameters.get('hideDependencies') === 'true'
  const license =
    parameters.get('licenseUnknown') === 'true'
      ? null
      : (parameters.get('license') ?? undefined)
  const search = parameters.get('search') ?? undefined
  const visibleColumnKeys = packageColumnsFromSearchParams(parameters)
  const taxonomyTag = taxonomyTagFromSearchParams(parameters)
  const [searchDraft, setSearchDraft] = useState(parameters.get('search') ?? '')
  // A link that names a package opens its history; typing one on this page
  // does not.
  const [historyLinked] = useState(
    () => (parameters.get('packageIdentity') ?? '').trim() !== '',
  )

  const sortKey =
    packageColumnKeys.find((key) => key === parameters.get('sort')) ??
    'identity'
  const versionSummariesRequired = packageVersionSummariesRequired(
    visibleColumnKeys,
    sortKey,
  )

  const tagsQuery = useConsoleQuery({
    key: 'package-taxonomy-tags',
    load: () => taxonomyApi.tags(),
    missing: 'Package categories',
  })
  const taxonomyQuery = useConsoleQuery({
    key: `package-taxonomy:${kind}:${taxonomyTag}`,
    load: () =>
      taxonomyTag === ''
        ? Promise.resolve([] as readonly TaxonomyPackageView[])
        : taxonomyApi.packages(kind, taxonomyTag),
    missing: 'The selected package category',
  })
  const listQuery = useConsoleQuery({
    key: packagesListQueryKey(
      kind,
      search,
      outdatedOnly,
      license,
      hideDependencies,
      versionSummariesRequired,
    ),
    load: () =>
      api.getFleetPackages(
        kind,
        search,
        outdatedOnly,
        license,
        hideDependencies,
        versionSummariesRequired,
      ),
    missing: 'The latest packages',
    count: (result) => result.items.length,
  })
  const page =
    listQuery.state.status === 'ready' || listQuery.state.status === 'partial'
      ? listQuery.state.data
      : null
  const versionSpreads = useMemo(
    () => packageVersionSpreads(page?.items ?? []),
    [page],
  )

  useEffect(() => {
    setSearchDraft(search ?? '')
  }, [search])
  useEffect(() => {
    if (searchDraft === (parameters.get('search') ?? '')) return
    const timeout = window.setTimeout(() => {
      const values = new URLSearchParams(parameters)
      if (searchDraft.trim() === '') values.delete('search')
      else values.set('search', searchDraft.trim())
      setParameters(values, { replace: true })
    }, 250)
    return () => window.clearTimeout(timeout)
  }, [parameters, searchDraft, setParameters])

  const update = (next: Record<string, string | null>) => {
    const values = new URLSearchParams(parameters)
    for (const [key, value] of Object.entries(next))
      if (value === null || value === '') values.delete(key)
      else values.set(key, value)
    setParameters(values)
  }
  // Homebrew states licences for formulae only, so casks drop that filter.
  const showCasks = () =>
    update({ kind: 'cask', license: null, licenseUnknown: null })
  const filtered =
    search !== undefined ||
    outdatedOnly ||
    hideDependencies ||
    license !== undefined ||
    taxonomyTag !== ''
  const clearFilters = () => {
    setSearchDraft('')
    update({
      search: null,
      outdated: null,
      hideDependencies: null,
      license: null,
      licenseUnknown: null,
      tag: null,
    })
  }
  const emptyView = filtered ? (
    <DataEmptyState
      kind="no-matches"
      subject="packages"
      description={
        kind === 'cask'
          ? 'Casks outside these filters may still be reported.'
          : 'Formulae outside these filters may still be reported.'
      }
      clearFiltersAction={
        <Button variant="secondary" size="sm" onClick={clearFilters}>
          Show every {kind === 'cask' ? 'cask' : 'formula'}
        </Button>
      }
    />
  ) : (
    packagesEmpty
  )
  const setVisibleColumns = (columns: readonly PackageColumnKey[]) =>
    setParameters(packageColumnsToSearchParams(columns, parameters))
  const sortDirection =
    parameters.get('direction') === 'desc' ? 'descending' : 'ascending'
  const columns: readonly TableColumn<
    FleetPackageWithDependencyCounts,
    PackageSortKey
  >[] = [
    {
      key: 'identity',
      header: 'Package',
      sortKey: 'identity',
      primary: true,
      render: (item) => {
        const enrichment = catalogueEnrichment.get(
          catalogueEnrichmentKey(item.kind, item.identity),
        )
        return (
          <>
            {enrichment === undefined ? null : (
              <strong>{enrichment.displayName}</strong>
            )}{' '}
            <span className="ui-machine-value">{item.identity}</span>
            {enrichment?.description === null ||
            enrichment?.description === undefined ? null : (
              <p>{enrichment.description}</p>
            )}
          </>
        )
      },
    },
    {
      key: 'devicesInstalled',
      header: 'Devices installed',
      sortKey: 'devicesInstalled',
      render: (item) => (
        <span className="ui-machine-value">{item.devicesInstalled}</span>
      ),
    },
    {
      key: 'versionSpread',
      header: 'Version spread',
      sortKey: 'versionSpread',
      render: (item) => (
        <PackageVersionDistribution state={versionSpreads[packageKey(item)]} />
      ),
    },
    {
      key: 'currentVersion',
      header: 'Current version',
      sortKey: 'currentVersion',
      render: (item) => (
        <PackageVersionDistribution
          state={versionSpreads[packageKey(item)]}
          current
        />
      ),
    },
    {
      key: 'installation',
      header: 'Installation',
      sortKey: 'installation',
      render: (item) => (
        <Badge tone="outline">
          <span className="sr-only">Installation: </span>
          {item.installation === 'explicit' ? 'explicit' : 'dependency'}
        </Badge>
      ),
    },
    {
      key: 'outdatedDevices',
      header: 'Outdated devices',
      sortKey: 'outdatedDevices',
      render: (item) =>
        item.outdatedDevices > 0 ? (
          <Link to={packageHref(item, true, returnTo)}>
            <span className="ui-machine-value">{item.outdatedDevices}</span>{' '}
            outdated
          </Link>
        ) : (
          <Badge
            tone={
              packageListUpdateStatus(
                item,
                versionSpreads[packageKey(item)],
              ) === 'current'
                ? 'success'
                : 'neutral'
            }
            dot
          >
            Update:{' '}
            {packageListUpdateStatus(item, versionSpreads[packageKey(item)]) ===
            'current'
              ? 'current'
              : 'Unknown'}
          </Badge>
        ),
    },
    {
      key: 'dependencyCount',
      header: 'Dependencies',
      sortKey: 'dependencyCount',
      render: (item) => (
        <span className="ui-machine-value">
          {item.dependencyCount ?? 'Unknown'}
        </span>
      ),
    },
    {
      key: 'dependentCount',
      header: 'Dependents',
      sortKey: 'dependentCount',
      render: (item) => (
        <span className="ui-machine-value">
          {item.dependentCount ?? 'Unknown'}
        </span>
      ),
    },
    {
      key: 'asOf',
      header: 'Latest observation',
      sortKey: 'asOf',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.asOf }} />
      ),
    },
  ]
  // The identity column carries the row link, so it always renders.
  const csvColumnKeys = visibleColumnKeys.includes('identity')
    ? visibleColumnKeys
    : (['identity', ...visibleColumnKeys] as const)
  const visibleColumns = columns.filter(
    (column) =>
      column.primary === true ||
      visibleColumnKeys.includes(column.key as PackageColumnKey),
  )
  const columnOptions: readonly ColumnVisibilityOption[] =
    packageColumnKeys.map((key) => ({
      key,
      label: packageColumnLabels[key],
      visible: key === 'identity' || visibleColumnKeys.includes(key),
      hideable:
        key !== 'identity' &&
        !(visibleColumnKeys.length === 1 && visibleColumnKeys.includes(key)),
    }))
  const taxonomyData =
    taxonomyQuery.state.status === 'ready' ||
    taxonomyQuery.state.status === 'partial'
      ? taxonomyQuery.state.data
      : null
  const taxonomyIdentities =
    taxonomyTag === ''
      ? null
      : new Set(
          (taxonomyData ?? []).map((item) => `${item.kind}:${item.identity}`),
        )
  const displayedItems = [...(page?.items ?? [])]
    .filter(
      (item) =>
        taxonomyIdentities === null || taxonomyIdentities.has(packageKey(item)),
    )
    .sort((left, right) => {
      const comparison = packageSortValue(
        left,
        sortKey,
        versionSpreads,
      ).localeCompare(
        packageSortValue(right, sortKey, versionSpreads),
        undefined,
        { numeric: true },
      )
      return sortDirection === 'ascending' ? comparison : -comparison
    })

  const table = (
    <Table
      caption="Fleet packages"
      columns={visibleColumns}
      rows={displayedItems}
      rowKey={(item) => `${item.kind}:${item.identity}`}
      rowHref={(item) => packageHref(item, outdatedOnly, returnTo)}
      stickyHeader
      layout="cards"
      sort={{ key: sortKey, direction: sortDirection }}
      onSortChange={(sort) =>
        update({
          sort: sort.key,
          direction: sort.direction === 'ascending' ? 'asc' : 'desc',
        })
      }
      empty={emptyView}
    />
  )
  return (
    <ListPage
      eyebrow="Software"
      title="Packages"
      titleAside={
        page?.truncated ? (
          <span className="ui-text-secondary" role="status">
            First {page.items.length} matches · refine the search for more
          </span>
        ) : null
      }
      description="Installed Homebrew formulae on Macs and Linux devices, and casks on Macs. Managed offers and delivery results are not part of this inventory."
      about={
        <p>
          Formulae are explicit when any installed version was requested.
          Formulae with only dependency-installed versions are transitive; casks
          are always explicit.
        </p>
      }
      filters={
        <FilterBar
          label="Package filters"
          activeFilters={[
            ...(searchDraft.trim() === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${searchDraft.trim()}`,
                    onRemove: () => {
                      setSearchDraft('')
                      update({ search: null })
                    },
                  },
                ]),
            ...(outdatedOnly
              ? [
                  {
                    key: 'outdated',
                    label: 'Outdated only',
                    onRemove: () => update({ outdated: null }),
                  },
                ]
              : []),
            ...(hideDependencies
              ? [
                  {
                    key: 'dependencies',
                    label: 'Dependencies hidden',
                    onRemove: () => update({ hideDependencies: null }),
                  },
                ]
              : []),
            ...(license === undefined
              ? []
              : [
                  {
                    key: 'license',
                    label:
                      license === null
                        ? 'Licence: not stated by Homebrew'
                        : `Licence: ${license}`,
                    onRemove: () =>
                      update({ license: null, licenseUnknown: null }),
                  },
                ]),
            ...(taxonomyTag === ''
              ? []
              : [
                  {
                    key: 'tag',
                    label: `Category: ${taxonomyTag}`,
                    onRemove: () =>
                      setParameters(taxonomyTagToSearchParams('', parameters)),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <PublishedButton
            variant={kind === 'formula' ? 'secondary' : 'outline'}
            type="button"
            onClick={() => update({ kind: 'formula' })}
            aria-pressed={kind === 'formula'}
          >
            Formulae
          </PublishedButton>
          <PublishedButton
            variant={kind === 'cask' ? 'secondary' : 'outline'}
            type="button"
            onClick={showCasks}
            aria-pressed={kind === 'cask'}
          >
            Casks
          </PublishedButton>
          <Field id="package-search" label="Search packages">
            <input
              placeholder="Search packages"
              value={searchDraft}
              onChange={(event) => setSearchDraft(event.target.value)}
            />
          </Field>
          <PackageControls label="More filters">
            <PackageTaxonomyFilter
              tags={
                tagsQuery.state.status === 'ready' ? tagsQuery.state.data : []
              }
              selectedTag={taxonomyTag}
              onChange={(tag) =>
                setParameters(taxonomyTagToSearchParams(tag, parameters))
              }
            />
            <label>
              <input
                type="checkbox"
                checked={outdatedOnly}
                onChange={(event) =>
                  update({ outdated: event.target.checked ? 'true' : null })
                }
              />{' '}
              Outdated installations only
            </label>
            <label>
              <input
                type="checkbox"
                checked={hideDependencies}
                onChange={(event) =>
                  update({
                    hideDependencies: event.target.checked ? 'true' : null,
                  })
                }
              />{' '}
              Hide dependency-only packages
            </label>
          </PackageControls>
        </FilterBar>
      }
      toolbarActions={
        <ListControls>
          <PackageControls label="View and export">
            <BrowserSavedViewsMenu
              id="packages-saved-view-name"
              storageKey="brewmdm.packages.saved-views.v1"
              query={parameters.toString()}
              onOpen={(query) => {
                const saved = new URLSearchParams(query)
                setSearchDraft(saved.get('search') ?? '')
                setParameters(saved)
              }}
            />
            <ColumnVisibilityMenu
              options={columnOptions}
              onChange={(key) =>
                setVisibleColumns(
                  togglePackageColumn(
                    visibleColumnKeys,
                    key as PackageColumnKey,
                  ),
                )
              }
            />
            <DropdownMenu>
              <DropdownMenuTrigger
                render={<PublishedButton variant="outline" type="button" />}
              >
                Export CSV
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-72">
                <DropdownMenuItem
                  className="flex-col items-start gap-0"
                  disabled={displayedItems.length === 0}
                  onClick={() =>
                    downloadVisibleCSV(
                      'packages-visible.csv',
                      packagesVisibleCSV(
                        displayedItems,
                        csvColumnKeys,
                        versionSpreads,
                      ),
                    )
                  }
                >
                  Download visible CSV
                  <span className="ui-text-secondary">
                    Loaded rows and visible columns.
                  </span>
                </DropdownMenuItem>
                {canReadFleet && taxonomyTag === '' ? (
                  <MatchingExportMenuItem
                    className="flex-col items-start gap-0"
                    input={{
                      model: 'packages',
                      query: fleetPackageParameters(
                        kind,
                        search,
                        outdatedOnly,
                        license,
                        hideDependencies,
                      ).toString(),
                      columns: csvColumnKeys.filter(
                        (key) =>
                          key !== 'versionSpread' && key !== 'currentVersion',
                      ),
                    }}
                  >
                    Export all matching rows
                    <span className="ui-text-secondary">
                      Prepare a fresh CSV in Exports, up to the server limit.
                    </span>
                  </MatchingExportMenuItem>
                ) : null}
              </DropdownMenuContent>
            </DropdownMenu>
          </PackageControls>
          <RefreshButton onClick={listQuery.reload} />
        </ListControls>
      }
    >
      <div className="packages-page">
        {canReadFleet ? (
          <>
            <PackageControls label="Related software">
              <SoftwareWorkflows
                kind={kind}
                search={search}
                outdatedOnly={outdatedOnly}
              />
              <SoftwareSourceLinks
                source="packages"
                search={search}
                packageKind={kind}
              />
            </PackageControls>
            {historyLinked && <PackageFleetHistory linked />}
          </>
        ) : null}
        <QueryBoundary
          state={listQuery.state}
          subject="packages"
          capability="fleet.read"
          onRetry={listQuery.reload}
          empty={{
            when: (result) => result.items.length === 0,
            view: emptyView,
          }}
        >
          {() => (
            <>
              {taxonomyTag === '' ? (
                table
              ) : (
                <QueryBoundary
                  state={taxonomyQuery.state}
                  subject="package category"
                  capability="fleet.read"
                  onRetry={taxonomyQuery.reload}
                  empty={{ when: () => false, view: null }}
                >
                  {() => table}
                </QueryBoundary>
              )}
            </>
          )}
        </QueryBoundary>
        {tagsQuery.state.status === 'error' ? (
          <p role="status">
            Package categories could not be loaded.{' '}
            <Button variant="outline" size="sm" onClick={tagsQuery.reload}>
              Try again
            </Button>
          </p>
        ) : null}
        {canReadFleet && !historyLinked && (
          <PackageFleetHistory linked={false} />
        )}
      </div>
    </ListPage>
  )
}

// Only the narrow toolbar needs disclosures. Keeping their contents mounted
// preserves draft values and selections when an operator returns to the list.
function PackageControls({
  label,
  children,
}: {
  readonly label: string
  readonly children: ReactNode
}) {
  const [open, setOpen] = useState(false)
  const id = useId()
  return (
    <div
      className="package-controls"
      data-toolbar={
        label === 'More filters'
          ? 'filters'
          : label === 'Related software'
            ? 'related'
            : 'actions'
      }
    >
      <PublishedButton
        type="button"
        variant="outline"
        className="package-controls__toggle"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
      >
        {label}
      </PublishedButton>
      <div
        id={id}
        className="package-controls__content"
        data-open={open || undefined}
      >
        {children}
      </div>
    </div>
  )
}

const packagesEmpty = (
  <EmptyState
    title="No packages found."
    description="Refresh a managed device's inventory, then return here to inspect its reported packages."
    action={<Link to="/devices">Review managed devices</Link>}
  />
)

function packageSortValue(
  item: FleetPackageWithDependencyCounts,
  key: PackageSortKey,
  versionSpreads: Readonly<Record<string, PackageVersionLoadState>> = {},
): string {
  if (key === 'versionSpread' || key === 'currentVersion')
    return packageVersionCSVValue(
      versionSpreads[packageKey(item)],
      key === 'currentVersion',
    )
  return String(item[key] ?? '')
}

export function packagesVisibleCSV(
  items: readonly FleetPackageWithDependencyCounts[],
  columnKeys: readonly PackageColumnKey[],
  versionSpreads: Readonly<Record<string, PackageVersionLoadState>> = {},
): string {
  return visibleCSV(
    columnKeys.map((key) => packageColumnLabels[key]),
    items.map((item) =>
      columnKeys.map((key) => {
        if (key === 'versionSpread' || key === 'currentVersion')
          return packageVersionCSVValue(
            versionSpreads[packageKey(item)],
            key === 'currentVersion',
          )
        return item[key]
      }),
    ),
  )
}

function packageVersionCSVValue(
  state: PackageVersionLoadState | undefined,
  current: boolean,
): string {
  if (state === undefined || state.status === 'loading') return 'Loading'
  if (state.status === 'unavailable') return 'Unavailable'
  const values = current ? state.summary.current : state.summary.installed
  return values
    .map((value) => `${value.version} (${value.endpointCount})`)
    .join('; ')
}

type PackageVersionLoadState =
  | { readonly status: 'loading' }
  | { readonly status: 'unavailable' }
  | { readonly status: 'ready'; readonly summary: PackageVersionSummary }

export function packageListUpdateStatus(
  item: Pick<FleetPackage, 'outdatedDevices'>,
  versions: PackageVersionLoadState | undefined,
): 'outdated' | 'current' | 'unknown' {
  if (item.outdatedDevices > 0) return 'outdated'
  if (
    versions?.status !== 'ready' ||
    versions.summary.truncated ||
    versions.summary.unknownCurrentEndpoints > 0 ||
    versions.summary.current.length === 0
  )
    return 'unknown'
  return 'current'
}

export function packageDeviceUpdateStatus(
  device: Pick<FleetPackageDevice, 'outdated' | 'currentVersion'>,
): 'outdated' | 'current' | 'unknown' {
  if (device.outdated) return 'outdated'
  return device.currentVersion === null ? 'unknown' : 'current'
}

function packageKey(item: Pick<FleetPackage, 'kind' | 'identity'>): string {
  return `${item.kind}:${item.identity}`
}

function PackageVersionDistribution({
  state,
  current = false,
}: {
  readonly state: PackageVersionLoadState | undefined
  readonly current?: boolean
}) {
  if (state === undefined || state.status === 'loading')
    return <span className="packages-page__version-status">Loading…</span>
  if (state.status === 'unavailable')
    return (
      <span className="packages-page__version-status">
        <span title="Version data unavailable">
          <span className="sr-only">Version data </span>unavailable
        </span>
      </span>
    )
  const values = current ? state.summary.current : state.summary.installed
  return (
    <div className="packages-page__version-distribution">
      {values.length === 0 ? (
        <span className="packages-page__version-status">
          {current ? 'Not reported' : 'No installed version reported'}
        </span>
      ) : (
        <ul>
          {values.map((value) => (
            <li key={value.version}>
              <span className="ui-machine-value">{value.version}</span>{' '}
              <span className="ui-machine-value">({value.endpointCount})</span>
            </li>
          ))}
        </ul>
      )}
      {current && state.summary.unknownCurrentEndpoints > 0 ? (
        <span className="packages-page__version-status">
          <span className="ui-machine-value">
            {state.summary.unknownCurrentEndpoints}
          </span>{' '}
          device
          {state.summary.unknownCurrentEndpoints === 1 ? '' : 's'} did not
          report a catalogue version
        </span>
      ) : null}
      {state.summary.truncated ? (
        <span className="packages-page__version-status">
          Only some devices are counted here; more may carry this package.
        </span>
      ) : null}
    </div>
  )
}
