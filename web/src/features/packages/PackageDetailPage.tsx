import {
  Link,
  parsePath,
  useLocation,
  useParams,
  useSearchParams,
  type NavigateOptions,
} from 'react-router'
import {
  createOwnerApiClient,
  type FleetPackageDetail,
  type PackageKind,
} from '../../admin-api'
import {
  Badge,
  Button,
  DataEmptyState,
  DetailPage,
  EmptyState,
  ErrorState,
  FactList,
  Field,
  FilterBar,
  Panel,
  QueryBoundary,
  RefreshButton,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
} from '../../components'
import { useCapability } from '../../auth/CapabilityContext'
import { actionClassName } from '../../components/action-class-name'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { LinuxFormulaPicker } from '../operations/linux-formula-actions'
import { PackageCategories } from '../package-taxonomy/PackageCategories'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { SoftwareSourceLinks } from './SoftwareSourceLinks'
import {
  packageDeviceUpdateStatus,
  summarizePackageVersions,
} from './PackagesPage'
import './packages.css'
import { downloadVisibleCSV, visibleCSV } from './software-surface'
import {
  catalogueEnrichmentKey,
  globalPopularityLabel,
  useCatalogueEnrichment,
} from './catalogue-enrichment'

export function routePackage(
  value: string | undefined,
): [PackageKind, string] | null {
  if (!value) return null
  const index = value.indexOf('~')
  if (index < 0) return null
  const kind = value.slice(0, index)
  const identity = value.slice(index + 1)
  return (kind === 'formula' || kind === 'cask') && identity !== ''
    ? [kind, identity]
    : null
}

export function packageDeviceCsvState(
  item: Pick<
    FleetPackageDetail['devices'][number],
    'outdated' | 'currentVersion'
  >,
): string {
  const status = packageDeviceUpdateStatus(item)
  return status === 'unknown'
    ? 'Unknown'
    : status === 'outdated'
      ? 'Outdated'
      : 'Up to date'
}

/** The Packages list showing this package's kind. */
export function packagesListHref(
  kind: PackageKind,
  outdatedOnly: boolean,
): string {
  return consoleHref('packages', undefined, {
    kind: kind === 'cask' ? 'cask' : undefined,
    outdated: outdatedOnly ? 'true' : undefined,
  })
}

/** Packages with this package's presence and retained changes open. */
export function packageHistoryHref(
  kind: PackageKind,
  identity: string,
): string {
  return consoleHref('packages', undefined, {
    kind: kind === 'cask' ? 'cask' : undefined,
    packageKind: kind,
    packageIdentity: identity,
  })
}

function deviceHref(deviceId: string, returnTo: string): string | null {
  try {
    return deviceRecordHref('agent', deviceId, 'software', { returnTo })
  } catch {
    return null
  }
}

export function PackageDetailPage() {
  const selected = routePackage(useParams().packageId)
  if (selected === null)
    return (
      <ErrorState
        message="Invalid package route."
        action={<Link to={consoleHref('packages')}>Back to packages</Link>}
      />
    )
  return <PackageDetail kind={selected[0]} identity={selected[1]} />
}

function PackageDetail({
  kind,
  identity,
}: {
  readonly kind: PackageKind
  readonly identity: string
}) {
  const canOperate = useCapability('operations.create')
  const canReadAvailability = useCapability('catalogue.requests.read')
  const catalogueEnrichment = useCatalogueEnrichment()
  const [parameters] = useSearchParams()
  const outdatedOnly = parameters.get('outdated') === 'true'
  const source = parameters.get('returnTo')
  const backHref =
    source !== null && parsePath(source).pathname === consoleHref('packages')
      ? source
      : packagesListHref(kind, outdatedOnly)
  const query = useConsoleQuery<FleetPackageDetail>({
    key: `${kind}:${identity}:${outdatedOnly}`,
    load: () =>
      createOwnerApiClient().getFleetPackage(kind, identity, outdatedOnly),
    missing: 'The latest installations',
    count: (result) => result.devices.length,
  })
  const enrichment = catalogueEnrichment.get(
    catalogueEnrichmentKey(kind, identity),
  )
  return (
    <DetailPage
      eyebrow="Software"
      title={enrichment?.displayName ?? identity}
      description={enrichment?.description ?? undefined}
      actions={
        <>
          <Link
            className={actionClassName({ variant: 'outline' })}
            data-slot="button"
            to={backHref}
          >
            Back to packages
          </Link>
          <Link
            className={actionClassName({ variant: 'outline' })}
            data-slot="button"
            to={packageHistoryHref(kind, identity)}
          >
            Change history
          </Link>
          <RefreshButton onClick={query.reload} />
        </>
      }
      facts={
        <FactList
          label="Package facts"
          items={[
            { label: 'Kind', value: kind === 'cask' ? 'Cask' : 'Formula' },
            {
              label: 'Identity',
              value: (
                <IdentifierCopy value={identity} label="package identity" />
              ),
            },
            ...(enrichment?.globalPopularity == null
              ? []
              : [
                  {
                    label: 'Global popularity',
                    value: globalPopularityLabel(enrichment.globalPopularity),
                  },
                ]),
          ]}
        />
      }
    >
      <div className="packages-page">
        <p>
          Installed versions come from each device’s Homebrew inventory. The
          catalogue version is shown for comparison. This package identity does
          not identify an app or installer in another channel.
        </p>
        {kind === 'formula' && canOperate && (
          <LinuxFormulaPicker key={identity} identity={identity} />
        )}
        {kind === 'formula' && identity.startsWith('homebrew/core/') ? (
          <p>
            <Link
              to={consoleHref('version-locks', undefined, {
                formula: identity,
              })}
            >
              View version-lock evidence for this formula
            </Link>{' '}
            to see where an advisory version lock was compared with reported
            inventory.
          </p>
        ) : kind === 'formula' ? (
          <p>
            Version-lock drift is available only for explicitly identified
            Homebrew core formulae. This inventory identity is not one of them.
          </p>
        ) : null}
        <SoftwareSourceLinks
          source="packages"
          packageKind={kind}
          search={enrichment?.displayName ?? identity}
        />
        {canReadAvailability &&
          (/^[^/]+\/[^/]+\/[^/]+$/.test(identity) ? (
            <PackageAvailability
              key={kind + '~' + identity}
              kind={kind}
              identity={identity}
            />
          ) : (
            <p>
              Availability is unknown because this inventory record has no full
              tap and package name.
            </p>
          ))}
        <PackageCategories kind={kind} identity={identity} />
        <QueryBoundary
          state={query.state}
          subject="package installations"
          capability="fleet.read"
          onRetry={query.reload}
          empty={{ when: () => false, view: null }}
        >
          {(detail) => (
            <PackageInstallations detail={detail} outdatedOnly={outdatedOnly} />
          )}
        </QueryBoundary>
      </div>
    </DetailPage>
  )
}

// One tag identifies a build target, not every release that can use it.
// The embedded Homebrew list records platform availability without tags.
const bottleReleases = new Map([
  ['high_sierra', 'High Sierra 10.13'],
  ['mojave', 'Mojave 10.14'],
  ['catalina', 'Catalina 10.15'],
  ['big_sur', 'Big Sur 11'],
  ['monterey', 'Monterey 12'],
  ['ventura', 'Ventura 13'],
  ['sonoma', 'Sonoma 14'],
  ['sequoia', 'Sequoia 15'],
  ['tahoe', 'Tahoe 26'],
])

function bottleTarget(tag: string | null) {
  if (!tag) return ' (macOS version not reported)'
  if (tag === 'all') return ' (universal bottle)'
  const release = bottleReleases.get(tag.replace(/^arm64_/u, ''))
  return release ? ` (built for macOS ${release})` : ` (bottle tag ${tag})`
}

function PackageAvailability({
  kind,
  identity,
}: {
  readonly kind: PackageKind
  readonly identity: string
}) {
  const query = useConsoleQuery({
    key: `availability:${kind}:${identity}`,
    load: () =>
      createOwnerApiClient().availabilityBaseline.package(kind, identity),
    missing: 'The latest package availability',
  })
  // All matched platforms come from one list. Unmatched cells have no date.
  const sourceAsOf =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data.find((cell) => cell.sourceAsOf)?.sourceAsOf
      : undefined
  const states = {
    bottle: 'Prebuilt binary available',
    'no-bottle': 'No prebuilt binary',
    'hard-refused': 'Homebrew refuses installation',
    unknown: 'Unknown',
  }
  return (
    <Panel>
      <h2>Package availability</h2>
      {sourceAsOf && (
        <p>
          Homebrew list as of{' '}
          <Timestamp value={{ kind: 'rfc3339', value: sourceAsOf }} />
        </p>
      )}
      <p>
        The catalogue lists prebuilt binaries (bottles) by processor. A macOS
        version identifies the build target. Other versions may also use it.
      </p>
      <QueryBoundary
        state={query.state}
        subject="package availability"
        capability="catalogue.requests.read"
        onRetry={query.reload}
        empty={{
          when: (cells) => cells.every((cell) => cell.status === 'unknown'),
          view: (
            <DataEmptyState
              kind="no-data"
              subject="availability data for this package"
              description="The catalogue cannot tell whether Homebrew provides a prebuilt binary for any platform."
            />
          ),
        }}
      >
        {(cells) => (
          <FactList
            label="Availability by platform"
            items={cells.map((cell) => ({
              label: `${cell.platform === 'macos' ? 'macOS' : 'Linux'} · ${cell.architecture === 'arm64' ? 'ARM64' : 'x86_64'}`,
              value:
                states[cell.status] +
                (cell.freshnessState && cell.freshnessState !== 'fresh'
                  ? ` (${cell.freshnessState} list)`
                  : '') +
                (cell.platform === 'macos' && cell.status === 'bottle'
                  ? bottleTarget(cell.bottleTag)
                  : ''),
            }))}
          />
        )}
      </QueryBoundary>
    </Panel>
  )
}

function PackageInstallations({
  detail,
  outdatedOnly,
}: {
  readonly detail: FleetPackageDetail
  readonly outdatedOnly: boolean
}) {
  const [parameters, setParameters] = useSearchParams()
  const location = useLocation()
  const returnTo = `${location.pathname}${location.search}`
  const versionSummary = summarizePackageVersions(
    detail.devices,
    detail.truncated,
  )
  const search = parameters.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const sortKey =
    (
      [
        'deviceName',
        'installedVersions',
        'installation',
        'outdated',
        'currentVersion',
        'asOf',
      ] as const
    ).find((key) => key === parameters.get('sort')) ?? 'deviceName'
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
  const clearFilters = () => update({ search: null, outdated: null })
  const displayedDevices = [...detail.devices]
    .filter((item) => {
      const query = search.trim().toLocaleLowerCase()
      return (
        query === '' ||
        item.deviceName.toLocaleLowerCase().includes(query) ||
        item.deviceId.toLocaleLowerCase().includes(query)
      )
    })
    .sort((left, right) => {
      const sortValue = (item: (typeof detail.devices)[number]) =>
        sortKey === 'outdated'
          ? packageDeviceUpdateStatus(item)
          : String(item[sortKey] ?? '')
      const comparison = sortValue(left).localeCompare(
        sortValue(right),
        undefined,
        { numeric: true },
      )
      return sortDirection === 'ascending' ? comparison : -comparison
    })
  const columns: readonly TableColumn<
    FleetPackageDetail['devices'][number],
    typeof sortKey
  >[] = [
    {
      key: 'deviceName',
      header: 'Device',
      sortKey: 'deviceName',
      primary: true,
      render: (item) => (
        <span className="ui-machine-value">{item.deviceName}</span>
      ),
    },
    {
      key: 'deviceId',
      header: 'Device ID',
      render: (item) => (
        <IdentifierCopy value={item.deviceId} label="device ID" />
      ),
    },
    {
      key: 'installedVersions',
      header: 'Installed versions',
      sortKey: 'installedVersions',
      render: (item) => (
        <span className="ui-machine-value">
          {item.installedVersions.join(', ')}
        </span>
      ),
    },
    {
      key: 'installation',
      header: 'Installation',
      sortKey: 'installation',
      render: (item) =>
        item.installation === 'explicit' ? (
          <Badge tone="success" dot>
            Installation: explicit
          </Badge>
        ) : (
          <Badge tone="neutral" dot>
            Installation: dependency
          </Badge>
        ),
    },
    {
      key: 'outdated',
      header: 'State',
      sortKey: 'outdated',
      render: (item) => {
        const status = packageDeviceUpdateStatus(item)
        return (
          <Badge
            tone={
              status === 'outdated'
                ? 'warn'
                : status === 'current'
                  ? 'success'
                  : 'neutral'
            }
            dot
          >
            Update: {status === 'unknown' ? 'Unknown' : status}
          </Badge>
        )
      },
    },
    {
      key: 'currentVersion',
      header: 'Current version',
      sortKey: 'currentVersion',
      render: (item) =>
        item.currentVersion === null ? (
          'Not reported'
        ) : (
          <span className="ui-machine-value">{item.currentVersion}</span>
        ),
    },
    {
      key: 'asOf',
      header: 'Observed',
      sortKey: 'asOf',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.asOf }} />
      ),
    },
  ]
  return (
    <>
      {detail.truncated ? (
        <p role="status">
          Only the first {detail.devices.length} matching installations are
          shown.
        </p>
      ) : null}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Observed distribution</p>
            <h2 className="ui-panel__title">Installed versions</h2>
          </div>
        </header>
        <div className="packages-page__version-distribution">
          {versionSummary.installed.length === 0 ? (
            <p className="packages-page__version-status">
              No installed version reported
            </p>
          ) : (
            <ul>
              {versionSummary.installed.map((value) => (
                <li key={value.version}>
                  <span className="ui-machine-value">{value.version}</span>{' '}
                  <span className="ui-machine-value">
                    ({value.endpointCount})
                  </span>
                </li>
              ))}
            </ul>
          )}
          {versionSummary.current.length > 0 ? (
            <p>
              Catalogue current:{' '}
              {versionSummary.current.map((value, index) => (
                <span key={value.version}>
                  {index > 0 ? ' · ' : null}
                  <span className="ui-machine-value">{value.version}</span>{' '}
                  <span className="ui-machine-value">
                    ({value.endpointCount})
                  </span>
                </span>
              ))}
            </p>
          ) : null}
          {versionSummary.unknownCurrentEndpoints > 0 ? (
            <p className="packages-page__version-status">
              <span className="ui-machine-value">
                {versionSummary.unknownCurrentEndpoints}
              </span>{' '}
              device
              {versionSummary.unknownCurrentEndpoints === 1 ? '' : 's'} did not
              report a catalogue version.
            </p>
          ) : null}
          {versionSummary.truncated ? (
            <p className="packages-page__version-status">
              Only some devices are counted here; more may carry this package.
            </p>
          ) : null}
        </div>
      </Panel>
      <FilterBar
        label="Installation filters"
        activeFilters={[
          ...(search === ''
            ? []
            : [
                {
                  key: 'search',
                  label: `Search: ${search}`,
                  onRemove: () => update({ search: null }),
                },
              ]),
          ...(outdatedOnly
            ? [
                {
                  key: 'outdated',
                  label: 'Outdated installations only',
                  onRemove: () => update({ outdated: null }),
                },
              ]
            : []),
        ]}
        onClear={clearFilters}
      >
        <Field id="package-device-search" label="Search installations">
          <input
            value={searchDraft}
            onChange={(event) => {
              const next = event.currentTarget.value
              update({ search: next }, { replace: true, ...writeSearch(next) })
            }}
          />
        </Field>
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
        <Button
          variant="secondary"
          disabled={displayedDevices.length === 0}
          onClick={() =>
            downloadVisibleCSV(
              'package-installations-visible.csv',
              visibleCSV(
                [
                  'Device',
                  'Device ID',
                  'Installed versions',
                  'Installation',
                  'State',
                  'Current version',
                  'Observed',
                ],
                displayedDevices.map((item) => [
                  item.deviceName,
                  item.deviceId,
                  item.installedVersions.join(', '),
                  item.installation,
                  packageDeviceCsvState(item),
                  item.currentVersion,
                  item.asOf,
                ]),
              ),
            )
          }
        >
          Download visible CSV
        </Button>
      </FilterBar>
      <Table
        caption={`${detail.identity} installations`}
        columns={columns}
        rows={displayedDevices}
        rowKey={(item) => item.deviceId}
        rowHref={(item) => deviceHref(item.deviceId, returnTo)}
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
          search === '' && !outdatedOnly ? (
            <EmptyState title="No current installations found." />
          ) : (
            <DataEmptyState
              kind="no-matches"
              subject="installations"
              description="Installations outside these filters may still be reported."
              clearFiltersAction={
                <Button variant="secondary" size="sm" onClick={clearFilters}>
                  Show every installation
                </Button>
              }
            />
          )
        }
      />
    </>
  )
}
