import { NativeSelect } from '@m7kni/ui'
import './apps-catalogue.css'
import { useId, useState, type ReactNode } from 'react'
import { Link, useSearchParams, type NavigateOptions } from 'react-router'
import { useCapabilities, useCapability } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ColumnVisibilityMenu,
  DataEmptyState,
  FactList,
  Field,
  FilterBar,
  ListControls,
  ListPage,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  useColumnVisibility,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { consoleHref } from '../../lib/console-links'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import { GitAssignmentProposal } from '../code-ownership/GitAssignmentProposal'
import { OwnershipSummary } from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { GroupLinks } from '../library-assignments/AssignedGroups'
import {
  appBlockHref,
  blockableBundleId,
  canDraftGroupAppBlock,
} from '../mdm-configuration/app-block'
import { SoftwareSourceLinks } from '../packages/SoftwareSourceLinks'
import {
  AppConfigurations,
  SavedGroupConfigurationCoverage,
} from './AppConfigurations'
import { AssignmentDeviceLicences } from './AssignmentDeviceLicences'
import {
  AutomaticUpdatesHelp,
  AutomaticUpdatesSelect,
  ConfirmAutomaticUpdates,
  groupUpdateReach,
} from './AutomaticUpdatesSelect'
import { DeviceAssignmentEditor } from './DeviceAssignmentEditor'
import { GroupConfigurationChoices } from './GroupConfigurationChoices'
import { appConfigurationHref, ManagedAppEvidence } from './ManagedAppEvidence'
import {
  ManagedAppRemoval,
  ManagedAppRemovalOutcome,
} from './ManagedAppRemoval'
import { countsText } from '../library-assignments/assigned-groups'
import {
  assignedFromIds,
  sameGroups,
} from '../library-assignments/group-directory'
import { GroupChecklist } from '../library-assignments/GroupChecklist'
import {
  useGroupDirectory,
  type GroupDirectoryState,
} from '../library-assignments/use-group-directory'
import {
  assignmentFor,
  type AppsAssignedGroup,
  type AppsAssignmentRead,
  type AutomaticUpdates,
  type InstalledApps,
  type AppsCatalogueAPI,
  type AppsCatalogueLibrary,
  type AppsCatalogueRead,
  type AppsCatalogueRow,
  type AppsCatalogueSnapshot,
  type CatalogueIOSApp,
  type GroupConfigurationEdit,
} from './apps-catalogue-api'
import {
  UnsavedQuery,
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'

// Recorded observations only. No freshness threshold, availability,
// reservation or installation claim is made from these rows.
function count(value: number | null) {
  return value === null ? 'Unknown' : String(value)
}
function flag(value: boolean | null) {
  return value === null ? 'Unknown' : value ? 'Yes' : 'No'
}

// The assignment columns key off synthetic fields so the table can address them.
type AssetRow = AppsCatalogueRow & {
  readonly unitId: string
  readonly appName: string | null
  readonly groups: null
  readonly deployment: null
  readonly details: null
}

export interface AssetAssignmentView {
  /** Null while loading or when the assignments could not be read. */
  readonly read: AppsAssignmentRead | null
  /** The first assignment read has not answered yet. */
  readonly loading?: boolean
  readonly directory: GroupDirectoryState
  readonly canEdit: boolean
  readonly canRemove?: boolean
  readonly readOnlyReason?: string
  readonly onOpen: (asset: AssetKey) => void
}
export interface AssetKey {
  readonly unitId: string
  readonly adamId: string
  readonly pricingParam: string
}

/** The deployed, pending and failed words for one asset's licences. */
export function licenceCountsText(
  counts: { deployed: number; pending: number; failed: number } | undefined,
): string {
  return counts === undefined ? 'Unavailable' : countsText(counts)
}

const assetSortKeys = [
  'adamId',
  'bundleIdentifier',
  'pricingParam',
  'productType',
  'assignedCount',
] as const
type AssetSortKey = (typeof assetSortKeys)[number]

/** How the operator narrowed and ordered the recorded assets. */
export interface AssetListView {
  readonly columns?: readonly TableColumn<AssetRow, AssetSortKey>[]
  readonly search: string
  readonly sort: TableSort<AssetSortKey> | null
  readonly onSortChange?: (sort: TableSort<AssetSortKey>) => void
}

/** The recorded rows the search keeps, in the chosen order or as recorded. */
export function visibleAssets<
  Row extends AppsCatalogueRow & { readonly appName?: string | null },
>(
  rows: readonly Row[],
  { search, sort }: Pick<AssetListView, 'search' | 'sort'>,
): readonly Row[] {
  const needle = search.trim().toLocaleLowerCase()
  const kept =
    needle === ''
      ? rows
      : rows.filter((row) =>
          [
            row.appName ?? '',
            row.adamId,
            row.bundleIdentifier ?? '',
            row.pricingParam,
            row.productType ?? '',
            ...(row.supportedPlatforms ?? []),
          ].some((value) => value.toLocaleLowerCase().includes(needle)),
        )
  if (sort === null) return kept
  // A value Apple did not report sorts last in either direction.
  return [...kept].sort((left, right) => {
    const a = left[sort.key]
    const b = right[sort.key]
    if (a === null || b === null) return Number(a === null) - Number(b === null)
    const comparison = String(a).localeCompare(String(b), undefined, {
      numeric: true,
    })
    return sort.direction === 'ascending' ? comparison : -comparison
  })
}

function assetFilterParameters(view?: AssetListView) {
  return {
    search: view?.search || undefined,
    sort: view?.sort?.key,
    direction:
      view?.sort == null
        ? undefined
        : view.sort.direction === 'descending'
          ? 'desc'
          : 'asc',
  }
}

function appReportHref(app: CatalogueIOSApp, view?: AssetListView) {
  return consoleHref('mdm-apps-catalogue', undefined, {
    app: app.id,
    ...assetFilterParameters(view),
  })
}

function recordedAssetObservation(read: AppsCatalogueRead, key: AssetKey) {
  const asset = read.libraries.find(
    (library) => library.unitId === key.unitId,
  )?.asset
  if (asset === undefined || asset.snapshot === null) return null
  const { snapshot } = asset
  const row = snapshot.rows.find(
    (candidate) =>
      candidate.adamId === key.adamId &&
      candidate.pricingParam === key.pricingParam,
  )
  return row === undefined ? null : { row, snapshot, asset }
}

/** The recorded asset a link names, or null when no recorded page holds it. */
export function recordedAsset(
  read: AppsCatalogueRead,
  key: AssetKey,
): AssetKey | null {
  return recordedAssetObservation(read, key) === null ? null : key
}

const licenceNote =
  'Counts are licences per device or Managed Apple Account. Deployed means Apple confirmed the licence assignment, not that the app is installed.'

const baseColumns: readonly TableColumn<AssetRow, AssetSortKey>[] = [
  {
    key: 'adamId',
    header: 'App / Adam ID',
    sortKey: 'adamId',
    primary: true,
    render: (row) => (
      <>
        <strong>
          {row.appName ?? row.bundleIdentifier ?? row.productType ?? 'Asset'}
        </strong>
        <span className="apps-catalogue__asset-id ui-machine-value">
          {row.adamId}
        </span>
      </>
    ),
  },
  {
    key: 'bundleIdentifier',
    header: 'Bundle ID',
    sortKey: 'bundleIdentifier',
    render: (r: AppsCatalogueRow) => r.bundleIdentifier ?? 'Unverified',
  },
  {
    key: 'pricingParam',
    header: 'Pricing',
    sortKey: 'pricingParam',
    render: (r: AppsCatalogueRow) => r.pricingParam,
  },
  {
    key: 'productType',
    header: 'Product type',
    sortKey: 'productType',
    render: (r: AppsCatalogueRow) => r.productType ?? 'Unknown',
  },
  {
    key: 'supportedPlatforms',
    header: 'Platforms',
    render: (r: AppsCatalogueRow) =>
      r.supportedPlatforms === null
        ? 'Unknown'
        : r.supportedPlatforms.join(', ') || 'None reported',
  },
  {
    key: 'iosQualified',
    header: 'iOS app',
    render: (r: AppsCatalogueRow) => (r.iosQualified ? 'Yes' : 'No'),
  },
  {
    key: 'deviceAssignable',
    header: 'Device assignable',
    render: (r: AppsCatalogueRow) => flag(r.deviceAssignable),
  },
  {
    key: 'assignedCount',
    header: 'Assigned (reported)',
    sortKey: 'assignedCount',
    initialDirection: 'descending',
    render: (r: AppsCatalogueRow) => count(r.assignedCount),
  },
  {
    key: 'licences',
    header: 'Licences (reported)',
    render: licenceCapacity,
  },
]

function assetColumns(
  assignments: AssetAssignmentView | undefined,
): readonly TableColumn<AssetRow, AssetSortKey>[] {
  if (assignments === undefined) return baseColumns
  const unread = assignments.loading === true ? 'Loading' : 'Unavailable'
  return [
    ...baseColumns,
    {
      key: 'groups',
      header: 'Assigned groups',
      render: (row) => {
        const found = assignmentFor(assignments.read, row)
        if (found === null) return unread
        if (assignments.directory.kind !== 'loaded')
          return found.groups.length === 0
            ? 'No groups'
            : `${found.groups.length} ${found.groups.length === 1 ? 'group' : 'groups'}`
        return (
          <GroupLinks
            groups={assignedFromIds(
              found.groups.map((group) => group.groupId),
              assignments.directory.directory,
            )}
          />
        )
      },
    },
    {
      key: 'deployment',
      header: 'Licence assignment results',
      render: (row) => {
        const found = assignmentFor(assignments.read, row)
        return found === null ? unread : licenceCountsText(found.counts)
      },
    },
    {
      key: 'details',
      header: 'Details',
      hideable: false,
      render: (row) => (
        <Button
          variant="secondary"
          size="sm"
          onClick={() => assignments.onOpen(row)}
        >
          View details
          <span className="sr-only">
            {' '}
            for asset {row.adamId}, pricing {row.pricingParam}
          </span>
        </Button>
      ),
    },
  ]
}

/** Where the recorded page came from, with pages counted from one. */
function sourceText(source: AppsCatalogueSnapshot['source']): string {
  const page =
    source.totalPages === 0
      ? 'no pages'
      : `page ${source.pageIndex + 1} of ${source.totalPages}`
  return `Source: library ${source.libraryUid}, ${source.selection} selection, ${page}, version ${source.versionId}.`
}

function AssetObservation({
  library,
  distinguishLibrary,
  names,
  assignments,
  view = { search: '', sort: null },
}: {
  readonly library: AppsCatalogueLibrary
  readonly distinguishLibrary: boolean
  readonly names: ReadonlyMap<string, string | null>
  readonly assignments?: AssetAssignmentView
  readonly view?: AssetListView
}) {
  const { coverage, latestAttempt, snapshot } = library.asset
  const libraryName = library.displayName ?? 'Unnamed Apps and Books location'
  // Names may repeat or be missing. Keep the heading friendly, but give each
  // landmark and table a stable reference when more than one library is shown.
  const observationLabel = distinguishLibrary
    ? `${libraryName} (library ${library.unitId})`
    : libraryName
  return (
    <section
      aria-label={`Asset observation for ${observationLabel}`}
      className="apps-catalogue__assets"
    >
      <header
        className="ui-panel__header"
        style={{
          flexWrap: 'wrap',
          gap: 'var(--space-2)',
          overflowWrap: 'anywhere',
        }}
      >
        <h2 className="apps-catalogue__config-heading" title={library.unitId}>
          {libraryName}
        </h2>
        {snapshot !== null || latestAttempt?.outcome === 'unavailable' ? (
          <div
            className="ui-panel__actions"
            style={{ flexWrap: 'wrap', gap: 'var(--space-2)', minWidth: 0 }}
          >
            {latestAttempt?.outcome === 'unavailable' ? (
              <span>
                <Badge tone="warn">Latest refresh unavailable</Badge>{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: latestAttempt.at }}
                />
              </span>
            ) : null}
            {snapshot === null ? null : (
              <>
                <span>
                  Apps and Books snapshot · Recorded{' '}
                  <Timestamp
                    value={{ kind: 'rfc3339', value: snapshot.recordedAt }}
                  />
                </span>
                {coverage === 'partial' ? (
                  <Badge tone="info">Partial</Badge>
                ) : null}
                <details>
                  <summary>Observation source</summary>
                  <p>{sourceText(snapshot.source)}</p>
                </details>
              </>
            )}
          </div>
        ) : null}
      </header>
      {snapshot === null ? (
        <DataEmptyState
          kind="no-data"
          subject="Asset observation"
          description="No asset observation is recorded for this library. This is not an empty catalogue."
        />
      ) : (
        <Table
          caption={`Recorded assets for ${observationLabel}`}
          columns={view.columns ?? assetColumns(assignments)}
          rows={visibleAssets(
            snapshot.rows.map((row): AssetRow => ({
              ...row,
              unitId: library.unitId,
              appName: row.iosQualified
                ? (names.get(row.adamId) ?? null)
                : null,
              groups: null,
              deployment: null,
              details: null,
            })),
            view,
          )}
          density="dense"
          layout="cards"
          sort={view.sort}
          onSortChange={view.onSortChange}
          rowKey={(r) => `${r.adamId}\u0000${r.pricingParam}`}
          empty={
            snapshot.rows.length === 0
              ? 'The recorded page reported no assets.'
              : 'No asset on the recorded page matches the search.'
          }
        />
      )}
    </section>
  )
}

function licenceCapacity(row: AppsCatalogueRow): string {
  const { licences } = row
  return licences.kind === 'unlimited'
    ? 'Unlimited'
    : `Available ${count(licences.availableCount)} · Total ${count(licences.totalCount)} · Retired ${count(licences.retiredCount)}`
}

function IOSApps({
  read,
  view,
  canBlock,
}: {
  readonly read: AppsCatalogueRead
  readonly view?: AssetListView
  readonly canBlock: boolean
}) {
  const filters = assetFilterParameters(view)
  const byStoreID = new Map<
    string,
    {
      library: AppsCatalogueLibrary
      snapshot: AppsCatalogueSnapshot
      row: AppsCatalogueRow
    }[]
  >()
  for (const library of read.libraries) {
    const snapshot = library.asset.snapshot
    if (snapshot === null) continue
    for (const row of snapshot.rows) {
      if (!row.iosQualified) continue
      const observations = byStoreID.get(row.adamId) ?? []
      observations.push({ library, snapshot, row })
      byStoreID.set(row.adamId, observations)
    }
  }
  const hasPages = read.libraries.some(({ asset }) => asset.snapshot !== null)
  const incomplete = read.libraries.some(
    ({ asset }) =>
      asset.coverage !== 'complete' ||
      asset.latestAttempt?.outcome === 'unavailable',
  )
  const sourceName = (app: CatalogueIOSApp) =>
    app.source === 'app-store' ? 'App Store' : 'Custom app'
  const needle = (view?.search ?? '').trim().toLowerCase()
  const rows = read.iosApps
    .filter(
      (app) =>
        [
          app.displayName,
          app.identifier,
          sourceName(app),
          app.appStoreId,
          app.bundleId,
        ].some((value) => value?.toLowerCase().includes(needle)) ||
        (app.appStoreId !== null &&
          byStoreID
            .get(app.appStoreId)
            ?.some(({ row }) =>
              row.bundleIdentifier?.toLowerCase().includes(needle),
            )),
    )
    .map((app) => ({ ...app, platform: 'iPhone or iPad', assignment: null }))
  return (
    <section>
      <h2 className="apps-catalogue__config-heading">iPhone and iPad apps</h2>
      <Table
        caption="Configured iPhone and iPad apps"
        layout="cards"
        rows={rows}
        rowKey={(app) => app.id}
        rowHref={appConfigurationHref}
        columns={[
          {
            key: 'identifier',
            header: 'App',
            primary: true,
            render: (app) => app.displayName ?? app.identifier,
          },
          { key: 'source', header: 'Source', render: sourceName },
          {
            key: 'platform',
            header: 'Platform',
            render: (app) => app.platform,
          },
          {
            key: 'assignment',
            header: 'Assignment',
            render: (app) => (
              <Link to={appConfigurationHref(app)}>Assigned declaration</Link>
            ),
          },
          {
            key: 'appStoreId',
            header: 'Latest licence observation',
            render: (app) => {
              if (app.appStoreId === null) return 'No App Store ID to match'
              const observations = byStoreID.get(app.appStoreId)
              if (observations === undefined) {
                if (read.status === 'no-library')
                  return 'No Apps and Books library registered'
                if (!hasPages) return 'No recorded asset pages to check'
                return incomplete
                  ? 'No matching asset on the recorded pages; coverage is incomplete or the latest refresh failed.'
                  : 'No matching asset on the recorded pages.'
              }
              const latest = observations.reduce(
                (current, { snapshot }) =>
                  Date.parse(snapshot.recordedAt) > Date.parse(current)
                    ? snapshot.recordedAt
                    : current,
                observations[0]!.snapshot.recordedAt,
              )
              return (
                <>
                  <Timestamp value={{ kind: 'rfc3339', value: latest }} />
                  <details>
                    <summary>Licence records ({observations.length})</summary>
                    <ul>
                      {observations.map(({ library, snapshot, row }) => {
                        const { libraryUid } = snapshot.source
                        const name = library.displayName?.trim()
                        const sharedName =
                          name &&
                          observations.some(
                            (other) =>
                              other.library.unitId !== library.unitId &&
                              other.library.displayName?.trim() === name,
                          )
                        const label = sharedName
                          ? `${name} (library ${libraryUid})`
                          : name || libraryUid
                        return (
                          <li
                            key={JSON.stringify([
                              library.unitId,
                              row.pricingParam,
                            ])}
                          >
                            <Link
                              title={libraryUid}
                              to={consoleHref('mdm-apps-catalogue', undefined, {
                                unit: library.unitId,
                                asset: row.adamId,
                                pricing: row.pricingParam,
                                ...filters,
                              })}
                            >
                              {label} ({row.pricingParam})
                            </Link>
                            : {licenceCapacity(row)} · Assigned{' '}
                            {count(row.assignedCount)}
                            {' · '}
                            <Timestamp
                              value={{
                                kind: 'rfc3339',
                                value: snapshot.recordedAt,
                              }}
                            />
                            {library.asset.latestAttempt?.outcome ===
                            'unavailable'
                              ? ' · Latest refresh unavailable'
                              : null}
                            {library.asset.coverage === 'partial'
                              ? ' · Partial'
                              : null}
                          </li>
                        )
                      })}
                    </ul>
                  </details>
                </>
              )
            },
          },
          {
            key: 'id',
            header: 'Device reports',
            render: (app) => (
              <Link to={appReportHref(app, view)}>View report history</Link>
            ),
          },
          ...(canBlock
            ? [
                {
                  key: 'bundleId' as const,
                  header: 'Block app',
                  render: (app: CatalogueIOSApp) => {
                    // Only a declaration that names its bundle ID gives an exact app.
                    if (app.bundleId === null)
                      return 'Not available: this declaration names no bundle ID'
                    if (!blockableBundleId(app.bundleId))
                      return 'Not available: this identifier cannot block a single app'
                    return (
                      <Link to={appBlockHref(app.bundleId)}>Block app</Link>
                    )
                  },
                } satisfies TableColumn<CatalogueIOSApp>,
              ]
            : []),
        ]}
        empty={
          read.iosApps.length === 0
            ? 'No managed app declarations are assigned to iPhone or iPad.'
            : 'No iPhone or iPad app matches the search.'
        }
      />
    </section>
  )
}

export function AppsCatalogueObservation({
  read,
  assignments,
  view,
  registerAction,
  canBlock = false,
}: {
  readonly read: AppsCatalogueRead
  readonly assignments?: AssetAssignmentView
  readonly view?: AssetListView
  /** Where a location is registered, for a session that may register one. */
  readonly registerAction?: ReactNode
  readonly canBlock?: boolean
}) {
  // Keep libraries with recorded rows first without reshuffling them on search.
  const hasRows = (library: AppsCatalogueLibrary) =>
    (library.asset.snapshot?.rows.length ?? 0) > 0
  const libraries = [...read.libraries].sort(
    (left, right) => Number(hasRows(right)) - Number(hasRows(left)),
  )

  const configured = <IOSApps read={read} view={view} canBlock={canBlock} />
  // A name belongs to a qualifying App Store asset only when its recorded
  // declaration uses the same Store ID and known names agree.
  const names = new Map<string, string | null>()
  for (const app of read.iosApps) {
    const name = app.displayName?.trim()
    if (app.source !== 'app-store' || app.appStoreId === null || !name) continue
    const prior = names.get(app.appStoreId)
    names.set(
      app.appStoreId,
      prior === undefined || prior === name ? name : null,
    )
  }
  return (
    <>
      {read.iosApps.length > 0 ? configured : null}
      {libraries.map((library) => (
        <section key={library.unitId}>
          <AssetObservation
            library={library}
            distinguishLibrary={libraries.length > 1}
            names={names}
            assignments={assignments}
            view={view}
          />
          <section
            aria-label={`Metadata observation for library ${library.unitId}`}
          >
            <h3>Metadata</h3>
            <p>No metadata observation is recorded.</p>
          </section>
        </section>
      ))}
      {read.iosApps.length === 0 ? configured : null}
      {read.status === 'no-library' ? (
        <DataEmptyState
          kind="no-data"
          subject="Apps and Books library"
          description="No Apps and Books library is registered. This is not an empty catalogue."
          action={registerAction}
        />
      ) : null}
    </>
  )
}

function AssetReportLinks({
  catalogue,
  asset,
  view,
}: {
  readonly catalogue: AppsCatalogueRead
  readonly asset: AssetKey
  readonly view?: AssetListView
}) {
  const observation = recordedAssetObservation(catalogue, asset)
  if (observation === null) return null
  const { row, snapshot, asset: source } = observation
  const declarations = row.iosQualified
    ? catalogue.iosApps.filter(
        (app) => app.source === 'app-store' && app.appStoreId === row.adamId,
      )
    : []
  return (
    <>
      <p>
        Apps and Books observation. {sourceText(snapshot.source)} Recorded{' '}
        <Timestamp value={{ kind: 'rfc3339', value: snapshot.recordedAt }} />
        {source.coverage === 'partial' ? <> · Partial observation</> : null}
        {source.latestAttempt?.outcome === 'unavailable' ? (
          <>
            {' · Latest refresh unavailable '}
            <Timestamp
              value={{ kind: 'rfc3339', value: source.latestAttempt.at }}
            />
          </>
        ) : null}
      </p>
      {!row.iosQualified ? (
        <p>This asset is not identified as an iPhone or iPad app.</p>
      ) : declarations.length === 0 ? (
        <p>No managed iPhone or iPad app in this read has this App Store ID.</p>
      ) : (
        <>
          <p>
            Managed app declarations with this App Store ID. The match
            identifies the store app, not a delivery, version or installation.
          </p>
          <ul>
            {declarations.map((app) => (
              <li key={app.id}>
                <Link to={appReportHref(app, view)}>
                  Report history for {app.displayName ?? app.identifier}
                </Link>
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  )
}

/** The asset's detail: its licence counts and its group assignment, edited here. */
export function AssetDetails({
  asset,
  assignments,
  api,
  onSaved,
  catalogue,
  catalogueCurrent = false,
  view,
  deviceTarget,
  canReadConfigurations = false,
}: {
  readonly asset: AssetKey
  readonly assignments: AssetAssignmentView
  readonly api: AppsCatalogueAPI
  readonly onSaved: () => void
  readonly catalogue?: AppsCatalogueRead
  readonly catalogueCurrent?: boolean
  readonly view?: AssetListView
  readonly deviceTarget?: string | undefined
  readonly canReadConfigurations?: boolean
}) {
  const found = assignmentFor(assignments.read, asset)
  const assigned = found?.groups.map((group) => group.groupId) ?? []
  const recorded =
    catalogue === undefined ? null : recordedAssetObservation(catalogue, asset)
  const supportedApp =
    recorded?.row.productType === 'App' &&
    (recorded.row.supportedPlatforms ?? []).some(
      (platform) => platform === 'iOS' || platform === 'macOS',
    )
  const configurationBundle = supportedApp
    ? recorded.row.bundleIdentifier
    : null
  const licenceEligible =
    supportedApp &&
    recorded.row.deviceAssignable === true &&
    recorded.row.revocable === true &&
    recorded.asset.latestAttempt?.outcome === 'recorded' &&
    /^[1-9][0-9]*$/.test(asset.adamId)
  return (
    <>
      <FactList
        label={`Asset ${asset.adamId} facts`}
        items={[
          { label: 'Adam ID', value: asset.adamId },
          ...(recorded === null
            ? []
            : [
                {
                  label: 'Bundle ID',
                  value: recorded.row.bundleIdentifier ?? 'Unverified',
                },
              ]),
          { label: 'Pricing', value: asset.pricingParam },
          {
            label: 'Licence assignment results',
            value:
              found === null && assignments.loading === true
                ? 'Loading'
                : licenceCountsText(found?.counts),
          },
        ]}
      />
      <p>{licenceNote}</p>
      {catalogue === undefined ? null : (
        <AssetReportLinks catalogue={catalogue} asset={asset} view={view} />
      )}
      <p>
        Selecting groups does not grant a licence. If you choose to allocate
        licences, BrewMDM requests them and waits for Apple to confirm. With
        allocation off, the assignment uses only existing licences. Required
        apps install automatically on eligible devices with a licence. Optional
        apps need a management app for self-service.
      </p>
      {found === null ? null : (
        <OwnedGroups
          groups={found.groups}
          assignments={assignments}
          onSuspended={onSaved}
        />
      )}
      {found === null && assignments.loading === true ? (
        <p role="status">Loading the groups this asset is assigned to</p>
      ) : found === null ? (
        <p role="alert">
          Assignments could not be read, so they cannot be edited here.
        </p>
      ) : (
        <AssetGroupLicenceEditor
          key={JSON.stringify([
            asset.unitId,
            asset.adamId,
            asset.pricingParam,
            assigned,
            found.allocateDeviceLicences,
            found.groups.map((group) => [
              group.installMode,
              group.removeOnUnassign,
              group.removeOnUnenrol,
              group.automaticUpdates,
              group.owned?.ownership.state,
            ]),
          ])}
          assigned={assigned}
          locked={found.groups.filter(codeOwned).map((group) => group.groupId)}
          removalGroups={found.groups
            .filter((group) => group.removeOnUnassign)
            .map((group) => group.groupId)}
          unenrolGroups={found.groups
            .filter((group) => group.removeOnUnenrol)
            .map((group) => group.groupId)}
          app={asset.adamId}
          readInstalledApps={async () =>
            (await api.readAssignmentDevices(asset, null)).installedApps
          }
          savedUpdates={
            new Map(
              found.groups.map((group) => [
                group.groupId,
                group.automaticUpdates,
              ]),
            )
          }
          assignments={assignments}
          eligible={licenceEligible}
          managed={found.allocateDeviceLicences === true}
          canDefaultAllocation={
            catalogueCurrent &&
            assigned.length === 0 &&
            found.allocateDeviceLicences === undefined
          }
          initialMode={
            found.groups.every((group) => group.installMode === 'required')
              ? 'required'
              : found.groups.every((group) => group.installMode === 'optional')
                ? 'optional'
                : 'mixed'
          }
          configuration={
            canReadConfigurations && configurationBundle !== null
              ? {
                  api,
                  asset,
                  bundle: configurationBundle,
                  reloadAssignments: onSaved,
                }
              : undefined
          }
          onSave={async (
            groupIds,
            allocate,
            mode,
            remove,
            unenrol,
            choices,
            updates,
          ) => {
            await api.replaceAssignment(
              asset,
              groupIds,
              allocate,
              mode,
              remove,
              unenrol,
              choices,
              updates,
            )
            onSaved()
          }}
        />
      )}
      {canReadConfigurations && configurationBundle !== null ? (
        <SavedGroupConfigurationCoverage
          api={api}
          bundle={configurationBundle}
          savedGroupIds={
            assignments.canEdit && found !== null ? assigned : null
          }
        />
      ) : null}
      {deviceTarget !== undefined ? (
        <DeviceAssignmentEditor
          key={JSON.stringify([
            deviceTarget,
            asset.unitId,
            asset.adamId,
            asset.pricingParam,
          ])}
          asset={asset}
          enrolmentId={deviceTarget}
          eligible={licenceEligible}
          api={api}
          onSaved={onSaved}
        />
      ) : null}
      <AssignmentDeviceLicences
        key={JSON.stringify([
          asset.unitId,
          asset.adamId,
          asset.pricingParam,
          assignments.read?.asOf,
        ])}
        asset={asset}
        api={api}
      />
    </>
  )
}

const codeOwned = (group: AppsAssignedGroup) =>
  group.owned?.ownership.state === 'code-owned'

/** The groups Git assigns, with the reason they are read-only. */
function OwnedGroups({
  groups,
  assignments,
  onSuspended,
}: {
  readonly groups: readonly AppsAssignedGroup[]
  readonly assignments: AssetAssignmentView
  readonly onSuspended: () => void
}) {
  const names = new Map<string, string>(
    assignments.directory.kind === 'loaded'
      ? assignments.directory.directory.groups.map(({ id, name }) => [id, name])
      : [],
  )
  return groups.map(({ groupId, owned }) =>
    owned === undefined ? null : (
      <section key={groupId}>
        <h3>{names.get(groupId) ?? groupId}</h3>
        <OwnershipSummary ownership={owned.ownership} />
        {owned.ownership.state === 'code-owned' && (
          <GitAssignmentProposal
            key={owned.assignmentId}
            resource="app-store-assignments"
            id={owned.assignmentId}
          />
        )}
        <OwnershipSuspension
          resourceClass="app_store_assignment"
          resourceId={owned.assignmentId}
          ownership={owned.ownership}
          onSuspended={onSuspended}
        />
      </section>
    ),
  )
}

function AssetGroupLicenceEditor({
  assigned,
  locked,
  removalGroups,
  unenrolGroups,
  savedUpdates,
  app,
  readInstalledApps,
  assignments,
  eligible,
  managed,
  canDefaultAllocation,
  initialMode,
  configuration,
  onSave,
}: {
  readonly assigned: readonly string[]
  /** Groups whose assignment Git owns. */
  readonly locked: readonly string[]
  readonly removalGroups: readonly string[]
  readonly unenrolGroups: readonly string[]
  readonly savedUpdates: ReadonlyMap<string, AutomaticUpdates>
  readonly app: string
  readonly readInstalledApps: () => Promise<InstalledApps>
  readonly assignments: AssetAssignmentView
  readonly eligible: boolean
  readonly managed: boolean
  readonly canDefaultAllocation: boolean
  readonly initialMode: 'required' | 'optional' | 'mixed'
  readonly configuration:
    | {
        readonly api: AppsCatalogueAPI
        readonly asset: AssetKey
        readonly bundle: string
        readonly reloadAssignments: () => void
      }
    | undefined
  readonly onSave: (
    groups: readonly string[],
    allocate: boolean | undefined,
    mode: 'required' | 'optional' | undefined,
    remove: readonly string[] | undefined,
    unenrol: readonly string[] | undefined,
    choices: readonly GroupConfigurationEdit[] | undefined,
    updates: ReadonlyMap<string, AutomaticUpdates>,
  ) => Promise<void>
}) {
  const licenceHelp = useId()
  const [mode, setMode] = useState(initialMode)
  const [allocationChoice, setAllocationChoice] = useState<boolean>()
  // Only an untouched choice follows the install mode. A saved choice is not a default.
  const defaultAllocate =
    canDefaultAllocation &&
    assignments.canEdit &&
    eligible &&
    mode === 'required'
  const allocate = allocationChoice ?? (managed || defaultAllocate)
  const [saving, setSaving] = useState(false)
  useBusyOverlay(saving)
  const [remove, setRemove] = useState(removalGroups)
  const [unenrol, setUnenrol] = useState(unenrolGroups)
  // Only choices that differ from what is saved; a new group starts always on.
  const [updates, setUpdates] = useState<ReadonlyMap<string, AutomaticUpdates>>(
    () => new Map(),
  )
  function chooseUpdates(groupId: string, choice?: AutomaticUpdates) {
    setUpdates((prior) => {
      const next = new Map(prior)
      if (
        choice === undefined ||
        choice === (savedUpdates.get(groupId) ?? 'always-on')
      )
        next.delete(groupId)
      else next.set(groupId, choice)
      return next
    })
  }
  const [confirmation, setConfirmation] = useState<{
    readonly devices: number
    readonly answer: (confirmed: boolean) => void
  } | null>(null)
  /** Asks first when a new choice changes apps that devices already have. */
  async function confirmUpdates(groups: readonly string[]): Promise<boolean> {
    const changed = new Map(
      groups
        .filter((id) => updates.has(id) || !savedUpdates.has(id))
        .map((id) => [id, updates.get(id) ?? 'always-on'] as const),
    )
    if (changed.size === 0) return true
    const devices = groupUpdateReach(await readInstalledApps(), changed)
    if (devices === 0) return true
    const confirmed = await new Promise<boolean>((answer) =>
      setConfirmation({ devices, answer }),
    )
    setConfirmation(null)
    return confirmed
  }
  const [choosing, setChoosing] = useState(false)
  const [drafts, setDrafts] = useState<
    ReadonlyMap<string, GroupConfigurationEdit>
  >(() => new Map())
  const [choiceRefresh, setChoiceRefresh] = useState(0)
  const [choiceConflict, setChoiceConflict] = useState(false)
  const configurationChanged = configuration !== undefined && drafts.size > 0
  function updateDraft(groupId: string, edit?: GroupConfigurationEdit) {
    setDrafts((prior) => {
      const next = new Map(prior)
      if (
        edit?.configuration !== undefined ||
        edit?.credentialRefs !== undefined
      )
        next.set(groupId, edit)
      else next.delete(groupId)
      return next
    })
  }
  const removalChanged = !sameGroups(remove, removalGroups)
  const unenrolChanged = !sameGroups(unenrol, unenrolGroups)
  // The group selection registers itself in GroupChecklist.
  useUnsavedChanges(
    configurationChanged ||
      removalChanged ||
      unenrolChanged ||
      updates.size > 0 ||
      mode !== initialMode ||
      (allocationChoice !== undefined && allocationChoice !== managed),
  )
  const savedGroups =
    assignments.directory.kind === 'loaded'
      ? assignedFromIds(assigned, assignments.directory.directory)
      : []
  return (
    <>
      <label>
        Install mode for selected groups
        <NativeSelect
          value={mode}
          disabled={!assignments.canEdit || saving || locked.length > 0}
          onChange={(event) => {
            const value = event.target.value
            if (
              value === 'optional' ||
              value === 'required' ||
              value === 'mixed'
            )
              setMode(value)
          }}
        >
          {initialMode === 'mixed' ? (
            <option value="mixed">
              Keep existing modes and require new groups
            </option>
          ) : null}
          <option value="required">Required</option>
          <option value="optional">Optional</option>
        </NativeSelect>
      </label>
      {locked.length > 0 ? (
        <p className="m-0 text-sm text-ink-muted">
          One install mode applies to every selected group. Git manages at least
          one of them, so the mode cannot change here.
        </p>
      ) : null}
      {eligible || managed ? (
        <div>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={allocate}
              aria-describedby={licenceHelp}
              disabled={
                !assignments.canEdit || saving || (!eligible && !allocate)
              }
              onChange={(event) => setAllocationChoice(event.target.checked)}
            />
            Allocate licences for these groups
          </label>
          <p id={licenceHelp} className="m-0 text-sm text-ink-muted">
            Requests a licence for each eligible device. On iPhone and iPad with
            User Enrolment, devices with the same Managed Apple Account share
            one licence for this app. BrewMDM releases licences it allocated
            when no assignment needs them.
          </p>
        </div>
      ) : null}
      {savedGroups.length > 0 &&
      (assignments.canRemove === true || removalGroups.length > 0) ? (
        <fieldset className="m-0 flex flex-col gap-2 border border-border p-4">
          <legend className="px-1 text-sm font-semibold">
            Remove when unassigned
          </legend>
          <p className="m-0 text-sm text-ink-muted">
            Off for new assignments. For a command-installed app, an authorised
            withdrawal or static roster edit can request uninstall when nothing
            else covers the app. When a group’s rule stops matching a device,
            the next scheduled evaluation requests it without anyone acting.
            Uninstall also removes the app’s local data. Declarative apps follow
            Apple’s declaration lifecycle.
          </p>
          {savedGroups.map((group) => (
            <label key={group.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={remove.includes(group.id)}
                disabled={
                  !assignments.canEdit ||
                  assignments.canRemove !== true ||
                  locked.includes(group.id) ||
                  saving
                }
                onChange={(event) =>
                  setRemove(
                    event.target.checked
                      ? [...remove, group.id]
                      : remove.filter((id) => id !== group.id),
                  )
                }
              />
              {group.name}
            </label>
          ))}
        </fieldset>
      ) : null}
      {savedGroups.length > 0 &&
      (assignments.canRemove === true || unenrolGroups.length > 0) ? (
        <fieldset className="m-0 flex flex-col gap-2 border border-border p-4">
          <legend className="px-1 text-sm font-semibold">
            Remove when management is removed
          </legend>
          <p className="m-0 text-sm text-ink-muted">
            For future install commands only. The app stays if any assignment
            covering the device leaves this off. Apple removes declarative apps
            when the device loses their configuration, including at unenrolment.
          </p>
          {savedGroups.map((group) => (
            <label key={group.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={unenrol.includes(group.id)}
                disabled={
                  !assignments.canEdit ||
                  assignments.canRemove !== true ||
                  locked.includes(group.id) ||
                  saving
                }
                onChange={(event) =>
                  setUnenrol(
                    event.target.checked
                      ? [...unenrol, group.id]
                      : unenrol.filter((id) => id !== group.id),
                  )
                }
              />
              {group.name}
            </label>
          ))}
        </fieldset>
      ) : null}
      <GroupChecklist
        directory={assignments.directory}
        assigned={assigned}
        locked={locked}
        canEdit={assignments.canEdit}
        cannotEditReason={
          assignments.readOnlyReason ?? 'Your role cannot change assignments.'
        }
        withdrawal={
          'Removing groups releases only licences allocated by this assignment if no remaining group still covers the device. ' +
          (removalGroups.length > 0
            ? 'To withdraw without requesting a command-route uninstall, turn off Remove when unassigned and save that setting before withdrawing the group.'
            : 'It does not request command-route uninstall.')
        }
        {...(configurationChanged
          ? { refresh: 'Save configuration choices' }
          : removalChanged || unenrolChanged
            ? { refresh: 'Save removal settings' }
            : updates.size > 0
              ? { refresh: 'Save automatic updates' }
              : mode !== initialMode
                ? { refresh: 'Save install mode' }
                : allocate !== managed
                  ? { refresh: 'Save licence setting' }
                  : {})}
        onDeselect={(groupId) => {
          updateDraft(groupId)
          chooseUpdates(groupId)
        }}
        renderSelection={(groups, disabled) => (
          <>
            {groups.length === 0 ? null : (
              <fieldset className="m-0 flex flex-col gap-2 border border-border p-4">
                <legend className="px-1 text-sm font-semibold">
                  Automatic updates
                </legend>
                <AutomaticUpdatesHelp />
                {groups.map((group) => (
                  <AutomaticUpdatesSelect
                    key={group.id}
                    label={group.name}
                    value={
                      updates.get(group.id) ??
                      savedUpdates.get(group.id) ??
                      'always-on'
                    }
                    disabled={disabled}
                    onChange={(choice) => chooseUpdates(group.id, choice)}
                  />
                ))}
                <p className="m-0 text-sm text-ink-muted">
                  If more than one assignment covers a device, a direct
                  assignment decides. Otherwise Always on wins over App Store
                  settings, and those over Always off.
                </p>
              </fieldset>
            )}
            {configuration === undefined ? null : (
              <>
                <Button
                  variant="secondary"
                  disabled={disabled}
                  onClick={() => setChoosing(!choosing)}
                >
                  Managed app configuration and credentials
                </Button>
                {configurationChanged && (
                  <p>
                    Configuration choices have unsaved changes.{' '}
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={disabled}
                      onClick={() => setDrafts(new Map())}
                    >
                      Discard configuration changes
                    </Button>
                  </p>
                )}
                {choiceConflict && (
                  <p role="alert">
                    A newer revision, unavailable credential or overlapping
                    group coverage can block these choices. Review the latest
                    choices before saving again.
                  </p>
                )}
                {choosing && (
                  <GroupConfigurationChoices
                    api={configuration.api}
                    asset={configuration.asset}
                    bundle={configuration.bundle}
                    groups={groups}
                    assigned={assigned}
                    disabled={disabled}
                    refresh={choiceRefresh}
                    drafts={drafts}
                    onChange={(edit) => updateDraft(edit.groupId, edit)}
                  />
                )}
              </>
            )}
          </>
        )}
        onSave={async (groups) => {
          if (!(await confirmUpdates(groups))) return false
          const choices =
            configuration === undefined
              ? undefined
              : groups.flatMap((id) => {
                  const draft = drafts.get(id)
                  return draft === undefined ? [] : [draft]
                })
          setSaving(true)
          setChoiceConflict(false)
          try {
            await onSave(
              groups,
              defaultAllocate || allocate !== managed ? allocate : undefined,
              mode === 'mixed' ? undefined : mode,
              removalChanged
                ? remove.filter((id) => groups.includes(id))
                : undefined,
              unenrolChanged
                ? unenrol.filter((id) => groups.includes(id))
                : undefined,
              choices,
              new Map([...updates].filter(([id]) => groups.includes(id))),
            )
            setDrafts(new Map())
            setChoosing(false)
          } catch (error) {
            const cause = toConsoleAPIError(error)?.cause
            if (
              choices?.length &&
              cause?.kind === 'http-status' &&
              cause.status === 409
            ) {
              setDrafts(new Map())
              setChoiceConflict(true)
              setChoiceRefresh((current) => current + 1)
              configuration?.reloadAssignments()
            }
            throw error
          } finally {
            setSaving(false)
          }
        }}
      />
      {confirmation === null ? null : (
        <ConfirmAutomaticUpdates
          app={app}
          devices={confirmation.devices}
          upTo
          onCancel={() => confirmation.answer(false)}
          onConfirm={() => confirmation.answer(true)}
        />
      )}
    </>
  )
}

/** The asset a link names: all three parameters, or none. */
export function assetFromSearchParams(
  parameters: URLSearchParams,
): AssetKey | null {
  const unitId = parameters.get('unit') ?? ''
  const adamId = parameters.get('asset') ?? ''
  const pricingParam = parameters.get('pricing') ?? ''
  return unitId === '' || adamId === '' || pricingParam === ''
    ? null
    : { unitId, adamId, pricingParam }
}

/** The open asset drawer, as the page below decides which one is shown. */
const assetDrawerIdentity = (query: URLSearchParams) =>
  ['unit', 'asset', 'pricing', 'removal', 'app']
    .map((key) => query.get(key) ?? '')
    .join('\n')

/** A queued removal replaces `new` with its request id and keeps the drawer. */
const removalDrawerIdentity = (query: URLSearchParams) =>
  query.has('removal') ? 'removal' : ''

export function AppsCataloguePage({ api }: { readonly api: AppsCatalogueAPI }) {
  const [parameters, setParameters] = useSearchParams()
  const query = useConsoleQuery<AppsCatalogueRead>({
    key: 'apps-catalogue',
    load: () => api.read(),
    missing: 'The latest Apps catalogue observations',
    count: (result) => result.libraries.length + result.iosApps.length,
  })
  const assignmentQuery = useConsoleQuery<AppsAssignmentRead>({
    key: 'apps-catalogue-assignments',
    load: () => api.readAssignments(),
    missing: 'The latest group assignments',
    count: (result) => result.items.length,
  })
  const directory = useGroupDirectory()
  // Server authority: the edit route needs operations.create on a fresh session.
  const canEdit = useCapability('operations.create')
  const [configuring, setConfiguring] = useState(false)
  const target = parameters.get('assignDevice')
  const deviceTarget =
    canEdit &&
    target !== null &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(target)
      ? target
      : undefined
  const { hasCapability } = useCapabilities()
  const canRemove = useCapability('device.destructive')
  const removal = parameters.get('removal')
  const [receipt, setReceipt] = useState<{
    id: string
    skipped: number
  } | null>(null)
  // device.approve is the authority the registration page itself needs.
  const canRegister = useCapability('device.approve')
  const search = parameters.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const sortKey =
    assetSortKeys.find((key) => key === parameters.get('sort')) ?? null
  const update = (
    next: Readonly<Record<string, string>>,
    options?: NavigateOptions,
  ) =>
    setParameters((current) => {
      const values = new URLSearchParams(current)
      for (const [key, value] of Object.entries(next))
        if (value === '') values.delete(key)
        else values.set(key, value)
      return values
    }, options)
  const view: AssetListView = {
    search,
    sort:
      sortKey === null
        ? null
        : {
            key: sortKey,
            direction:
              parameters.get('direction') === 'desc'
                ? 'descending'
                : 'ascending',
          },
    onSortChange: (sort) =>
      update({
        sort: sort.key,
        direction: sort.direction === 'ascending' ? 'asc' : 'desc',
      }),
  }
  const linked = removal === null ? assetFromSearchParams(parameters) : null
  const closeAsset = () => update({ unit: '', asset: '', pricing: '' })
  const linkedAppId = removal === null ? parameters.get('app') : null
  const closeRemoval = () => update({ removal: '' })
  const closeApp = () => update({ app: '', appTarget: '' })
  const catalogueState = query.state
  const canAuthor =
    canEdit &&
    (catalogueState.status === 'ready' ||
      (catalogueState.status === 'partial' && catalogueState.retainedCount > 0))
  const assignmentState = assignmentQuery.state
  // Saving replaces the whole set, so retained rows are only for reference.
  const readOnlyReason =
    assignmentState.status === 'partial'
      ? 'Refresh the group assignments successfully before editing.'
      : assignmentState.status === 'ready' && assignmentState.refreshing
        ? 'Wait for the group assignments to finish refreshing before editing.'
        : undefined
  const assignments: AssetAssignmentView = {
    read:
      assignmentState.status === 'ready' || assignmentState.status === 'partial'
        ? assignmentState.data
        : null,
    loading: assignmentState.status === 'loading',
    directory,
    canRemove,
    canEdit:
      canEdit &&
      assignmentState.status === 'ready' &&
      !assignmentState.refreshing,
    readOnlyReason,
    onOpen: (asset) =>
      update({
        unit: asset.unitId,
        asset: asset.adamId,
        pricing: asset.pricingParam,
      }),
  }
  const assetVisibility = useColumnVisibility(assetColumns(assignments), {
    storageKey: 'apps-catalogue',
    defaultHiddenKeys: [
      'productType',
      'supportedPlatforms',
      'iosQualified',
      'deviceAssignable',
      'assignedCount',
    ],
  })
  const reload = () => {
    query.reload()
    assignmentQuery.reload()
  }
  return (
    <ListPage
      title="Apps"
      description="Managed app declarations for iPhone and iPad, licence observations and device report history."
      about={
        <>
          <p>
            These are recorded observations only. No freshness, availability,
            reservation or installation claim is made from these rows.
          </p>
          <p>
            The iPhone and iPad list shows declarations assigned to active
            devices. Open report history for device evidence and configuration
            details.
          </p>
          <p>
            Search by app name, identifier, source, Adam ID, pricing, product
            type or platform.
          </p>
        </>
      }
      filters={
        <FilterBar
          label="Asset filters"
          activeFilters={
            search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => update({ search: '' }),
                  },
                ]
          }
        >
          <Field id="apps-catalogue-search" label="Search assets">
            <input
              type="search"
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
      actions={
        <>
          {canEdit ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() => setConfiguring(true)}
            >
              App configurations
            </Button>
          ) : null}
          {canRemove ? (
            <Button
              variant="secondary"
              size="sm"
              onClick={() =>
                update({
                  removal: 'new',
                  app: '',
                  appTarget: '',
                  unit: '',
                  asset: '',
                  pricing: '',
                })
              }
            >
              Uninstall managed app
            </Button>
          ) : null}
        </>
      }
      toolbarActions={
        <>
          {canAuthor ? (
            <>
              <Button
                href={consoleHref('mdm-configuration-new', undefined, {
                  type: 'com.apple.configuration.app.managed',
                })}
              >
                Add a managed app
              </Button>
              <Button
                variant="secondary"
                href={consoleHref('mdm-configuration-new', undefined, {
                  type: 'com.apple.asset.credential.',
                })}
              >
                Add a credential asset
              </Button>
            </>
          ) : null}
          <ListControls>
            {(catalogueState.status === 'ready' ||
              catalogueState.status === 'partial') &&
            catalogueState.data.libraries.some(
              ({ asset }) => asset.snapshot !== null,
            ) ? (
              <ColumnVisibilityMenu
                options={assetVisibility.options}
                onChange={assetVisibility.setVisible}
              />
            ) : null}
            <RefreshButton onClick={reload} />
          </ListControls>
        </>
      }
    >
      {configuring && canEdit ? (
        <AppConfigurations api={api} onClose={() => setConfiguring(false)} />
      ) : null}
      {removal === 'new' && canRemove ? (
        <UnsavedQuery value={removalDrawerIdentity}>
          <ManagedAppRemoval
            api={api}
            directory={directory}
            onClose={closeRemoval}
            onQueued={(id, skipped) => {
              setReceipt({ id, skipped })
              update({ removal: id }, { replace: true })
            }}
          />
        </UnsavedQuery>
      ) : removal !== null && removal !== 'new' ? (
        <ManagedAppRemovalOutcome
          key={removal}
          api={api}
          id={removal}
          skipped={receipt?.id === removal ? receipt.skipped : null}
          onClose={closeRemoval}
        />
      ) : null}
      {deviceTarget !== undefined ? (
        <p role="status">
          Choose an asset to assign to the{' '}
          <Link
            to={consoleHref(
              'mdm-enrolment-detail',
              { enrolmentId: deviceTarget },
              { tab: 'software' },
            )}
          >
            selected device
          </Link>
          .{' '}
          <Button
            variant="outline"
            size="sm"
            onClick={() => update({ assignDevice: '' })}
          >
            Clear device target
          </Button>
        </p>
      ) : null}
      {assignmentState.status === 'error' ||
      assignmentState.status === 'partial' ? (
        <p role="alert">
          {assignmentState.status === 'error'
            ? 'Group assignments and licence counts could not be loaded.'
            : 'The latest group assignments could not be loaded. The last ones known are shown for reference only.'}{' '}
          <Button variant="outline" size="sm" onClick={assignmentQuery.reload}>
            Try again
          </Button>
        </p>
      ) : null}
      <QueryBoundary
        state={catalogueState}
        subject="Apps catalogue observations"
        capability="fleet.read"
        unchanged="No catalogue conclusion can be drawn from this failure."
        onRetry={query.reload}
        empty={{ when: () => false, view: null }}
      >
        {(read) => {
          const app = read.iosApps.find(({ id }) => id === linkedAppId)
          // Only one drawer may hold focus, including on hand-edited URLs.
          const asset =
            app === undefined && linked !== null
              ? recordedAsset(read, linked)
              : null
          return (
            <>
              {app !== undefined ? (
                <CreateDrawer
                  key={app.id}
                  open
                  title="Managed app report history"
                  onClose={closeApp}
                >
                  <ManagedAppEvidence app={app} />
                </CreateDrawer>
              ) : linkedAppId === null ? null : (
                <p role="status">
                  The linked declaration is not in the returned managed app
                  list.{' '}
                  <Button variant="outline" size="sm" onClick={closeApp}>
                    Dismiss
                  </Button>
                </p>
              )}
              {app === undefined && linked !== null && asset === null ? (
                <p role="status">
                  The linked asset is not on a recorded page.{' '}
                  <Button variant="outline" size="sm" onClick={closeAsset}>
                    Dismiss
                  </Button>
                </p>
              ) : null}
              <AppsCatalogueObservation
                read={read}
                assignments={assignments}
                canBlock={canDraftGroupAppBlock(hasCapability)}
                view={{ ...view, columns: assetVisibility.columns }}
                registerAction={
                  canRegister ? (
                    <Button
                      href={consoleHref('apps-books-setup')}
                      variant="secondary"
                    >
                      Register an Apps and Books location
                    </Button>
                  ) : undefined
                }
              />
              {asset !== null ? (
                <UnsavedQuery value={assetDrawerIdentity}>
                  <CreateDrawer
                    open
                    title={`Asset ${asset.adamId} (${asset.pricingParam})`}
                    onClose={closeAsset}
                  >
                    <AssetDetails
                      asset={asset}
                      assignments={assignments}
                      catalogue={read}
                      catalogueCurrent={
                        catalogueState.status === 'ready' &&
                        !catalogueState.refreshing
                      }
                      view={view}
                      api={api}
                      onSaved={assignmentQuery.reload}
                      deviceTarget={deviceTarget}
                      canReadConfigurations={
                        canEdit && hasCapability('fleet.read')
                      }
                    />
                  </CreateDrawer>
                </UnsavedQuery>
              ) : null}
            </>
          )
        }}
      </QueryBoundary>
      <SoftwareSourceLinks source="mdm-apps-catalogue" search={search} />
    </ListPage>
  )
}
