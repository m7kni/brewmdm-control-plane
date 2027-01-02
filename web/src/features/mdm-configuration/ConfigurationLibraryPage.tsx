import { useCallback, useEffect, useId, useState } from 'react'
import {
  Link,
  useLocation,
  useNavigationType,
  useSearchParams,
} from 'react-router'
import {
  Button as PublishedButton,
  StatStrip,
  Input,
  NativeSelect,
} from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  DataLoadingState,
  ErrorState,
  ListControls,
  ListPage,
  StatusWord,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { listBuilderTypes } from '../mdm-declarations/builder-api'
import { consoleHref } from '../../lib/console-links'
import { ConfigurationGroups } from './ConfigurationGroups'
import { LibraryProfileImport } from './LibraryProfileImport'
import {
  useAssignedGroups,
  type AssignedGroupsState,
} from '../library-assignments/use-assigned-groups'
import {
  readLibrary,
  readLibraryEntry,
  type Library,
  type LibraryItem,
} from './builder-client'
import {
  assignedText,
  deploymentText,
  detailPath,
  displayName,
  kindFilters,
  kindText,
  libraryStats,
  revisionText,
  statCells,
  stateNote,
  statusWord,
  targetsText,
} from './library-presentation'
import {
  libraryCountText,
  schemaPlatforms,
  libraryRows,
  libraryViewFromParameters,
  libraryViewParameters,
  stateFilters,
  type LibrarySortKey,
  type LibraryView,
} from './library-view'

export const configurationReadCapability = 'fleet.read'

type LoadState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'loaded'
      readonly library: Library
      readonly stale?: boolean
    }

export function ConfigurationHeaderActions({
  canImport = true,
  onImported,
}: {
  readonly canImport?: boolean
  readonly onImported?: () => void
}) {
  return (
    <>
      {canImport ? <LibraryProfileImport onImported={onImported} /> : null}
      <Button href="/library/configuration/new">New configuration</Button>
    </>
  )
}

export function NoConfigurationPermission() {
  return (
    <section
      className="flex flex-col gap-3 px-6 py-8"
      aria-label="No permission"
    >
      <p>
        You can&apos;t view MDM configuration. It needs the{' '}
        <span className="font-mono">{configurationReadCapability}</span>{' '}
        capability. Ask an Owner or Admin to grant it on the Access page.
      </p>
      <div>
        <Button variant="secondary" href="/">
          Go to dashboard
        </Button>
      </div>
    </section>
  )
}

function libraryColumns(
  groups: AssignedGroupsState,
  librarySearch: string,
  platforms: ReadonlyMap<LibraryItem, string>,
  detailed: boolean,
  canPlan: boolean,
): readonly TableColumn<LibraryItem, LibrarySortKey>[] {
  const rolloutLink = (item: LibraryItem) => {
    if (
      !canPlan ||
      item.targets.total ||
      item.layerAssignments?.devices ||
      item.layerAssignments?.groups ||
      item.standingPlatforms?.length ||
      groups.kind !== 'loaded' ||
      !groups.choices.sources.some(
        (entry) => entry.id === item.id && entry.kind === item.kind,
      ) ||
      groups.choices.workloads.some((workload) => workload.sourceId === item.id)
    )
      return null
    const params = new URLSearchParams({
      new: '1',
      sourceId: item.id,
      sourceRevisionId: item.revisionId,
    })
    return (
      <Link
        className="ui-inline-link block text-xs"
        to={`/library/configuration/rollouts?${params}`}
        aria-label={`Plan a rollout for ${displayName(item)}`}
      >
        Plan a rollout
      </Link>
    )
  }
  if (!detailed)
    return [
      {
        key: 'name',
        header: 'Name',
        primary: true,
        sortKey: 'name',
        render: (item) => (
          <Link
            to={detailPath(item)}
            state={{ librarySearch }}
            className="console-row-name"
            title={`${displayName(item)} · ${revisionText(item.revisionId)}`}
          >
            {displayName(item)}
          </Link>
        ),
      },
      {
        key: 'worst',
        header: 'State',
        sortKey: 'state',
        render: (item) => (
          <StatusWord status={statusWord(item.worst)} note={stateNote(item)} />
        ),
      },
      {
        key: 'kind',
        header: 'Kind',
        sortKey: 'kind',
        render: (item) => (
          <span
            title={[kindText(item).main, kindText(item).sub]
              .filter(Boolean)
              .join(' · ')}
          >
            {item.kind === 'profile' ? 'Profile' : 'Declaration'}
          </span>
        ),
      },
      {
        key: 'targets',
        header: 'Targets',
        render: (item) => (
          <Link
            to={detailPath(item)}
            state={{ librarySearch, openDeliveryEvidence: true }}
            title={deploymentText(item)}
            aria-label={`Delivery evidence for ${displayName(item)}`}
          >
            <span className="sm:hidden">Delivery evidence · </span>
            {item.targets.total}
            <span className="sr-only">
              {' '}
              {item.targets.total === 1
                ? 'assigned target'
                : 'assigned targets'}
              . {deploymentText(item)}
            </span>
          </Link>
        ),
      },
      {
        key: 'layerAssignments',
        header: 'Assigned to',
        renderSecondary: rolloutLink,
        render: (item) => (
          <Link
            to={detailPath(item) + '#assignments'}
            state={{ librarySearch }}
            title={assignedText(item)}
            aria-label={assignedText(item)}
          >
            {item.standingPlatforms?.length
              ? 'All devices (standing)'
              : item.layerAssignments &&
                  (item.layerAssignments.groups ||
                    item.layerAssignments.devices)
                ? [
                    item.layerAssignments.groups
                      ? `${item.layerAssignments.groups} group layer${item.layerAssignments.groups === 1 ? '' : 's'}`
                      : '',
                    item.layerAssignments.devices
                      ? `${item.layerAssignments.devices} device layer${item.layerAssignments.devices === 1 ? '' : 's'}`
                      : '',
                  ]
                    .filter(Boolean)
                    .join(' · ')
                : targetsText(item)}
          </Link>
        ),
      },
      {
        key: 'updatedAt',
        header: 'Updated',
        sortKey: 'updated',
        initialDirection: 'descending',
        render: (item) => (
          <Timestamp value={{ kind: 'rfc3339', value: item.updatedAt }} />
        ),
      },
    ]
  return [
    {
      key: 'name',
      header: 'Name',
      primary: true,
      sortKey: 'name',
      render: (item) => (
        <Link to={detailPath(item)} state={{ librarySearch }}>
          {displayName(item)}
        </Link>
      ),
    },
    {
      key: 'kind',
      header: 'Kind',
      sortKey: 'kind',
      render: (item) => {
        const kind = kindText(item)
        return (
          <span className="font-mono">
            {kind.main}
            {kind.sub !== null ? (
              <span className="text-ink-muted"> {kind.sub}</span>
            ) : null}
            <span className="block text-xs text-ink-muted">
              {platforms.get(item) ?? 'Platform unknown'}
            </span>
          </span>
        )
      },
    },
    {
      key: 'identifier',
      header: 'Identifier',
      render: (item) => <span className="font-mono">{item.identifier}</span>,
    },
    {
      key: 'revisionId',
      header: 'Revision',
      render: (item) => (
        <Link
          className="font-mono ui-inline-link"
          to={detailPath(item) + '#revisions'}
          state={{ librarySearch }}
          aria-label={`Revisions for ${displayName(item)}, current ${revisionText(item.revisionId)}`}
        >
          {revisionText(item.revisionId)}
        </Link>
      ),
    },
    {
      key: 'targets',
      header: 'Targets',
      render: (item) => (
        <span className="flex flex-col">
          <span className="font-mono">{targetsText(item)}</span>
          <span className="font-mono text-xs text-ink-muted">
            {deploymentText(item)}
          </span>
          <Link
            to={detailPath(item)}
            state={{ librarySearch, openDeliveryEvidence: true }}
            aria-label={`Delivery evidence for ${displayName(item)}`}
          >
            Delivery evidence
          </Link>
        </span>
      ),
    },
    {
      key: 'id',
      header: 'Groups',
      render: (item) => <ConfigurationGroups item={item} cohorts={groups} />,
    },
    {
      key: 'layerAssignments',
      header: 'Assigned to',
      renderSecondary: rolloutLink,
      render: (item) => (
        <Link
          className="ui-inline-link"
          to={detailPath(item) + '#assignments'}
          state={{ librarySearch }}
        >
          {assignedText(item)}
        </Link>
      ),
    },
    {
      key: 'worst',
      header: 'State',
      sortKey: 'state',
      render: (item) => (
        <StatusWord status={statusWord(item.worst)} note={stateNote(item)} />
      ),
    },
    {
      key: 'updatedAt',
      header: 'Updated',
      sortKey: 'updated',
      initialDirection: 'descending',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.updatedAt }} />
      ),
    },
  ]
}

export function ConfigurationLibraryView({
  state,
  onRetry,
  onImported,
  canImport,
  canReadProfileTools,
  canPlan = false,
}: {
  readonly state: LoadState
  readonly onRetry: () => void
  readonly onImported?: () => void
  readonly canImport?: boolean
  readonly canReadProfileTools?: boolean
  readonly canPlan?: boolean
}) {
  const [parameters, setParameters] = useSearchParams()
  const view = libraryViewFromParameters(parameters)
  const location = useLocation()
  const navigationType = useNavigationType()
  const filterWriter = useId()
  const [searchLocation, setSearchLocation] = useState(location.key)
  const [query, setQuery] = useState(view.search)
  if (location.key !== searchLocation) {
    setSearchLocation(location.key)
    // A delayed acknowledgement of our own edit must not rewind typing.
    if (navigationType !== 'REPLACE' || location.state !== filterWriter) {
      setQuery(view.search)
    }
  }
  const update = (change: Partial<LibraryView>) => {
    if (change.search !== undefined) setQuery(change.search)
    setParameters(
      libraryViewParameters(parameters, { ...view, search: query, ...change }),
      { replace: true, state: filterWriter },
    )
  }
  const loaded =
    state.kind === 'loaded' && state.library.items.length > 0
      ? state.library
      : null
  const [platforms, setPlatforms] = useState<ReadonlyMap<LibraryItem, string>>(
    new Map(),
  )
  useEffect(() => {
    if (!loaded) return
    const controller = new AbortController()
    void listBuilderTypes(controller.signal)
      .then((types) => {
        if (!controller.signal.aborted)
          setPlatforms(schemaPlatforms(loaded.items, types))
      })
      .catch(() => {}) // The library stays available if catalogue metadata is withheld.
    return () => controller.abort()
  }, [loaded])
  const [detailed, setDetailed] = useState(false)
  const rows = loaded === null ? [] : libraryRows(loaded.items, view, platforms)
  return (
    <ListPage
      eyebrow="Library"
      title="Configuration"
      toolbarActions={
        <ListControls>
          <PublishedButton
            size="sm"
            variant="outline"
            aria-pressed={detailed}
            onClick={() => setDetailed(!detailed)}
          >
            {detailed ? 'Summary columns' : 'Detail columns'}
          </PublishedButton>
          <PublishedButton
            size="sm"
            variant="ghost"
            focusableWhenDisabled
            disabled={state.kind === 'loading'}
            onClick={onRetry}
          >
            Refresh
          </PublishedButton>
        </ListControls>
      }
      description="Profiles and declarations with assignment totals and links to delivery evidence."
      actions={
        <ConfigurationHeaderActions
          canImport={canImport}
          onImported={onImported}
        />
      }
      filters={
        loaded === null && state.kind !== 'loading' ? undefined : (
          <LibraryFilters
            query={query}
            view={view}
            shown={rows.length}
            total={loaded?.items.length}
            onChange={update}
          />
        )
      }
    >
      {state.kind === 'loaded' && state.stale ? (
        <p role="alert" className="px-6 text-sm">
          <StatusWord status="warn" /> Refresh failed. Showing the last
          successful read.{' '}
          <Button variant="secondary" onClick={onRetry}>
            Try again
          </Button>
        </p>
      ) : null}
      {state.kind === 'loading' ? (
        <DataLoadingState label="Loading configuration" rows={3} />
      ) : state.kind === 'failed' ? (
        <section
          className="flex flex-col gap-3 px-6 py-8"
          aria-label="Configuration list error"
        >
          <ErrorState
            title="The configuration list could not be loaded"
            message="Nothing was changed. Try again in a moment; if it keeps failing, check System for server health."
            action={
              <Button variant="secondary" onClick={onRetry}>
                Try again
              </Button>
            }
          />
        </section>
      ) : loaded === null ? (
        <section className="flex flex-col gap-3 px-6 py-8" aria-label="Empty">
          <p>
            No configuration yet. Build a declaration or profile from
            Apple&apos;s schema, or import a profile you already have, then
            assign it to a Fleet group.
          </p>
          <div>
            <Button variant="secondary" href="/library/configuration/new">
              New configuration
            </Button>
          </div>
        </section>
      ) : (
        <LoadedLibrary
          canPlan={canPlan}
          detailed={detailed}
          library={loaded}
          librarySearch={location.search}
          rows={rows}
          platforms={platforms}
          sort={view.sort}
          onSortChange={(sort) => update({ sort })}
        />
      )}
      {state.kind !== 'loading' && (
        <div className="flex flex-wrap gap-4 px-6 py-3 text-sm">
          <Link
            className="ui-inline-link"
            to="/library/configuration/new?family=profile"
          >
            New profile
          </Link>
          <Link
            className="ui-inline-link"
            to="/library/configuration/new?family=declaration"
          >
            New declaration
          </Link>
          <Link className="ui-inline-link" to={consoleHref('mdm-declarations')}>
            Declaration diagnostics
          </Link>
          {canReadProfileTools ? (
            <Link className="ui-inline-link" to="/library/configuration/import">
              Profile history and policy tools
            </Link>
          ) : null}
        </div>
      )}
    </ListPage>
  )
}

function LibraryFilters({
  query,
  view,
  shown,
  total,
  onChange,
}: {
  readonly query: string
  readonly view: LibraryView
  readonly shown: number
  readonly total?: number
  readonly onChange: (change: Partial<LibraryView>) => void
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <label className="sr-only" htmlFor="configuration-search">
        Search configurations
      </label>
      <Input
        id="configuration-search"
        className="font-mono sm:w-48"
        placeholder="Search configurations"
        value={query}
        onChange={(event) => onChange({ search: event.target.value })}
      />
      <NativeSelect
        aria-label="Configuration kind"
        className="flex-1 sm:hidden"
        value={view.kind}
        onChange={(event) =>
          onChange({
            kind:
              kindFilters.find(
                (option) => option === event.currentTarget.value,
              ) ?? 'All',
          })
        }
      >
        {kindFilters.map((option) => (
          <option key={option} value={option}>
            {option === 'All' ? 'All kinds' : option}
          </option>
        ))}
      </NativeSelect>
      <div className="hidden flex-wrap sm:flex" role="group" aria-label="Kind">
        {kindFilters.map((option) => (
          <PublishedButton
            key={option}
            type="button"
            size="sm"
            variant={view.kind === option ? 'secondary' : 'ghost'}
            aria-pressed={view.kind === option}
            onClick={() => onChange({ kind: option })}
          >
            {option}
          </PublishedButton>
        ))}
      </div>
      <label className="sr-only" htmlFor="configuration-state">
        State filter
      </label>
      <NativeSelect
        id="configuration-state"
        className="flex-1 sm:w-40 sm:flex-none"
        value={view.state ?? ''}
        onChange={(event) =>
          onChange({
            state:
              stateFilters.find((word) => word === event.target.value) ?? null,
          })
        }
      >
        <option value="">Every state</option>
        {stateFilters.map((word) => (
          <option key={word} value={word}>
            {word}
          </option>
        ))}
      </NativeSelect>
      <span className="ml-auto basis-full font-mono text-xs text-ink-muted sm:basis-auto">
        {total === undefined
          ? 'Loading…'
          : libraryCountText(shown, total, view.sort)}
      </span>
    </div>
  )
}

function LoadedLibrary({
  canPlan,
  detailed,
  library,
  librarySearch,
  rows,
  platforms,
  sort,
  onSortChange,
}: {
  readonly canPlan: boolean
  readonly detailed: boolean
  readonly library: Library
  readonly librarySearch: string
  readonly rows: readonly LibraryItem[]
  readonly platforms: ReadonlyMap<LibraryItem, string>
  readonly sort: TableSort<LibrarySortKey>
  readonly onSortChange: (sort: TableSort<LibrarySortKey>) => void
}) {
  const { state: groups } = useAssignedGroups()
  return (
    <>
      {library.status === 'partial' ? (
        <p role="status" className="px-6 py-2 text-sm">
          <StatusWord status="warn" note="partial" />
        </p>
      ) : null}
      <Table
        caption="Configurations"
        columns={libraryColumns(
          groups,
          librarySearch,
          platforms,
          detailed,
          canPlan,
        )}
        rows={rows}
        rowKey={(item) => `${item.kind}:${item.id}`}
        sort={sort}
        onSortChange={onSortChange}
        layout="cards"
      />
      <StatStrip
        stats={statCells(libraryStats(library.items))}
        className="grid grid-cols-3 [&>*]:px-2 [&>*]:py-2 sm:[&>*]:px-3"
      />
      <p className="m-0 px-6 py-3 text-sm text-ink-muted">
        Target and delivery totals read{' '}
        <Timestamp value={{ kind: 'rfc3339', value: library.readAt }} />. Open
        Delivery evidence on a row to see device reports. Totals are not an
        inventory of installed profiles.
      </p>
    </>
  )
}

export function useLibrary(configurationId?: string) {
  const [state, setState] = useState<LoadState>({ kind: 'loading' })
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    const request =
      configurationId === undefined
        ? readLibrary(controller.signal)
        : readLibraryEntry(configurationId, controller.signal)
    request
      .then((library) => {
        if (!controller.signal.aborted) setState({ kind: 'loaded', library })
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setState((current) =>
            current.kind === 'loaded'
              ? { ...current, stale: true }
              : { kind: 'failed' },
          )
      })
    return () => controller.abort()
  }, [attempt, configurationId])
  const refresh = useCallback(() => setAttempt((value) => value + 1), [])
  const retry = useCallback(() => {
    setState({ kind: 'loading' })
    refresh()
  }, [refresh])
  return { state, retry, refresh }
}

export function ConfigurationLibraryPage() {
  const { hasCapability } = useCapabilities()
  if (!hasCapability(configurationReadCapability))
    return <NoConfigurationPermission />
  return <LibraryRoute />
}

function LibraryRoute() {
  const {
    hasCapability,
    hasAdministrativeCapability,
    administrativeAuthority,
    deviceGroupScoped,
  } = useCapabilities()
  const { state, retry, refresh } = useLibrary()
  return (
    <ConfigurationLibraryView
      state={state}
      onRetry={state.kind === 'loaded' ? refresh : retry}
      onImported={refresh}
      canImport={
        administrativeAuthority &&
        hasCapability('software.manage') &&
        !deviceGroupScoped
      }
      canReadProfileTools={hasCapability('operations.read')}
      canPlan={hasAdministrativeCapability(
        'operations.create',
        'operations.read',
        'fleet.read',
      )}
    />
  )
}
