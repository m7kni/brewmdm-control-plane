import { useId, useState, type FormEvent } from 'react'
import { Button as PublishedButton, NativeSelect } from '@m7kni/ui'
import {
  createPath,
  Link,
  useLocation,
  useNavigationType,
  useSearchParams,
} from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Button,
  EmptyState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  Panel,
  QueryBoundary,
  RefreshButton,
  SeverityGauge,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { changedParameters } from '../../lib/url-parameters'
import { useConsoleQuery, type QueryState } from '../../lib/use-console-query'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import { downloadVisibleCSV } from '../operations/operations-surface-utils'
import {
  createVulnerabilitiesApiClient,
  type FindingTransition,
  type FindingTransitionPage,
  type FindingTransitionState,
  type OpenFindingTrend,
  type PackageFinding,
  type PackageFindingPage,
  type AdvisoryProviderHealth,
  type AppAssessment,
  type AppAssessmentPage,
  type VulnerabilityOverview,
} from './vulnerabilities-api'
import {
  exploitationFilterLabels,
  findingFilters,
  isFiltered,
  matchesFilters,
  severityFilterLabels,
  transitionState as transitionStateOf,
  type ExploitationFilter,
  type FindingFilters,
  type SeverityFilter,
} from './vulnerability-filters'
import {
  compareFindingsWorstFirst,
  readFindingSeverity,
  type SeverityReading,
} from './vulnerability-severity'
import { RiskAcceptanceForm } from './RiskAcceptanceForm'
import './vulnerabilities.css'

const exploitationFilters = Object.keys(
  exploitationFilterLabels,
) as readonly ExploitationFilter[]
const severityFilters = Object.keys(
  severityFilterLabels,
) as readonly SeverityFilter[]

// The server refuses a longer change search.
const changeSearchLength = 200
const reportedFindingsTrendId = 'reported-findings-trend'

type PackageSortKey =
  'identity' | 'kind' | 'worst' | 'advisoryCount' | 'affectedDevices'
const defaultPackageSort: TableSort<PackageSortKey> = {
  key: 'worst',
  direction: 'descending',
}

interface VulnerabilityAssessment {
  readonly overview: VulnerabilityOverview
  readonly packageFindings: PackageFindingPage
  readonly trend: OpenFindingTrend | null
}

async function loadAssessment(
  deviceGroupScoped: boolean,
): Promise<VulnerabilityAssessment> {
  const client = createVulnerabilitiesApiClient()
  const [overview, packageFindings, trend] = await Promise.all([
    client.overview(),
    client.packageFindings(),
    deviceGroupScoped ? Promise.resolve(null) : client.openFindingTrend(),
  ])
  return { overview, packageFindings, trend }
}

/** The findings the filter keeps, worst severity first. */
export function orderedFindings(
  items: readonly PackageFinding[],
  filters: FindingFilters,
): readonly PackageFinding[] {
  return items
    .filter((item) => matchesFilters(item, filters))
    .sort(compareFindingsWorstFirst)
}

function severityText(item: PackageFinding): string {
  return item.severityVaries
    ? 'Varies across affected versions'
    : item.severity || 'Not supplied'
}

function exploitedText(item: PackageFinding): string {
  return item.knownExploited === null
    ? 'Not available'
    : item.knownExploited
      ? 'Yes'
      : 'No'
}

export function VulnerabilitiesPage() {
  const capabilities = useCapabilities()
  const { hasCapability, hasFleetCapability } = capabilities
  const deviceGroupScoped = !hasFleetCapability('vulnerabilities.read')
  const canReadFleet = hasCapability('fleet.read')
  const canBrowsePackages = consoleLinkVisible('packages', capabilities)
  const canOpenPackage = consoleLinkVisible('package-detail', capabilities)
  const canAcceptRisk = hasCapability('identity.manage') && !deviceGroupScoped
  const assessment = useConsoleQuery<VulnerabilityAssessment>({
    key: deviceGroupScoped ? 'vulnerabilities:scoped' : 'vulnerabilities',
    load: () => loadAssessment(deviceGroupScoped),
    missing: 'The latest vulnerability assessment',
  })
  const [parameters, setParameters] = useSearchParams()
  const location = useLocation()
  const navigationType = useNavigationType()
  const filterWriter = useId()
  const path = createPath(location)
  const [searchLocation, setSearchLocation] = useState({
    key: location.key,
    path,
  })
  const [search, setSearch] = useState(() => parameters.get('search') ?? '')
  const [packageSort, setPackageSort] = useState(defaultPackageSort)
  const filters: FindingFilters = { ...findingFilters(parameters), search }
  const transitionState = transitionStateOf(parameters)
  const transitionSearch = (parameters.get('changesSearch') ?? '').slice(
    0,
    changeSearchLength,
  )
  const [transitionDraft, setTransitionDraft] = useState(transitionSearch)
  const pathChanged = path !== searchLocation.path
  if (pathChanged || location.key !== searchLocation.key) {
    setSearchLocation({ key: location.key, path })
    // Native fragment entries can share a router key. Respect traversals even
    // then, but keep drafts on same-URL clicks and our own filter replacements.
    const ownReplace =
      navigationType === 'REPLACE' && location.state === filterWriter
    if (!ownReplace && (pathChanged || navigationType === 'POP')) {
      setSearch(parameters.get('search') ?? '')
      setTransitionDraft(transitionSearch)
    }
  }
  const change = (changes: Readonly<Record<string, string>>) => {
    setParameters(changedParameters(parameters, changes), {
      replace: true,
      state: filterWriter,
    })
  }
  const changeSearch = (value: string) => {
    setSearch(value)
    change({ search: value })
  }
  const clearFilters = () => {
    setSearch('')
    change({ search: '', severity: '', signal: '', risk: '' })
  }
  const clearTransitionSearch = () => {
    setTransitionDraft('')
    change({ changesSearch: '' })
  }
  const transitions = useConsoleQuery<FindingTransitionPage>({
    key: JSON.stringify([transitionState, transitionSearch]),
    load: () =>
      createVulnerabilitiesApiClient().findingTransitions(
        transitionState,
        transitionSearch,
      ),
    missing: 'The latest finding changes',
    count: (page) => page.items.length,
  })
  const state = assessment.state
  useFragmentScroll({
    enabled: location.hash === `#${reportedFindingsTrendId}`,
    pending: state.status === 'loading',
  })
  const loaded = state.status === 'ready' || state.status === 'partial'
  const refreshing = loaded ? state.refreshing : state.status === 'loading'
  const groups = loaded
    ? orderedPackageGroups(
        state.data.packageFindings.items,
        filters,
        packageSort,
      )
    : []
  const visibleFindings = groups.flatMap((group) => group.advisories)
  const submitTransitionSearch = (event: FormEvent) => {
    event.preventDefault()
    if (transitionDraft === transitionSearch) transitions.reload()
    else change({ changesSearch: transitionDraft })
  }

  return (
    <ListPage
      eyebrow="Software"
      title="Vulnerabilities"
      description="Findings from mapped Homebrew packages and selected macOS apps in MDM inventory."
      about={
        <p>
          This page shows retained advisory matches, not a guarantee that the
          fleet is free of vulnerabilities. MDM app matches are based on
          observed bundle IDs and release versions, not verified signing
          identities. Not assessed: macOS, iOS and iPadOS versions, mobile apps,
          and apps without a reviewed match.
        </p>
      }
      filters={
        <FilterBar
          label="Finding filters"
          activeFilters={[
            ...(search.trim() === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search.trim()}`,
                    onRemove: () => changeSearch(''),
                  },
                ]),
            ...(filters.severity === 'all'
              ? []
              : [
                  {
                    key: 'severity',
                    label: `Severity: ${severityFilterLabels[filters.severity]}`,
                    onRemove: () => change({ severity: '' }),
                  },
                ]),
            ...(filters.risk === 'all'
              ? []
              : [
                  {
                    key: 'risk',
                    label:
                      filters.risk === 'accepted'
                        ? 'Accepted risk'
                        : 'Active risk',
                    onRemove: () => change({ risk: '' }),
                  },
                ]),
            ...(filters.signal === 'all'
              ? []
              : [
                  {
                    key: 'signal',
                    label: `Signal: ${exploitationFilterLabels[filters.signal]}`,
                    onRemove: () => change({ signal: '' }),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <Field id="vulnerability-search" label="Search findings">
            <input
              type="search"
              value={search}
              onChange={(event) => changeSearch(event.currentTarget.value)}
            />
          </Field>
          <Field id="vulnerability-severity" label="Severity">
            <NativeSelect
              value={filters.severity}
              onChange={(event) =>
                change({ severity: optionParameter(event.currentTarget.value) })
              }
            >
              {severityFilters.map((option) => (
                <option key={option} value={option}>
                  {severityFilterLabels[option]}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field id="vulnerability-risk" label="Risk status">
            <NativeSelect
              value={filters.risk}
              onChange={(event) =>
                change({ risk: optionParameter(event.currentTarget.value) })
              }
            >
              <option value="all">All findings</option>
              <option value="active">Active on any affected device</option>
              <option value="accepted">Accepted on any affected device</option>
            </NativeSelect>
          </Field>
          <Field id="vulnerability-exploitation" label="Exploitation signal">
            <NativeSelect
              value={filters.signal}
              onChange={(event) =>
                change({ signal: optionParameter(event.currentTarget.value) })
              }
            >
              {exploitationFilters.map((option) => (
                <option key={option} value={option}>
                  {exploitationFilterLabels[option]}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          <RefreshButton
            disabled={refreshing}
            onClick={() => {
              assessment.reload()
              transitions.reload()
            }}
          />
          <Button
            variant="outline"
            size="sm"
            icon="download"
            disabled={visibleFindings.length === 0}
            onClick={() =>
              downloadVisibleCSV(
                'vulnerabilities-visible.csv',
                [
                  'Package kind',
                  'Package identity',
                  'Advisory',
                  'Severity',
                  'Provider',
                  'Match confidence',
                  'EPSS',
                  'Known exploited',
                  'Fixed version',
                  'Affected devices',
                  'Devices with accepted risk',
                  'Provider answer',
                ],
                visibleFindings.map((item) => [
                  item.kind,
                  item.identity,
                  item.advisoryId,
                  severityText(item),
                  item.source,
                  item.mappingConfidence,
                  item.epssScore === null
                    ? 'Not available'
                    : `${(item.epssScore * 100).toFixed(1)}%`,
                  exploitedText(item),
                  item.fixedVersion ??
                    'Not remediable: no single fixed version supplied',
                  item.affectedDevices,
                  item.acceptedDevices,
                  item.assessmentIncomplete ? 'Incomplete' : 'Complete',
                ]),
              )
            }
          >
            Download visible CSV
          </Button>
        </>
      }
    >
      <p className="ui-text-secondary">
        Not assessed: macOS, iOS and iPadOS versions, mobile apps, and apps
        without a reviewed match. These gaps are not zero findings.
      </p>
      <QueryBoundary
        state={assessment.state}
        subject="vulnerability intelligence"
        capability="vulnerabilities.read"
        onRetry={assessment.reload}
        empty={{
          when: (data) => data.overview.refresh === null,
          view: (
            <EmptyState
              title="No advisory assessment is available yet"
              description="Assessments run at startup and periodically, and are also scheduled when Homebrew inventory advances."
              action={
                consoleLinkVisible('fleet', capabilities) ? (
                  <Link to={consoleHref('fleet')}>Review managed devices</Link>
                ) : undefined
              }
            />
          ),
        }}
      >
        {(data) => (
          <div className="vulnerabilities-page">
            <AssessmentPanels
              data={data}
              groups={groups}
              filtered={isFiltered(filters)}
              canReadFleet={canReadFleet}
              canBrowsePackages={canBrowsePackages}
              canOpenPackage={canOpenPackage}
              onClearFilters={clearFilters}
              sort={packageSort}
              onSortChange={setPackageSort}
              onRiskSaved={canAcceptRisk ? assessment.reload : undefined}
            />
            <FindingChangesPanel
              query={transitions}
              state={transitionState}
              draft={transitionDraft}
              search={transitionSearch}
              canReadFleet={canReadFleet}
              canBrowsePackages={canBrowsePackages}
              canOpenPackage={canOpenPackage}
              onDraft={setTransitionDraft}
              onState={(next) =>
                change({ changes: next === 'resolved' ? next : '' })
              }
              onSubmit={submitTransitionSearch}
              onClearSearch={clearTransitionSearch}
            />
          </div>
        )}
      </QueryBoundary>
    </ListPage>
  )
}

// The first option of each filter is its default, which the URL leaves out.
function optionParameter(value: string): string {
  return value === 'all' ? '' : value
}

const appStateLabels: Record<AppAssessment['state'], string> = {
  unmapped: 'Unassessed - no usable mapping',
  'zero-findings': 'No findings for this match',
  findings: 'Finding',
  disabled: 'Unassessed - provider disabled',
  'provider-unavailable': 'Unassessed - no conclusive provider result',
}

const appPlatformLabels: Record<AppAssessment['platform'], string> = {
  macos: 'macOS',
  ios: 'iOS',
  ipados: 'iPadOS',
}

const unresolvedBundleVariable =
  /\$\([A-Za-z_][A-Za-z0-9_]*(?::[A-Za-z0-9_]+)*\)|\$\{[A-Za-z_][A-Za-z0-9_]*\}/u

function MDMAppAssessments({ page }: { readonly page: AppAssessmentPage }) {
  return (
    <section aria-label="MDM installed apps">
      <h2>MDM installed apps</h2>
      <p>
        Source: installed app inventory and NVD advisory metadata. A fixed
        version is shown only when a single published range excludes that
        release. Homebrew filters and CSV do not apply to this table.
      </p>
      {page.truncated ? (
        <p>Only the first rows are shown. More app assessments may exist.</p>
      ) : null}
      <Table
        caption="MDM app assessments"
        columns={[
          {
            key: 'identity',
            header: 'App bundle',
            primary: true,
            render: (item) =>
              unresolvedBundleVariable.test(item.identity)
                ? 'Identifier not resolved'
                : item.identity,
          },
          {
            key: 'enrolmentId',
            header: 'Device',
            render: (item) => (
              <Link
                to={`/devices/enrolments/${encodeURIComponent(item.enrolmentId)}?tab=software`}
              >
                {appPlatformLabels[item.platform]} device {item.enrolmentId}
              </Link>
            ),
          },
          {
            key: 'installedVersion',
            header: 'Installed version',
            render: (item) => item.installedVersion ?? 'Not reported',
          },
          {
            key: 'advisoryId',
            header: 'Assessment',
            render: (item) =>
              item.advisoryId === null
                ? appStateLabels[item.state]
                : `${item.advisoryId} · ${item.severity || 'Severity not supplied'}${item.state === 'provider-unavailable' ? ' · Incomplete provider answer' : ''}`,
          },
          {
            key: 'fixedVersion',
            header: 'Fixed version',
            render: (item) =>
              item.fixedVersion ??
              (item.advisoryId === null ? 'Not applicable' : 'Not supplied'),
          },
          {
            key: 'observedAt',
            header: 'MDM observed',
            render: (item) => (
              <Timestamp value={{ kind: 'rfc3339', value: item.observedAt }} />
            ),
          },
        ]}
        rows={page.items}
        rowKey={(item) =>
          JSON.stringify([
            item.enrolmentId,
            item.identity,
            item.installedVersion,
            item.advisoryId,
          ])
        }
        empty={
          <EmptyState
            title="No current MDM app assessments"
            description="No installed app observations are available from the latest refresh. This is not a zero-findings result."
          />
        }
      />
    </section>
  )
}

const unmappedFormulaReview = 'Unmapped formulae are pending review.'

function AssessmentPanels({
  data,
  groups,
  filtered,
  canReadFleet,
  canBrowsePackages,
  canOpenPackage,
  onClearFilters,
  sort,
  onSortChange,
  onRiskSaved,
}: {
  readonly data: VulnerabilityAssessment
  readonly groups: readonly VulnerabilityPackageGroup[]
  readonly filtered: boolean
  readonly canReadFleet: boolean
  readonly canBrowsePackages: boolean
  readonly canOpenPackage: boolean
  readonly onClearFilters: () => void
  readonly sort: TableSort<PackageSortKey>
  readonly onSortChange: (sort: TableSort<PackageSortKey>) => void
  readonly onRiskSaved?: (() => void) | undefined
}) {
  const { overview, packageFindings, trend } = data
  const refresh = overview.refresh
  if (refresh === null) return null
  // The overview counts formulae and casks together, with a separate cask subtotal.
  const hasUnmappedFormulae =
    overview.coverage.unmappedInstallations >
    overview.coverage.caskUnmappedInstallations
  return (
    <>
      <section aria-label="Latest completed assessment">
        <RetainedFindings
          findings={packageFindings}
          groups={groups}
          filtered={filtered}
          canReadFleet={canReadFleet}
          canBrowsePackages={canBrowsePackages}
          canOpenPackage={canOpenPackage}
          onClearFilters={onClearFilters}
          sort={sort}
          onSortChange={onSortChange}
          refresh={refresh}
          hasUnmappedFormulae={hasUnmappedFormulae}
          onRiskSaved={onRiskSaved}
        />
        <AssessmentTimes refresh={refresh} />
      </section>
      {canReadFleet && overview.appAssessments !== undefined ? (
        <MDMAppAssessments page={overview.appAssessments} />
      ) : null}
      <section
        className="vulnerabilities-page__coverage"
        aria-label="Mapping coverage"
      >
        <strong>Partial curated coverage.</strong>
        <p>
          Reviewed catalogue {overview.coverage.catalogueVersion} contains{' '}
          {overview.coverage.catalogueApprovedFormulae} approved core formula
          mappings. {overview.coverage.cataloguePendingFormulae} remain pending,{' '}
          {overview.coverage.catalogueAmbiguousFormulae} are ambiguous,{' '}
          {overview.coverage.catalogueRejectedFormulae} are rejected, and{' '}
          {overview.coverage.catalogueStaleFormulae} are stale. Casks use a
          separately reviewed CPE mapping. Every other package is reported as
          unmapped, never guessed.
        </p>
        <p>
          <span className="ui-machine-value">
            {overview.coverage.mappedInstallations}
          </span>{' '}
          mapped and{' '}
          <span className="ui-machine-value">
            {overview.coverage.unmappedInstallations}
          </span>{' '}
          unmapped installed package observations from{' '}
          <span className="ui-machine-value">
            {overview.coverage.assessedInstallations}
          </span>{' '}
          assessed.{hasUnmappedFormulae ? ` ${unmappedFormulaReview}` : ''}
        </p>
        <p>
          Casks:{' '}
          <span className="ui-machine-value">
            {overview.coverage.caskMappedInstallations}
          </span>{' '}
          mapped and{' '}
          <span className="ui-machine-value">
            {overview.coverage.caskUnmappedInstallations}
          </span>{' '}
          unmapped from{' '}
          <span className="ui-machine-value">
            {overview.coverage.caskAssessedInstallations}
          </span>{' '}
          assessed cask observations.
        </p>
      </section>
      <section
        className="vulnerabilities-page__states"
        aria-label="Advisory provider health"
      >
        {overview.providers.map((provider) => (
          <ProviderHealthCard
            key={provider.provider}
            provider={provider}
            assessedAt={refresh.providerAsOf}
          />
        ))}
      </section>
      {overview.states.disabled > 0 ? (
        <section className="vulnerabilities-state vulnerabilities-state--disabled">
          <h2>Disabled-provider coverage</h2>
          <p>
            <span className="ui-machine-value">{overview.states.disabled}</span>{' '}
            mapped package observations were not queried because their advisory
            provider was explicitly disabled. No external request was made for
            those observations.
          </p>
        </section>
      ) : null}
      <section
        className="vulnerabilities-page__states"
        aria-label="Assessment states"
      >
        <StateCard
          className="unmapped"
          title="Unmapped inventory"
          count={overview.states.unmapped}
          description={`Installed package observations with no catalogue identity were not assessed and are not zero findings.${hasUnmappedFormulae ? ` ${unmappedFormulaReview}` : ''}`}
        />
        <StateCard
          className="unavailable"
          title="Provider unavailable"
          count={overview.states.providerUnavailable}
          description="Mapped package observations with no complete provider answer. This gap is not a zero-findings result. Any advisory already reported is still listed."
        />
        <StateCard
          className="zero"
          title="Valid zero findings"
          count={overview.states.zeroFindings}
          description="Mapped packages with an available provider response and no retained findings."
        />
        <StateCard
          className="findings"
          title="Findings"
          count={overview.states.findings}
          description="Mapped package observations with a complete provider answer and one or more retained advisory findings."
        />
      </section>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Available-provider history</p>
            <h2 className="ui-panel__title" id={reportedFindingsTrendId}>
              Reported findings trend
            </h2>
          </div>
        </header>
        <VulnerabilityTrendCaveat />
        {trend === null ? (
          <p>
            Reported findings trend requires fleet-wide access and is
            unavailable in a group-scoped session.
          </p>
        ) : (
          <Table
            caption="Vulnerability findings reported by each refresh"
            columns={[
              {
                key: 'occurredAt',
                header: 'Assessment completed',
                primary: true,
                render: (item) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: item.occurredAt }}
                  />
                ),
              },
              {
                key: 'openFindings',
                header: 'Reported findings',
                render: (item) => (
                  <span className="ui-machine-value">{item.openFindings}</span>
                ),
              },
              {
                key: 'completeness',
                header: 'Open total',
                render: (item) =>
                  item.completeness === 'complete'
                    ? item.openFindings
                    : 'Unknown',
              },
            ]}
            rows={trend.items}
            rowKey={(item) => item.occurredAt}
            layout="cards"
            empty={
              <EmptyState
                title="No available-provider trend yet"
                description="Trend points begin with available advisory refreshes."
                action={
                  canBrowsePackages ? (
                    <Link to={consoleHref('packages')}>
                      Review package inventory
                    </Link>
                  ) : undefined
                }
              />
            }
          />
        )}
      </Panel>
    </>
  )
}

function AssessmentTimes({
  refresh,
}: {
  readonly refresh: NonNullable<VulnerabilityOverview['refresh']>
}) {
  return (
    <p className="vulnerabilities-page__asof">
      Inventory as of{' '}
      <Timestamp value={{ kind: 'rfc3339', value: refresh.inventoryAsOf }} />.
      Provider assessed{' '}
      <Timestamp value={{ kind: 'rfc3339', value: refresh.providerAsOf }} />.
    </p>
  )
}

export function RetainedFindings({
  findings,
  groups,
  filtered,
  canReadFleet,
  canBrowsePackages,
  canOpenPackage,
  onClearFilters,
  sort,
  onSortChange,
  refresh,
  hasUnmappedFormulae = false,
  onRiskSaved,
}: {
  readonly findings: PackageFindingPage
  readonly groups: readonly VulnerabilityPackageGroup[]
  readonly filtered: boolean
  readonly canReadFleet: boolean
  readonly canBrowsePackages: boolean
  readonly canOpenPackage: boolean
  readonly onClearFilters: () => void
  readonly sort: TableSort<PackageSortKey>
  readonly onSortChange: (sort: TableSort<PackageSortKey>) => void
  readonly refresh: NonNullable<VulnerabilityOverview['refresh']>
  readonly hasUnmappedFormulae?: boolean
  readonly onRiskSaved?: (() => void) | undefined
}) {
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const selectedGroup = groups.find(
    (group) => packageKey(group) === selectedKey,
  )
  const columns: readonly TableColumn<
    VulnerabilityPackageGroup,
    PackageSortKey
  >[] = [
    {
      key: 'identity',
      header: 'Package',
      primary: true,
      sortKey: 'identity',
      render: (group) => (
        <button
          type="button"
          className="vulnerabilities-packages__name ui-machine-value"
          aria-haspopup="dialog"
          onClick={(event) => {
            event.currentTarget.focus({ preventScroll: true })
            setSelectedKey(packageKey(group))
          }}
        >
          {group.identity}
        </button>
      ),
    },
    {
      key: 'kind',
      header: 'Kind',
      sortKey: 'kind',
      render: (group) => group.kind,
    },
    {
      key: 'worst',
      header: 'Worst severity',
      sortKey: 'worst',
      initialDirection: 'descending',
      render: (group) => (
        <WorstSeverity
          reading={group.worst}
          partial={
            group.assessmentIncomplete ||
            group.advisories.length < group.advisoryCount
          }
        />
      ),
    },
    {
      key: 'advisoryCount',
      header: 'Total advisories',
      sortKey: 'advisoryCount',
      initialDirection: 'descending',
      render: (group) => (
        <>
          <span className="ui-machine-value">{group.advisoryCount}</span>
          {group.assessmentIncomplete ? ' (incomplete)' : ''}
        </>
      ),
    },
    {
      key: 'affectedDevices',
      header: 'Total affected devices',
      sortKey: 'affectedDevices',
      initialDirection: 'descending',
      render: (group) => (
        <span className="ui-machine-value">{group.affectedDevices}</span>
      ),
    },
  ]
  return (
    <>
      {findings.truncated ? (
        <p role="status">
          {filtered ? (
            <>
              The filters searched only the first {findings.items.length}{' '}
              package and advisory rows, in package order. A match beyond them
              is not shown.
            </>
          ) : (
            <>
              Only the first {findings.items.length} package and advisory rows
              are shown, in package order, so a more severe advisory or package
              may be missing.{' '}
              {findings.items.some((item) => item.assessmentIncomplete)
                ? 'Package totals cover only what the latest assessment reported, which is incomplete for some packages.'
                : 'Package totals still describe the complete latest assessment.'}
            </>
          )}
        </p>
      ) : null}
      {groups.some((group) => group.assessmentIncomplete) ? (
        <p role="status">
          The provider gave no complete answer for some installed versions of
          the packages marked incomplete. More advisories or affected devices
          may exist.
        </p>
      ) : null}
      <Table
        caption="Packages with retained findings"
        columns={columns}
        rows={groups}
        rowKey={packageKey}
        sort={sort}
        onSortChange={onSortChange}
        density="dense"
        empty={
          filtered && findings.items.length > 0 ? (
            <EmptyState
              title="No finding matches these filters"
              description={`None of the ${findings.items.length} loaded findings matches.`}
              action={
                <Button variant="secondary" onClick={onClearFilters}>
                  Show every finding
                </Button>
              }
            />
          ) : (
            <EmptyState
              title="No retained findings"
              description={`The latest assessment retained no advisory for a mapped package. Unmapped packages and unavailable providers are counted below; they are not zero findings.${hasUnmappedFormulae ? ` ${unmappedFormulaReview}` : ''}`}
              action={
                canBrowsePackages ? (
                  <Link to={consoleHref('packages')}>
                    Review package inventory
                  </Link>
                ) : undefined
              }
            />
          )
        }
      />
      {selectedGroup ? (
        <CreateDrawer
          open
          title={selectedGroup.identity}
          onClose={() => setSelectedKey(null)}
        >
          <PackageFindingEvidence
            group={selectedGroup}
            filtered={filtered}
            canReadFleet={canReadFleet}
            canOpenPackage={canOpenPackage}
            refresh={refresh}
            onRiskSaved={onRiskSaved}
          />
        </CreateDrawer>
      ) : null}
    </>
  )
}

/** Evidence and risk decisions for one package's currently visible advisories. */
export function PackageFindingEvidence({
  group,
  filtered,
  canReadFleet,
  canOpenPackage,
  refresh,
  onRiskSaved,
}: {
  readonly group: VulnerabilityPackageGroup
  readonly filtered: boolean
  readonly canReadFleet: boolean
  readonly canOpenPackage: boolean
  readonly refresh: NonNullable<VulnerabilityOverview['refresh']>
  readonly onRiskSaved?: (() => void) | undefined
}) {
  const [accepting, setAccepting] = useState<PackageFinding | null>(null)
  const [saved, setSaved] = useState(false)
  const columns: readonly TableColumn<PackageFinding>[] = [
    {
      key: 'advisoryId',
      header: 'Advisory',
      primary: true,
      render: (item) => (
        <span className="ui-machine-value">{item.advisoryId}</span>
      ),
    },
    {
      key: 'severity',
      header: 'Severity',
      render: (item) => <SeverityCell finding={item} />,
    },
    { key: 'source', header: 'Provider', render: (item) => item.source },
    {
      key: 'mappingConfidence',
      header: 'Match confidence',
      render: (item) => item.mappingConfidence,
    },
    {
      key: 'epssScore',
      header: 'EPSS',
      render: (item) =>
        item.epssScore === null
          ? 'Not available'
          : `${(item.epssScore * 100).toFixed(1)}%`,
    },
    {
      key: 'knownExploited',
      header: 'Known exploited',
      render: (item) => (
        <>
          {exploitedText(item)}
          {item.exploitationAsOf === null ? null : (
            <div className="vulnerabilities-page__asof">
              Signal observed{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: item.exploitationAsOf }}
              />
            </div>
          )}
        </>
      ),
    },
    {
      key: 'fixedVersion',
      header: 'Fixed version',
      render: (item) =>
        item.fixedVersion === null ? (
          'Not remediable: no single fixed version supplied'
        ) : (
          <span className="ui-machine-value">{item.fixedVersion}</span>
        ),
    },
    {
      key: 'acceptedDevices',
      header: 'Risk status',
      render: (item) => (
        <>
          {item.acceptedDevices === 0
            ? 'Active'
            : `Accepted on ${item.acceptedDevices} of ${item.affectedDevices} affected devices`}
          {onRiskSaved !== undefined &&
          /^CVE-[0-9]{4}-[0-9]{4,}$/.test(item.advisoryId) ? (
            <div>
              <Button
                variant="outline"
                size="sm"
                disabled={accepting !== null}
                onClick={() => {
                  setSaved(false)
                  setAccepting(item)
                }}
              >
                Accept risk
              </Button>
            </div>
          ) : null}
        </>
      ),
    },
    {
      key: 'affectedDevices',
      header: 'Affected devices',
      render: (item) => (
        <VulnerabilityAffectedDevicesLink
          finding={item}
          canReadFleet={canReadFleet}
        />
      ),
    },
  ]
  return (
    <div className="vulnerabilities-evidence">
      <IdentifierCopy value={group.identity} label="package identity" />
      <AssessmentTimes refresh={refresh} />
      {canReadFleet ? (
        <div className="vulnerabilities-evidence__links">
          <Link to={vulnerabilityFleetPath(group.kind, group.identity)}>
            View{' '}
            <span className="ui-machine-value">{group.affectedDevices}</span>{' '}
            affected {group.affectedDevices === 1 ? 'device' : 'devices'} in
            Fleet
          </Link>
          {canOpenPackage ? (
            <Link to={packageRecordPath(group.kind, group.identity)}>
              Open package
            </Link>
          ) : null}
        </div>
      ) : null}
      {group.assessmentIncomplete ? (
        <p role="status">
          The provider gave no complete answer for some installed version of
          this package. More advisories or affected devices may exist.
        </p>
      ) : null}
      {group.advisories.length < group.advisoryCount ? (
        <p role="status">
          {filtered
            ? `Showing ${group.advisories.length} matching advisories out of ${group.advisoryCount} retained for this package.`
            : `This bounded response shows ${group.advisories.length} of ${group.advisoryCount} advisories for this package.`}
        </p>
      ) : null}
      {saved ? <p role="status">Risk acceptance saved.</p> : null}
      {accepting !== null ? (
        <RiskAcceptanceForm
          finding={accepting}
          onCancel={() => setAccepting(null)}
          onSaved={() => {
            setAccepting(null)
            setSaved(true)
            onRiskSaved?.()
          }}
        />
      ) : null}
      <Table
        caption={`Advisories affecting ${group.identity}`}
        columns={columns}
        rows={group.advisories}
        rowKey={(item) => item.advisoryId}
        density="dense"
        layout="cards"
      />
    </div>
  )
}

function SeverityCell({ finding }: { readonly finding: PackageFinding }) {
  const reading = readFindingSeverity(finding)
  if (reading.kind === 'graded')
    return <SeverityGauge severity={reading.severity} />
  if (reading.kind === 'varies') return <>Varies across affected versions</>
  return (
    <>{reading.raw === '' ? 'Not supplied' : `Not graded: ${reading.raw}`}</>
  )
}

/**
 * A package's headline severity. The server orders and bounds advisories by
 * package and advisory id, not severity, so when fewer advisories arrive than
 * the package has (or the exploitation filter removed some) the reading is the
 * worst of those shown, not of the package, and says so.
 */
function WorstSeverity({
  reading,
  partial,
}: {
  readonly reading: SeverityReading
  readonly partial: boolean
}) {
  const prefix = partial ? 'Worst shown: ' : ''
  if (reading.kind === 'graded')
    return (
      <span className="vulnerabilities-packages__worst">
        {prefix}
        <SeverityGauge severity={reading.severity} />
      </span>
    )
  return (
    <span className="vulnerabilities-packages__worst">
      {prefix}
      {reading.kind === 'varies' ? 'Severity varies' : 'Severity not graded'}
    </span>
  )
}

function FindingChangesPanel({
  query,
  state,
  draft,
  search,
  canReadFleet,
  canBrowsePackages,
  canOpenPackage,
  onDraft,
  onState,
  onSubmit,
  onClearSearch,
}: {
  readonly query: {
    readonly state: QueryState<FindingTransitionPage>
    readonly reload: () => void
  }
  readonly state: FindingTransitionState
  readonly draft: string
  readonly search: string
  readonly canReadFleet: boolean
  readonly canBrowsePackages: boolean
  readonly canOpenPackage: boolean
  readonly onDraft: (value: string) => void
  readonly onState: (state: FindingTransitionState) => void
  readonly onSubmit: (event: FormEvent) => void
  readonly onClearSearch: () => void
}) {
  const transitionColumns: readonly TableColumn<FindingTransition>[] = [
    {
      key: 'occurredAt',
      header: 'Occurred',
      primary: true,
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.occurredAt }} />
      ),
    },
    {
      key: 'identity',
      header: 'Package',
      render: (item) =>
        canOpenPackage ? (
          <Link to={packageRecordPath(item.kind, item.identity)}>
            <span className="ui-machine-value">{item.identity}</span>
          </Link>
        ) : (
          <span className="ui-machine-value">{item.identity}</span>
        ),
    },
    {
      key: 'advisoryId',
      header: 'Advisory',
      render: (item) => (
        <span className="ui-machine-value">{item.advisoryId}</span>
      ),
    },
    {
      key: 'installedVersions',
      header: 'Observed versions',
      render: (item) => (
        <span className="ui-machine-value">
          {item.installedVersions.join(', ')}
        </span>
      ),
    },
    {
      key: 'resolutionReason',
      header: 'Evidence',
      render: (item) => transitionEvidence(item),
    },
    {
      key: 'affectedDevices',
      header: 'Affected devices',
      render: (item) => (
        <VulnerabilityAffectedDevicesLink
          finding={item}
          canReadFleet={canReadFleet}
        />
      ),
    },
  ]
  const searching = query.state.status === 'loading'
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Append-only history</p>
          <h2 className="ui-panel__title">Finding changes</h2>
        </div>
      </header>
      <p>
        Detected and resolved transitions are retained across advisory
        refreshes. Resolution evidence is limited to uninstalled or no longer
        reported; current inventory does not prove that a package was upgraded.
      </p>
      <form className="vulnerabilities-changes__controls" onSubmit={onSubmit}>
        <Field id="vulnerability-change-search" label="Search package">
          <input
            type="search"
            value={draft}
            maxLength={changeSearchLength}
            onChange={(event) => onDraft(event.currentTarget.value)}
          />
        </Field>
        <fieldset>
          <legend>Transition</legend>
          <PublishedButton
            type="button"
            variant={state === 'detected' ? 'secondary' : 'outline'}
            aria-pressed={state === 'detected'}
            onClick={() => onState('detected')}
          >
            Detected
          </PublishedButton>
          <PublishedButton
            type="button"
            variant={state === 'resolved' ? 'secondary' : 'outline'}
            aria-pressed={state === 'resolved'}
            onClick={() => onState('resolved')}
          >
            Resolved
          </PublishedButton>
        </fieldset>
        <Button type="submit" variant="secondary" disabled={searching}>
          {searching ? 'Loading…' : 'Apply search'}
        </Button>
      </form>
      <QueryBoundary
        state={query.state}
        subject="finding changes"
        capability="vulnerabilities.read"
        onRetry={query.reload}
        empty={{
          when: (page) => page.items.length === 0,
          view:
            search === '' ? (
              <EmptyState
                title={`No ${state} finding changes`}
                description="Change history begins with the first available advisory refresh after this feature was enabled."
                action={
                  canBrowsePackages ? (
                    <Link to={consoleHref('packages')}>
                      Review package inventory
                    </Link>
                  ) : undefined
                }
              />
            ) : (
              <EmptyState
                title={`No ${state} change matches this search`}
                description={`No recorded change names a package matching "${search}".`}
                action={
                  <Button variant="secondary" onClick={onClearSearch}>
                    Clear change search
                  </Button>
                }
              />
            ),
        }}
      >
        {(page) => (
          <>
            {page.truncated ? (
              <p role="status">
                Only the first {page.items.length} matching transitions are
                shown.
              </p>
            ) : null}
            <Table
              caption={`${state === 'detected' ? 'Detected' : 'Resolved'} vulnerability changes`}
              columns={transitionColumns}
              rows={page.items}
              rowKey={(item) =>
                `${item.occurredAt}:${item.kind}:${item.identity}:${item.advisoryId}:${item.transition}:${item.resolutionReason ?? ''}`
              }
              layout="cards"
            />
          </>
        )}
      </QueryBoundary>
    </Panel>
  )
}

const providerHealthPresentation = {
  healthy: { className: 'healthy', glyph: '✓', word: 'OK' },
  failing: { className: 'failing', glyph: '●', word: 'FAIL' },
  stale: { className: 'stale', glyph: '◆', word: 'WARN' },
  disabled: { className: 'disabled', glyph: '□', word: 'DISABLED' },
} as const

export function ProviderHealthCard({
  provider,
  assessedAt,
}: {
  readonly provider: AdvisoryProviderHealth
  readonly assessedAt: string
}) {
  const presentation = providerHealthPresentation[provider.status]
  return (
    <article
      className={`vulnerabilities-state vulnerabilities-state--${presentation.className}`}
    >
      <div className="vulnerabilities-state__heading">
        <p className="vulnerabilities-state__word">
          <span aria-hidden="true">{presentation.glyph}</span>{' '}
          {presentation.word}
        </p>
        <h2>{provider.provider.toUpperCase()}</h2>
      </div>
      <p className="vulnerabilities-state__value">{provider.status}</p>
      <dl className="vulnerabilities-state__facts">
        {provider.status !== 'disabled' ? (
          <>
            <dt>
              {provider.status === 'failing'
                ? 'Last successful'
                : 'Last success'}
            </dt>
            <dd>
              <ProviderTimestamp
                value={provider.lastSuccessAt}
                unavailable="No successful request recorded"
              />
              {provider.status === 'stale' ? (
                <>
                  {' '}
                  <span className="ui-machine-value">
                    {providerLastSuccessAge(provider.lastSuccessAt)}
                  </span>
                </>
              ) : null}
            </dd>
            {provider.status === 'healthy' ? (
              <>
                <dt>Assessed at</dt>
                <dd>
                  <Timestamp value={{ kind: 'rfc3339', value: assessedAt }} />
                </dd>
              </>
            ) : (
              <>
                <dt>Latest attempt</dt>
                <dd>
                  <ProviderTimestamp
                    value={provider.lastAttemptAt}
                    unavailable="No request recorded"
                  />
                </dd>
              </>
            )}
            {provider.status !== 'stale' ? (
              <>
                <dt>Advisories seen</dt>
                <dd className="ui-machine-value">{provider.advisoriesSeen}</dd>
              </>
            ) : null}
          </>
        ) : null}
        <dt>Consecutive failures</dt>
        <dd className="ui-machine-value">{provider.consecutiveFailures}</dd>
        {provider.versionsWaiting > 0 ? (
          <>
            <dt>App versions waiting for a first answer</dt>
            <dd className="ui-machine-value">{provider.versionsWaiting}</dd>
          </>
        ) : null}
        {provider.versionsStale > 0 ? (
          <>
            <dt>App versions with an answer over 36 hours old</dt>
            <dd className="ui-machine-value">{provider.versionsStale}</dd>
          </>
        ) : null}
      </dl>
      {provider.versionsWaiting > 0 || provider.versionsStale > 0 ? (
        <p className="vulnerabilities-state__caveat">
          This provider limits requests, so app versions take turns. The
          versions counted here are not shown as clean, and their findings stay
          open until a new answer arrives.
        </p>
      ) : null}
      {provider.status === 'stale' ? (
        <p className="vulnerabilities-state__caveat">
          Findings from this provider are real but may be incomplete. Anything
          published since its last success is not represented.
        </p>
      ) : provider.status === 'disabled' ? (
        <p className="vulnerabilities-state__caveat">
          Deliberately disabled in configuration. No provider request is made
          while disabled. Recorded timestamps may describe earlier provider
          history or the disable transition, not a current outage.
        </p>
      ) : null}
    </article>
  )
}

function ProviderTimestamp({
  value,
  unavailable,
}: {
  readonly value: string | null
  readonly unavailable: string
}) {
  return value === null ? (
    unavailable
  ) : (
    <Timestamp value={{ kind: 'rfc3339', value }} />
  )
}

export function providerLastSuccessAge(
  lastSuccessAt: string | null,
  now = new Date(),
): string {
  if (lastSuccessAt === null) return 'No successful request recorded'
  const lastSuccess = new Date(lastSuccessAt)
  if (!Number.isFinite(lastSuccess.getTime()))
    return 'Recorded time unavailable'
  const elapsedHours = Math.max(
    0,
    Math.floor((now.getTime() - lastSuccess.getTime()) / (60 * 60 * 1000)),
  )
  return `${elapsedHours}h ago`
}

export function VulnerabilityAffectedDevicesLink({
  finding,
  canReadFleet,
}: {
  readonly finding: Pick<
    PackageFinding,
    'kind' | 'identity' | 'advisoryId' | 'affectedDevices'
  >
  readonly canReadFleet: boolean
}) {
  const count = (
    <span className="ui-machine-value">{finding.affectedDevices}</span>
  )
  return canReadFleet ? (
    <Link
      to={vulnerabilityFleetPath(
        finding.kind,
        finding.identity,
        finding.advisoryId,
      )}
    >
      {count}
    </Link>
  ) : (
    count
  )
}

export function vulnerabilityFleetPath(
  kind: PackageFinding['kind'],
  identity: string,
  advisoryId?: string,
): string {
  const parameters = new URLSearchParams({
    vulnerabilityKind: kind,
    vulnerabilityIdentity: identity,
  })
  if (advisoryId !== undefined && advisoryId !== '')
    parameters.set('vulnerabilityAdvisoryId', advisoryId)
  return `/devices?${parameters}`
}

function packageRecordPath(
  kind: PackageFinding['kind'],
  identity: string,
): string {
  return consoleHref('package-detail', { packageId: `${kind}~${identity}` })
}

export function VulnerabilityTrendCaveat() {
  return (
    <p>
      Each point counts what an available-provider refresh reported for covered
      software. An incomplete provider answer, missing inventory or missing
      historical evidence leaves the open total unknown, even when some findings
      were reported. A lower reported count does not prove a fix. Gaps are
      unavailable observations, not zero findings.
    </p>
  )
}

function transitionEvidence(item: FindingTransition): string {
  if (item.transition === 'detected')
    return 'Detected by available provider refresh'
  return item.resolutionReason === 'uninstalled'
    ? 'Package uninstalled'
    : 'No longer reported by provider'
}

function StateCard({
  className,
  title,
  count,
  description,
}: {
  readonly className: string
  readonly title: string
  readonly count: number
  readonly description: string
}) {
  return (
    <section
      className={`vulnerabilities-state vulnerabilities-state--${count === 0 ? 'neutral' : className}`}
    >
      <h2>{title}</h2>
      <p className="vulnerabilities-state__count ui-machine-value">{count}</p>
      <p>{description}</p>
    </section>
  )
}

export interface VulnerabilityPackageGroup {
  readonly kind: PackageFinding['kind']
  readonly identity: string
  readonly advisoryCount: number
  readonly affectedDevices: number
  readonly assessmentIncomplete: boolean
  readonly advisories: readonly PackageFinding[]
  /** The worst reading among the advisories shown for the package. */
  readonly worst: SeverityReading
}

export function groupPackageFindings(
  items: readonly PackageFinding[],
): readonly VulnerabilityPackageGroup[] {
  const groups = new Map<string, VulnerabilityPackageGroup>()
  for (const item of items) {
    const key = `${item.kind}\u0000${item.identity}`
    const existing = groups.get(key)
    groups.set(
      key,
      existing === undefined
        ? {
            kind: item.kind,
            identity: item.identity,
            advisoryCount: item.packageAdvisories,
            affectedDevices: item.packageAffectedDevices,
            assessmentIncomplete: item.assessmentIncomplete,
            advisories: [item],
            worst: readFindingSeverity(item),
          }
        : {
            ...existing,
            advisories: [...existing.advisories, item],
            worst: worseReading(existing.worst, readFindingSeverity(item)),
          },
    )
  }
  return [...groups.values()]
}

function worseReading(
  left: SeverityReading,
  right: SeverityReading,
): SeverityReading {
  return right.rank > left.rank ? right : left
}

function packageKey(
  group: Pick<VulnerabilityPackageGroup, 'kind' | 'identity'>,
): string {
  return `${group.kind}:${group.identity}`
}

/** Visible packages in table order, with matching advisories worst severity first. */
export function orderedPackageGroups(
  items: readonly PackageFinding[],
  filters: FindingFilters,
  sort: TableSort<PackageSortKey> = defaultPackageSort,
): readonly VulnerabilityPackageGroup[] {
  return orderedGroups(
    groupPackageFindings(orderedFindings(items, filters)),
    sort,
  )
}

/** Keep the original severity, reach and name order when selected values tie. */
export function orderedGroups(
  groups: readonly VulnerabilityPackageGroup[],
  sort: TableSort<PackageSortKey> = defaultPackageSort,
): readonly VulnerabilityPackageGroup[] {
  const compare = (
    left: VulnerabilityPackageGroup,
    right: VulnerabilityPackageGroup,
  ) => {
    switch (sort.key) {
      case 'identity':
        return left.identity.localeCompare(right.identity)
      case 'kind':
        return left.kind.localeCompare(right.kind)
      case 'worst':
        return left.worst.rank - right.worst.rank
      case 'advisoryCount':
        return left.advisoryCount - right.advisoryCount
      case 'affectedDevices':
        return left.affectedDevices - right.affectedDevices
    }
  }
  const direction = sort.direction === 'ascending' ? 1 : -1
  return [...groups].sort(
    (left, right) =>
      direction * compare(left, right) ||
      right.worst.rank - left.worst.rank ||
      right.affectedDevices - left.affectedDevices ||
      left.identity.localeCompare(right.identity) ||
      left.kind.localeCompare(right.kind),
  )
}
