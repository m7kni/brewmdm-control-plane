import { NativeSelect } from '@m7kni/ui'
import { useId, useMemo, useState } from 'react'
import {
  Link,
  useLocation,
  useNavigationType,
  useSearchParams,
} from 'react-router'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  EmptyState,
  ErrorState,
  Field,
  FilterBar,
  IdentifierCopy,
  ListPage,
  Panel,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type TableSort,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  consoleAPIErrorMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { changedParameters } from '../../lib/url-parameters'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createConformanceApi,
  type ConformanceFinding,
  type ConformancePage as ConformanceResult,
} from './conformance-api'
import {
  conformanceEvidence,
  conformanceFindingKind,
  conformanceFindingKinds,
  conformanceFindingLabels,
  conformanceRowKey,
  filterConformanceFindings,
} from './conformance-model'

type FindingSort = TableSort<'kind' | 'finding' | 'collectedAt'>

/** An uninstall this page created, and its operation when it was named. */
interface CreatedUninstall {
  readonly rowKey: string
  readonly identity: string
  readonly operationId: string | null
}

export function ConformancePage() {
  const capabilities = useCapabilities()
  const { hasCapability, hasFleetCapability } = capabilities
  const canRemediate = hasCapability('operations.create')
  const canReadFleet = hasCapability('fleet.read')
  const canOpenPackage = consoleLinkVisible('package-detail', capabilities)
  const canReadOperations = hasFleetCapability('operations.read')
  const api = useMemo(() => createConformanceApi(), [])
  const query = useConsoleQuery<ConformanceResult>({
    key: 'conformance',
    load: () => api.conformance(),
    missing: 'The latest conformance findings',
    count: (page) => page.items.length,
  })
  const [parameters, setParameters] = useSearchParams()
  const location = useLocation()
  const navigationType = useNavigationType()
  const filterWriter = useId()
  const [searchLocation, setSearchLocation] = useState(location.key)
  const [search, setSearch] = useState(() => parameters.get('search') ?? '')
  if (location.key !== searchLocation) {
    setSearchLocation(location.key)
    // A delayed acknowledgement of our own edit must not rewind typing.
    if (navigationType !== 'REPLACE' || location.state !== filterWriter) {
      setSearch(parameters.get('search') ?? '')
    }
  }
  const kind = conformanceFindingKind(parameters.get('finding'))
  const [created, setCreated] = useState<readonly CreatedUninstall[]>([])
  const [failure, setFailure] = useState<string | null>(null)
  const [remediationTarget, setRemediationTarget] =
    useState<ConformanceFinding | null>(null)
  const [remediating, setRemediating] = useState(false)
  const [findingSort, setFindingSort] = useState<FindingSort | null>(null)
  const state = query.state
  const refreshing =
    state.status === 'ready' || state.status === 'partial'
      ? state.refreshing
      : state.status === 'loading'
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
    change({ search: '', finding: '' })
  }
  async function remediate(finding: ConformanceFinding) {
    setFailure(null)
    setRemediating(true)
    try {
      const operationId = await api.remediate(finding)
      setCreated((existing) => [
        ...existing,
        {
          rowKey: conformanceRowKey(finding),
          identity: finding.identity,
          operationId,
        },
      ])
    } catch (error) {
      const cause = toConsoleAPIError(error)
      setFailure(
        [
          `The uninstall operation for ${finding.identity} could not be created.`,
          ...(cause === null ? [] : [consoleAPIErrorMessage(cause, 'write')]),
        ].join(' '),
      )
    } finally {
      setRemediating(false)
      setRemediationTarget(null)
    }
  }
  const operationLink = (item: CreatedUninstall) =>
    item.operationId !== null && canReadOperations ? (
      <Link
        to={consoleHref('operation-detail', { operationId: item.operationId })}
      >
        Open operation
      </Link>
    ) : null
  const actionCell = (item: ConformanceFinding) => {
    const done = created.find(
      (entry) => entry.rowKey === conformanceRowKey(item),
    )
    if (done !== undefined) return <>Uninstall created {operationLink(done)}</>
    if (
      !canRemediate ||
      item.finding !== 'forbidden-package' ||
      item.outcome !== 'forbidden'
    )
      return 'Review the evidence'
    return (
      <Button variant="destructive" onClick={() => setRemediationTarget(item)}>
        Create uninstall
      </Button>
    )
  }
  const latest = created.at(-1)
  return (
    <ListPage
      eyebrow="Compliance"
      title="Conformance"
      description="Installed packages that violate the active terms - a forbidden package, licence, or tap."
      about="Licence, named-package, and tap findings are computed from current inventory observations. Unknown licence evidence is a visible coverage gap, not proof of conformance or a violation."
      actions={<RefreshButton disabled={refreshing} onClick={query.reload} />}
      filters={
        <FilterBar
          label="Conformance filters"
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
            ...(kind === null
              ? []
              : [
                  {
                    key: 'finding',
                    label: `Finding: ${conformanceFindingLabels[kind]}`,
                    onRemove: () => change({ finding: '' }),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <Field id="conformance-search" label="Search findings">
            <input
              type="search"
              value={search}
              onChange={(event) => changeSearch(event.currentTarget.value)}
            />
          </Field>
          <Field id="conformance-finding" label="Finding type">
            <NativeSelect
              value={kind ?? ''}
              onChange={(event) =>
                change({ finding: event.currentTarget.value })
              }
            >
              <option value="">All findings</option>
              {conformanceFindingKinds.map((option) => (
                <option key={option} value={option}>
                  {conformanceFindingLabels[option]}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </FilterBar>
      }
    >
      {failure !== null ? <ErrorState message={failure} /> : null}
      {latest !== undefined ? (
        <p role="status">
          An ordinary uninstall operation was created for {latest.identity}.{' '}
          {operationLink(latest)}
        </p>
      ) : null}
      <Panel>
        <QueryBoundary
          state={query.state}
          subject="conformance findings"
          capability="conformance.read"
          onRetry={query.reload}
          empty={{
            when: (page) =>
              page.items.length === 0 && page.candidateEvidence.length === 0,
            view: (
              <NoFindings
                assessed={
                  state.status === 'ready' &&
                  state.data.assessedDeviceIds.length > 0
                }
                canReadFleet={canReadFleet}
              />
            ),
          }}
        >
          {(page) => {
            const matching = filterConformanceFindings(page.items, kind, search)
            return (
              <>
                {page.truncated ? (
                  <p role="status">
                    Only the first {page.items.length} findings are shown.
                  </p>
                ) : null}
                {page.items.length === 0 ? (
                  <NoFindings
                    assessed={page.assessedDeviceIds.length > 0}
                    canReadFleet={canReadFleet}
                  />
                ) : (
                  <Table
                    caption="Policy conformance findings"
                    layout="cards"
                    columns={[
                      {
                        key: 'kind',
                        header: 'Package',
                        sortKey: 'kind',
                        primary: true,
                        render: (item) => (
                          <>
                            <Badge tone="outline">
                              {item.kind === 'formula' ? 'Formula' : 'Cask'}
                            </Badge>{' '}
                            <IdentifierCopy
                              variant="ghost"
                              value={item.identity}
                              label="package identity"
                            >
                              {canOpenPackage ? (
                                <Link
                                  to={consoleHref('package-detail', {
                                    packageId: `${item.kind}~${item.identity}`,
                                  })}
                                >
                                  {item.identity}
                                </Link>
                              ) : (
                                item.identity
                              )}
                            </IdentifierCopy>
                          </>
                        ),
                      },
                      {
                        key: 'finding',
                        header: 'Finding',
                        sortKey: 'finding',
                        render: (item) => (
                          <Badge
                            tone={
                              item.outcome === 'forbidden' ? 'danger' : 'warn'
                            }
                          >
                            {conformanceFindingLabels[item.finding]}
                          </Badge>
                        ),
                      },
                      {
                        key: 'licenceExpression',
                        header: 'Evidence',
                        render: (item) => conformanceEvidence(item),
                      },
                      {
                        key: 'deviceId',
                        header: 'Device',
                        render: (item) => (
                          <IdentifierCopy
                            variant="ghost"
                            value={item.deviceId}
                            label="device ID"
                          >
                            {canReadFleet ? (
                              <Link
                                to={consoleHref('fleet-device', {
                                  deviceId: item.deviceId,
                                })}
                              >
                                {item.deviceId}
                              </Link>
                            ) : (
                              item.deviceId
                            )}
                          </IdentifierCopy>
                        ),
                      },
                      {
                        key: 'observationId',
                        header: 'Observed',
                        sortKey: 'collectedAt',
                        initialDirection: 'descending',
                        render: (item) => (
                          <>
                            <Timestamp
                              value={{
                                kind: 'rfc3339',
                                value: item.collectedAt,
                              }}
                            />{' '}
                            ·{' '}
                            <IdentifierCopy
                              value={item.observationId}
                              label="observation ID"
                            />
                          </>
                        ),
                      },
                      {
                        key: 'outcome',
                        header: 'Action',
                        render: actionCell,
                      },
                    ]}
                    rows={sortFindings(matching, findingSort)}
                    rowKey={conformanceRowKey}
                    sort={findingSort}
                    onSortChange={(sort) => setFindingSort(sort)}
                    empty={
                      <EmptyState
                        title="No finding matches these filters"
                        description={
                          page.truncated
                            ? `The filters searched only the first ${page.items.length} findings.`
                            : 'Clear the filters to see every finding.'
                        }
                        action={
                          <Button variant="secondary" onClick={clearFilters}>
                            Show every finding
                          </Button>
                        }
                      />
                    }
                  />
                )}
                {page.candidateEvidence.length > 0 ? (
                  <Table
                    caption="Install candidate evidence outcomes"
                    layout="cards"
                    columns={[
                      {
                        key: 'candidate',
                        header: 'Candidate',
                        primary: true,
                        render: (item) => (
                          <>
                            <Badge tone="outline">
                              {item.candidate.kind === 'formula'
                                ? 'Formula'
                                : 'Cask'}
                            </Badge>{' '}
                            <IdentifierCopy
                              value={item.candidate.identity}
                              label="candidate identity"
                            />
                          </>
                        ),
                      },
                      {
                        key: 'result',
                        header: 'Admission',
                        render: (item) =>
                          item.result.blocked ? (
                            <Badge tone="danger">Blocked</Badge>
                          ) : (
                            <Badge tone="success">Not blocked</Badge>
                          ),
                      },
                      {
                        key: 'closureComplete',
                        header: 'Closure',
                        render: (item) =>
                          item.closureComplete
                            ? `${item.result.closureViolations.length} closure findings`
                            : 'Incomplete coverage',
                      },
                      {
                        key: 'observationId',
                        header: 'Evidence',
                        render: (item) => (
                          <IdentifierCopy
                            value={item.observationId}
                            label="observation ID"
                          />
                        ),
                      },
                    ]}
                    rows={page.candidateEvidence}
                    rowKey={(item) => `${item.deviceId}:${item.observationId}`}
                  />
                ) : null}
              </>
            )
          }}
        </QueryBoundary>
      </Panel>
      <ConfirmWithBlastRadius
        open={remediationTarget !== null}
        title="Create uninstall operation?"
        actionLabel="Create uninstall"
        object={{
          kind: 'Package',
          name:
            remediationTarget === null
              ? ''
              : `${remediationTarget.identity} on device ${remediationTarget.deviceId}`,
        }}
        blastRadius="Exactly the device represented by this finding; no other device."
        impact={{
          kind: 'irreversible',
          description:
            'Creates an ordinary uninstall operation for the observed package on the named device. If executed, BrewMDM cannot roll the package removal back; it still follows normal device admission and execution controls.',
          notUndone:
            'A completed package removal and any resulting local changes are not restored automatically.',
        }}
        busy={remediating}
        onCancel={() => setRemediationTarget(null)}
        onConfirm={() => {
          if (remediationTarget !== null) void remediate(remediationTarget)
        }}
      />
    </ListPage>
  )
}

/** Nothing found is only a result once at least one device was assessed. */
export function NoFindings({
  assessed,
  canReadFleet,
}: {
  readonly assessed: boolean
  readonly canReadFleet: boolean
}) {
  return assessed ? (
    <EmptyState
      title="No findings"
      description="No current observation conflicts with the active policy terms."
    />
  ) : (
    <EmptyState
      title="No device has been assessed"
      description="Findings come from a device's current Homebrew inventory, and no device has reported one yet. This is not a pass."
      action={
        canReadFleet ? (
          <Link to={consoleHref('fleet')}>Open All devices</Link>
        ) : undefined
      }
    />
  )
}

export function sortFindings(
  findings: readonly ConformanceFinding[],
  sort: FindingSort | null,
): readonly ConformanceFinding[] {
  if (sort === null) return findings
  const direction = sort.direction === 'ascending' ? 1 : -1
  return [...findings].sort((left, right) => {
    const leftValue = left[sort.key]
    const rightValue = right[sort.key]
    return leftValue.localeCompare(rightValue) * direction
  })
}
