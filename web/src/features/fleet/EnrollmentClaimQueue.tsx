import { useConsolePoll } from '../../lib/use-console-poll'
import { NativeSelect } from '@m7kni/ui'
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { useLocation, useNavigationType, useSearchParams } from 'react-router'
import { AuthClientError, type AuthClient } from '../../auth-client'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  EmptyState,
  Field,
  Panel,
  QueryBoundary,
  RefreshButton,
  Skeleton,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import { FilterBar, type FilterBarChip } from '../../components/filter-bar'
import {
  ConsoleAPIError,
  consoleHTTPStatusMessage,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import {
  createEnrollmentQueueApi,
  type AgentEnrollmentMode,
  type EnrollmentQueueItem,
  type EnrollmentQueueQuery,
  type ReaderChoice,
  type ReaderConfirmation,
} from './enrollment-queue-api'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from './fleet-surface-contracts'
import { BulkBar } from '../enrolment-hub/BulkBar'
import { toggledSelection } from '../enrolment-hub/enrolment-hub'

const api = createEnrollmentQueueApi()

export const blockedEnrollmentRemedy =
  'Retire the existing managed device with this name, then wait for this Mac to retry enrolment.'

export function EnrollmentClaimQueue({
  client,
  canApprove,
  getCurrentLocationKey,
  renderIntroduction,
}: {
  readonly client: AuthClient
  readonly canApprove: boolean
  readonly getCurrentLocationKey?: () => string
  readonly renderIntroduction?: (
    mode: AgentEnrollmentMode | undefined,
  ) => ReactNode
}) {
  const [parameters, setParameters] = useSearchParams()
  const location = useLocation()
  const navigationType = useNavigationType()
  const searchWriterId = useId()
  const searchWriteSequence = useRef(0)
  const queryKey = new URLSearchParams(
    ['claimSearch', 'claimPlacement', 'claimSort', 'claimDirection'].map(
      (key) => [key, parameters.get(key) ?? ''],
    ),
  ).toString()
  const query = useMemo(
    () => enrollmentClaimQueryFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const [items, setItems] = useState<readonly EnrollmentQueueItem[]>([])
  const [choices, setChoices] = useState<readonly ReaderChoice[]>([])
  const [confirmations, setConfirmations] = useState<
    readonly ReaderConfirmation[]
  >([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  // Confirmed matches page on their own cursor, apart from pending claims.
  const [nextConfirmationCursor, setNextConfirmationCursor] = useState<
    string | null
  >(null)
  const [nextChoiceCursor, setNextChoiceCursor] = useState<string | null>(null)
  const [choicesLoading, setChoicesLoading] = useState(false)
  const [choicesError, setChoicesError] = useState('')
  const [confirmationsLoading, setConfirmationsLoading] = useState(false)
  const [confirmationsError, setConfirmationsError] = useState('')
  const [agentEnrollmentMode, setAgentEnrollmentMode] =
    useState<AgentEnrollmentMode>()
  const [state, setState] = useState<
    'loading' | 'ready' | 'partial-failed' | 'failed'
  >('loading')
  const [incrementalLoading, setIncrementalLoading] = useState(false)
  const [listFailure, setListFailure] = useState<{
    queryKey: string
    error: ConsoleAPIError
    cursor?: string
  } | null>(null)
  const [searchDraft, setSearchDraft] = useState(query.search ?? '')
  const [placementDraft, setPlacementDraft] = useState(query.placement ?? '')
  const [extended, setExtended] = useState(false)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const [itemsQueryKey, setItemsQueryKey] = useState<string | null>(null)
  const itemsRef = useRef(items)
  const itemsQueryKeyRef = useRef(itemsQueryKey)
  itemsRef.current = items
  itemsQueryKeyRef.current = itemsQueryKey
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [deciding, setDeciding] = useState(false)
  const decisionInFlight = useRef(false)
  // A successful, supersession-checked list must include this claim, and have
  // started after its uncertain outcome, before it can be decided again.
  const pendingReadback = useRef(new Map<string, number>())
  const [awaitingReadback, setAwaitingReadback] = useState<ReadonlySet<string>>(
    () => new Set(),
  )
  const [decisionError, setDecisionError] = useState('')
  // The claims the reject confirmation opened with; a refresh never rewrites them.
  const [pendingReject, setPendingReject] = useState<
    readonly EnrollmentQueueItem[] | null
  >(null)
  const request = useRef({ generation: 0, queryKey })
  const readsInFlight = useRef(0)
  if (request.current.queryKey !== queryKey) {
    request.current = { generation: request.current.generation + 1, queryKey }
  }

  const load = useCallback(
    async (append = false, cursor?: string, options?: ConsoleReadOptions) => {
      const requestGeneration = ++request.current.generation
      if (!canApprove) return
      readsInFlight.current++
      if (append) setIncrementalLoading(true)
      else if (!options?.background) setState('loading')
      setListFailure(null)
      try {
        const page = await api.list(
          { ...query, ...(cursor === undefined ? {} : { cursor }) },
          options,
        )
        if (requestGeneration !== request.current.generation) return
        let readbackChanged = false
        for (const claimId of [
          ...page.items.map((item) => item.claimId),
          ...(page.readerConfirmations ?? []).map((item) => item.claim),
        ]) {
          const after = pendingReadback.current.get(claimId)
          if (after !== undefined && requestGeneration > after) {
            pendingReadback.current.delete(claimId)
            readbackChanged = true
          }
        }
        if (readbackChanged)
          setAwaitingReadback(new Set(pendingReadback.current.keys()))
        setExtended(append)
        setItems((current) =>
          append ? mergeClaims(current, page.items) : page.items,
        )
        setItemsQueryKey(queryKey)
        // Suggestions and confirmed matches arrive with the first page only.
        if (!append) {
          setChoices(page.readerChoices ?? [])
          setNextChoiceCursor(page.nextChoiceCursor ?? null)
          setChoicesError('')
          setConfirmations(page.readerConfirmations ?? [])
          setNextConfirmationCursor(page.nextConfirmationCursor ?? null)
          setConfirmationsError('')
        }
        setNextCursor(page.nextCursor)
        setAgentEnrollmentMode(page.agentEnrollmentMode)
        setState('ready')
        setLastUpdated(new Date())
      } catch (error) {
        if (requestGeneration !== request.current.generation) return
        setAgentEnrollmentMode(undefined)
        if (
          itemsQueryKeyRef.current === queryKey &&
          itemsRef.current.length > 0
        ) {
          setState('partial-failed')
        } else {
          setItems([])
          setNextCursor(null)
          setState('failed')
        }
        setListFailure({
          queryKey,
          error: toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse(),
          cursor: append ? cursor : undefined,
        })
      } finally {
        readsInFlight.current--
        if (requestGeneration === request.current.generation)
          setIncrementalLoading(false)
      }
    },
    [canApprove, query],
  )

  // A first-page reload that starts meanwhile supersedes this page. Like a
  // claim page, a confirmation page read after an uncertain decision is its
  // readback, so the match can be withdrawn again.
  async function loadMoreConfirmations(cursor: string) {
    const generation = request.current.generation
    setConfirmationsLoading(true)
    setConfirmationsError('')
    try {
      const page = await api.list({ confirmationCursor: cursor })
      if (generation !== request.current.generation) return
      const more = page.readerConfirmations ?? []
      let readbackChanged = false
      for (const item of more) {
        const after = pendingReadback.current.get(item.claim)
        if (after !== undefined && generation > after) {
          pendingReadback.current.delete(item.claim)
          readbackChanged = true
        }
      }
      if (readbackChanged)
        setAwaitingReadback(new Set(pendingReadback.current.keys()))
      setExtended(true)
      setConfirmations((current) => [
        ...current,
        ...more.filter(
          (next) =>
            !current.some((item) => item.occurrence === next.occurrence),
        ),
      ])
      setNextConfirmationCursor(page.nextConfirmationCursor ?? null)
    } catch {
      if (generation === request.current.generation)
        setConfirmationsError(
          'Could not load more confirmed matches. Try again.',
        )
    } finally {
      setConfirmationsLoading(false)
    }
  }

  async function loadMoreChoices(cursor: string) {
    const generation = request.current.generation
    setChoicesLoading(true)
    setChoicesError('')
    try {
      const page = await api.list({ choiceCursor: cursor })
      if (generation !== request.current.generation) return
      const more = page.readerChoices ?? []
      setExtended(true)
      setChoices((current) => [
        ...current,
        ...more.filter(
          (next) => !current.some((item) => item.selection === next.selection),
        ),
      ])
      setNextChoiceCursor(page.nextChoiceCursor ?? null)
    } catch {
      if (generation === request.current.generation)
        setChoicesError('Could not load more suggested Macs. Try again.')
    } finally {
      setChoicesLoading(false)
    }
  }

  // A bulk decision that settles after the query changed reloads the current
  // query, never the one it started under.
  const loadRef = useRef(load)
  useLayoutEffect(() => {
    loadRef.current = load
  }, [load])

  useEffect(() => {
    if (canApprove) void load()
    return () => {
      request.current.generation++
    }
  }, [canApprove, load])

  const [searchSource, setSearchSource] = useState({
    key: location.key,
    search: query.search,
  })
  const [writtenSearch, setWrittenSearch] = useState<string | null>(null)
  if (
    searchSource.key !== location.key ||
    searchSource.search !== query.search
  ) {
    setSearchSource({ key: location.key, search: query.search })
    setWrittenSearch(null)
    // Only a write from these controls is an acknowledgement. External
    // navigation adopts the address even when it keeps the same search.
    const ownWrite =
      navigationType !== 'POP' &&
      writtenSearch !== null &&
      location.state?.claimSearchWrite === writtenSearch
    if (!ownWrite) setSearchDraft(query.search ?? '')
  }

  // Adopt a placement that arrived from the address (back button, clear) while
  // rendering, so no effect has to set the draft. The debounce commits the
  // draft trimmed, and adopting that back would delete a space the operator
  // just typed, so a value that is the trimmed draft leaves the draft alone.
  // The value this page last wrote to the address is also left alone: the
  // router can acknowledge it after newer typing, and adopting it back would
  // delete that typing. Only values from outside (back, forward, clear) win.
  const [placementSource, setPlacementSource] = useState(query.placement)
  const [writtenPlacement, setWrittenPlacement] =
    useState<WrittenPlacement | null>(null)
  if (placementSource !== query.placement) {
    setPlacementSource(query.placement)
    setPlacementDraft(
      enrollmentClaimPlacementDraftFromAddress(
        placementDraft,
        query.placement,
        writtenPlacement,
      ),
    )
    setWrittenPlacement(null)
  }

  useConsolePoll(
    (options) =>
      readsInFlight.current === 0 ? load(false, undefined, options) : undefined,
    !extended && !choicesLoading && !confirmationsLoading && !deciding,
  )

  const change = useCallback(
    (next: EnrollmentQueueQuery) => {
      const write = `${searchWriterId}/${++searchWriteSequence.current}`
      setWrittenSearch(write)
      setParameters(enrollmentClaimQueryToSearchParams(next, parameters), {
        state: { ...location.state, claimSearchWrite: write },
      })
    },
    [location.state, parameters, searchWriterId, setParameters],
  )

  const appliedSearch = query.search
  const appliedPlacement = query.placement

  const scheduleDraftWrite = useCallback(
    (write: () => void) => {
      let cancelled = false
      const timer = window.setTimeout(() => {
        const commit = (currentKey: string) => {
          // The router can have completed Back before this view commits.
          if (!cancelled && currentKey === location.key) write()
        }
        if (getCurrentLocationKey !== undefined) commit(getCurrentLocationKey())
        // Import lazily because the browser router also lazily loads this view.
        // Read its public state and write in the same turn, not across an await.
        else
          void import('../../app/router').then(
            ({ consoleRouter }) => commit(consoleRouter.state.location.key),
            () => {
              /* Without a current location, do not write. */
            },
          )
      }, 250)
      return () => {
        cancelled = true
        window.clearTimeout(timer)
      }
    },
    [getCurrentLocationKey, location.key],
  )

  // Cancel as well at commit, including a timer waiting for the router module.
  useLayoutEffect(() => {
    if (
      !canApprove ||
      enrollmentClaimSearchFromDraft(searchDraft) === appliedSearch
    )
      return
    return scheduleDraftWrite(() => {
      change(enrollmentClaimQueryWithSearchDraft(query, searchDraft))
    })
  }, [
    appliedSearch,
    canApprove,
    change,
    query,
    scheduleDraftWrite,
    searchDraft,
  ])

  useLayoutEffect(() => {
    if (
      !canApprove ||
      enrollmentClaimPlacementFromDraft(placementDraft) === appliedPlacement
    )
      return
    return scheduleDraftWrite(() => {
      setWrittenPlacement({
        placement: enrollmentClaimPlacementFromDraft(placementDraft),
      })
      change(enrollmentClaimQueryWithPlacementDraft(query, placementDraft))
    })
  }, [
    appliedPlacement,
    canApprove,
    change,
    placementDraft,
    query,
    scheduleDraftWrite,
  ])

  if (!canApprove) {
    return (
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Device actions</p>
            <h2 className="ui-panel__title">Enrolment approval</h2>
          </div>
          <div className="ui-panel__actions">
            <Button disabled variant="secondary">
              Review claims
            </Button>
          </div>
        </header>
        <p className="fleet-page__description">
          Only an Owner or Admin can review or decide enrolment claims.
        </p>
      </Panel>
    )
  }

  function clearFilters(
    sort: EnrollmentQueueQuery['sort'],
    direction: EnrollmentQueueQuery['direction'],
  ) {
    setSearchDraft('')
    setPlacementDraft('')
    if (appliedPlacement !== undefined)
      setWrittenPlacement({ placement: undefined })
    change({ sort, direction })
  }

  const activeFilters: readonly FilterBarChip[] = (
    [
      searchDraft.trim() === ''
        ? undefined
        : {
            key: 'search',
            label: `Search: ${searchDraft.trim()}`,
            onRemove: () => setSearchDraft(''),
          },
      query.placement === undefined
        ? undefined
        : {
            key: 'placement',
            label: `Placement: ${query.placement}`,
            onRemove: () => setPlacementDraft(''),
          },
    ] as readonly (FilterBarChip | undefined)[]
  ).filter((filter): filter is FilterBarChip => filter !== undefined)

  const showingCurrentQuery = listResponseMatchesQuery(itemsQueryKey, queryKey)
  const activeFailure = listFailure?.queryKey === queryKey ? listFailure : null
  const loadingCurrentQuery =
    state === 'loading' || (!showingCurrentQuery && activeFailure === null)
  const displayedItems = showingCurrentQuery ? items : []
  // Blocked claims cannot be decided, so they are never selectable.
  const selectedClaims = displayedItems.filter(
    (item) =>
      item.state !== 'blocked' &&
      selected.has(item.claimId) &&
      !awaitingReadback.has(item.claimId),
  )
  async function decideSelected(
    decision: 'approve' | 'reject',
    claims: readonly Pick<
      EnrollmentQueueItem,
      'claimId' | 'proposedDeviceName'
    >[] = selectedClaims,
    pairing?: { readerSelection: string } | { withdrawOccurrence: string },
  ) {
    if (decisionInFlight.current || request.current.queryKey !== queryKey)
      return
    const eligible = claims.filter(
      (item) => !pendingReadback.current.has(item.claimId),
    )
    if (eligible.length === 0) return
    decisionInFlight.current = true
    setDeciding(true)
    setDecisionError('')
    const refused: string[] = []
    const unconfirmed: string[] = []
    const removeFromSelection = new Set<string>()
    for (const item of eligible) {
      try {
        await client.decideEnrollmentClaim(
          item.claimId,
          decision,
          crypto.randomUUID(),
          pairing,
        )
        removeFromSelection.add(item.claimId)
      } catch (failure) {
        const status =
          failure instanceof AuthClientError ? failure.status : null
        // The decision route uses these statuses for definite refusals. A
        // missing or invalid receipt (even on 200) does not prove a rollback.
        if (
          status === 400 ||
          status === 401 ||
          status === 403 ||
          status === 404 ||
          status === 409
        ) {
          refused.push(
            `${item.proposedDeviceName}: ${consoleHTTPStatusMessage(status, 'write')}`,
          )
        } else {
          unconfirmed.push(item.proposedDeviceName)
          pendingReadback.current.set(item.claimId, request.current.generation)
          removeFromSelection.add(item.claimId)
        }
      }
    }
    if (unconfirmed.length > 0)
      setAwaitingReadback(new Set(pendingReadback.current.keys()))
    setSelected(
      (current) =>
        new Set([...current].filter((id) => !removeFromSelection.has(id))),
    )
    setDecisionError(
      [
        ...(refused.length === 0
          ? []
          : [`The server refused the decision for ${refused.join(' ')}`]),
        ...(unconfirmed.length === 0
          ? []
          : [
              `Could not confirm the decision for ${unconfirmed.join(', ')}. Check the refreshed claim list before making another decision.`,
            ]),
      ].join(' '),
    )
    // The POSTs have finished. Only the affected IDs must wait for readback;
    // a superseded or stalled GET must not hold the mutation lock.
    decisionInFlight.current = false
    setDeciding(false)
    void loadRef.current()
  }
  const tableSort: TableSort<'proposedDeviceName' | 'createdAt' | 'expiresAt'> =
    {
      key: query.sort,
      direction: query.direction === 'asc' ? 'ascending' : 'descending',
    }
  const columns: readonly TableColumn<
    EnrollmentQueueItem,
    'proposedDeviceName' | 'createdAt' | 'expiresAt'
  >[] = [
    {
      key: 'refusalReason',
      header: 'Select',
      render: (item) =>
        item.state === 'blocked' ? null : (
          <input
            type="checkbox"
            aria-label={`Select claim ${item.proposedDeviceName}`}
            checked={selected.has(item.claimId)}
            disabled={deciding || awaitingReadback.has(item.claimId)}
            onChange={(event) => {
              if (
                decisionInFlight.current ||
                pendingReadback.current.has(item.claimId)
              )
                return
              setSelected((current) =>
                toggledSelection(current, item.claimId, event.target.checked),
              )
            }}
          />
        ),
    },
    {
      key: 'proposedDeviceName',
      header: 'Proposed device',
      render: (item) => (
        <>
          {item.proposedDeviceName}
          {item.state === 'proof-verified' && choices.length > 0 && (
            <MacSelection
              key={item.claimId}
              name={item.proposedDeviceName}
              choices={choices}
              disabled={
                deciding ||
                state !== 'ready' ||
                awaitingReadback.has(item.claimId)
              }
              confirm={(readerSelection) =>
                void decideSelected('approve', [item], { readerSelection })
              }
            />
          )}
        </>
      ),
      sortKey: 'proposedDeviceName',
    },
    {
      key: 'proposedPlacement',
      header: 'Placement',
      render: (item) => item.proposedPlacement ?? 'No placement recorded',
    },
    {
      key: 'claimId',
      header: 'Claim ID',
      render: (item) => (
        <IdentifierCopy variant="ghost" label="claim ID" value={item.claimId} />
      ),
    },
    {
      key: 'keyFingerprint',
      header: 'Key fingerprint',
      render: (item) => (
        <IdentifierCopy
          variant="ghost"
          label="key fingerprint"
          value={item.keyFingerprint}
        />
      ),
    },
    {
      key: 'createdAt',
      header: 'Created',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.createdAt }} />
      ),
      sortKey: 'createdAt',
      initialDirection: 'descending',
    },
    {
      key: 'expiresAt',
      header: 'Expiry',
      render: (item) => <ClaimExpiry expiresAt={item.expiresAt} />,
      sortKey: 'expiresAt',
      initialDirection: 'descending',
    },
    {
      key: 'state',
      header: 'Status',
      render: (item) =>
        item.state === 'blocked' ? (
          <BlockedEnrollment item={item} />
        ) : (
          <Badge tone="warn">Enrolment: proof verified</Badge>
        ),
    },
  ]

  const claimTable =
    displayedItems.length === 0 ? null : (
      <Table
        caption="Enrolment claims"
        columns={columns}
        rows={displayedItems}
        rowKey={(item) => item.claimId}
        sort={tableSort}
        onSortChange={(nextSort) =>
          change({
            ...query,
            sort: nextSort.key,
            direction: nextSort.direction === 'ascending' ? 'asc' : 'desc',
          })
        }
        busy={loadingCurrentQuery || incrementalLoading}
      />
    )

  const queue = (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Action required</p>
          <h2 className="ui-panel__title">Enrolment claims</h2>
        </div>
        <div className="ui-panel__actions">
          <RefreshButton
            disabled={loadingCurrentQuery || incrementalLoading}
            onClick={() => void load()}
          />
          {lastUpdated === null ? null : (
            <p role="status">
              {extended && 'Updates paused while showing more rows. '}Last
              updated{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: lastUpdated.toISOString() }}
              />
            </p>
          )}
        </div>
      </header>
      <FilterBar
        label="Enrolment claim list controls"
        activeFilters={activeFilters}
        onClear={() => clearFilters(query.sort, query.direction)}
      >
        <Field id="claim-search" label="Search claims">
          <input
            id="claim-search"
            type="search"
            value={searchDraft}
            onChange={(event) => setSearchDraft(event.target.value)}
            placeholder="Name, placement, fingerprint, or claim ID"
          />
        </Field>
        <Field id="claim-placement" label="Placement">
          <input
            id="claim-placement"
            value={placementDraft}
            onChange={(event) => setPlacementDraft(event.target.value)}
          />
        </Field>
      </FilterBar>
      <Button
        variant="secondary"
        size="sm"
        disabled={displayedItems.length === 0}
        onClick={() =>
          downloadVisiblePageCSV(
            'enrollment-claims-visible.csv',
            visiblePageCSV(
              [
                'Proposed device',
                'Placement',
                'Claim ID',
                'Key fingerprint',
                'Created',
                'Expiry',
                'Status',
              ],
              displayedItems.map((item) => [
                item.proposedDeviceName,
                item.proposedPlacement,
                item.claimId,
                item.keyFingerprint,
                item.createdAt,
                item.expiresAt,
                item.state === 'blocked'
                  ? 'blocked: active name conflict'
                  : 'proof verified',
              ]),
            ),
          )
        }
      >
        Download visible claims CSV
      </Button>
      {loadingCurrentQuery && displayedItems.length === 0 ? (
        <Skeleton label="Loading enrolment claims" />
      ) : null}
      {state === 'ready' &&
      showingCurrentQuery &&
      displayedItems.length === 0 ? (
        enrollmentClaimsHaveFilters(query) ? (
          <EmptyState
            title="No matching enrolment claims"
            description={
              agentEnrollmentMode === 'interactive'
                ? 'No reviewable claims match these controls. Clear the filters or wait for a proof-verified device claim.'
                : 'No reviewable claims match these controls. Clear the filters to see other claims.'
            }
            action={
              <Button
                variant="secondary"
                onClick={() => clearFilters('createdAt', 'desc')}
              >
                Clear filters
              </Button>
            }
          />
        ) : (
          <EmptyState
            title={
              confirmations.length > 0
                ? 'No pending enrolment claims'
                : 'No enrolment claims yet'
            }
            description={
              agentEnrollmentMode === 'interactive'
                ? 'Install the BrewMDM macOS agent on the Mac you want to manage. Its first secure connection creates a proof-verified claim here; then return to approve that claim before the Mac is enrolled.'
                : 'There are no existing claims to review.'
            }
            action={
              <Button href="/devices" variant="secondary">
                View already enrolled Macs
              </Button>
            }
          />
        )
      ) : null}
      {displayedItems.length === 0 ? null : (
        <BulkBar
          label="Enrolment claim actions"
          selected={selectedClaims.length}
          noun={{ one: 'claim', many: 'claims' }}
          onClear={() => setSelected(new Set())}
        >
          <Button
            variant="primary"
            disabled={deciding || selectedClaims.length === 0}
            onClick={() => void decideSelected('approve')}
          >
            {choices.length === 0
              ? 'Approve claims'
              : 'Approve without pairing'}
          </Button>
          <Button
            variant="destructive"
            disabled={deciding || selectedClaims.length === 0}
            onClick={() => setPendingReject(selectedClaims)}
          >
            Reject claims
          </Button>
        </BulkBar>
      )}
      {displayedItems.length === 0 || nextChoiceCursor === null ? null : (
        <p>
          More enrolled Macs can be suggested.{' '}
          <Button
            variant="secondary"
            disabled={choicesLoading || deciding}
            onClick={() => void loadMoreChoices(nextChoiceCursor)}
          >
            {choicesLoading ? 'Loading more Macs…' : 'Load more Macs'}
          </Button>
        </p>
      )}
      {choicesError === '' ? null : (
        <p role="alert" className="ui-text-danger">
          {choicesError}
        </p>
      )}
      {showingCurrentQuery && confirmations.length > 0 && (
        <Panel>
          <h2 className="ui-panel__title">Confirmed Mac matches</h2>
          <p>
            To replace a confirmed match, withdraw it and approve a new claim.
            Withdrawal does not retire an enrolled agent.
          </p>
          {confirmations.map((c) => (
            <p key={c.occurrence}>
              {c.name} ·{' '}
              {c.active ? 'Enrolment completed' : 'Awaiting signed enrolment'} ·{' '}
              <IdentifierCopy
                variant="ghost"
                label="claim ID"
                value={c.claim}
              />{' '}
              <Button
                variant="secondary"
                disabled={
                  deciding || state !== 'ready' || awaitingReadback.has(c.claim)
                }
                onClick={() =>
                  void decideSelected(
                    'approve',
                    [{ claimId: c.claim, proposedDeviceName: c.name }],
                    { withdrawOccurrence: c.occurrence },
                  )
                }
              >
                Withdraw match
              </Button>
            </p>
          ))}
          {confirmationsError === '' ? null : (
            <p role="alert" className="ui-text-danger">
              {confirmationsError}
            </p>
          )}
          {nextConfirmationCursor === null ? null : (
            <Button
              variant="secondary"
              disabled={confirmationsLoading || deciding}
              onClick={() => void loadMoreConfirmations(nextConfirmationCursor)}
            >
              {confirmationsLoading
                ? 'Loading more matches…'
                : 'Load more matches'}
            </Button>
          )}
        </Panel>
      )}
      {decisionError === '' ? null : (
        <p role="alert" className="ui-text-danger">
          {decisionError}
        </p>
      )}
      <ConfirmWithBlastRadius
        open={pendingReject !== null}
        title={
          (pendingReject?.length ?? 0) === 1
            ? 'Reject enrolment claim?'
            : `Reject ${pendingReject?.length ?? 0} enrolment claims?`
        }
        actionLabel="Reject claims"
        object={{
          kind: 'Enrolment claim',
          name:
            (pendingReject?.length ?? 0) === 1
              ? pendingReject![0]!.proposedDeviceName
              : `${pendingReject?.length ?? 0} selected claims`,
        }}
        blastRadius={
          (pendingReject?.length ?? 0) === 1
            ? 'This one proof-verified claim only. No enrolled device is changed.'
            : `These ${pendingReject?.length ?? 0} proof-verified claims only. No enrolled device is changed.`
        }
        impact={{
          kind: 'irreversible',
          description:
            'The pending claim is rejected and cannot be approved later.',
          notUndone:
            'The device must submit a new proof and create a new claim before it can enroll.',
        }}
        busy={deciding}
        onCancel={() => setPendingReject(null)}
        onConfirm={() => {
          const claims = pendingReject ?? []
          setPendingReject(null)
          void decideSelected('reject', claims)
        }}
      />
      {activeFailure !== null ? (
        <QueryBoundary
          state={
            displayedItems.length === 0
              ? { status: 'error', failure: activeFailure.error }
              : {
                  status: 'partial',
                  data: displayedItems,
                  failure: activeFailure.error,
                  missing:
                    activeFailure.cursor === undefined
                      ? 'The latest enrolment claims'
                      : 'More enrolment claims',
                  retainedCount: displayedItems.length,
                  refreshing: false,
                }
          }
          subject="enrolment claims"
          empty={{ when: () => false, view: null }}
          onRetry={() =>
            void load(activeFailure.cursor !== undefined, activeFailure.cursor)
          }
        >
          {() => claimTable}
        </QueryBoundary>
      ) : (
        claimTable
      )}
      {nextCursor === null ||
      activeFailure !== null ||
      !showingCurrentQuery ? null : (
        <Button
          variant="secondary"
          disabled={incrementalLoading}
          onClick={() => void load(true, nextCursor)}
        >
          {incrementalLoading ? 'Loading more claims…' : 'Load more claims'}
        </Button>
      )}
    </Panel>
  )
  return renderIntroduction === undefined ? (
    queue
  ) : (
    <>
      {renderIntroduction(agentEnrollmentMode)}
      {queue}
    </>
  )
}

function BlockedEnrollment({ item }: { readonly item: EnrollmentQueueItem }) {
  return (
    <div>
      <Badge tone="danger">Enrolment blocked: name already active</Badge>
      <p>{blockedEnrollmentRemedy}</p>
      {item.refusedAt === null ? null : (
        <p>
          Blocked since{' '}
          <Timestamp value={{ kind: 'rfc3339', value: item.refusedAt }} />
        </p>
      )}
      <Button href="/devices" variant="secondary" size="sm">
        Review managed Macs
      </Button>
    </div>
  )
}

function ClaimExpiry({ expiresAt }: { readonly expiresAt: string }) {
  const [now, setNow] = useState(() => new Date())
  const expired = new Date(expiresAt).getTime() <= now.getTime()
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1_000)
    return () => window.clearInterval(timer)
  }, [])
  return (
    <span>
      <Timestamp value={{ kind: 'rfc3339', value: expiresAt }} />{' '}
      {expired ? <Badge tone="danger">Enrolment: expired</Badge> : null}
    </span>
  )
}

export function enrollmentClaimQueryFromSearchParams(
  parameters: URLSearchParams,
): Required<Pick<EnrollmentQueueQuery, 'sort' | 'direction'>> &
  EnrollmentQueueQuery {
  const sort = parameters.get('claimSort')
  return {
    ...(parameters.get('claimSearch')
      ? { search: parameters.get('claimSearch') ?? undefined }
      : {}),
    ...(parameters.get('claimPlacement')
      ? { placement: parameters.get('claimPlacement') ?? undefined }
      : {}),
    sort:
      sort === 'proposedDeviceName' || sort === 'expiresAt'
        ? sort
        : 'createdAt',
    direction: parameters.get('claimDirection') === 'asc' ? 'asc' : 'desc',
  }
}

export function enrollmentClaimQueryToSearchParams(
  query: EnrollmentQueueQuery,
  current: URLSearchParams = new URLSearchParams(),
): URLSearchParams {
  const parameters = new URLSearchParams(current)
  for (const key of [
    'claimSearch',
    'claimPlacement',
    'claimSort',
    'claimDirection',
  ])
    parameters.delete(key)
  if (query.search) parameters.set('claimSearch', query.search)
  if (query.placement) parameters.set('claimPlacement', query.placement)
  if (query.sort !== undefined && query.sort !== 'createdAt')
    parameters.set('claimSort', query.sort)
  if (query.direction !== undefined && query.direction !== 'desc')
    parameters.set('claimDirection', query.direction)
  return parameters
}

function MacSelection({
  name,
  choices,
  disabled,
  confirm,
}: {
  readonly name: string
  readonly choices: readonly ReaderChoice[]
  readonly disabled: boolean
  readonly confirm: (selection: string) => void
}) {
  const [selected, setSelected] = useState('')
  const choice = choices.find((item) => item.selection === selected)
  const matches = (item: ReaderChoice) =>
    item.name !== '' && item.name.toLowerCase() === name.toLowerCase()
  return (
    <details>
      <summary>Match an enrolled Mac</summary>
      <p>Check the serial number. A matching name is only a suggestion.</p>
      <label>
        Mac and applied profile{' '}
        <NativeSelect
          disabled={disabled}
          value={choice?.selection ?? ''}
          onChange={(event) => setSelected(event.target.value)}
        >
          <option value="">Choose a Mac</option>
          {choices.map((item) => (
            <option key={item.selection} value={item.selection}>
              {matches(item) ? 'Suggested: ' : ''}
              {item.name || 'Unnamed Mac'} · {item.serial || item.enrolment} ·{' '}
              {item.profile} · {item.apply}
            </option>
          ))}
        </NativeSelect>
      </label>
      {choice && (
        <p>
          Enrolment {choice.enrolment} · Authentication generation{' '}
          {choice.generation}
        </p>
      )}
      {selected !== '' && !choice && (
        <p role="alert">This installation changed. Choose again.</p>
      )}
      <Button
        variant="secondary"
        disabled={disabled || !choice}
        onClick={() => {
          if (choice) confirm(choice.selection)
        }}
      >
        Confirm match and approve
      </Button>
    </details>
  )
}

function mergeClaims(
  current: readonly EnrollmentQueueItem[],
  next: readonly EnrollmentQueueItem[],
): readonly EnrollmentQueueItem[] {
  const byID = new Map(current.map((item) => [item.claimId, item]))
  for (const item of next) byID.set(item.claimId, item)
  return [...byID.values()]
}

export function listResponseMatchesQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

export function enrollmentClaimSearchFromDraft(
  searchDraft: string,
): string | undefined {
  const search = searchDraft.trim()
  return search === '' ? undefined : search
}

/** The placement this page last wrote to the address, awaiting acknowledgement. */
export interface WrittenPlacement {
  readonly placement: string | undefined
}

export function enrollmentClaimPlacementDraftFromAddress(
  placementDraft: string,
  placement: string | undefined,
  written: WrittenPlacement | null = null,
): string {
  if (written !== null && written.placement === placement) return placementDraft
  return enrollmentClaimPlacementFromDraft(placementDraft) === placement
    ? placementDraft
    : (placement ?? '')
}

export function enrollmentClaimPlacementFromDraft(
  placementDraft: string,
): string | undefined {
  const placement = placementDraft.trim()
  return placement === '' ? undefined : placement
}

export function enrollmentClaimQueryWithSearchDraft(
  query: EnrollmentQueueQuery,
  searchDraft: string,
): EnrollmentQueueQuery {
  const search = enrollmentClaimSearchFromDraft(searchDraft)
  return {
    ...query,
    ...(search === undefined ? { search: undefined } : { search }),
  }
}

export function enrollmentClaimQueryWithPlacementDraft(
  query: EnrollmentQueueQuery,
  placementDraft: string,
): EnrollmentQueueQuery {
  return {
    ...query,
    placement: enrollmentClaimPlacementFromDraft(placementDraft),
  }
}

export function enrollmentClaimsHaveFilters(
  query: EnrollmentQueueQuery,
): boolean {
  return query.search !== undefined || query.placement !== undefined
}
