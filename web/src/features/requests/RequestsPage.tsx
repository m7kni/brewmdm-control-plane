import { pendingHomebrew } from './pending-requests'
import { accessLost, useLivePage } from '../../lib/use-live-page'
import { localPageSize } from '../../components/local-table-page'
import {
  NativeSelect,
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@m7kni/ui'
import {
  CataloguePresentationPreview,
  CataloguePresentationSection,
} from '../mdm-package-catalogue/CataloguePresentationSection'
import type { CataloguePresentation } from '../mdm-package-catalogue/package-catalogue-api'
import {
  type ReactNode,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import {
  createIntentKeyHolder,
  submitWithIntentKey,
} from '../../lib/intent-idempotency-key'
import { useSearchParams } from 'react-router'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  CreateDialog,
  DataErrorState,
  DataLoadingState,
  EmptyState,
  ErrorState,
  Field,
  IdentifierCopy,
  Icon,
  ListPage,
  PartialFailureState,
  Panel,
  RefreshButton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { actionClassName } from '../../components/action-class-name'
import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { FilterBar } from '../../components/filter-bar'
import { useCapabilities } from '../../auth/CapabilityContext'
import { createOwnerApiClient } from '../../admin-api'
import { policyActivationMode } from '../policy/policy-presentation'
import {
  createCatalogueRequestsApiClient,
  requestQueriesFromSearchParams,
  requestQueriesToSearchParams,
  type CatalogueEntry,
  type CatalogueListQuery,
  type CataloguePackageKind,
  type CatalogueRequest,
  type CatalogueRequestCreate,
  type CatalogueRequestLimits,
  type CatalogueRequestListQuery,
  type CatalogueSort,
  type RequestSort,
} from './requests-api'
import {
  mayManageRequests,
  pendingRequestsFirst,
  requestOrderIsDefault,
  requestAgePresentation,
  requestErrorMessage,
  requesterPresentation,
  requestStateLabel,
  requestStateTone,
} from './requests-presentation'
import { visibleCSV } from '../../lib/csv'
import { downloadCSV } from '../../lib/download'
import { globalPopularityLabel } from '../packages/catalogue-enrichment'
import { ManagedAppRequests } from './ManagedAppRequests'
import { StoreAppRequests } from './StoreAppRequests'
import { QueueViews, RequestQueue } from './RequestQueue'
import './requests.css'

type LoadState = 'loading' | 'ready' | 'partial' | 'failed'
type ActivationTarget = {
  readonly request: CatalogueRequest
  readonly key: string
  readonly baseline: number | null
  readonly error: string | null
}

function useFilterDraft<
  Query extends CatalogueListQuery | CatalogueRequestListQuery,
>(query: Query) {
  const [draft, setDraft] = useState(query)
  // Both queries are rebuilt on URL changes. Compare this toolbar's parsed
  // values so the other toolbar cannot reset a search that is still pending.
  const queryKey = JSON.stringify(query)
  const syncedKey = useRef(queryKey)
  useEffect(() => {
    if (syncedKey.current === queryKey) return
    const timer = window.setTimeout(() => {
      syncedKey.current = queryKey
      setDraft(query)
    }, 0)
    return () => window.clearTimeout(timer)
  }, [query, queryKey])
  return [draft, setDraft] as const
}

export function RequestsPage() {
  const capabilities = useCapabilities()
  const { role, administrativeAuthority, hasCapability, deviceGroupScoped } =
    capabilities
  const api = useMemo(() => createCatalogueRequestsApiClient(), [])
  const mayRead =
    !deviceGroupScoped && hasCapability('catalogue.requests.read', 'fleet')
  const mayReadPolicy = hasCapability('policy.read')
  const policyApi = useMemo(() => createOwnerApiClient(), [])
  const mayActivatePolicy =
    mayReadPolicy &&
    policyActivationMode(
      role,
      hasCapability('policy.activate', 'fleet'),
      administrativeAuthority,
    ) === 'editable'
  const mayManage = mayManageRequests((key) => hasCapability(key, 'fleet'))
  const [state, setState] = useState<LoadState>('loading')
  const [managedRefreshRevision, setManagedRefreshRevision] = useState(0)
  const [catalogue, setCatalogue] = useState<readonly CatalogueEntry[]>([])
  const [requests, setRequests] = useState<readonly CatalogueRequest[]>([])
  const [limits, setLimits] = useState<CatalogueRequestLimits | null>(null)
  const [loadFailure, setLoadFailure] = useState<ConsoleAPIError | null>(null)
  const [catalogueFailure, setCatalogueFailure] =
    useState<ConsoleAPIError | null>(null)
  const [requestsFailure, setRequestsFailure] =
    useState<ConsoleAPIError | null>(null)
  const [notice, setNotice] = useState<{
    readonly text: string
    readonly failed: boolean
  } | null>(null)
  const [catalogueMoreFailure, setCatalogueMoreFailure] =
    useState<ConsoleAPIError | null>(null)
  const [requestMoreFailure, setRequestMoreFailure] =
    useState<ConsoleAPIError | null>(null)
  const [parameters, setParameters] = useSearchParams()
  const all = parameters.get('view') === 'all'
  const tools =
    parameters.get('view') === 'tools' ||
    Array.from(parameters.keys()).some(
      (key) =>
        key.startsWith('catalogue') ||
        (key.startsWith('request') &&
          (key !== 'requestState' || parameters.get(key) !== 'pending')),
    )
  const apps =
    !deviceGroupScoped &&
    !capabilities.appleMDMDisabled &&
    hasCapability('fleet.read', 'fleet')
  const queryKey = parameters.toString()
  const queries = useMemo(
    () => requestQueriesFromSearchParams(new URLSearchParams(queryKey)),
    [queryKey],
  )
  const catalogueQuery = queries.catalogue
  const requestQuery = useMemo<CatalogueRequestListQuery>(
    () => (tools ? queries.requests : all ? {} : { state: 'pending' }),
    [queries, tools, all],
  )
  const [catalogueFilterDraft, setCatalogueFilterDraft] =
    useFilterDraft(catalogueQuery)
  const [requestFilterDraft, setRequestFilterDraft] =
    useFilterDraft(requestQuery)
  const catalogueSearchTimer = useRef<number | undefined>(undefined)
  useEffect(() => {
    if (catalogueFilterDraft.search === catalogueQuery.search) return
    const timer = window.setTimeout(() => {
      catalogueSearchTimer.current = undefined
      const next = {
        ...catalogueQuery,
        search: catalogueFilterDraft.search,
      }
      setCatalogueFilterDraft(next)
      setParameters(
        requestQueriesToSearchParams({
          catalogue: next,
          requests: requestQuery,
        }),
      )
    }, 300)
    catalogueSearchTimer.current = timer
    return () => {
      window.clearTimeout(timer)
      catalogueSearchTimer.current = undefined
    }
  }, [
    catalogueFilterDraft.search,
    catalogueQuery,
    requestQuery,
    setCatalogueFilterDraft,
    setParameters,
  ])
  useEffect(() => {
    if (requestFilterDraft.search === requestQuery.search) return
    const timer = window.setTimeout(() => {
      const next = {
        ...requestQuery,
        search: requestFilterDraft.search,
      }
      setRequestFilterDraft(next)
      setParameters(
        requestQueriesToSearchParams({
          catalogue: catalogueQuery,
          requests: next,
        }),
      )
    }, 300)
    return () => window.clearTimeout(timer)
  }, [
    catalogueQuery,
    requestFilterDraft.search,
    requestQuery,
    setParameters,
    setRequestFilterDraft,
  ])
  const [catalogueLimit, setCatalogueLimit] = useState(localPageSize)
  const [catalogueNextCursor, setCatalogueNextCursor] = useState<string | null>(
    null,
  )
  const [requestNextCursor, setRequestNextCursor] = useState<string | null>(
    null,
  )
  const [catalogueAvailable, setCatalogueAvailable] = useState(false)
  const [requestsAvailable, setRequestsAvailable] = useState(false)
  const [requestDraft, setRequestDraft] = useState<CatalogueRequestCreate>({
    kind: 'formula',
    identity: '',
    justification: '',
  })
  const [initialRequest, setInitialRequest] = useState(requestDraft)
  const [rejectionTarget, setRejectionTarget] =
    useState<CatalogueRequest | null>(null)
  const [rejectionReason, setRejectionReason] = useState('')
  const [activationTarget, setActivationTarget] =
    useState<ActivationTarget | null>(null)
  const [busy, setBusy] = useState(false)
  const [createOpen, setCreateOpen] = useState(false)
  const intentKey = useRef(createIntentKeyHolder())
  const mutationGeneration = useRef(0)
  const activeMutation = useRef(0)
  const loadRequestGuard = useRef(createRequestsListRequestGuard())
  const catalogueRequestGuard = useRef(createRequestsListRequestGuard())
  const requestsRequestGuard = useRef(createRequestsListRequestGuard())
  const contentAvailableRef = useRef(false)

  const {
    status: liveStatus,
    failed: pollFailed,
    received,
    invalidate,
  } = useLivePage(
    mayRead && requestsAvailable && !busy && state !== 'loading',
    (options) =>
      !tools && !all
        ? pendingHomebrew(api, options)
        : api.listRequests(requestQuery, options),
    (page) => {
      setRequests(page.items)
      setRequestNextCursor(page.nextCursor)
      setLimits(page.limits)
      setRequestsFailure(null)
    },
    () => {
      setRequests([])
      setRequestsAvailable(false)
      setLimits(null)
    },
  )
  const load = useCallback(
    async (preserveCurrent = false): Promise<boolean> => {
      if (!mayRead) return false
      invalidate()
      const retainExisting = preserveCurrent && contentAvailableRef.current
      const loadRequest = loadRequestGuard.current.begin()
      const catalogueRequest = catalogueRequestGuard.current.begin()
      const requestsRequest = requestsRequestGuard.current.begin()
      if (!retainExisting) setState('loading')
      if (!preserveCurrent && activeMutation.current === 0) setBusy(false)
      setNotice(null)
      setLoadFailure(null)
      setCatalogueFailure(null)
      setRequestsFailure(null)
      setCatalogueMoreFailure(null)
      setRequestMoreFailure(null)
      if (!retainExisting) {
        contentAvailableRef.current = false
        setCatalogueLimit(localPageSize)
        setCatalogue([])
        setCatalogueNextCursor(null)
        setRequests([])
        setRequestNextCursor(null)
        setLimits(null)
        setCatalogueAvailable(false)
        setRequestsAvailable(false)
      }
      try {
        const [catalogueResult, requestsResult] = await Promise.allSettled([
          tools
            ? api.listCatalogue(catalogueQuery)
            : Promise.resolve({ items: [], nextCursor: null }),
          !tools && !all
            ? pendingHomebrew(api)
            : api.listRequests(requestQuery),
        ])
        if (
          !loadRequestGuard.current.isCurrent(loadRequest) ||
          !catalogueRequestGuard.current.isCurrent(catalogueRequest) ||
          !requestsRequestGuard.current.isCurrent(requestsRequest)
        )
          return false
        const failures = [catalogueResult, requestsResult].flatMap((result) =>
          result.status === 'rejected' ? [result.reason] : [],
        )
        if (catalogueResult.status === 'fulfilled') {
          setCatalogue(catalogueResult.value.items)
          setCatalogueNextCursor(catalogueResult.value.nextCursor)
          setCatalogueAvailable(true)
        }
        if (requestsResult.status === 'fulfilled') {
          received()
          setRequests(requestsResult.value.items)
          setRequestNextCursor(requestsResult.value.nextCursor)
          setLimits(requestsResult.value.limits)
          setRequestsAvailable(true)
        } else if (accessLost(requestsResult.reason)) {
          setRequests([])
          setLimits(null)
          setRequestNextCursor(null)
          setRequestsAvailable(false)
        }
        if (
          catalogueResult.status === 'fulfilled' ||
          requestsResult.status === 'fulfilled'
        ) {
          contentAvailableRef.current = true
        }
        setCatalogueFailure(
          catalogueResult.status === 'rejected'
            ? requestFailureOf(catalogueResult.reason)
            : null,
        )
        setRequestsFailure(
          requestsResult.status === 'rejected'
            ? requestFailureOf(requestsResult.reason)
            : null,
        )
        if (failures.length === 2) {
          setState(retainExisting ? 'partial' : 'failed')
          setLoadFailure(requestFailureOf(failures[0]))
        } else if (failures.length > 0) {
          setState('partial')
          setLoadFailure(requestFailureOf(failures[0]))
        } else {
          setState('ready')
        }
        return failures.length === 0
      } catch (error) {
        if (!loadRequestGuard.current.isCurrent(loadRequest)) return false
        setState(retainExisting ? 'partial' : 'failed')
        setLoadFailure(requestFailureOf(error))
        return false
      }
    },
    [
      api,
      catalogueQuery,
      mayRead,
      requestQuery,
      received,
      invalidate,
      tools,
      all,
    ],
  )

  const loadRef = useRef(load)
  loadRef.current = load

  useEffect(() => {
    void load()
    return () => {
      invalidate()
      loadRequestGuard.current.begin()
      catalogueRequestGuard.current.begin()
      requestsRequestGuard.current.begin()
    }
  }, [load, invalidate])

  const queueNavigation = (
    <QueueViews view={tools ? 'tools' : all ? 'all' : 'pending'} />
  )
  if (!mayRead && apps)
    return (
      <ListPage
        eyebrow="Software"
        title="Software requests"
        description="Managed app and App Store requests from Macs."
        filters={queueNavigation}
        toolbarActions={
          <RefreshButton
            onClick={() =>
              setManagedRefreshRevision((revision) => revision + 1)
            }
          />
        }
      >
        {tools ? (
          <>
            <ManagedAppRequests refreshRevision={managedRefreshRevision} />
            <StoreAppRequests refreshRevision={managedRefreshRevision} />
          </>
        ) : (
          <RequestQueue
            apps
            all={all}
            refreshRevision={managedRefreshRevision}
          />
        )}
      </ListPage>
    )
  if (!mayRead)
    return (
      <ErrorState
        title="Requests unavailable"
        message="Your current session is not permitted to read requests."
      />
    )

  // Opening a dialog starts it clean: a refusal or confirmation from an
  // earlier action belongs to the page notice, not to the new dialog.
  function openCreateDialog(
    initial: CatalogueRequestCreate = {
      kind: 'formula',
      identity: '',
      justification: '',
    },
  ) {
    setInitialRequest(initial)
    setRequestDraft(initial)
    setNotice(null)
    setCreateOpen(true)
  }

  async function createRequest() {
    if (!mayManage || busy) return
    const mutation = ++mutationGeneration.current
    activeMutation.current = mutation
    invalidate()
    setBusy(true)
    setNotice(null)
    try {
      await submitWithIntentKey(
        intentKey.current,
        JSON.stringify(requestDraft),
        (key) => api.createRequest(requestDraft, key),
      )
      const reloaded = await reloadCurrentRequestQuery(loadRef.current)
      const cleared: CatalogueRequestCreate = {
        kind: 'formula',
        identity: '',
        justification: '',
      }
      setRequestDraft(cleared)
      setInitialRequest(cleared)
      if (reloaded) setNotice({ text: 'Request submitted.', failed: false })
    } catch (error) {
      setNotice({ text: requestErrorMessage(error, 'create'), failed: true })
    } finally {
      if (activeMutation.current === mutation) {
        activeMutation.current = 0
        setBusy(false)
      }
    }
  }

  function openActivation(request: CatalogueRequest) {
    if (!mayManage || !mayActivatePolicy || busy) return
    setNotice(null)
    const target: ActivationTarget = {
      request,
      key: crypto.randomUUID(),
      baseline: null,
      error: null,
    }
    setActivationTarget(target)
    void policyApi.getPolicy().then(
      ({ policy }) => {
        const baseline = policy.revision
        setActivationTarget((current) =>
          current !== target
            ? current
            : Number.isSafeInteger(baseline) && baseline > 0
              ? { ...target, baseline }
              : {
                  ...target,
                  error: 'No current policy revision is available to amend.',
                },
        )
      },
      () =>
        setActivationTarget((current) =>
          current !== target
            ? current
            : {
                ...target,
                error:
                  'The current policy revision could not be read. Close this confirmation and try again.',
              },
        ),
    )
  }

  async function approve(
    request: CatalogueRequest,
    activation?: ActivationTarget,
  ) {
    if (
      !mayManage ||
      busy ||
      activeMutation.current !== 0 ||
      (activation !== undefined &&
        (!mayActivatePolicy || activation.baseline === null))
    )
      return
    const mutation = ++mutationGeneration.current
    activeMutation.current = mutation
    invalidate()
    setBusy(true)
    setNotice(null)
    try {
      const approved = await api.approveRequest(
        request.requestId,
        activation?.key,
        activation?.baseline ?? undefined,
      )
      const reloaded = await reloadCurrentRequestQuery(loadRef.current)
      if (activation !== undefined) setActivationTarget(null)
      if (reloaded || approved.activatedPolicyRevision !== null)
        setNotice({
          text:
            approved.activatedPolicyRevision === null
              ? 'Request approved. A policy proposal was saved, but approval did not apply policy or queue an install.'
              : `Request approved and policy revision ${approved.activatedPolicyRevision} activated. No install was queued.`,
          failed: false,
        })
    } catch (error) {
      if (activation === undefined) {
        setNotice({ text: requestErrorMessage(error, 'approve'), failed: true })
      } else if (
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'http-status' &&
        error.cause.status === 409
      ) {
        const reloaded = await reloadCurrentRequestQuery(loadRef.current)
        setActivationTarget(null)
        setNotice({
          text: reloaded
            ? 'The request or policy changed. Review the refreshed list before confirming again.'
            : 'The request or policy changed. Refresh the list before confirming again.',
          failed: true,
        })
      } else {
        setActivationTarget({
          ...activation,
          error: requestErrorMessage(error, 'approve'),
        })
      }
    } finally {
      if (activeMutation.current === mutation) {
        activeMutation.current = 0
        setBusy(false)
      }
    }
  }

  async function reject() {
    if (rejectionTarget === null || busy) return
    const mutation = ++mutationGeneration.current
    activeMutation.current = mutation
    invalidate()
    setBusy(true)
    setNotice(null)
    try {
      await api.rejectRequest(rejectionTarget.requestId, rejectionReason)
      const reloaded = await reloadCurrentRequestQuery(loadRef.current)
      setRejectionTarget(null)
      setRejectionReason('')
      if (reloaded)
        setNotice({
          text: 'Request rejected with the supplied reason.',
          failed: false,
        })
    } catch (error) {
      setNotice({ text: requestErrorMessage(error, 'reject'), failed: true })
    } finally {
      if (activeMutation.current === mutation) {
        activeMutation.current = 0
        setBusy(false)
      }
    }
  }

  async function loadCatalogueMore() {
    if (busy) return
    // Show the remainder of a large server page before following its cursor.
    // Keep earlier rows mounted so an open presentation editor retains its draft.
    if (catalogueLimit < catalogue.length) {
      setCatalogueLimit((limit) => limit + localPageSize)
      return
    }
    if (catalogueNextCursor === null) return
    const request = catalogueRequestGuard.current.begin()
    invalidate()
    setBusy(true)
    setNotice(null)
    try {
      const page = await api.listCatalogue({
        ...catalogueQuery,
        cursor: catalogueNextCursor,
      })
      if (!catalogueRequestGuard.current.isCurrent(request)) return
      setCatalogueLimit(catalogue.length + localPageSize)
      setCatalogue((current) => [...current, ...page.items])
      setCatalogueNextCursor(page.nextCursor)
      setCatalogueMoreFailure(null)
    } catch (error) {
      if (!catalogueRequestGuard.current.isCurrent(request)) return
      setCatalogueMoreFailure(requestFailureOf(error))
    } finally {
      if (catalogueRequestGuard.current.isCurrent(request)) setBusy(false)
    }
  }

  async function loadRequestMore() {
    if (requestNextCursor === null || busy) return
    const request = requestsRequestGuard.current.begin()
    invalidate()
    setBusy(true)
    setNotice(null)
    setRequestMoreFailure(null)
    try {
      const page = await api.listRequests({
        ...requestQuery,
        cursor: requestNextCursor,
      })
      if (!requestsRequestGuard.current.isCurrent(request)) return
      received(true)
      setRequests((current) => [...current, ...page.items])
      setRequestNextCursor(page.nextCursor)
      setRequestMoreFailure(null)
    } catch (error) {
      if (!requestsRequestGuard.current.isCurrent(request)) return
      setRequestMoreFailure(requestFailureOf(error))
    } finally {
      if (requestsRequestGuard.current.isCurrent(request)) setBusy(false)
    }
  }

  function applyCatalogueFilters(next: CatalogueListQuery) {
    setCatalogueFilterDraft(next)
    setParameters(
      requestQueriesToSearchParams({
        catalogue: { ...next, cursor: undefined },
        requests: requestQuery,
      }),
    )
  }

  function applyRequestFilters(next: CatalogueRequestListQuery) {
    setRequestFilterDraft(next)
    setParameters(
      requestQueriesToSearchParams({
        catalogue: catalogueQuery,
        requests: { ...next, cursor: undefined },
      }),
    )
  }

  const requestControls = (
    <FilterBar
      label="Request filters"
      activeFilters={requestFilterChips(requestQuery, applyRequestFilters)}
      onClear={() =>
        applyRequestFilters({
          sort: requestQuery.sort,
          direction: requestQuery.direction,
        })
      }
    >
      <Field id="request-search" label="Search requests">
        <input
          value={requestFilterDraft.search ?? ''}
          onChange={(event) =>
            setRequestFilterDraft({
              ...requestFilterDraft,
              search: event.target.value || undefined,
            })
          }
          placeholder="Search requests"
        />
      </Field>
      <Field id="request-state" label="Request state">
        <NativeSelect
          value={requestFilterDraft.state ?? ''}
          onChange={(event) =>
            applyRequestFilters({
              ...requestQuery,
              state:
                event.target.value === ''
                  ? undefined
                  : (event.target.value as NonNullable<
                      CatalogueRequestListQuery['state']
                    >),
            })
          }
        >
          <option value="">All states</option>
          <option value="pending">Pending</option>
          <option value="approved">Approved</option>
          <option value="approved-awaiting-activation">
            Approved, awaiting activation
          </option>
          <option value="rejected">Rejected</option>
          <option value="withdrawn">Withdrawn</option>
        </NativeSelect>
      </Field>
      <Field id="request-kind" label="Package kind">
        <NativeSelect
          value={requestFilterDraft.kind ?? ''}
          onChange={(event) =>
            applyRequestFilters({
              ...requestQuery,
              kind:
                event.target.value === ''
                  ? undefined
                  : (event.target.value as CataloguePackageKind),
            })
          }
        >
          <option value="">All kinds</option>
          <option value="formula">Formula</option>
          <option value="cask">Cask</option>
        </NativeSelect>
      </Field>
      <Field id="request-creator-kind" label="Requester">
        <NativeSelect
          value={requestFilterDraft.creatorKind ?? ''}
          onChange={(event) =>
            applyRequestFilters({
              ...requestQuery,
              creatorKind:
                event.target.value === ''
                  ? undefined
                  : (event.target.value as NonNullable<
                      CatalogueRequestListQuery['creatorKind']
                    >),
            })
          }
        >
          <option value="">All requesters</option>
          <option value="console-user">Console user</option>
          <option value="device-self-service">Device self-service</option>
        </NativeSelect>
      </Field>
    </FilterBar>
  )
  const requestFilters = (
    <>
      {queueNavigation}
      {tools && requestControls}
    </>
  )
  const catalogueFilters = (
    <FilterBar
      label="Catalogue filters"
      activeFilters={catalogueFilterChips(
        catalogueQuery,
        applyCatalogueFilters,
      )}
      onClear={() =>
        applyCatalogueFilters({
          sort: catalogueQuery.sort,
          direction: catalogueQuery.direction,
        })
      }
    >
      <Field id="catalogue-search" label="Search catalogue">
        <input
          value={catalogueFilterDraft.search ?? ''}
          onChange={(event) =>
            setCatalogueFilterDraft({
              ...catalogueFilterDraft,
              search: event.target.value || undefined,
            })
          }
          placeholder="Name or package identity"
        />
      </Field>
      <Field id="catalogue-kind" label="Package kind">
        <NativeSelect
          value={catalogueFilterDraft.kind ?? ''}
          onChange={(event) =>
            applyCatalogueFilters({
              ...catalogueQuery,
              kind:
                event.target.value === ''
                  ? undefined
                  : (event.target.value as CataloguePackageKind),
            })
          }
        >
          <option value="">All kinds</option>
          <option value="formula">Formula</option>
          <option value="cask">Cask</option>
        </NativeSelect>
      </Field>
      <Field id="catalogue-required" label="Required by policy">
        <NativeSelect
          value={
            catalogueFilterDraft.required === undefined
              ? ''
              : String(catalogueFilterDraft.required)
          }
          onChange={(event) =>
            applyCatalogueFilters({
              ...catalogueQuery,
              required: booleanFilter(event.target.value),
            })
          }
        >
          <option value="">Any</option>
          <option value="true">Required</option>
          <option value="false">Not required</option>
        </NativeSelect>
      </Field>
      <Field id="catalogue-self-installable" label="Self-installable">
        <NativeSelect
          value={
            catalogueFilterDraft.selfInstallable === undefined
              ? ''
              : String(catalogueFilterDraft.selfInstallable)
          }
          onChange={(event) =>
            applyCatalogueFilters({
              ...catalogueQuery,
              selfInstallable: booleanFilter(event.target.value),
            })
          }
        >
          <option value="">Any</option>
          <option value="true">Yes</option>
          <option value="false">No</option>
        </NativeSelect>
      </Field>
      <Button
        type="button"
        variant="secondary"
        onClick={() => applyCatalogueFilters(catalogueFilterDraft)}
      >
        Apply catalogue controls
      </Button>
    </FilterBar>
  )
  const catalogueAndFilters = tools ? (
    <>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Lifecycle</p>
            <h2 className="ui-panel__title">Requests</h2>
            {liveStatus && <p>{liveStatus}</p>}
          </div>
        </header>
        {state === 'loading' ? (
          <DataLoadingState label="Loading requests" />
        ) : state === 'failed' ? (
          <DataErrorState
            subject="requests"
            failure={loadFailure ?? ConsoleAPIError.invalidResponse()}
            capability="catalogue.requests.read"
            unchanged="Nothing on the server was changed. Check the controls and try again."
            action={
              <Button variant="outline" size="sm" onClick={() => void load()}>
                Try again
              </Button>
            }
          />
        ) : requestsAvailable && limits !== null ? (
          <>
            {requests.length === 0 && requestsFiltered(requestQuery) ? (
              <EmptyState
                title="No request matches these filters."
                description="Clear the filters to see every request."
              />
            ) : requests.length === 0 ? (
              <EmptyState
                title="No requests yet"
                description="Requests for software outside active policy will appear here."
                action={
                  consoleLinkVisible('fleet', capabilities) ? (
                    <Button href="/devices" variant="secondary">
                      View Macs for software requests
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <>
                <RequestTable
                  catalogue={catalogueFailure === null ? catalogue : undefined}
                  requests={
                    requestOrderIsDefault(requestQuery)
                      ? pendingRequestsFirst(requests)
                      : requests
                  }
                  mayManage={mayManage}
                  mayReadPolicy={mayReadPolicy}
                  mayActivatePolicy={mayActivatePolicy}
                  onOpenActivation={openActivation}
                  busy={busy}
                  sort={requestQuery.sort ?? 'createdAt'}
                  direction={requestQuery.direction ?? 'desc'}
                  onSortChange={(sort, direction) =>
                    setParameters(
                      requestQueriesToSearchParams({
                        catalogue: catalogueQuery,
                        requests: { ...requestQuery, sort, direction },
                      }),
                    )
                  }
                  onApprove={approve}
                  onReject={(request) => {
                    setNotice(null)
                    setRejectionTarget(request)
                    setRejectionReason('')
                  }}
                />
                <Button
                  variant="secondary"
                  onClick={() =>
                    downloadVisibleCSV(
                      'requests-visible.csv',
                      requestsVisibleCSV(requests, mayManage),
                    )
                  }
                >
                  Download visible CSV
                </Button>
              </>
            )}
            {requestNextCursor === null ? null : (
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => void loadRequestMore()}
              >
                Load more requests
              </Button>
            )}
            {mayManage ? null : (
              <p className="requests-page__status">
                This role can review request lifecycle records but cannot create
                or decide requests.
              </p>
            )}
            {notice === null ||
            createOpen ||
            rejectionTarget !== null ? null : (
              <p
                className={
                  notice.failed
                    ? 'requests-page__status requests-page__status--error'
                    : 'requests-page__status'
                }
                role="status"
              >
                {notice.text}
              </p>
            )}
            {requestMoreFailure === null ? null : (
              <DataErrorState
                subject="more requests"
                failure={requestMoreFailure}
                capability="catalogue.requests.read"
                unchanged="The loaded requests remain available; retry when ready."
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void loadRequestMore()}
                  >
                    Try again
                  </Button>
                }
              />
            )}
          </>
        ) : (
          <RequestSurfaceUnavailable
            subject="request lifecycle"
            failure={requestsFailure}
            onRetry={() => void load(true)}
          />
        )}
      </Panel>
      {apps && (
        <>
          <ManagedAppRequests refreshRevision={managedRefreshRevision} />
          <StoreAppRequests refreshRevision={managedRefreshRevision} />
        </>
      )}
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Policy-derived</p>
            <h2 className="ui-panel__title">Eligible software</h2>
          </div>
        </header>
        {catalogueFilters}
        {state === 'loading' ? (
          <DataLoadingState label="Loading eligible software" rows={2} />
        ) : state === 'failed' ? null : catalogueAvailable ? (
          <>
            {catalogue.length === 0 && catalogueFiltered(catalogueQuery) ? (
              <EmptyState
                title="No catalogue entry matches these filters."
                description="Clear the filters to see every entry."
              />
            ) : catalogue.length === 0 ? (
              <EmptyState
                title="No catalogue entries"
                description="This console does not stand in for a managed device or create device inventory metadata."
                action={
                  consoleLinkVisible('policy', capabilities) ? (
                    <Button href="/software/admission" variant="secondary">
                      Review active policy
                    </Button>
                  ) : undefined
                }
              />
            ) : (
              <CatalogueTable
                entries={catalogue.slice(0, catalogueLimit)}
                mayEdit={mayManage}
                save={async (entry, value) => {
                  const presentation = await api.setPresentation(entry, value)
                  setCatalogue((current) =>
                    current.map((item) =>
                      item.kind === entry.kind &&
                      item.identity === entry.identity
                        ? {
                            ...item,
                            presentation: Object.keys(presentation).length
                              ? presentation
                              : undefined,
                          }
                        : item,
                    ),
                  )
                }}
                mayRequest={mayManage && requestsAvailable && limits !== null}
                busy={busy}
                sort={catalogueQuery.sort ?? 'displayName'}
                direction={catalogueQuery.direction ?? 'asc'}
                onSortChange={(sort, direction) => {
                  // Commit both together so the pending timer cannot undo the sort.
                  window.clearTimeout(catalogueSearchTimer.current)
                  applyCatalogueFilters({
                    ...catalogueQuery,
                    search: catalogueFilterDraft.search,
                    sort,
                    direction,
                  })
                }}
                onRequest={(entry) => {
                  openCreateDialog({
                    kind: entry.kind,
                    identity: entry.identity,
                    justification: '',
                  })
                }}
              />
            )}
            {catalogueNextCursor === null &&
            catalogueLimit >= catalogue.length ? null : (
              <Button
                variant="secondary"
                disabled={busy}
                onClick={() => void loadCatalogueMore()}
              >
                Load more catalogue entries
              </Button>
            )}
            {catalogueMoreFailure === null ? null : (
              <DataErrorState
                subject="more catalogue entries"
                failure={catalogueMoreFailure}
                capability="catalogue.requests.read"
                unchanged="The loaded catalogue entries remain available; retry when ready."
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void loadCatalogueMore()}
                  >
                    Try again
                  </Button>
                }
              />
            )}
          </>
        ) : (
          <RequestSurfaceUnavailable
            subject="catalogue"
            failure={catalogueFailure}
            onRetry={() => void load(true)}
          />
        )}
      </Panel>
    </>
  ) : null
  const partialNotice =
    state === 'partial' &&
    loadFailure !== null &&
    ((requestsFailure !== null && requestsAvailable) ||
      (catalogueFailure !== null && catalogueAvailable)) ? (
      <PartialFailureState
        missing="Some request information"
        failure={loadFailure}
        capability="catalogue.requests.read"
        retainedCount={requests.length + catalogue.length}
        action={
          <Button variant="outline" size="sm" onClick={() => void load(true)}>
            Try again
          </Button>
        }
      >
        {null}
      </PartialFailureState>
    ) : null
  const lifecycleUnavailable = !requestsAvailable && state !== 'loading'
  return (
    <ListPage
      eyebrow="Software"
      title="Software requests"
      description="Review software requests. App Store apps are already approved through their group assignment."
      about={
        <p>
          Approve a Homebrew request to save a policy proposal, or approve and
          activate it to change future admission for the fleet. Neither queues
          an install. Approving a managed app request queues an install on the
          requesting Mac when fresh inventory permits it.
        </p>
      }
      actions={
        tools ? undefined : (
          <>
            {lifecycleUnavailable ? (
              <RequestListWarning label="Homebrew requests unavailable">
                <RequestSurfaceUnavailable
                  subject="request lifecycle"
                  failure={requestsFailure}
                  onRetry={() => void load(true)}
                />
              </RequestListWarning>
            ) : null}
            {partialNotice === null ? null : (
              <RequestListWarning label="Refresh is partial">
                {partialNotice}
              </RequestListWarning>
            )}
          </>
        )
      }
      filters={requestFilters}
      toolbarActions={
        <>
          {mayManage ? (
            <Button
              icon="plus"
              disabled={!requestsAvailable || limits === null}
              onClick={() => openCreateDialog()}
            >
              New software request
            </Button>
          ) : null}
          <RefreshButton
            onClick={() => {
              setManagedRefreshRevision((revision) => revision + 1)
              void load(true)
            }}
            disabled={busy || state === 'loading'}
          />
        </>
      }
    >
      {tools ? partialNotice : null}
      {tools ? (
        catalogueAndFilters
      ) : (
        <>
          {state === 'loading' ? (
            <DataLoadingState label="Loading requests" />
          ) : null}
          {liveStatus && (
            <p role={pollFailed ? 'status' : undefined}>
              Homebrew · {liveStatus}
            </p>
          )}
          {notice && !createOpen && !rejectionTarget ? (
            <p role="status">{notice.text}</p>
          ) : null}
          <RequestQueue
            key={all ? 'history' : 'pending'}
            apps={apps}
            all={all}
            refreshRevision={managedRefreshRevision}
            requests={requests}
            incomplete={
              !requestsAvailable || requestsFailure !== null || pollFailed
            }
            more={requestNextCursor !== null}
            decision={(row) =>
              mayManage && row.state === 'pending' ? (
                <div className="requests-page__actions">
                  <Button
                    variant="secondary"
                    disabled={busy || requestsFailure !== null}
                    onClick={() => void approve(row)}
                  >
                    Approve
                  </Button>
                  {mayActivatePolicy && (
                    <Button
                      variant="secondary"
                      disabled={busy || requestsFailure !== null}
                      onClick={() => openActivation(row)}
                    >
                      Approve and activate
                    </Button>
                  )}
                  <Button
                    variant="secondary"
                    disabled={busy || requestsFailure !== null}
                    onClick={() => {
                      setNotice(null)
                      setRejectionTarget(row)
                      setRejectionReason('')
                    }}
                  >
                    Decline
                  </Button>
                </div>
              ) : undefined
            }
          />
          {requestMoreFailure && (
            <p role="alert">
              More Homebrew requests could not be loaded. Try again.
            </p>
          )}
          {requestNextCursor !== null && (
            <Button
              variant="secondary"
              disabled={busy}
              onClick={() => void loadRequestMore()}
            >
              Load more Homebrew requests
            </Button>
          )}
        </>
      )}
      {mayManage && limits !== null ? (
        <CreateDialog
          open={createOpen}
          dirty={
            requestDraft.kind !== initialRequest.kind ||
            requestDraft.identity !== initialRequest.identity ||
            requestDraft.justification !== initialRequest.justification
          }
          title="New software request"
          submitLabel="Submit request"
          busy={busy}
          error={
            notice !== null && notice.failed && rejectionTarget === null
              ? notice.text
              : undefined
          }
          onClose={() => setCreateOpen(false)}
          onSubmit={() => void createRequest()}
        >
          <div className="requests-page__grid">
            <Field id="catalogue-request-kind" label="Package kind">
              <NativeSelect
                value={requestDraft.kind}
                disabled={busy}
                onChange={(event) =>
                  setRequestDraft((current) => ({
                    ...current,
                    kind: event.target.value as CataloguePackageKind,
                  }))
                }
              >
                <option value="formula">Formula</option>
                <option value="cask">Cask</option>
              </NativeSelect>
            </Field>
            <Field id="catalogue-request-identity" label="Package identity">
              <input
                required
                value={requestDraft.identity}
                disabled={busy}
                onChange={(event) =>
                  setRequestDraft((current) => ({
                    ...current,
                    identity: event.target.value,
                  }))
                }
              />
            </Field>
          </div>
          <Field id="catalogue-request-justification" label="Reason">
            <textarea
              required
              maxLength={limits.justificationUtf8BytesMaximum}
              value={requestDraft.justification}
              disabled={busy}
              onChange={(event) =>
                setRequestDraft((current) => ({
                  ...current,
                  justification: event.target.value,
                }))
              }
            />
          </Field>
          {notice === null || notice.failed ? null : (
            <p className="requests-page__status" role="status">
              {notice.text}
            </p>
          )}
        </CreateDialog>
      ) : null}
      {activationTarget !== null && mayManage && mayActivatePolicy ? (
        <ConfirmWithBlastRadius
          open
          title="Approve request and activate policy"
          actionLabel="Approve and activate"
          object={{ kind: 'Package', name: activationTarget.request.identity }}
          blastRadius="Fleet admission policy"
          impact={{
            kind: 'fleet-change',
            description:
              'Approves this request and updates what future operations may admit. It does not queue an install.',
          }}
          busy={busy}
          confirmDisabled={activationTarget.baseline === null}
          onCancel={() => setActivationTarget(null)}
          onConfirm={() =>
            void approve(activationTarget.request, activationTarget)
          }
        >
          {activationTarget.baseline === null ? (
            activationTarget.error === null ? (
              <p role="status">Reading current policy revision…</p>
            ) : null
          ) : (
            <p>Based on fleet revision {activationTarget.baseline}.</p>
          )}
          {activationTarget.error === null ? null : (
            <p role="alert">{activationTarget.error}</p>
          )}
        </ConfirmWithBlastRadius>
      ) : null}
      {mayManage && limits !== null ? (
        <CreateDialog
          open={rejectionTarget !== null}
          title={tools ? 'Reject software request' : 'Decline software request'}
          description={
            rejectionTarget === null ? undefined : (
              <>
                {tools ? 'Reject' : 'Decline'}{' '}
                <IdentifierCopy
                  value={rejectionTarget.identity}
                  label="package identity"
                />
                . The reason is recorded with the request.
              </>
            )
          }
          submitLabel={tools ? 'Reject request' : 'Decline request'}
          busy={busy}
          error={
            notice !== null && notice.failed && rejectionTarget !== null
              ? notice.text
              : undefined
          }
          onClose={() => setRejectionTarget(null)}
          onSubmit={() => void reject()}
        >
          <Field id="catalogue-rejection-reason" label="Rejection reason">
            <textarea
              required
              maxLength={limits.rejectionReasonUtf8BytesMaximum}
              value={rejectionReason}
              disabled={busy}
              onChange={(event) => setRejectionReason(event.target.value)}
            />
          </Field>
        </CreateDialog>
      ) : null}
    </ListPage>
  )
}

function RequestListWarning({
  label,
  children,
}: {
  readonly label: string
  readonly children: ReactNode
}) {
  return (
    <div role="status">
      <Popover>
        <PopoverTrigger
          className={actionClassName({ variant: 'outline', size: 'sm' })}
        >
          <Icon name="triangle-alert" size={16} />
          {label}
        </PopoverTrigger>
        <PopoverContent align="end">{children}</PopoverContent>
      </Popover>
    </div>
  )
}

function RequestSurfaceUnavailable({
  subject,
  failure,
  onRetry,
}: {
  readonly subject: string
  readonly failure: ConsoleAPIError | null
  readonly onRetry: () => void
}) {
  return (
    <DataErrorState
      subject={subject}
      failure={failure ?? ConsoleAPIError.invalidResponse()}
      capability="catalogue.requests.read"
      unchanged="The available request information remains visible; retry when ready."
      action={
        <Button variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      }
    />
  )
}

function requestFailureOf(error: unknown): ConsoleAPIError {
  return toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
}

export function createRequestsListRequestGuard() {
  let current = 0
  return {
    begin: () => ++current,
    isCurrent: (request: number) => request === current,
  }
}

export async function reloadCurrentRequestQuery(
  load: (preserveBusy: boolean) => Promise<boolean>,
): Promise<boolean> {
  return load(true)
}

function CatalogueTable({
  mayEdit,
  save,
  entries,
  mayRequest,
  busy,
  sort,
  direction,
  onSortChange,
  onRequest,
}: {
  readonly mayEdit: boolean
  readonly save: (
    entry: CatalogueEntry,
    value: CataloguePresentation,
  ) => Promise<void>
  readonly entries: readonly CatalogueEntry[]
  readonly mayRequest: boolean
  readonly busy: boolean
  readonly sort: CatalogueSort
  readonly direction: 'asc' | 'desc'
  readonly onSortChange: (
    sort: CatalogueSort,
    direction: 'asc' | 'desc',
  ) => void
  readonly onRequest: (entry: CatalogueEntry) => void
}) {
  const columns: readonly TableColumn<CatalogueEntry, CatalogueSort>[] = [
    {
      key: 'displayName',
      header: 'Name',
      sortKey: 'displayName',
      primary: true,
      render: (entry) => (
        <>
          <strong>{entry.displayName}</strong>
          <CataloguePresentationSection
            compact
            canChange={mayEdit && !busy}
            presentation={entry.presentation}
            save={(value) => save(entry, value)}
            failure={(cause) => requestErrorMessage(cause, 'presentation')}
          />
          {entry.presentation?.description ||
          entry.description === null ? null : (
            <p className="requests-page__status">{entry.description}</p>
          )}
          {entry.globalPopularity === null ? null : (
            <p className="requests-page__status">
              {globalPopularityLabel(entry.globalPopularity)}
            </p>
          )}
          {entry.homepage === null ? null : (
            <a href={entry.homepage} rel="noreferrer" target="_blank">
              Package homepage
            </a>
          )}
        </>
      ),
    },
    {
      key: 'identity',
      header: 'Package identity',
      sortKey: 'identity',
      render: (entry) => (
        <IdentifierCopy value={entry.identity} label="package identity" />
      ),
    },
    {
      key: 'kind',
      header: 'Kind',
      sortKey: 'kind',
      render: (entry) => (
        <Badge tone="outline">
          {entry.kind === 'formula' ? 'Formula' : 'Cask'}
        </Badge>
      ),
    },
    {
      key: 'availableVersion',
      header: 'Available version',
      sortKey: 'availableVersion',
      render: (entry) => entry.availableVersion ?? '—',
    },
    {
      key: 'required',
      header: 'Policy',
      render: (entry) =>
        entry.required ? (
          <Badge tone="outline">Required</Badge>
        ) : (
          'Not required'
        ),
    },
    {
      key: 'selfInstallable',
      header: 'Self-install',
      render: (entry) =>
        entry.selfInstallable
          ? 'Eligible for self-install through the companion app.'
          : (entry.selfInstallUnavailableReason ??
            'Unavailable for self-install.'),
    },
    ...(mayRequest
      ? [
          {
            key: 'homepage',
            header: 'Actions',
            hideable: false,
            render: (entry: CatalogueEntry) => (
              <Button variant="secondary" onClick={() => onRequest(entry)}>
                Request policy change
              </Button>
            ),
          } satisfies TableColumn<CatalogueEntry, CatalogueSort>,
        ]
      : []),
  ]
  return (
    <Table
      caption="Eligible software"
      layout="cards"
      columns={columns}
      rows={entries}
      rowKey={(entry) => `${entry.kind}:${entry.identity}`}
      busy={busy}
      sort={{
        key: sort,
        direction: direction === 'asc' ? 'ascending' : 'descending',
      }}
      onSortChange={({ key, direction: nextDirection }) =>
        onSortChange(key, nextDirection === 'ascending' ? 'asc' : 'desc')
      }
    />
  )
}

export function RequestTable({
  requests,
  catalogue,
  mayManage,
  mayReadPolicy,
  mayActivatePolicy,
  onOpenActivation,
  busy,
  sort,
  direction,
  onSortChange,
  onApprove,
  onReject,
}: {
  readonly requests: readonly CatalogueRequest[]
  readonly catalogue?: readonly CatalogueEntry[]
  readonly mayManage: boolean
  readonly mayReadPolicy: boolean
  readonly mayActivatePolicy: boolean
  readonly onOpenActivation: (request: CatalogueRequest) => void
  readonly busy: boolean
  readonly sort: RequestSort
  readonly direction: 'asc' | 'desc'
  readonly onSortChange: (sort: RequestSort, direction: 'asc' | 'desc') => void
  readonly onApprove: (request: CatalogueRequest) => Promise<void>
  readonly onReject: (request: CatalogueRequest) => void
}) {
  const [parameters] = useSearchParams()
  const requestView = parameters.toString()
  const titles = useMemo(
    () =>
      new Map(
        catalogue?.map(
          (entry) => [`${entry.kind}:${entry.identity}`, entry] as const,
        ),
      ),
    [catalogue],
  )
  const columns = [
    {
      key: 'identity',
      header: 'Package',
      sortKey: 'identity',
      initialDirection: 'ascending' as const,
      render: (request: CatalogueRequest) => {
        const title = titles.get(`${request.kind}:${request.identity}`)
        return (
          <>
            {title && title.displayName !== request.identity ? (
              <strong>{title.displayName}</strong>
            ) : null}
            <IdentifierCopy value={request.identity} label="package identity" />
            <IdentifierCopy value={request.requestId} label="request ID" />
            {title?.presentation && (
              <CataloguePresentationPreview presentation={title.presentation} />
            )}
            {!title?.presentation?.description && title?.description ? (
              <p>Catalogue description: {title.description}</p>
            ) : null}
            <p className="requests-page__status">{request.justification}</p>
            {request.globalPopularity === null ? null : (
              <p>{globalPopularityLabel(request.globalPopularity)}</p>
            )}
          </>
        )
      },
    },
    {
      key: 'state',
      header: 'State',
      render: (request: CatalogueRequest) => (
        <>
          <Badge tone={requestStateTone(request.state)}>
            {request.state === 'approved'
              ? request.activatedPolicyRevision === null
                ? 'Approved, awaiting activation'
                : 'Approved, policy revision activated'
              : requestStateLabel(request.state)}
          </Badge>
          {request.state === 'approved' &&
          request.activatedPolicyRevision === null ? (
            <p className="requests-page__status">
              Approval did not apply policy or queue an install.
            </p>
          ) : null}
        </>
      ),
    },
    {
      key: 'creator',
      header: 'Requester',
      render: (request: CatalogueRequest) => (
        <RequestCreator creator={request.creator} />
      ),
    },
    {
      key: 'createdAt',
      header: 'Requested',
      sortKey: 'createdAt',
      initialDirection: 'descending' as const,
      render: (request: CatalogueRequest) => (
        <Timestamp value={{ kind: 'unix-seconds', value: request.createdAt }} />
      ),
    },
    {
      key: 'requestId',
      header: 'Actions',
      render: (request: CatalogueRequest) =>
        mayManage && request.state === 'pending' ? (
          <div className="requests-page__actions">
            <Button
              variant="secondary"
              onClick={() => void onApprove(request)}
              disabled={busy}
            >
              Approve
            </Button>
            {mayActivatePolicy ? (
              <Button
                variant="secondary"
                onClick={() => onOpenActivation(request)}
                disabled={busy}
              >
                Approve and activate
              </Button>
            ) : null}
            <Button
              variant="destructive"
              onClick={() => onReject(request)}
              disabled={busy}
            >
              Reject
            </Button>
          </div>
        ) : request.rejectionReason !== null ? (
          request.rejectionReason
        ) : request.proposedPolicyRevisionId !== null ? (
          <div className="requests-page__actions">
            <IdentifierCopy
              value={request.proposedPolicyRevisionId}
              label="proposed policy revision ID"
            />
            {mayReadPolicy ? (
              <Button
                href={consoleHref('policy', undefined, {
                  proposal: request.proposedPolicyRevisionId,
                  requestView: requestView || undefined,
                })}
                variant="secondary"
                size="sm"
              >
                Review proposed revision
              </Button>
            ) : null}
          </div>
        ) : (
          '—'
        ),
    },
  ] as const
  return (
    <Table
      caption="Catalogue request lifecycle"
      layout="cards"
      columns={columns}
      rows={requests}
      rowKey={(request) => request.requestId}
      busy={busy}
      sort={{
        key: sort,
        direction: direction === 'asc' ? 'ascending' : 'descending',
      }}
      onSortChange={({ key, direction: nextDirection }) =>
        onSortChange(key, nextDirection === 'ascending' ? 'asc' : 'desc')
      }
    />
  )
}

export function requestsVisibleCSV(
  requests: readonly CatalogueRequest[],
  mayManage = false,
): string {
  // Request ID is intentionally retained as a final export-only provenance
  // column. The table renders it inside Package, rather than as its own column.
  return visibleCSV(
    [
      'Package identity',
      'Justification',
      'State',
      'Requester',
      'Requested',
      'Actions',
      'Request ID',
    ],
    requests.map((request) => [
      request.identity,
      request.justification,
      requestStateLabel(request.state),
      requesterPresentation(request.creator),
      requestAgePresentation(request.createdAt),
      requestActionPresentation(request, mayManage),
      request.requestId,
    ]),
  )
}

function requestActionPresentation(
  request: CatalogueRequest,
  mayManage: boolean,
): string {
  if (mayManage && request.state === 'pending') return 'Approve / Reject'
  if (request.rejectionReason !== null) return request.rejectionReason
  if (request.proposedPolicyRevisionId !== null)
    return request.proposedPolicyRevisionId
  return '—'
}

function catalogueFiltered(query: CatalogueListQuery): boolean {
  return (
    query.search !== undefined ||
    query.kind !== undefined ||
    query.required !== undefined ||
    query.selfInstallable !== undefined
  )
}

function requestsFiltered(query: CatalogueRequestListQuery): boolean {
  return (
    query.search !== undefined ||
    query.state !== undefined ||
    query.kind !== undefined ||
    query.creatorKind !== undefined
  )
}

function catalogueFilterChips(
  query: CatalogueListQuery,
  apply: (next: CatalogueListQuery) => void,
) {
  return [
    query.search === undefined
      ? null
      : {
          key: 'search',
          label: `Search: ${query.search}`,
          onRemove: () => apply({ ...query, search: undefined }),
        },
    query.kind === undefined
      ? null
      : {
          key: 'kind',
          label: `Kind: ${query.kind}`,
          onRemove: () => apply({ ...query, kind: undefined }),
        },
    query.required === undefined
      ? null
      : {
          key: 'required',
          label: query.required ? 'Required' : 'Not required',
          onRemove: () => apply({ ...query, required: undefined }),
        },
    query.selfInstallable === undefined
      ? null
      : {
          key: 'self-installable',
          label: query.selfInstallable
            ? 'Self-installable'
            : 'Not self-installable',
          onRemove: () => apply({ ...query, selfInstallable: undefined }),
        },
  ].filter((chip) => chip !== null)
}

function requestFilterChips(
  query: CatalogueRequestListQuery,
  apply: (next: CatalogueRequestListQuery) => void,
) {
  return [
    query.search === undefined
      ? null
      : {
          key: 'search',
          label: `Search: ${query.search}`,
          onRemove: () => apply({ ...query, search: undefined }),
        },
    query.state === undefined
      ? null
      : {
          key: 'state',
          label: `State: ${query.state === 'approved-awaiting-activation' ? 'Approved, awaiting activation' : requestStateLabel(query.state)}`,
          onRemove: () => apply({ ...query, state: undefined }),
        },
    query.kind === undefined
      ? null
      : {
          key: 'kind',
          label: `Kind: ${query.kind}`,
          onRemove: () => apply({ ...query, kind: undefined }),
        },
    query.creatorKind === undefined
      ? null
      : {
          key: 'creator',
          label: `Requester: ${query.creatorKind}`,
          onRemove: () => apply({ ...query, creatorKind: undefined }),
        },
  ].filter((chip) => chip !== null)
}

function RequestCreator({
  creator,
}: {
  readonly creator: CatalogueRequest['creator']
}) {
  return creator.kind === 'console-user' ? (
    <>
      Console user{' '}
      <IdentifierCopy value={creator.userId} label="requester user ID" />
    </>
  ) : (
    <>
      Device{' '}
      <IdentifierCopy value={creator.deviceId} label="requester device ID" />,
      local user{' '}
      <span className="ui-machine-value">{creator.localUser.uid}</span>
    </>
  )
}

function downloadVisibleCSV(filename: string, content: string) {
  downloadCSV(filename, content)
}

function booleanFilter(value: string): boolean | undefined {
  if (value === '') return undefined
  return value === 'true'
}
