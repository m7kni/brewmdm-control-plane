import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Link, useLocation } from 'react-router'
import {
  createOwnerApiClient,
  reconcileRetentionPolicyUpdate,
  OwnerApiError,
  type AccountQuotaUsage,
  type AdmissionQuotaItem,
  type MaintenanceHealthDomain,
  type RetentionPolicy,
  type RetentionPreview,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import {
  Badge,
  Button,
  EmptyState,
  ErrorState,
  FactList,
  Field,
  FilterBar,
  PageHeader,
  Panel,
  Skeleton,
  Table,
  Timestamp,
  type TableColumn,
  type TableSort,
} from '../../components'
import {
  downloadVisiblePageCSV,
  visiblePageCSV,
} from '../fleet/fleet-surface-contracts'
import {
  createStatedRetentionPolicyApi,
  type StatedRetentionPolicyUpdate,
} from '../retention-policy/retention-policy-api'
import {
  StatedRetentionPolicy,
  type StatedRetentionPolicyModel,
} from '../retention-policy/StatedRetentionPolicy'
import { settingHref } from '../runtime-settings/runtime-settings-model'
import { statedPositionFacts } from './stated-positions'
import './governance.css'

type LoadState = 'loading' | 'ready' | 'failed' | 'partial-failed'

export const quotaColumns: readonly TableColumn<AdmissionQuotaItem>[] = [
  {
    key: 'surface',
    header: 'Admission surface',
    sortKey: 'surface',
    render: (item) => item.surface.replaceAll('-', ' '),
  },
  {
    key: 'state',
    header: 'State',
    sortKey: 'state',
    render: (item) => (
      <div className="governance-admission-state">
        <Badge
          tone={
            item.state === 'available'
              ? 'success'
              : item.state === 'cooldown' || item.state === 'unavailable'
                ? 'warn'
                : 'danger'
          }
        >
          Admission: {item.state}
        </Badge>
        {admissionStateExplanation(item) === null ? null : (
          <p>{admissionStateExplanation(item)}</p>
        )}
      </div>
    ),
  },
  {
    key: 'retryAt',
    header: 'Retry',
    sortKey: 'retryAt',
    render: (item) =>
      item.retryAt === null ? (
        'No retry scheduled'
      ) : (
        <Timestamp value={{ kind: 'rfc3339', value: item.retryAt }} />
      ),
  },
]

export const usageColumns: readonly TableColumn<AccountQuotaUsage>[] = [
  {
    key: 'scope',
    header: 'Account ceiling',
    sortKey: 'scope',
    render: (item) => item.scope.replaceAll('-', ' '),
  },
  {
    key: 'consumption',
    header: 'Current consumption',
    sortKey: 'consumption',
    render: (item) => (
      <span className="ui-machine-value">
        {item.consumption} of {item.ceiling}
      </span>
    ),
  },
  {
    key: 'windowEndsAt',
    header: 'Window ends',
    sortKey: 'windowEndsAt',
    render: (item) =>
      item.windowEndsAt === null ? (
        'Not started'
      ) : (
        <Timestamp value={{ kind: 'rfc3339', value: item.windowEndsAt }} />
      ),
  },
]

export const previewColumns: readonly TableColumn<
  RetentionPreview['items'][number]
>[] = [
  {
    key: 'retentionClass',
    header: 'Retention class',
    sortKey: 'retentionClass',
    render: (item) => item.retentionClass.replaceAll('-', ' '),
  },
  {
    key: 'affectedCount',
    header: 'Legacy-window matches',
    sortKey: 'affectedCount',
    render: (item) => (
      <span className="ui-machine-value">{item.affectedCount}</span>
    ),
  },
  {
    key: 'cutoffAt',
    header: 'Legacy-window cutoff',
    sortKey: 'cutoffAt',
    render: (item) => (
      <Timestamp value={{ kind: 'rfc3339', value: item.cutoffAt }} />
    ),
  },
]

export const maintenanceHealthColumns: readonly TableColumn<MaintenanceHealthDomain>[] =
  [
    {
      key: 'domain',
      header: 'Domain',
      render: (item) => (
        <>
          {maintenanceHealthLabel(item.domain)}
          {item.domain === 'external_device_metadata' ? (
            <>
              {item.dueState === 'overdue' ? (
                <div>
                  The recorded maintenance schedule shows that Intune sync is
                  overdue. Imported metadata may be out of date.
                </div>
              ) : null}
              {item.lastErrorClass !== 'none' ? (
                <div>
                  Intune sync has a recorded maintenance failure. Check the
                  error class and time.
                </div>
              ) : null}
            </>
          ) : null}
        </>
      ),
    },
    {
      key: 'receiptState',
      header: 'Receipt',
      render: (item) => maintenanceHealthLabel(item.receiptState),
    },
    {
      key: 'lastCompletedAt',
      header: 'Last completed',
      render: (item) => (
        <>
          {item.domain === 'external_device_metadata' ? (
            <div>Last recorded successful sync</div>
          ) : null}
          {item.lastCompletedAt === null ? (
            'Not recorded'
          ) : (
            <Timestamp
              value={{ kind: 'rfc3339', value: item.lastCompletedAt }}
            />
          )}
        </>
      ),
    },
    {
      key: 'cursorState',
      header: 'Cursor',
      render: (item) => maintenanceHealthLabel(item.cursorState),
    },
    {
      key: 'leaseState',
      header: 'Lease',
      render: (item) => maintenanceHealthLabel(item.leaseState),
    },
    {
      key: 'dueState',
      header: 'Due',
      render: (item) => maintenanceHealthLabel(item.dueState),
    },
    {
      key: 'lastErrorClass',
      header: 'Last error',
      render: (item) => maintenanceHealthLabel(item.lastErrorClass),
    },
    {
      key: 'lastErrorAt',
      header: 'Last error at',
      render: (item) => (
        <>
          {item.domain === 'external_device_metadata' &&
          item.lastErrorClass !== 'none' &&
          item.lastErrorAt !== null ? (
            <div>Last recorded maintenance failure</div>
          ) : null}
          {item.lastErrorAt === null ? (
            'No recorded error'
          ) : (
            <Timestamp value={{ kind: 'rfc3339', value: item.lastErrorAt }} />
          )}
        </>
      ),
    },
    {
      key: 'backlogState',
      header: 'Backlog signal',
      render: (item) => maintenanceHealthLabel(item.backlogState),
    },
  ]

export function GovernancePage() {
  const { hasCapability } = useCapabilities()
  const location = useLocation()
  const policyView = [
    '#governance-policy',
    '#governance-retention-policy',
  ].includes(location.hash)
  const healthView = location.hash === '#governance-health'
  useFragmentScroll({ pending: false })
  const canRead = hasCapability('governance.read')
  const api = useMemo(() => createOwnerApiClient(), [])
  const statedRetentionApi = useMemo(() => createStatedRetentionPolicyApi(), [])
  const activeQueryKey = governanceRouteQueryKey(
    location.pathname,
    location.search,
  )
  const [quotaState, setQuotaState] = useState<LoadState>('loading')
  const [policyState, setPolicyState] = useState<LoadState>('loading')
  const [statedPolicyState, setStatedPolicyState] =
    useState<LoadState>('loading')
  const [previewState, setPreviewState] = useState<LoadState>('loading')
  const [maintenanceHealthState, setMaintenanceHealthState] =
    useState<LoadState>('loading')
  const [quota, setQuota] = useState<readonly AdmissionQuotaItem[]>([])
  const [usage, setUsage] = useState<readonly AccountQuotaUsage[]>([])
  const [policy, setPolicy] = useState<RetentionPolicy | null>(null)
  const [statedPolicy, setStatedPolicy] =
    useState<StatedRetentionPolicyModel | null>(null)
  const [retentionWriteAvailable, setRetentionWriteAvailable] = useState(false)
  const [preview, setPreview] = useState<RetentionPreview | null>(null)
  const [maintenanceHealth, setMaintenanceHealth] = useState<
    readonly MaintenanceHealthDomain[]
  >([])
  const [quotaError, setQuotaError] = useState<string | null>(null)
  const [policyError, setPolicyError] = useState<string | null>(null)
  const [statedPolicyError, setStatedPolicyError] = useState<string | null>(
    null,
  )
  const [previewError, setPreviewError] = useState<string | null>(null)
  const [maintenanceHealthError, setMaintenanceHealthError] = useState<
    string | null
  >(null)
  const loadRequestGuard = useRef(createGovernanceRequestGuard())
  const runtimeRequestGuard = useRef(createGovernanceRequestGuard())
  const statedRequestGuard = useRef(createGovernanceRequestGuard())
  const retentionAuthorityGuard = useRef(createGovernanceRequestGuard())
  const retentionMutationGuard = useRef(createGovernanceRequestGuard())
  const maintenanceHealthRequestGuard = useRef(createGovernanceRequestGuard())
  const requestQueryKey = useRef(activeQueryKey)
  const quotaResponseQueryKey = useRef<string | null>(null)
  const policyResponseQueryKey = useRef<string | null>(null)
  const statedPolicyResponseQueryKey = useRef<string | null>(null)
  const previewResponseQueryKey = useRef<string | null>(null)
  const maintenanceHealthResponseQueryKey = useRef<string | null>(null)
  const [responseQueryKeys, setResponseQueryKeys] = useState({
    quota: null as string | null,
    policy: null as string | null,
    statedPolicy: null as string | null,
    preview: null as string | null,
    maintenanceHealth: null as string | null,
  })
  useEffect(() => {
    requestQueryKey.current = activeQueryKey
    loadRequestGuard.current.begin()
    runtimeRequestGuard.current.begin()
    statedRequestGuard.current.begin()
    retentionAuthorityGuard.current.begin()
    retentionMutationGuard.current.begin()
    maintenanceHealthRequestGuard.current.begin()
  }, [activeQueryKey])

  // Only reads carry an authority verdict. A write can supersede the policy
  // returned by a pending read without superseding its authority observation.
  const readStatedRetention = useCallback(async () => {
    const guard = retentionAuthorityGuard.current
    const generation = guard.begin()
    try {
      const view = await statedRetentionApi.current()
      if (guard.isCurrent(generation))
        setRetentionWriteAvailable(view.writeAvailable)
      return view
    } catch (error) {
      if (guard.isCurrent(generation)) setRetentionWriteAvailable(false)
      throw error
    }
  }, [statedRetentionApi])

  const load = useCallback(
    async (queryKey = requestQueryKey.current) => {
      if (!canRead) return
      const request = loadRequestGuard.current.begin()
      const runtimeRequest = runtimeRequestGuard.current.begin()
      const statedRequest = statedRequestGuard.current.begin()
      const retainsQuota = governanceFactsMatchQuery(
        quotaResponseQueryKey.current,
        queryKey,
      )
      const retainsPolicy = governanceFactsMatchQuery(
        policyResponseQueryKey.current,
        queryKey,
      )
      const retainsStatedPolicy = governanceFactsMatchQuery(
        statedPolicyResponseQueryKey.current,
        queryKey,
      )
      const retainsPreview = governanceFactsMatchQuery(
        previewResponseQueryKey.current,
        queryKey,
      )
      if (!retainsQuota) setQuotaState('loading')
      if (!retainsPolicy) setPolicyState('loading')
      if (!retainsStatedPolicy) setStatedPolicyState('loading')
      if (!retainsPreview) setPreviewState('loading')
      const [quotaResult, policyResult, statedPolicyResult, previewResult] =
        await Promise.allSettled([
          api.getAdmissionQuota(),
          api.getRetentionPolicy(),
          readStatedRetention(),
          api.getRetentionPreview(),
        ])
      if (!loadRequestGuard.current.isCurrent(request)) return
      if (quotaResult.status === 'fulfilled') {
        setQuota(quotaResult.value.items)
        setUsage(quotaResult.value.usage)
        quotaResponseQueryKey.current = queryKey
        setResponseQueryKeys((current) => ({ ...current, quota: queryKey }))
        setQuotaError(null)
        setQuotaState('ready')
      } else {
        const cause = governanceErrorMessage(quotaResult.reason)
        const retained = governanceFactsMatchQuery(
          quotaResponseQueryKey.current,
          queryKey,
        )
        setQuotaError(
          governanceRefreshFailureMessage(
            'Admission quota state',
            retained,
            cause,
          ),
        )
        setQuotaState(retained ? 'partial-failed' : 'failed')
      }
      if (runtimeRequestGuard.current.isCurrent(runtimeRequest)) {
        if (policyResult.status === 'fulfilled') {
          setPolicy(policyResult.value.policy)
          policyResponseQueryKey.current = queryKey
          setResponseQueryKeys((current) => ({ ...current, policy: queryKey }))
          setPolicyError(null)
          setPolicyState('ready')
        } else {
          const cause = governanceErrorMessage(policyResult.reason)
          const retained = governanceFactsMatchQuery(
            policyResponseQueryKey.current,
            queryKey,
          )
          setPolicyError(
            governanceRefreshFailureMessage(
              'Retention policy',
              retained,
              cause,
            ),
          )
          setPolicyState(retained ? 'partial-failed' : 'failed')
        }
      }
      if (statedRequestGuard.current.isCurrent(statedRequest)) {
        if (statedPolicyResult.status === 'fulfilled') {
          setStatedPolicy(statedPolicyResult.value.policy)
          statedPolicyResponseQueryKey.current = queryKey
          setResponseQueryKeys((current) => ({
            ...current,
            statedPolicy: queryKey,
          }))
          setStatedPolicyError(null)
          setStatedPolicyState('ready')
        } else {
          const cause = governanceErrorMessage(statedPolicyResult.reason)
          const retained = governanceFactsMatchQuery(
            statedPolicyResponseQueryKey.current,
            queryKey,
          )
          setStatedPolicyError(
            governanceRefreshFailureMessage(
              'Stated retention policy',
              retained,
              cause,
            ),
          )
          setStatedPolicyState(retained ? 'partial-failed' : 'failed')
        }
      }
      if (previewResult.status === 'fulfilled') {
        setPreview(previewResult.value)
        previewResponseQueryKey.current = queryKey
        setResponseQueryKeys((current) => ({ ...current, preview: queryKey }))
        setPreviewError(null)
        setPreviewState('ready')
      } else {
        const cause = governanceErrorMessage(previewResult.reason)
        const retained = governanceFactsMatchQuery(
          previewResponseQueryKey.current,
          queryKey,
        )
        setPreviewError(
          governanceRefreshFailureMessage('Retention preview', retained, cause),
        )
        setPreviewState(retained ? 'partial-failed' : 'failed')
      }
    },
    [api, canRead, readStatedRetention],
  )

  const loadMaintenanceHealth = useCallback(
    async (queryKey = requestQueryKey.current) => {
      if (!canRead) return
      const request = maintenanceHealthRequestGuard.current.begin()
      const retainsHealth = governanceFactsMatchQuery(
        maintenanceHealthResponseQueryKey.current,
        queryKey,
      )
      if (!retainsHealth) setMaintenanceHealthState('loading')
      try {
        const result = await api.getMaintenanceHealth()
        if (!maintenanceHealthRequestGuard.current.isCurrent(request)) return
        setMaintenanceHealth(result.domains)
        maintenanceHealthResponseQueryKey.current = queryKey
        setResponseQueryKeys((current) => ({
          ...current,
          maintenanceHealth: queryKey,
        }))
        setMaintenanceHealthError(null)
        setMaintenanceHealthState('ready')
      } catch (error) {
        if (!maintenanceHealthRequestGuard.current.isCurrent(request)) return
        const retained = governanceFactsMatchQuery(
          maintenanceHealthResponseQueryKey.current,
          queryKey,
        )
        setMaintenanceHealthError(
          maintenanceHealthRefreshFailureMessage(
            retained,
            governanceErrorMessage(error),
          ),
        )
        setMaintenanceHealthState(retained ? 'partial-failed' : 'failed')
      }
    },
    [api, canRead],
  )

  useEffect(() => {
    void load(activeQueryKey)
    void loadMaintenanceHealth(activeQueryKey)
    const loadGuard = loadRequestGuard.current
    const runtimeGuard = runtimeRequestGuard.current
    const statedGuard = statedRequestGuard.current
    const authorityGuard = retentionAuthorityGuard.current
    const mutationGuard = retentionMutationGuard.current
    const maintenanceGuard = maintenanceHealthRequestGuard.current
    return () => {
      loadGuard.begin()
      runtimeGuard.begin()
      statedGuard.begin()
      authorityGuard.begin()
      mutationGuard.begin()
      maintenanceGuard.begin()
    }
  }, [activeQueryKey, load, loadMaintenanceHealth])

  if (!canRead)
    return (
      <ErrorState
        message={
          'Permission denied' +
          '. ' +
          'Governance read access is required for quotas and retention.'
        }
      />
    )
  const showingQuota = governanceFactsMatchQuery(
    responseQueryKeys.quota,
    activeQueryKey,
  )
  const showingPolicy = governanceFactsMatchQuery(
    responseQueryKeys.policy,
    activeQueryKey,
  )
  const showingStatedPolicy = governanceFactsMatchQuery(
    responseQueryKeys.statedPolicy,
    activeQueryKey,
  )
  const editableStatedPolicy =
    showingStatedPolicy &&
    (statedPolicyState === 'ready' || statedPolicyState === 'partial-failed')
      ? statedPolicy
      : null
  const editableRuntimePolicy =
    showingPolicy &&
    (policyState === 'ready' || policyState === 'partial-failed')
      ? policy
      : null
  const canWriteRetention =
    showingStatedPolicy &&
    statedPolicyState === 'ready' &&
    retentionWriteAvailable
  const showingPreview = governanceFactsMatchQuery(
    responseQueryKeys.preview,
    activeQueryKey,
  )
  const showingMaintenanceHealth = governanceFactsMatchQuery(
    responseQueryKeys.maintenanceHealth,
    activeQueryKey,
  )
  const partial = [
    quotaState,
    policyState,
    statedPolicyState,
    previewState,
  ].some((state) => state === 'partial-failed')

  async function updatePolicy(
    request: Parameters<typeof api.updateRetentionPolicy>[0],
  ) {
    const queryKey = requestQueryKey.current
    const generation = retentionMutationGuard.current.begin()
    const outcome = await reconcileRetentionPolicyUpdate(api, request)
    if (
      !retentionMutationGuard.current.isCurrent(generation) ||
      requestQueryKey.current !== queryKey
    )
      throw new Error(
        'The governance view changed while the maintenance update was in progress. Review the current route before editing again.',
      )
    runtimeRequestGuard.current.begin()
    if (outcome.status === 'updated') {
      setPolicy(outcome.result.policy)
      policyResponseQueryKey.current = queryKey
      setResponseQueryKeys((current) => ({ ...current, policy: queryKey }))
      setPolicyState('ready')
      setPolicyError(null)
      return 'updated' as const
    }
    if (outcome.canonicalPolicy !== null) {
      setPolicy(outcome.canonicalPolicy)
      policyResponseQueryKey.current = queryKey
      setResponseQueryKeys((current) => ({ ...current, policy: queryKey }))
      setPolicyState('ready')
      setPolicyError(null)
      const current = outcome.canonicalPolicy
      if (
        current.revision > request.expectedRevision &&
        current.rawEvidenceRetentionDays === request.rawEvidenceRetentionDays &&
        current.historyRetentionDays === request.historyRetentionDays &&
        current.maintenanceCadenceSeconds ===
          request.maintenanceCadenceSeconds &&
        current.maintenanceBatchSize === request.maintenanceBatchSize
      )
        return 'matched' as const
    }
    throw new Error(
      outcome.canonicalPolicy === null
        ? 'The maintenance update is uncertain because its write and readback failed.'
        : 'The maintenance update was not reflected in the current settings. Review the draft against the reloaded revision.',
    )
  }

  async function updateStatedPolicy(request: StatedRetentionPolicyUpdate) {
    const queryKey = requestQueryKey.current
    const generation = retentionMutationGuard.current.begin()
    const isCurrent = () =>
      retentionMutationGuard.current.isCurrent(generation) &&
      requestQueryKey.current === queryKey
    try {
      const updated = await statedRetentionApi.update(request)
      if (!isCurrent())
        throw new Error(
          'The governance view changed while the stated update was in progress.',
        )
      statedRequestGuard.current.begin()
      setStatedPolicy(updated)
      statedPolicyResponseQueryKey.current = queryKey
      setResponseQueryKeys((current) => ({
        ...current,
        statedPolicy: queryKey,
      }))
      setStatedPolicyState('ready')
      setStatedPolicyError(null)
      return 'updated' as const
    } catch (error) {
      if (!isCurrent()) throw error
      const statedRequest = statedRequestGuard.current.begin()
      let readback: Awaited<ReturnType<typeof readStatedRetention>>
      try {
        readback = await readStatedRetention()
      } catch {
        throw new Error(
          `${statedRetentionMutationErrorMessage(error)} The outcome is uncertain because current stated settings could not be read.`,
        )
      }
      if (!isCurrent())
        throw new Error(
          'The governance view changed while the stated update was being reconciled.',
        )
      if (!statedRequestGuard.current.isCurrent(statedRequest))
        throw new Error(
          'A newer retention read took precedence. Review current settings before retrying.',
        )
      const { policy: current } = readback
      setStatedPolicy(current)
      statedPolicyResponseQueryKey.current = queryKey
      setResponseQueryKeys((current) => ({
        ...current,
        statedPolicy: queryKey,
      }))
      setStatedPolicyState('ready')
      setStatedPolicyError(null)
      if (
        current.revision > request.expectedRevision &&
        Object.entries(request.changes).every(([key, value]) =>
          current.items.some(
            (item) => item.class === key && item.retentionDays === value,
          ),
        )
      )
        return 'matched' as const
      throw new Error(
        `${statedRetentionMutationErrorMessage(error)} Current stated revision ${current.revision} was loaded. Review the draft before retrying.`,
      )
    }
  }

  async function reloadRetentionPolicies(): Promise<boolean> {
    const queryKey = requestQueryKey.current
    const statedRequest = statedRequestGuard.current.begin()
    const runtimeRequest = runtimeRequestGuard.current.begin()
    const [stated, runtime] = await Promise.allSettled([
      readStatedRetention(),
      api.getRetentionPolicy(),
    ])
    if (requestQueryKey.current !== queryKey) return false
    const statedCurrent = statedRequestGuard.current.isCurrent(statedRequest)
    const runtimeCurrent = runtimeRequestGuard.current.isCurrent(runtimeRequest)
    if (statedCurrent && stated.status === 'fulfilled') {
      setStatedPolicy(stated.value.policy)
      statedPolicyResponseQueryKey.current = queryKey
      setResponseQueryKeys((current) => ({
        ...current,
        statedPolicy: queryKey,
      }))
      setStatedPolicyError(null)
      setStatedPolicyState('ready')
    } else if (statedCurrent && stated.status === 'rejected') {
      const retained = governanceFactsMatchQuery(
        statedPolicyResponseQueryKey.current,
        queryKey,
      )
      setStatedPolicyError(
        governanceRefreshFailureMessage(
          'Stated retention policy',
          retained,
          governanceErrorMessage(stated.reason),
        ),
      )
      setStatedPolicyState(retained ? 'partial-failed' : 'failed')
    }
    if (runtimeCurrent && runtime.status === 'fulfilled') {
      setPolicy(runtime.value.policy)
      policyResponseQueryKey.current = queryKey
      setResponseQueryKeys((current) => ({ ...current, policy: queryKey }))
      setPolicyError(null)
      setPolicyState('ready')
    } else if (runtimeCurrent && runtime.status === 'rejected') {
      const retained = governanceFactsMatchQuery(
        policyResponseQueryKey.current,
        queryKey,
      )
      setPolicyError(
        governanceRefreshFailureMessage(
          'Retention policy',
          retained,
          governanceErrorMessage(runtime.reason),
        ),
      )
      setPolicyState(retained ? 'partial-failed' : 'failed')
    }
    return (
      statedCurrent &&
      runtimeCurrent &&
      stated.status === 'fulfilled' &&
      runtime.status === 'fulfilled'
    )
  }

  const hasQuotaRead =
    showingQuota && (quotaState === 'ready' || quotaState === 'partial-failed')
  const quotaFailed = quotaState === 'failed' || quotaState === 'partial-failed'
  const quotaFailure = quotaFailed ? (
    <ErrorState
      message={
        quotaState === 'failed'
          ? `Admission quota state unavailable. ${quotaError ?? 'Admission quota state could not be loaded.'}`
          : `Admission quota refresh is partial. ${quotaError ?? 'Admission quota state could not be refreshed.'}`
      }
      action={
        <Button variant="outline" size="sm" onClick={() => void load()}>
          Try again
        </Button>
      }
    />
  ) : null

  const positions = statedPositionFacts({
    stated: editableStatedPolicy,
    statedState: statedPolicyState,
    runtime: editableRuntimePolicy,
    runtimeState: policyState,
    maintenance:
      showingMaintenanceHealth &&
      (maintenanceHealthState === 'ready' ||
        maintenanceHealthState === 'partial-failed')
        ? maintenanceHealth
        : null,
    maintenanceState: maintenanceHealthState,
  })

  return (
    <section className="console-page governance-page" aria-label="Governance">
      <PageHeader
        eyebrow="Settings"
        title="Governance"
        description="Review operating limits and check service health."
        about="Policy and limits covers retention and export commitments. Operational health shows quota use and maintenance results. You can move between these views without losing a draft."
      />
      <nav
        aria-label="Governance views"
        className="flex flex-wrap gap-x-4 gap-y-2"
      >
        {[
          { label: 'Overview', hash: '', current: !policyView && !healthView },
          {
            label: 'Policy and limits',
            hash: '#governance-policy',
            current: policyView,
          },
          {
            label: 'Operational health',
            hash: '#governance-health',
            current: healthView,
          },
        ].map(({ label, hash, current }) => (
          <Link
            key={label}
            className={current ? 'font-semibold' : 'ui-inline-link'}
            aria-current={current ? 'location' : undefined}
            to={{ pathname: location.pathname, search: location.search, hash }}
          >
            {label}
          </Link>
        ))}
      </nav>
      <section id="governance-health" aria-label="Quotas" hidden={policyView}>
        <Panel>
          <GovernanceTable
            heading="Admission quotas"
            caption="Current authentication admission quota state"
            searchLabel="Search admission quota state"
            columns={quotaColumns}
            rows={hasQuotaRead ? quota : []}
            rowKey={(item) => item.surface}
            initialSort={{ key: 'surface', direction: 'ascending' }}
            toolbarActions={
              <>
                <Button
                  variant="secondary"
                  size="sm"
                  onClick={() => void load()}
                >
                  Refresh
                </Button>
                <Link
                  className="ui-inline-link"
                  to={{
                    pathname: location.pathname,
                    search: location.search,
                    hash: '#governance-retention-policy',
                  }}
                >
                  Retention policy
                </Link>
              </>
            }
            notice={
              hasQuotaRead && quotaState === 'partial-failed'
                ? quotaFailure
                : null
            }
            fallback={
              !hasQuotaRead ? (
                quotaState === 'failed' ? (
                  quotaFailure
                ) : (
                  <Skeleton label="Loading admission quota state" />
                )
              ) : quota.length === 0 ? (
                <EmptyState
                  title="No admission quota state"
                  description="Quota state appears once sign-in through your identity provider is configured."
                />
              ) : null
            }
          />
          {hasQuotaRead &&
            (usage.length === 0 ? (
              <EmptyState
                title="No account quota consumption"
                description="Account quota use appears when the transactional email service has consumed a governed ceiling."
              />
            ) : (
              <GovernanceTable
                caption="Live account quota consumption against generated ceilings"
                columns={usageColumns}
                rows={usage}
                rowKey={(item) => item.scope}
                initialSort={{ key: 'scope', direction: 'ascending' }}
              />
            ))}
        </Panel>
      </section>
      {partial ? (
        <section className="governance-form__partial" role="status">
          <strong>Some governance facts could not be refreshed.</strong>
          <p>
            The facts already shown remain available. Retry the affected section
            when ready.
          </p>
        </section>
      ) : null}
      <section
        id="governance-policy"
        aria-label="Policy and limits"
        className="governance-section"
        hidden={healthView}
      >
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <p className="ui-panel__eyebrow">Policy and limits</p>
              <h2 className="ui-panel__title">Stated positions</h2>
            </div>
          </header>
          <FactList
            label="Stated governance positions"
            items={positions.filter((fact) => fact.key !== 'maintenance')}
          />
        </Panel>
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <p className="ui-panel__eyebrow">Governance</p>
              <h2 className="ui-panel__title" id="governance-retention-policy">
                Retention policy
              </h2>
            </div>
          </header>
          {statedPolicyState === 'loading' ||
          (!showingStatedPolicy && statedPolicyState === 'ready') ? (
            <Skeleton label="Loading stated retention policy" />
          ) : null}
          {statedPolicyState === 'failed' ? (
            <ErrorState
              message={
                statedPolicyError ??
                'Stated retention policy could not be loaded.'
              }
              action={
                <Button variant="outline" size="sm" onClick={() => void load()}>
                  Try again
                </Button>
              }
            />
          ) : null}
          {statedPolicyState === 'partial-failed' ? (
            <ErrorState
              message={
                statedPolicyError ??
                'Stated retention policy could not be refreshed.'
              }
              action={
                <Button variant="outline" size="sm" onClick={() => void load()}>
                  Try again
                </Button>
              }
            />
          ) : null}
          {editableStatedPolicy !== null || editableRuntimePolicy !== null ? (
            <StatedRetentionPolicy
              policy={editableStatedPolicy}
              canMutate={canWriteRetention}
              onSave={updateStatedPolicy}
              runtimePolicy={editableRuntimePolicy}
              canMutateRuntime={canWriteRetention && policyState === 'ready'}
              onSaveRuntime={updatePolicy}
              onReload={reloadRetentionPolicies}
            />
          ) : null}
          {showingStatedPolicy &&
          statedPolicyState === 'ready' &&
          statedPolicy === null &&
          editableRuntimePolicy === null ? (
            <EmptyState
              title="No stated retention policy"
              description="The effective per-data-class retention policy is not available."
            />
          ) : null}
          <section className="governance-retention-settings">
            {policyState === 'loading' ||
            (!showingPolicy && policyState === 'ready') ? (
              <Skeleton label="Loading retention policy" />
            ) : null}
            {policyState === 'failed' ? (
              <ErrorState
                message={
                  'Retention policy unavailable' +
                  '. ' +
                  (policyError ?? 'Retention policy could not be loaded.')
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void load()}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {policyState === 'partial-failed' ? (
              <ErrorState
                message={
                  'Retention policy refresh is partial' +
                  '. ' +
                  (policyError ?? 'Retention policy could not be refreshed.')
                }
                action={
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void load()}
                  >
                    Try again
                  </Button>
                }
              />
            ) : null}
            {showingPolicy &&
            (policyState === 'ready' || policyState === 'partial-failed') &&
            policy === null ? (
              <EmptyState
                title="No retention policy"
                description="Configure retention authority before maintenance can remove bounded evidence."
              />
            ) : null}
          </section>
        </Panel>
        {hasCapability('remediation.manage') ? (
          <Panel>
            <header className="ui-panel__header">
              <div className="ui-panel__heading">
                <p className="ui-panel__eyebrow">Governance</p>
                <h2 className="ui-panel__title">Automatic remediation</h2>
              </div>
            </header>
            <p>
              Set the severity, confidence, promotion dwell and evidence-age
              thresholds and each ring's upgrade limit and window.{' '}
              <Link className="ui-inline-link" to="/settings/remediation">
                Edit remediation thresholds
              </Link>
            </p>
          </Panel>
        ) : null}
      </section>
      <section
        aria-label="Maintenance and retention evidence"
        className="governance-section"
        hidden={policyView}
      >
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <p className="ui-panel__eyebrow">Governance</p>
              <h2 className="ui-panel__title">Legacy retention preview</h2>
            </div>
          </header>
          <p>
            This preview uses legacy runtime windows, not the configured
            per-class deletion cutoffs. Do not use its counts to predict
            production pruning.
          </p>
          {previewState === 'loading' ||
          (!showingPreview && previewState === 'ready') ? (
            <Skeleton label="Loading retention preview" />
          ) : null}
          {previewState === 'failed' ? (
            <ErrorState
              message={
                'Retention preview unavailable' +
                '. ' +
                (previewError ?? 'Retention preview could not be loaded.')
              }
              action={
                <Button variant="outline" size="sm" onClick={() => void load()}>
                  Try again
                </Button>
              }
            />
          ) : null}
          {previewState === 'partial-failed' ? (
            <ErrorState
              message={
                'Retention preview refresh is partial' +
                '. ' +
                (previewError ?? 'Retention preview could not be refreshed.')
              }
              action={
                <Button variant="outline" size="sm" onClick={() => void load()}>
                  Try again
                </Button>
              }
            />
          ) : null}
          {showingPreview &&
            (previewState === 'ready' || previewState === 'partial-failed') &&
            (preview === null || preview.items.length === 0 ? (
              <EmptyState
                title="No legacy-window preview matches"
                description="No records match the legacy runtime preview. This does not predict configured-policy deletion."
              />
            ) : (
              <GovernanceTable
                caption="Records matching legacy runtime-window preview (not production deletion eligibility)"
                columns={previewColumns}
                rows={preview.items}
                rowKey={(item) => item.retentionClass}
                initialSort={{ key: 'retentionClass', direction: 'ascending' }}
              />
            ))}
        </Panel>
        <Panel>
          <header className="ui-panel__header">
            <div className="ui-panel__heading">
              <p className="ui-panel__eyebrow">Governance</p>
              <h2 className="ui-panel__title">Maintenance health</h2>
            </div>
            <div className="ui-panel__actions">
              {
                <Button
                  variant="secondary"
                  onClick={() => void loadMaintenanceHealth()}
                >
                  Refresh
                </Button>
              }
            </div>
          </header>
          <FactList
            label="Maintenance status summary"
            items={positions.filter((fact) => fact.key === 'maintenance')}
          />
          <p>
            Set how often expired sign-in and device state and spent
            request-quota counters are cleaned up, and how much work each pass
            takes on. These settings do not change how long records are kept.{' '}
            <Link
              className="ui-inline-link"
              to={settingHref('maintenance.transient.cadenceSeconds')}
            >
              Database maintenance settings
            </Link>
          </p>
          {maintenanceHealthState === 'loading' ||
          (!showingMaintenanceHealth && maintenanceHealthState === 'ready') ? (
            <Skeleton label="Loading maintenance health" />
          ) : null}
          {maintenanceHealthState === 'failed' ? (
            <ErrorState
              message={
                'Maintenance health unavailable' +
                '. ' +
                (maintenanceHealthError ??
                  'Maintenance health could not be loaded.')
              }
              action={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void loadMaintenanceHealth()}
                >
                  Try again
                </Button>
              }
            />
          ) : null}
          {maintenanceHealthState === 'partial-failed' ? (
            <ErrorState
              message={
                'Maintenance health refresh is partial' +
                '. ' +
                (maintenanceHealthError ??
                  'Maintenance health could not be refreshed.')
              }
              action={
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => void loadMaintenanceHealth()}
                >
                  Try again
                </Button>
              }
            />
          ) : null}
          {showingMaintenanceHealth &&
          (maintenanceHealthState === 'ready' ||
            maintenanceHealthState === 'partial-failed') ? (
            <MaintenanceHealthTable domains={maintenanceHealth} />
          ) : null}
        </Panel>
      </section>
    </section>
  )
}

export function createGovernanceRequestGuard() {
  let current = 0
  return {
    begin: () => ++current,
    isCurrent: (request: number) => request === current,
  }
}

export function governanceRouteQueryKey(
  pathname: string,
  search: string,
): string {
  return `${pathname}${search}`
}

export function governanceFactsMatchQuery(
  responseQueryKey: string | null,
  activeQueryKey: string,
): boolean {
  return responseQueryKey === activeQueryKey
}

export function governanceRefreshFailureMessage(
  section: string,
  hasDisplayedFacts: boolean,
  cause: string,
): string {
  if (hasDisplayedFacts)
    return `${section} could not be refreshed. ${cause} The facts already shown remain available; retry when ready.`
  return `${section} could not be loaded. ${cause}`
}

export function maintenanceHealthRefreshFailureMessage(
  hasDisplayedFacts: boolean,
  cause: string,
): string {
  return governanceRefreshFailureMessage(
    'Maintenance health',
    hasDisplayedFacts,
    cause,
  )
}

export function MaintenanceHealthTable({
  domains,
}: {
  readonly domains: readonly MaintenanceHealthDomain[]
}) {
  return (
    <Table
      caption="Closed maintenance health projection"
      columns={maintenanceHealthColumns}
      rows={domains}
      rowKey={(item) => item.domain}
    />
  )
}

export function maintenanceHealthLabel(value: string): string {
  const labels: Record<string, string> = {
    ade_device_sync: 'ADE device sync',
    external_device_metadata: 'Device metadata',
    invitation: 'Invitations',
    quota: 'Quotas',
    retention: 'Retention',
    transient: 'Transient data',
    absent: 'No receipt',
    recorded: 'Recorded',
    uninitialized: 'Not started',
    scheduled: 'Scheduled',
    'run-attached': 'Run in progress',
    none: 'None',
    active: 'Active',
    expired: 'Expired',
    unknown: 'Unknown',
    'not-configured': 'Not set up',
    due: 'Due',
    overdue: 'Overdue',
    'task-failed': 'Task failed',
    'run-interrupted': 'Run interrupted',
    'lease-renewal-failed': 'Lease renewal failed',
    'schedule-invalid': 'Invalid schedule',
    'storage-unavailable': 'Storage unavailable',
    'not-indicated': 'No backlog indicated',
    possible: 'Possible backlog',
  }
  return labels[value] ?? value.replaceAll(/[-_]/g, ' ')
}

export function admissionStateExplanation(
  item: AdmissionQuotaItem,
): string | null {
  if (item.state === 'unavailable')
    return 'The quota service cannot report this admission status. Refresh the page; if it persists, check service health.'
  return null
}

export function GovernanceTable<
  Row extends object,
  SortKey extends keyof Row & string,
>({
  caption,
  columns,
  rows,
  rowKey,
  initialSort,
  heading,
  searchLabel = `Search ${caption.toLocaleLowerCase()}`,
  toolbarActions,
  notice,
  fallback,
}: {
  readonly caption: string
  readonly heading?: string
  readonly searchLabel?: string
  readonly toolbarActions?: ReactNode
  readonly notice?: ReactNode
  /** The query's unfiltered empty, loading or failed presentation. */
  readonly fallback?: ReactNode
  readonly columns: readonly TableColumn<Row, SortKey>[]
  readonly rows: readonly Row[]
  readonly rowKey: (row: Row) => string
  readonly initialSort: TableSort<SortKey>
}) {
  const [sort, setSort] = useState(initialSort)
  const [search, setSearch] = useState('')
  const [page, setPage] = useState(0)
  const filteredRows = useMemo(
    () => filterGovernanceRows(rows, search),
    [rows, search],
  )
  const sortedRows = useMemo(
    () => sortGovernanceRows(filteredRows, sort),
    [filteredRows, sort],
  )
  const pageSize = 10
  const pageCount = Math.max(1, Math.ceil(sortedRows.length / pageSize))
  const activePage = Math.min(page, pageCount - 1)
  const displayedRows = sortedRows.slice(
    activePage * pageSize,
    (activePage + 1) * pageSize,
  )
  const controlID = `governance-${caption
    .toLocaleLowerCase()
    .replaceAll(/[^a-z0-9]+/g, '-')
    .replaceAll(/(^-|-$)/g, '')}`
  return (
    <div className="grid gap-3">
      <FilterBar label={`${caption} controls`}>
        {heading === undefined ? null : (
          <h2 className="ui-panel__title self-center">{heading}</h2>
        )}
        <Field id={controlID} label={searchLabel}>
          <input
            id={controlID}
            type="search"
            value={search}
            onChange={(event) => {
              setSearch(event.target.value)
              setPage(0)
            }}
          />
        </Field>
        {search !== '' && (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setSearch('')
              setPage(0)
            }}
          >
            Clear search
          </Button>
        )}
        {toolbarActions}
        <Button
          variant="secondary"
          size="sm"
          disabled={displayedRows.length === 0}
          onClick={() =>
            downloadGovernanceVisibleCSV(caption, columns, displayedRows)
          }
        >
          Download visible CSV
        </Button>
      </FilterBar>
      {notice}
      {fallback ??
        (displayedRows.length === 0 ? (
          <EmptyState
            title="No matching governance records"
            description="Clear the search to show the full bounded list."
          />
        ) : (
          <Table
            caption={caption}
            columns={columns}
            rows={displayedRows}
            rowKey={rowKey}
            density="dense"
            sort={sort}
            onSortChange={(next) => {
              setSort(next)
              setPage(0)
            }}
          />
        ))}
      {fallback == null && (
        <div className="ui-action-row">
          <Button
            variant="secondary"
            disabled={activePage === 0}
            onClick={() => setPage(activePage - 1)}
          >
            Previous
          </Button>
          <p>
            Page {activePage + 1} of {pageCount}; {sortedRows.length} matching{' '}
            {sortedRows.length === 1 ? 'record' : 'records'}.
          </p>
          <Button
            variant="secondary"
            disabled={activePage + 1 >= pageCount}
            onClick={() => setPage(activePage + 1)}
          >
            Next
          </Button>
        </div>
      )}
    </div>
  )
}

function downloadGovernanceVisibleCSV<Row extends object>(
  caption: string,
  columns: readonly TableColumn<Row, keyof Row & string>[],
  rows: readonly Row[],
) {
  downloadVisiblePageCSV(
    `${caption.toLocaleLowerCase().replaceAll(/[^a-z0-9]+/g, '-')}-visible.csv`,
    governanceVisibleCSV(columns, rows),
  )
}

export function governanceVisibleCSV<Row extends object>(
  columns: readonly TableColumn<Row, keyof Row & string>[],
  rows: readonly Row[],
): string {
  return visiblePageCSV(
    columns.map((column) =>
      typeof column.header === 'string' ? column.header : column.key,
    ),
    rows.map((row) => columns.map((column) => csvPrimitive(row[column.key]))),
  )
}

function csvPrimitive(value: unknown): string | number | boolean | null {
  if (value === null || typeof value === 'string' || typeof value === 'number')
    return value
  if (typeof value === 'boolean') return value
  return String(value ?? '')
}

export function filterGovernanceRows<Row extends object>(
  rows: readonly Row[],
  search: string,
): readonly Row[] {
  const needle = search.trim().toLocaleLowerCase()
  return needle === ''
    ? rows
    : rows.filter((row) =>
        Object.values(row).some((value) =>
          String(value ?? '')
            .toLocaleLowerCase()
            .includes(needle),
        ),
      )
}

export function sortGovernanceRows<
  Row extends object,
  SortKey extends keyof Row & string,
>(rows: readonly Row[], sort: TableSort<SortKey>): readonly Row[] {
  return rows
    .map((row, index) => ({ row, index }))
    .sort((left, right) => {
      const leftValue = left.row[sort.key]
      const rightValue = right.row[sort.key]
      if (leftValue === null || leftValue === undefined)
        return rightValue === null || rightValue === undefined
          ? left.index - right.index
          : 1
      if (rightValue === null || rightValue === undefined) return -1
      const comparison =
        typeof leftValue === 'number' && typeof rightValue === 'number'
          ? leftValue - rightValue
          : String(leftValue).localeCompare(String(rightValue))
      if (comparison === 0) return left.index - right.index
      return sort.direction === 'ascending' ? comparison : -comparison
    })
    .map((item) => item.row)
}

function governanceErrorMessage(error: unknown): string {
  const status =
    error instanceof OwnerApiError
      ? error.status
      : error instanceof ConsoleAPIError && error.cause.kind === 'http-status'
        ? error.cause.status
        : null
  if (status === null)
    return 'The governance service is unavailable. Try again.'
  if (status === 401)
    return 'Your session is no longer active. Sign in again before continuing.'
  if (status === 403)
    return 'Your current session is not permitted to read governance facts.'
  if (status === 400)
    return 'The governance request was rejected. Refresh and try again.'
  return 'The governance service is unavailable. Try again.'
}

function statedRetentionMutationErrorMessage(error: unknown): string {
  if (!(error instanceof ConsoleAPIError))
    return 'The stated retention policy could not be updated. Try again.'
  if (error.cause.kind !== 'http-status')
    return 'The stated retention policy could not be updated. Try again.'
  if (error.cause.status === 401)
    return 'Your session is no longer active. Sign in again before trying again.'
  if (error.cause.status === 403)
    return 'This session is no longer authorised to update retention settings.'
  if (error.cause.status === 409)
    return 'The stated policy changed or a shorter window was not confirmed. Refresh and review the effective policy before retrying.'
  if (error.cause.status === 400)
    return 'The stated retention change was rejected. Review the bounds and reason, then try again.'
  return 'The stated retention policy could not be updated. Try again.'
}
