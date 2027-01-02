import { useLivePage } from '../../lib/use-live-page'
import { Alert, AlertAction, AlertDescription, AlertTitle } from '@m7kni/ui'
import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentProps,
  type ReactNode,
} from 'react'
import { useLocation, useParams } from 'react-router'
import { NotFoundPage } from '../../app/NotFoundPage'
import {
  loadDeviceWorkspace,
  OwnerApiError,
  type DeviceSummary,
  type DeviceWorkspace,
  type MDMFleetEnrolmentDetail,
  type OwnerApiClient,
} from '../../admin-api'
import type { AuthClient, SessionRole } from '../../auth-client'
import {
  useCapabilities,
  type ConsoleCapability,
} from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  ErrorState,
  FactList,
  Icon,
  IdentifierCopy,
  Timestamp,
} from '../../components'
import { useVerifiedDeviceWorkspace } from '../device-record/use-verified-device-workspace'
import {
  DeviceRecordFrame,
  DeviceRecordReturnLink,
} from '../device-record/DeviceRecordFrame'
import {
  RecordSections,
  RecordTabGroup,
  RecordTabGroups,
} from '../device-record/RecordTabGroups'
import { AgentOverview } from './agent-overview-side'
import { mayReviewLinks, SuggestedLinkReview } from './SuggestedLinks'
import {
  recordSectionAt,
  recordTabAt,
  type DeviceRecordTabId,
} from '../device-record/device-record-tabs'
import { DeviceActionsMenu, useDeviceMDMRead } from './device-actions-menu'
import { DeviceNoticePanel } from './CompanionNotices'
import type { DeviceErasureReceipt } from './device-erasure-api'
import {
  DeviceErasedConfirmation,
  DeviceErasureControl,
} from './device-erasure-control'
import { LogicalNameEditor } from './LogicalNameEditor'
import { agentDeviceRecordModel } from './device-detail-record-model'
import {
  EndpointUpdateVariantBadge,
  UpdateRingBadge,
} from '../endpoint-update-variant'
import { DeviceDetailsPanel } from './device-details-panel'
import { DeviceAttributeObservations } from './DeviceAttributeObservations'
import { DeviceAttachmentsPanel } from './device-attachments-panel'
import { DeviceMetadataPanel } from './device-metadata-panel'
import { DiagnosticsLevelsPanel } from './diagnostics-levels-panel'
import { DeviceLogStreamPanel } from './device-log-stream-panel'
import {
  authClient,
  deviceProvenanceMessage,
  deviceRefreshFailureMessage,
  linuxHomebrewPrefix,
  ownerApi,
  ownerAPIErrorMessage,
  retainDeviceWorkspaceForRoute,
  type WorkspaceState,
} from './device-detail-shared'
import {
  DeviceFactsPanel,
  MDMDevicePanel,
  DeviceUpdateStatus,
} from './device-detail-facts-panels'
import {
  InventoryHistorySection,
  InventorySection,
} from './device-detail-inventory-panels'
import { DeviceDeclarationsTab } from './device-declarations-tab'
import {
  MDMConfiguration,
  type MDMConfigurationData,
} from '../mdm-configuration'
import { ADEPanel } from './ade-surface'
import { DeviceBetaPolicy } from './device-beta-policy'
import {
  correlatedMDMEnrolmentId,
  loadDeviceMDMIdentity,
} from '../mdm-configuration/load-device-mdm-identity'
import type { PendingLifecycleReceipt } from '../mdm-enrolments/enrolment-lifecycle'
import type { EnrolmentQueueRequests } from '../device-record/paired-enrolment-write'
import { LifecycleReceiptRecovery } from './LifecycleReceiptRecovery'
import { MDMCommandHistory } from '../mdm-enrolments/MDMCommandHistory'
import { SecurityBaselinePanel } from '../security-baseline/security-baseline-panel'
import { ComplianceSection } from './device-detail-compliance-panel'
import { DevicePostureSection } from '../mdm-posture/MDMPostureDevicePage'
import { PackageAdoptionSection } from './device-detail-adoption-panel'
import { SetupProgressPanel } from '../setup-progress/SetupProgressPanel'
import {
  OperationsSection,
  TimelineSection,
} from './device-detail-activity-panels'
import { DeviceScriptReadiness } from '../managed-scripts/DeviceScriptReadiness'
import { DeviceScriptRunsSection } from '../managed-scripts/DeviceScriptRunsSection'
import { DeviceAppAutoPatchPanel } from '../third-party-patcher/DeviceAppAutoPatchPanel'
import { DeviceManagedAppRequests } from '../requests/DeviceManagedAppRequests'
import './fleet.css'
import './device-detail.css'

export {
  collectDeviceOperationDetails,
  deviceProvenanceMessage,
  detailHistoryRefreshFailureMessage,
  detailListResponseMatchesQuery,
  deviceRefreshFailureMessage,
  detailListRequestIdentity,
  inventoryQueryWithSearchDraft,
  inventoryRequestIdentity,
  inventoryUpgradeHref,
  mergeHomebrewInventoryPages,
  operationQueryFromSearchParams,
  operationQueryToSearchParams,
  retainDeviceWorkspaceForRoute,
  scopedQueryToSearchParams,
} from './device-detail-shared'

type LifecycleReceipt = {
  readonly enrolmentId: string
  readonly message: ReactNode
}

export function DeviceDetailPage() {
  const { deviceId } = useParams()
  const { search, hash, key, state } = useLocation()
  const {
    sessionIdentity,
    role,
    administrativeAuthority,
    deviceDataErasureAuthority,
    deviceGroupScoped,
    hasFleetCapability,
    hasOperation,
    appleMDMDisabled,
    hasCapability,
  } = useCapabilities()
  const headingRef = useRef<HTMLHeadingElement>(null)
  const [workspace, setWorkspace] = useState<DeviceWorkspace | null>(null)
  const [workspaceState, setWorkspaceState] = useState<WorkspaceState>('idle')
  const [workspaceError, setWorkspaceError] = useState('')
  const [erasedRecord, setErasedRecord] = useState<{
    readonly deviceId: string
    readonly deviceName: string
    readonly receipt: DeviceErasureReceipt
  } | null>(null)
  const [lifecycleVisit, setLifecycleVisit] = useState<{
    owner: {
      deviceId: string | undefined
      session: object
      queueRequests: EnrolmentQueueRequests
    }
    receipt: LifecycleReceipt | null
    pending: readonly PendingLifecycleReceipt[]
    settledKeys: ReadonlySet<string>
  }>(() => ({
    owner: { deviceId, session: sessionIdentity, queueRequests: new Map() },
    receipt: null,
    pending: [],
    settledKeys: new Set(),
  }))
  const { owner: lifecycleOwner } = lifecycleVisit
  const ownsLifecycleReceipt =
    lifecycleOwner.deviceId === deviceId &&
    lifecycleOwner.session === sessionIdentity
  if (!ownsLifecycleReceipt)
    setLifecycleVisit({
      owner: { deviceId, session: sessionIdentity, queueRequests: new Map() },
      receipt: null,
      pending: [],
      settledKeys: new Set(),
    })
  const lifecycleReceipt = ownsLifecycleReceipt ? lifecycleVisit.receipt : null
  const lifecycleReceiptRef = useRef<HTMLParagraphElement>(null)
  useEffect(() => {
    if (lifecycleReceipt) lifecycleReceiptRef.current?.focus()
  }, [lifecycleReceipt])
  const receiveLifecycleReceipt = useCallback(
    (enrolmentId: string, message: ReactNode, requestKey: string) =>
      setLifecycleVisit((current) =>
        current.owner === lifecycleOwner
          ? {
              ...current,
              receipt: { enrolmentId, message },
              pending: current.pending.filter(({ key }) => key !== requestKey),
              settledKeys: new Set(current.settledKeys).add(requestKey),
            }
          : current,
      ),
    [lifecycleOwner],
  )
  const recordPendingLifecycle = useCallback(
    (request: PendingLifecycleReceipt) =>
      setLifecycleVisit((current) =>
        current.owner === lifecycleOwner &&
        !current.pending.some(({ key }) => key === request.key)
          ? { ...current, pending: [...current.pending, request] }
          : current,
      ),
    [lifecycleOwner],
  )
  const dismissPendingLifecycle = (requestKey: string) =>
    setLifecycleVisit((current) =>
      current.owner === lifecycleOwner
        ? {
            ...current,
            pending: current.pending.filter(({ key }) => key !== requestKey),
          }
        : current,
    )
  const workspaceGeneration = useRef(0)
  const nameReadSequence = useRef(0)
  const confirmedNameRevision = useRef(0)
  const workspaceRef = useRef<DeviceWorkspace | null>(null)
  const selectedTab = recordTabAt(search, hash)
  const selectedSection = recordSectionAt(search, hash)
  const showingAssignments =
    selectedTab === 'configuration' &&
    !(selectedSection === 'effective-policy' && hasCapability('policy.read')) &&
    ![
      'effective-settings',
      'declarations',
      'reported-facts',
      'baseline',
    ].includes(selectedSection ?? '')
  const [configurationRead, setConfigurationRead] = useState<{
    workspace: DeviceWorkspace
    configuration: MDMConfigurationData | null
    loading: boolean
    error: boolean
  } | null>(null)

  // Keep the record header separate from the editable workspace. Replacing
  // that object would restart the editor's link checks and reset its draft.
  const [summary, setSummary] = useState<{
    base: DeviceWorkspace
    device: DeviceSummary
  } | null>(null)
  const currentDevice =
    summary?.base === workspace ? summary.device : workspace?.device
  const retainsMDMVisit =
    workspace?.device.id === deviceId &&
    currentDevice?.platform === 'macos' &&
    currentDevice.authorityStatus === 'active' &&
    !currentDevice.retiredAt &&
    erasedRecord === null &&
    !appleMDMDisabled &&
    hasCapability('fleet.read')
  const macRecord =
    retainsMDMVisit && workspaceState === 'ready' ? workspace : null
  // A lifecycle result may end the channel. Recheck the link without
  // retaining the proof or the action controls that were read before it.
  const proofRecord = useMemo(
    () => macRecord && { record: macRecord, receipt: lifecycleReceipt },
    [macRecord, lifecycleReceipt],
  )
  const workspaceLink = useVerifiedDeviceWorkspace(
    'agent',
    deviceId,
    proofRecord,
    state?.deviceReview ? key : undefined,
  )
  const linkedMDM =
    workspaceLink?.kind === 'verified' ? workspaceLink.mdm : null
  // A failed hand-off ends this choice. A later poll may restore the
  // connection, but only a fresh search may request another review.
  const [refusedReview, setRefusedReview] = useState<string | null>(null)
  if (
    state?.deviceReview &&
    workspaceLink !== null &&
    refusedReview !== key &&
    linkedMDM?.enrolment.enrolmentId !== state.deviceReview.enrolmentId
  )
    setRefusedReview(key)
  // Keep a single visit across an interrupted proof. No evidence or controls
  // are shown until the same pairing is independently confirmed again.
  const [visit, setVisit] = useState<{
    session: object
    id: string
    detail: MDMFleetEnrolmentDetail
  } | null>(null)
  const mdmVisit =
    macRecord && deviceId && linkedMDM
      ? visit?.detail === linkedMDM &&
        visit.id === deviceId &&
        visit.session === sessionIdentity
        ? visit
        : { session: sessionIdentity, id: deviceId, detail: linkedMDM }
      : retainsMDMVisit &&
          visit?.id === deviceId &&
          visit?.session === sessionIdentity
        ? visit
        : null
  if (mdmVisit !== visit) setVisit(mdmVisit)
  const { status: liveStatus, received } = useLivePage(
    hasCapability('fleet.read') &&
      workspace !== null &&
      workspace.device.id === deviceId &&
      workspaceState !== 'loading' &&
      erasedRecord === null,
    (options) => ownerApi.getDevice(workspace!.device.id, options),
    (device) => setSummary({ base: workspace!, device }),
    () => {
      workspaceGeneration.current++
      workspaceRef.current = null
      setWorkspace(null)
      setSummary(null)
      setWorkspaceState('absent')
    },
    workspace,
  )
  const profiles = useLivePage(
    showingAssignments &&
      workspace !== null &&
      configurationRead?.workspace === workspace &&
      hasCapability('fleet.read'),
    async (options) => {
      const enrolmentId = await loadDeviceMDMIdentity(
        ownerApi,
        workspace!.device.id,
        options,
      )
      return enrolmentId === null || document.hidden
        ? null
        : ownerApi.getMDMConfiguration(enrolmentId, options)
    },
    (configuration) =>
      setConfigurationRead({
        workspace: workspace!,
        configuration,
        loading: false,
        error: false,
      }),
    () =>
      setConfigurationRead({
        workspace: workspace!,
        configuration: null,
        loading: false,
        error: true,
      }),
    configurationRead,
  )
  useEffect(() => {
    if (
      appleMDMDisabled ||
      !showingAssignments ||
      workspace === null ||
      workspace.device.id !== deviceId ||
      workspace.device.platform === 'linux' ||
      !hasCapability('fleet.read')
    )
      return
    let active = true
    const current = workspace
    void (async () => {
      try {
        const enrolmentId = await loadDeviceMDMIdentity(
          ownerApi,
          current.device.id,
        )
        if (!active) return
        const configuration =
          enrolmentId === null
            ? null
            : await ownerApi.getMDMConfiguration(enrolmentId)
        if (active)
          setConfigurationRead({
            workspace: current,
            configuration,
            loading: false,
            error: false,
          })
      } catch {
        if (active)
          setConfigurationRead({
            workspace: current,
            configuration: null,
            loading: false,
            error: true,
          })
      }
    })()
    // Invalidate both the identity lookup and the configuration request, and
    // drop the settled read so the next run renders as loading until it lands.
    // The workspace tag also prevents a stale frame before this cleanup runs.
    return () => {
      active = false
      setConfigurationRead(null)
    }
  }, [appleMDMDisabled, deviceId, workspace, showingAssignments, hasCapability])

  const loadWorkspace = useCallback(async () => {
    if (deviceId === undefined) return
    const requestGeneration = ++workspaceGeneration.current
    const nameRevision = confirmedNameRevision.current
    const retained = retainDeviceWorkspaceForRoute(
      workspaceRef.current,
      deviceId,
    )
    workspaceRef.current = retained
    setWorkspace(retained)
    setWorkspaceState('loading')
    setWorkspaceError('')
    try {
      const loaded = await loadDeviceWorkspace(ownerApi, deviceId)
      if (requestGeneration !== workspaceGeneration.current) return
      // The summary was read before the supporting data. Keep a name that
      // was confirmed in the meantime without dropping those supporting reads.
      const current = workspaceRef.current
      const next =
        current?.device.id === deviceId &&
        nameRevision !== confirmedNameRevision.current
          ? {
              ...loaded,
              device: {
                ...loaded.device,
                logicalName: current.device.logicalName,
              },
            }
          : loaded
      received()
      workspaceRef.current = next
      setWorkspace(next)
      setWorkspaceState('ready')
    } catch (error) {
      if (requestGeneration !== workspaceGeneration.current) return
      if (error instanceof OwnerApiError && error.status === 404) {
        workspaceRef.current = null
        setWorkspace(null)
        setWorkspaceState('absent')
      } else if (workspaceRef.current !== null) {
        setWorkspaceState('partial-failed')
        setWorkspaceError(
          deviceRefreshFailureMessage(true, ownerAPIErrorMessage(error), error),
        )
      } else {
        workspaceRef.current = null
        setWorkspace(null)
        setWorkspaceState('failed')
        setWorkspaceError(
          deviceRefreshFailureMessage(
            false,
            ownerAPIErrorMessage(error),
            error,
          ),
        )
      }
    }
  }, [deviceId, received])

  useEffect(() => {
    void loadWorkspace()
    return () => {
      workspaceGeneration.current++
    }
  }, [loadWorkspace])

  if (!hasCapability('fleet.read')) return <PermissionDenied />
  if (deviceId === undefined)
    return (
      <DataErrorState
        subject="device"
        unchanged="No device identifier was supplied for this route."
      />
    )
  if (erasedRecord !== null && erasedRecord.deviceId === deviceId)
    return (
      <div className="device-detail-page">
        <DeviceErasedConfirmation
          deviceName={erasedRecord.deviceName}
          receipt={erasedRecord.receipt}
        />
      </div>
    )
  if (workspace !== null && workspace.device.id !== deviceId)
    return <DeviceLoading />
  if (workspaceState === 'loading' && workspace === null)
    return <DeviceLoading />
  if (workspaceState === 'failed')
    return (
      <ErrorState
        title="The device could not be loaded"
        message={workspaceError}
        action={
          <Button
            variant="outline"
            size="sm"
            onClick={() => void loadWorkspace()}
          >
            Try again
          </Button>
        }
      />
    )
  if (workspaceState === 'absent') return <NotFoundPage subject="endpoint" />
  if (workspace === null)
    return (
      <DataEmptyState
        kind="no-data"
        subject="device"
        description="Choose a device from the fleet to inspect its current state."
      />
    )

  async function refreshName(record: DeviceWorkspace) {
    const id = record.device.id
    if (workspaceRef.current?.device.id !== id) return
    const generation = workspaceGeneration.current
    // The latest successful save starts the authoritative quiet read. The
    // confirmed revision only marks changes for an overlapping full refresh.
    const read = ++nameReadSequence.current
    try {
      const device = await ownerApi.getDevice(id)
      const current = workspaceRef.current
      if (
        generation !== workspaceGeneration.current ||
        read !== nameReadSequence.current ||
        current?.device.id !== id ||
        device.id !== id
      )
        return
      confirmedNameRevision.current++
      // If a full refresh already finished, update only the name on its data.
      const next = {
        ...current,
        device:
          current === record
            ? device
            : { ...current.device, logicalName: device.logicalName },
      }
      workspaceRef.current = next
      setWorkspace(next)
    } catch {
      if (
        generation !== workspaceGeneration.current ||
        read !== nameReadSequence.current ||
        workspaceRef.current?.device.id !== id
      )
        return
      setWorkspaceState('partial-failed')
      setWorkspaceError(
        'Could not refresh the device name. Refresh to check it.',
      )
    }
  }

  const model = agentDeviceRecordModel(
    { ...workspace, device: currentDevice ?? workspace.device },
    <DeviceRecordActions
      device={workspace.device}
      api={ownerApi}
      queueRequests={lifecycleOwner.queueRequests}
      client={authClient}
      hasCapability={(key) =>
        key === 'device.destructive'
          ? hasOperation('mdm.remote-operations', key)
          : hasCapability(key)
      }
      deviceGroupScoped={deviceGroupScoped}
      appleMDMDisabled={appleMDMDisabled}
      refreshing={workspaceState === 'loading'}
      onRefresh={() => void loadWorkspace()}
      role={role}
      administrativeAuthority={administrativeAuthority}
      deviceDataErasureAuthority={deviceDataErasureAuthority}
      onRevoked={() => {
        void loadWorkspace()
        requestAnimationFrame(() => headingRef.current?.focus())
      }}
      onErased={(receipt) => {
        setErasedRecord({
          deviceId: workspace.device.id,
          deviceName: workspace.device.name,
          receipt,
        })
      }}
    />,
    workspace.device.platform === 'macos' && !appleMDMDisabled
      ? linkedMDM
      : undefined,
  )

  return (
    <div className="device-detail-page device-detail-page--workbench">
      <DeviceRecordFrame
        model={model}
        headingRef={headingRef}
        connections={linkedMDM !== null}
        actionPanel={
          <>
            {lifecycleReceipt === null ? null : (
              <p
                role="status"
                aria-label="MDM lifecycle receipt"
                ref={lifecycleReceiptRef}
                tabIndex={-1}
              >
                MDM enrolment <code>{lifecycleReceipt.enrolmentId}</code>.{' '}
                {lifecycleReceipt.message}
              </p>
            )}
            {ownsLifecycleReceipt &&
            !appleMDMDisabled &&
            hasCapability('identity.manage')
              ? lifecycleVisit.pending.map((request) => (
                  <LifecycleReceiptRecovery
                    key={request.key}
                    request={request}
                    api={ownerApi}
                    onRecovered={receiveLifecycleReceipt}
                    onDismiss={dismissPendingLifecycle}
                  />
                ))
              : null}
            {workspace.device.platform === 'macos' &&
            mayReviewLinks(
              hasFleetCapability('device-groups.manage'),
              deviceGroupScoped,
              administrativeAuthority,
            ) ? (
              <SuggestedLinkReview
                key={workspace.device.id}
                record={{ deviceId: workspace.device.id }}
                onResolved={() => void loadWorkspace()}
              />
            ) : null}
            {workspaceLink !== null && workspaceLink.kind !== 'verified' && (
              <p role="status">
                No unique verified MDM connection could be confirmed. This
                workspace shows the agent record.
              </p>
            )}
            {liveStatus && <p>{liveStatus}</p>}
            {selectedTab === 'configuration' && profiles.status && (
              <p>{profiles.status}</p>
            )}
            {workspaceState === 'loading' ? (
              <p className="fleet-muted" role="status">
                Refreshing device summary…
              </p>
            ) : workspaceState === 'partial-failed' ? (
              <Alert variant="warn" role="status" aria-live="polite">
                <Icon name="triangle-alert" size={16} />
                <AlertTitle role="heading" aria-level={2}>
                  Refresh is partial
                </AlertTitle>
                <AlertDescription>{workspaceError}</AlertDescription>
                <AlertAction>
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void loadWorkspace()}
                  >
                    Try again
                  </Button>
                </AlertAction>
              </Alert>
            ) : null}
          </>
        }
        renderTab={(tab) => {
          const contents = (
            <DeviceDetailTabContents
              configuration={
                configurationRead?.workspace === workspace
                  ? configurationRead.configuration
                  : null
              }
              configurationLoading={
                configurationRead?.workspace !== workspace ||
                configurationRead.loading
              }
              configurationError={
                configurationRead?.workspace === workspace &&
                configurationRead.error
              }
              selectedTab={tab}
              queueRequests={lifecycleOwner.queueRequests}
              unified={linkedMDM !== null}
              workspace={workspace}
              hasCapability={(key) =>
                key === 'device-secrets.reveal'
                  ? hasFleetCapability(key)
                  : hasCapability(key)
              }
              deviceGroupScoped={deviceGroupScoped}
              appleMDMDisabled={appleMDMDisabled}
              onRefresh={loadWorkspace}
              onNameSaved={() => void refreshName(workspace)}
            />
          )
          const agent =
            tab !== 'overview' ? (
              contents
            ) : (
              <AgentOverview workspace={workspace} linked={linkedMDM}>
                {contents}
              </AgentOverview>
            )
          if (mdmVisit === null) return agent
          return (
            <>
              <section aria-label="BrewMDM agent record evidence">
                <h2>BrewMDM agent</h2>
                {agent}
              </section>
              <section aria-label="MDM record evidence" hidden={!linkedMDM}>
                <h2>MDM</h2>
                <Suspense
                  fallback={<DataLoadingState label="Loading MDM record" />}
                >
                  <VerifiedMDMRecordTab
                    agentDeviceId={mdmVisit.id}
                    reviewRefused={refusedReview === key}
                    detail={mdmVisit.detail}
                    verified={linkedMDM !== null}
                    onLifecycleCompleted={receiveLifecycleReceipt}
                    onLifecycleUncertain={recordPendingLifecycle}
                    queueRequests={lifecycleOwner.queueRequests}
                    settledLifecycleKeys={
                      ownsLifecycleReceipt
                        ? lifecycleVisit.settledKeys
                        : undefined
                    }
                    tab={tab}
                  />
                </Suspense>
              </section>
            </>
          )
        }}
      />
      <p className="fleet-provenance">{deviceProvenanceMessage}</p>
      <DeviceRecordReturnLink
        inventoryFallback
        className="fleet-table__device-link"
      />
    </div>
  )
}

export interface DeviceRecordActionsProps {
  readonly device: Pick<
    DeviceSummary,
    'id' | 'name' | 'platform' | 'authorityStatus' | 'retiredAt'
  >
  readonly role: SessionRole
  readonly administrativeAuthority: boolean
  readonly deviceDataErasureAuthority: boolean
  readonly hasCapability: (capability: ConsoleCapability) => boolean
  readonly deviceGroupScoped?: boolean
  readonly appleMDMDisabled?: boolean
  readonly refreshing: boolean
  readonly onRefresh: () => void
  readonly onRevoked: () => void
  readonly onErased: (receipt: DeviceErasureReceipt) => void
  readonly client: AuthClient
  readonly api: OwnerApiClient
  readonly queueRequests?: EnrolmentQueueRequests
}

export function DeviceRecordActions({
  device,
  role,
  administrativeAuthority,
  deviceDataErasureAuthority,
  hasCapability,
  deviceGroupScoped = false,
  appleMDMDisabled = false,
  refreshing,
  onRefresh,
  onRevoked,
  onErased,
  client,
  api,
  queueRequests,
}: DeviceRecordActionsProps) {
  return (
    <div className="fleet-actions">
      {device.authorityStatus === 'revoked' ? (
        <DeviceErasureControl
          key={`erase-${device.id}`}
          deviceId={device.id}
          deviceName={device.name}
          authorityStatus={device.authorityStatus}
          retiredAt={device.retiredAt}
          deviceDataErasureAuthority={deviceDataErasureAuthority}
          onErased={onErased}
        />
      ) : null}
      <DeviceActionsMenu
        key={device.id}
        api={api}
        queueRequests={queueRequests}
        client={client}
        hasCapability={hasCapability}
        deviceGroupScoped={deviceGroupScoped}
        appleMDMDisabled={appleMDMDisabled}
        refreshing={refreshing}
        onRefresh={onRefresh}
        role={role}
        administrativeAuthority={administrativeAuthority}
        deviceId={device.id}
        deviceName={device.name}
        platform={device.platform}
        authorityStatus={device.authorityStatus}
        retiredAt={device.retiredAt}
        onRevoked={onRevoked}
      />
    </div>
  )
}

const MDMInventory = lazy(async () => ({
  default: (await import('../mdm-enrolments/MDMEnrolmentDetailPage'))
    .MDMInventory,
}))

const VerifiedMDMRecordTab = lazy(async () => ({
  default: (await import('../mdm-enrolments/MDMEnrolmentDetailPage'))
    .VerifiedMDMRecordTab,
}))

const EffectiveSections = lazy(async () => ({
  default: (await import('./device-detail-effective-sections'))
    .DeviceEffectiveSections,
}))

function DeviceEffectiveSections(
  props: ComponentProps<typeof EffectiveSections>,
) {
  return (
    <Suspense
      fallback={<DataLoadingState label="Loading effective settings" />}
    >
      <EffectiveSections {...props} />
    </Suspense>
  )
}

function CorrelatedMDMInventory({
  enrolmentId,
}: {
  readonly enrolmentId: string
}) {
  const [detail, setDetail] = useState<MDMFleetEnrolmentDetail | null>(null)
  const [failed, setFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let current = true
    void ownerApi.getMDMEnrolment(enrolmentId).then(
      (result) => {
        if (current) setDetail(result)
      },
      () => {
        if (current) setFailed(true)
      },
    )
    return () => {
      current = false
    }
  }, [enrolmentId, attempt])
  if (failed)
    return (
      <DataErrorState
        subject="MDM inventory"
        unchanged="The device facts above are still available."
        action={
          <Button
            onClick={() => {
              setFailed(false)
              setAttempt((value) => value + 1)
            }}
          >
            Try again
          </Button>
        }
      />
    )
  if (detail === null) return <DataLoadingState label="Loading MDM inventory" />
  return (
    <Suspense fallback={<DataLoadingState label="Loading MDM inventory" />}>
      <MDMInventory detail={detail} />
    </Suspense>
  )
}

// The serial number and OS come from the exact MDM enrolment the server links.
function CorrelatedBetaPolicy({
  enrolmentId,
}: {
  readonly enrolmentId: string
}) {
  const { administrativeAuthority } = useCapabilities()
  const [detail, setDetail] = useState<MDMFleetEnrolmentDetail | null>(null)
  useEffect(() => {
    if (!administrativeAuthority) return
    let current = true
    void ownerApi.getMDMEnrolment(enrolmentId).then(
      (result) => {
        if (current) setDetail(result)
      },
      () => {},
    )
    return () => {
      current = false
    }
  }, [enrolmentId, administrativeAuthority])
  const enrolment = detail?.enrolment
  if (
    !enrolment ||
    detail.personallyOwned ||
    enrolment.serialNumber === null ||
    (enrolment.platform !== 'macos' && enrolment.platform !== 'ios')
  )
    return null
  return (
    <DeviceBetaPolicy
      serialNumber={enrolment.serialNumber}
      os={enrolment.platform === 'macos' ? 'macOS' : 'iOS'}
      api={ownerApi.ade}
    />
  )
}

function AgentMDMCommandHistory({ deviceId }: { readonly deviceId: string }) {
  const [attempt, setAttempt] = useState(0)
  const { read, outcome } = useDeviceMDMRead(ownerApi, deviceId, attempt, true)
  if (outcome === 'failed')
    return (
      <DataErrorState
        subject="MDM command history"
        unchanged="The MDM enrolment could not be confirmed."
        action={
          <Button
            variant="secondary"
            onClick={() => setAttempt((current) => current + 1)}
          >
            Try again
          </Button>
        }
      />
    )
  const enrolmentId =
    outcome === 'read' && read !== null
      ? correlatedMDMEnrolmentId(read.mdm)
      : null
  return enrolmentId === null ? null : (
    <MDMCommandHistory enrolmentId={enrolmentId} api={ownerApi} />
  )
}

export function DeviceDetailTabContents({
  configuration = null,
  configurationLoading = false,
  configurationError = false,
  selectedTab,
  queueRequests,
  unified = false,
  workspace,
  hasCapability,
  deviceGroupScoped = false,
  appleMDMDisabled = false,
  onRefresh,
  onNameSaved = onRefresh,
}: {
  readonly onNameSaved?: () => void
  readonly configuration?: MDMConfigurationData | null
  readonly configurationLoading?: boolean
  readonly configurationError?: boolean
  readonly selectedTab: DeviceRecordTabId
  readonly queueRequests?: EnrolmentQueueRequests
  readonly unified?: boolean
  readonly workspace: DeviceWorkspace
  readonly hasCapability: (capability: ConsoleCapability) => boolean
  readonly deviceGroupScoped?: boolean
  readonly appleMDMDisabled?: boolean
  readonly onRefresh: () => Promise<void>
}) {
  // Linux supports single-formula operations but has no Apple MDM channel.
  const linux = workspace.device.platform === 'linux'
  const offersAppleMDM = !linux && !appleMDMDisabled
  if (selectedTab === 'inventory') {
    const enrolmentId = workspace.device.mdmEnrolment?.enrolmentId
    const agentFacts = (
      <DeviceFactsPanel
        deviceId={workspace.device.id}
        platform={workspace.device.platform}
      />
    )
    if (unified || enrolmentId === undefined) return agentFacts
    return (
      <>
        {agentFacts}
        <CorrelatedMDMInventory key={enrolmentId} enrolmentId={enrolmentId} />
      </>
    )
  }
  if (selectedTab === 'software')
    return (
      <RecordTabGroups>
        <RecordTabGroup id="installed" title="Installed packages">
          <InventorySection
            deviceId={workspace.device.id}
            platform={workspace.device.platform}
            mayOperate={!linux && hasCapability('operations.create')}
            linuxDevice={
              linux && hasCapability('operations.create')
                ? workspace.device
                : undefined
            }
          />
          <InventoryHistorySection deviceId={workspace.device.id} />
        </RecordTabGroup>
        {!linux ? (
          <RecordTabGroup id="delivery" title="Delivery and updates">
            <PackageAdoptionSection deviceId={workspace.device.id} />
            {hasCapability('endpoint.update.read') ? (
              <DeviceUpdateStatus deviceId={workspace.device.id} />
            ) : null}
            {offersAppleMDM &&
            hasCapability('fleet.read') &&
            workspace.device.mdmEnrolment?.status === 'enrolled' &&
            workspace.device.mdmEnrolment.enrolmentId !== undefined ? (
              <DeviceAppAutoPatchPanel
                key={`app-auto-patch-${workspace.device.mdmEnrolment.enrolmentId}`}
                enrolmentId={workspace.device.mdmEnrolment.enrolmentId}
              />
            ) : null}
            {offersAppleMDM && hasCapability('fleet.read') ? (
              <DeviceManagedAppRequests
                key={`self-service-${workspace.device.id}`}
                mac={{ deviceId: workspace.device.id }}
              />
            ) : null}
          </RecordTabGroup>
        ) : null}
      </RecordTabGroups>
    )
  if (selectedTab === 'configuration' && !offersAppleMDM)
    return (
      <>
        <p className="fleet-muted">
          {linux
            ? 'MDM configuration, declarations and security baselines are not applicable to a Linux device.'
            : 'Apple device management is not configured on this server.'}
        </p>
        <DeviceEffectiveSections
          deviceId={workspace.device.id}
          platform={workspace.device.platform}
        />
      </>
    )
  if (selectedTab === 'configuration')
    return (
      <RecordSections
        title={
          unified
            ? 'BrewMDM agent configuration sections'
            : 'Configuration sections'
        }
      >
        {hasCapability('fleet.read') ? (
          <RecordTabGroup
            id="assignments"
            anchorPrefix={unified ? 'agent' : undefined}
            title="Assignments"
          >
            <MDMConfiguration
              configuration={configuration}
              loading={configurationLoading}
              error={configurationError}
            />
          </RecordTabGroup>
        ) : null}
        {hasCapability('policy.read') ? (
          <RecordTabGroup id="effective-policy" title="Effective policy">
            <DeviceEffectiveSections
              deviceId={workspace.device.id}
              view="policy"
            />
          </RecordTabGroup>
        ) : null}
        {hasCapability('fleet.read') ? (
          <RecordTabGroup
            id="effective-settings"
            anchorPrefix={unified ? 'agent' : undefined}
            title="Effective settings"
          >
            <DeviceEffectiveSections
              deviceId={workspace.device.id}
              view="settings"
            />
          </RecordTabGroup>
        ) : null}
        {!unified && hasCapability('fleet.read') ? (
          <RecordTabGroup id="declarations" title="Declarations">
            <DeviceDeclarationsTab
              deviceId={workspace.device.id}
              queueRequests={queueRequests}
            />
          </RecordTabGroup>
        ) : null}
        {!unified && hasCapability('fleet.read') ? (
          <RecordTabGroup id="reported-facts" title="Reported facts">
            <DeviceDeclarationsTab
              deviceId={workspace.device.id}
              view="facts"
            />
          </RecordTabGroup>
        ) : null}
        {hasCapability('fleet.read') ? (
          <RecordTabGroup id="baseline" title="Baseline checks">
            <SecurityBaselinePanel deviceId={workspace.device.id} />
          </RecordTabGroup>
        ) : null}
      </RecordSections>
    )
  if (selectedTab === 'compliance' && linux)
    return (
      <>
        <p className="fleet-muted">
          OS posture: Not evaluated. There are no posture rules for Linux, and
          Apple enrolment and MDM state are not applicable to a Linux device.
        </p>
        <ComplianceSection
          deviceId={workspace.device.id}
          workspace={workspace}
          onRefresh={onRefresh}
        />
      </>
    )
  if (selectedTab === 'compliance')
    return (
      <RecordTabGroups>
        <RecordTabGroup id="posture" title="Posture and checks">
          <ComplianceSection
            deviceId={workspace.device.id}
            workspace={workspace}
            onRefresh={onRefresh}
          />
          <DevicePostureSection
            key={`posture-${workspace.device.id}`}
            lookupId={workspace.device.id}
          />
        </RecordTabGroup>
        {offersAppleMDM ? (
          <RecordTabGroup id="recovery" title="Enrolment and recovery">
            {workspace.device.mdmEnrolment?.status === 'enrolled' &&
            workspace.device.mdmEnrolment.enrolmentId !== undefined ? (
              <CorrelatedBetaPolicy
                key={workspace.device.mdmEnrolment.enrolmentId}
                enrolmentId={workspace.device.mdmEnrolment.enrolmentId}
              />
            ) : null}
            <ADEPanel api={ownerApi.ade} deviceId={workspace.device.id} />
            <MDMDevicePanel
              key={workspace.device.id}
              deviceId={workspace.device.id}
              mayRevealFileVault={
                workspace.device.platform === 'macos' &&
                hasCapability('device-secrets.reveal') &&
                !deviceGroupScoped
              }
            />
          </RecordTabGroup>
        ) : null}
      </RecordTabGroups>
    )
  if (selectedTab === 'activity') {
    const { id, name, platform, authorityStatus, scriptReadiness } =
      workspace.device
    const canReadNotices = hasCapability('operations.read')
    const canSendNotice =
      authorityStatus === 'active' && hasCapability('operations.create')
    const notices = platform === 'macos' && (canReadNotices || canSendNotice)
    const readiness =
      platform === 'macos' &&
      hasCapability('fleet.read') &&
      scriptReadiness != null
    const scripts = platform === 'macos' && hasCapability('scripts.run')
    return (
      <RecordTabGroups>
        {notices ? (
          <RecordTabGroup id="messages" title="Device messages">
            <DeviceNoticePanel
              key={id}
              deviceId={id}
              name={name}
              canRead={canReadNotices}
              canSend={canSendNotice}
            />
          </RecordTabGroup>
        ) : null}
        <RecordTabGroup
          id="commands"
          anchorPrefix={unified ? 'agent' : undefined}
          title="Command history"
        >
          {!unified && offersAppleMDM && hasCapability('fleet.read') && (
            <AgentMDMCommandHistory
              key={workspace.device.id}
              deviceId={workspace.device.id}
            />
          )}
          <OperationsSection deviceId={workspace.device.id} />
        </RecordTabGroup>
        {readiness || scripts ? (
          <RecordTabGroup id="scripts" title="Script activity">
            {readiness ? (
              <DeviceScriptReadiness readiness={scriptReadiness} />
            ) : null}
            {scripts ? (
              <DeviceScriptRunsSection
                key={`scripts-${workspace.device.id}`}
                deviceId={workspace.device.id}
                deviceName={workspace.device.name}
                canRun={!deviceGroupScoped || hasCapability('fleet.read')}
              />
            ) : null}
          </RecordTabGroup>
        ) : null}
        <RecordTabGroup id="timeline" title="Device timeline">
          <TimelineSection deviceId={workspace.device.id} />
        </RecordTabGroup>
      </RecordTabGroups>
    )
  }
  if (selectedTab === 'attributes')
    return (
      <RecordTabGroups>
        <RecordTabGroup id="records" title="Records and files">
          {linux && !hasCapability('fleet.metadata.read') ? (
            <p>Your role cannot read device records and files.</p>
          ) : null}
          {linux ? null : (
            <DeviceAttributeObservations deviceId={workspace.device.id} />
          )}
          {hasCapability('fleet.metadata.read') ? (
            <DeviceDetailsPanel
              linux={linux}
              key={`details-${workspace.device.id}`}
              deviceId={workspace.device.id}
              canManage={hasCapability('fleet.metadata.manage')}
            />
          ) : null}
          {hasCapability('fleet.metadata.read') ? (
            <DeviceAttachmentsPanel
              key={`attachments-${workspace.device.id}`}
              deviceId={workspace.device.id}
              canManage={hasCapability('fleet.metadata.manage')}
            />
          ) : null}
          {hasCapability('fleet.metadata.read') ? (
            <DeviceMetadataPanel
              linux={linux}
              key={workspace.device.id}
              deviceId={workspace.device.id}
              canManage={hasCapability('fleet.metadata.manage')}
              canRedact={hasCapability('fleet.metadata.redact')}
            />
          ) : null}
        </RecordTabGroup>
        {!linux &&
        (hasCapability('endpoint.update.read') ||
          hasCapability('diagnostics.manage')) ? (
          <RecordTabGroup
            id="logs"
            title={
              hasCapability('endpoint.update.read') &&
              hasCapability('diagnostics.manage')
                ? 'Log levels and stream'
                : hasCapability('diagnostics.manage')
                  ? 'Log stream'
                  : 'Log levels'
            }
          >
            {hasCapability('endpoint.update.read') ? (
              <DiagnosticsLevelsPanel
                deviceId={workspace.device.id}
                api={ownerApi}
                mayManage={hasCapability('diagnostics.manage')}
              />
            ) : null}
            {hasCapability('diagnostics.manage') ? (
              <DeviceLogStreamPanel
                key={`log-stream-${workspace.device.id}`}
                deviceId={workspace.device.id}
              />
            ) : null}
          </RecordTabGroup>
        ) : null}
      </RecordTabGroups>
    )

  return (
    <>
      <DeviceSummary
        workspace={workspace}
        canReadRing={hasCapability('fleet.ring.read')}
      />
      <div className="device-detail-page__name-editor">
        <LogicalNameEditor device={workspace.device} onSaved={onNameSaved} />
      </div>
      {!unified && hasCapability('fleet.read') && offersAppleMDM ? (
        <SetupProgressPanel
          key={`setup-progress-${workspace.device.id}`}
          api={ownerApi.setupProgress}
          source="agent"
          id={workspace.device.id}
          recordSnapshot={workspace}
        />
      ) : null}
    </>
  )
}

function DeviceLoading() {
  return <DataLoadingState label="Loading device details" rows={5} />
}
function PermissionDenied() {
  return (
    <DataErrorState
      subject="device access"
      unchanged="Your current role does not include permission to view managed devices."
    />
  )
}

function DeviceSummary({
  workspace,
  canReadRing,
}: {
  readonly workspace: DeviceWorkspace
  readonly canReadRing: boolean
}) {
  const device = workspace.device
  const sourceVersions = device.sourceVersions ?? null
  const evaluation = device.livenessEvaluation
  const linux = device.platform === 'linux'
  return (
    <>
      <FactList
        label="Device details"
        items={[
          {
            key: 'endpoint-id',
            label: 'Device ID',
            value: (
              <IdentifierCopy
                variant="ghost"
                label="device ID"
                value={device.id}
              />
            ),
          },
          {
            key: 'approved-by',
            label: 'Approved by',
            value:
              device.enrollmentApprovalSource === 'preauthorized'
                ? 'Pre-authorised enrolment'
                : (device.approvingOwnerDisplayName ?? 'Name unavailable'),
          },
          // A Linux agent updates from its package, so it has no update
          // variant or ring.
          ...(linux
            ? [
                { key: 'platform', label: 'Platform', value: 'Linux' },
                {
                  key: 'homebrew-prefix',
                  label: 'Homebrew prefix',
                  value: linuxHomebrewPrefix,
                },
              ]
            : [
                {
                  key: 'variant',
                  label: 'Agent update variant',
                  value: (
                    <EndpointUpdateVariantBadge
                      variant={device.endpointUpdateVariant}
                    />
                  ),
                },
              ]),
          ...(!linux && canReadRing
            ? [
                {
                  key: 'update-ring',
                  label: 'Update ring',
                  value: <UpdateRingBadge ring={workspace.device.updateRing} />,
                },
              ]
            : []),
          {
            key: 'enrolled',
            label: 'Enrolled',
            value: (
              <Timestamp value={{ kind: 'rfc3339', value: device.createdAt }} />
            ),
          },
          {
            key: 'revoked',
            label: 'Revoked',
            value:
              device.revokedAt === null ? (
                'Not revoked'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: device.revokedAt }}
                />
              ),
          },
          {
            key: 'retired',
            label: 'Retired',
            value:
              device.retiredAt === null ? (
                'Not retired'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: device.retiredAt }}
                />
              ),
          },
          {
            key: 'retired-by',
            label: 'Retired by',
            value:
              device.retiredByOwnerUserId === null ? (
                'Not retired'
              ) : (
                <IdentifierCopy
                  variant="ghost"
                  label="retiring owner ID"
                  value={device.retiredByOwnerUserId}
                />
              ),
          },
        ]}
      />
      {evaluation === undefined ? null : (
        <p className="fleet-muted">
          Liveness policy revision {evaluation.policyRevision} evaluated{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: evaluation.evaluatedAt }}
          />
          ; active devices last seen before{' '}
          <Timestamp
            value={{ kind: 'rfc3339', value: evaluation.staleCutoff }}
          />{' '}
          are stale.
        </p>
      )}
      {sourceVersions === null ? null : (
        <FactList
          label="Reported source versions"
          items={[
            {
              key: 'agent-version',
              label: 'Agent version',
              value: sourceVersions.agentVersion,
            },
            {
              key: 'homebrew-version',
              label: 'Homebrew version',
              value: sourceVersions.homebrewVersion,
            },
            // The Linux agent does not look for one, so only a report of
            // one is shown.
            ...(linux && sourceVersions.workbrewVersion === null
              ? []
              : [
                  {
                    key: 'external-manager',
                    label: 'External manager',
                    value:
                      sourceVersions.workbrewVersion === null ? (
                        'None detected'
                      ) : (
                        <Badge tone="warn">
                          Workbrew {sourceVersions.workbrewVersion} detected
                        </Badge>
                      ),
                  },
                ]),
          ]}
        />
      )}
    </>
  )
}
