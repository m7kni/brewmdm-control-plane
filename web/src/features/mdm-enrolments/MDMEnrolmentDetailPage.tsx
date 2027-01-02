import {
  Activity,
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { Button as PublishedButton, StatusWord } from '@m7kni/ui'
import {
  createOwnerApiClient,
  type MDMDeclarativeFact,
  type MDMFleetEnrolmentDetail,
  type OwnerApiClient,
  type MDMInventoryQueryType,
} from '../../admin-api'
import {
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  EmptyState,
  FactList,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import { DeviceNoticePanel } from '../fleet/CompanionNotices'
import { mayReviewLinks, SuggestedLinkReview } from '../fleet/SuggestedLinks'
import { consoleRoutes, consoleRouteVisible } from '../../app/route-manifest'
import {
  isUncertainLifecycleResult,
  UnverifiedEnrolmentPair,
  unverifiedPairMessage,
  type EnrolmentQueueRequests,
  usePairedEnrolmentSubmit,
} from '../device-record/paired-enrolment-write'
import { useVerifiedDeviceWorkspace } from '../device-record/use-verified-device-workspace'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import type { DeviceRecordTabId } from '../device-record/device-record-tabs'
import {
  deviceReviewActions,
  deviceReviewFromState,
} from '../device-record/device-action-intent'
import { DeviceRecordFrame } from '../device-record/DeviceRecordFrame'
import {
  RecordSections,
  RecordTabGroup,
  RecordTabGroups,
} from '../device-record/RecordTabGroups'
import { EnrolmentGroups } from '../device-record/EnrolmentGroups'
import { EnrolmentDeclarations } from '../device-record/EnrolmentDeclarations'
import {
  queueRemoteOperation,
  remoteOperationFailure,
} from '../fleet/device-actions-menu'
import { TypedDeviceFacts } from '../fleet/typed-device-facts'
import {
  DeclarativeFactsTable,
  DeviceDeclarationsTab,
} from '../fleet/device-declarations-tab'
import {
  isMigrationProgressPath,
  MigrationProgressPanel,
} from '../fleet/migration-progress'
import { DevicePostureSection } from '../mdm-posture/MDMPostureDevicePage'
import { EffectiveConfigurationSection } from '../mdm-configuration/EffectiveConfigurationPage'
import { EnrolmentProfileDelivery } from '../mdm-profiles/EnrolmentProfileDelivery'
import { EnrolmentHistory } from './EnrolmentHistory'
import { EnrolmentOverviewSide } from './enrolment-overview-side'
import { OperatorMetadataPanel } from './OperatorMetadataPanel'
import { EnrolmentIdentityReplacement } from './EnrolmentIdentityReplacement'
import { EnrolmentLifecycleActions } from './EnrolmentLifecycleActions'
import type { PendingLifecycleReceipt } from './enrolment-lifecycle'
import {
  isMDMQueueRefusal,
  unknownInventoryOutcome,
  unknownSyncOutcome,
} from './mdm-queue-outcome'
import { LastReportedLocation, LostModeActions } from './lost-mode'
import { SettingsCommandActions } from './settings-commands'
import { LogicalNameEditor } from '../fleet/LogicalNameEditor'
import { ActivationLockSection } from './activation-lock'
import { RecoveryLockSection } from './recovery-lock'
import { LocalAdminSection } from './local-admin'
import { FileVaultRecoveryKeySection } from './filevault-recovery-key'
import { AgentPackageStatusPanel } from '../fleet/agent-package-status-panel'
import { PackageDeliverySection } from '../mdm-package-delivery/PackageDeliverySection'
import { EnrolmentProfileDeliveryHistory } from '../mdm-profiles/EnrolmentProfileDeliveryHistory'
import { SetupProgressPanel } from '../setup-progress/SetupProgressPanel'
import {
  DestructiveCommandDialog,
  isDestructiveAction,
  type DestructiveAction,
  type ReturnProfileChoices,
} from './destructive-commands'
import {
  enrolmentDetailItems,
  enrolmentRecordModel,
  enrolmentRecordGroups,
  enrolmentRecordSections,
  supersedingTypedFact,
  type EnrolmentRecordSectionId,
} from './enrolment-record-model'
import { ADEPanel } from '../fleet/ade-surface'
import { DeviceBetaPolicy } from '../fleet/device-beta-policy'
import {
  PersonalOwnershipNotice,
  personallyOwnedExplanation,
} from './PersonalOwnershipNotice'
import {
  ApplicationInventorySources,
  InstalledApplications,
} from './installed-applications'
import { DeviceAppInstallsPanel } from '../mdm-apps-catalogue/DeviceAppInstalls'
import { DeviceAppAutoPatchPanel } from '../third-party-patcher/DeviceAppAutoPatchPanel'
import { DeviceManagedAppRequests } from '../requests/DeviceManagedAppRequests'
import { DeviceCertificates } from './certificates'
import { SharedIpadRosterSection } from './SharedIpadRosterSection'
import { DeviceSystemHealth } from './device-system-health'
import { MDMCommandHistory, MDMCommandReceiptLink } from './MDMCommandHistory'
import { Navigate, useLocation, useParams } from 'react-router'

const ownerApi = createOwnerApiClient()
const enrolmentsListRoute = consoleRoutes.find(
  (route) => route.id === 'mdm-enrolments',
)
const actionLabels: Record<string, string> = {
  inventory: 'Request inventory',
  'declarative-sync': 'Request declarative sync',
  restart: 'Restart',
  shutdown: 'Shut down',
  lock: 'Lock',
  erase: 'Erase',
  'clear-passcode': 'Clear passcode',
  'return-to-service': 'Return to Service',
}

const powerCommands = {
  restart: 'RestartDevice',
  shutdown: 'ShutDownDevice',
} as const

type PowerAction = keyof typeof powerCommands

const unknownPowerOutcome =
  'The queue result is unknown. Retrying uses the same request.'

const inventoryAnswerLabels: Record<MDMInventoryQueryType, string> = {
  DeviceInformation: 'Device information',
  SecurityInfo: 'Security information',
  ProfileList: 'Installed profiles',
  CertificateList: 'Certificates',
  InstalledApplicationList: 'Installed applications',
  UserList: 'User list',
}

export interface EnrolmentRecordProps {
  readonly detail: MDMFleetEnrolmentDetail
  readonly embeddedTab?: DeviceRecordTabId
  readonly verifiedAgentId?: string
  readonly reviewRefused?: boolean
  readonly actionApi?: OwnerApiClient
  readonly pairedFetch?: typeof fetch
  readonly settledLifecycleKeys?: ReadonlySet<string>
  readonly workspaceUncertain?: boolean
  readonly onNativeReview?: (open: boolean) => void
  readonly retireReviewVisit?: string
  readonly onSearchReviewHandled?: () => void
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
  readonly notice: ReactNode
  readonly setNotice: (notice: string, commandUuid?: string) => void
  readonly destructive: DestructiveAction | null
  readonly setDestructive: (action: DestructiveAction | null) => void
  readonly lifecycleNotice: ReactNode
  readonly onRun: (action: string) => void
  readonly onReviewQueue: (action: PowerAction | 'declarative-sync') => void
  readonly onConfirmPower: (action: PowerAction) => Promise<boolean>
  readonly onRefresh: () => void
  readonly onNameSaved?: () => void
  readonly onRefreshDeclarations: () => Promise<boolean>
  readonly queueRequests?: EnrolmentQueueRequests
  readonly onSyncDeclarations?: (
    enrolmentId: string,
    requestKey: string,
  ) => Promise<string>
  readonly onRefreshIdentity: () => Promise<boolean>
  readonly onLifecycleCompleted: (
    enrolmentId: string,
    message: ReactNode,
    requestKey: string,
  ) => void
  readonly onLifecycleRefused: (enrolmentId: string) => void
}

/** The enrolment's record: the shared frame over the enrolment view model. */
const checkInReasons = {
  certificate:
    'The server refused the management certificate. Check its validity and the server clock.',
  request:
    'The server repeatedly refused requests from this device. Check the MDM refusal reason in the server logs.',
}

function CheckInWarning({
  detail,
}: {
  readonly detail: MDMFleetEnrolmentDetail
}) {
  if (!detail.checkInWarning) return null
  return (
    <StatusWord
      status="warn"
      note={`Check-in refused. ${checkInReasons[detail.checkInWarning]} This warning clears after the next successful check-in.`}
    />
  )
}

export function EnrolmentRecord(props: EnrolmentRecordProps) {
  const { detail, busy, onRefresh } = props
  const {
    administrativeAuthority,
    hasCapability,
    deviceGroupScoped,
    appleMDMDisabled,
  } = useCapabilities()
  const location = useLocation()
  const requested = deviceReviewFromState(
    location.state,
    detail.enrolment.enrolmentId,
  )
  const [handledReview, setHandledReview] = useState<string | null>(null)
  const onSearchReviewHandled = () => {
    if (requested !== null) setHandledReview(requested.id)
  }
  const review =
    !appleMDMDisabled &&
    !props.reviewRefused &&
    (props.embeddedTab === undefined || props.verifiedAgentId !== undefined) &&
    requested !== null &&
    requested.id !== handledReview &&
    detail.enrolment.state === 'active' &&
    detail.enrolment.enrolmentType === 'device' &&
    hasCapability(deviceReviewActions[requested.action].capability)
      ? requested.action
      : null
  const [actionsAt, setActionsAt] = useState<{ locationKey: string } | null>(
    null,
  )
  const actionVisit = actionsAt?.locationKey === location.key ? actionsAt : null
  const actionsOpen = actionVisit !== null
  if (review !== null && review !== 'retire' && !actionsOpen)
    setActionsAt({ locationKey: location.key })
  const actionsId = useId()
  const hardwareModel = useADEHardwareModel(detail)
  const canReadConfiguration = !appleMDMDisabled && hasCapability('fleet.read')
  const sections = enrolmentRecordSections(detail).filter(
    ({ id }) => id !== 'effective-configuration' || canReadConfiguration,
  )
  const enrolmentsListHref =
    enrolmentsListRoute !== undefined &&
    consoleRouteVisible(enrolmentsListRoute, hasCapability, deviceGroupScoped)
      ? enrolmentsListRoute.path
      : undefined
  const model = enrolmentRecordModel(
    detail,
    <>
      <PublishedButton
        type="button"
        variant="secondary"
        onClick={onRefresh}
        disabled={busy}
      >
        Refresh enrolment
      </PublishedButton>
      <PublishedButton
        type="button"
        variant="outline"
        aria-controls={actionsId}
        aria-expanded={actionsOpen}
        disabled={busy && actionsOpen}
        onClick={() => {
          if (!actionsOpen) props.onNativeReview?.(true)
          setActionsAt(actionsOpen ? null : { locationKey: location.key })
        }}
      >
        Actions
      </PublishedButton>
    </>,
    hardwareModel,
    enrolmentsListHref,
  )
  const renderTab = (tab: DeviceRecordTabId) => {
    const here = sections.filter((section) => section.tab === tab)
    if (here.length === 0)
      return (
        <EmptyState
          title="No configuration to show"
          description={personallyOwnedExplanation}
        />
      )
    const block = (section: (typeof here)[number]) => (
      <div key={section.id} data-enrolment-section={section.id}>
        {sectionBody(
          section.id,
          {
            ...props,
            retireReviewVisit: review === 'retire' ? requested?.id : undefined,
            onSearchReviewHandled,
          },
          model.title,
        )}
      </div>
    )
    const groups = enrolmentRecordGroups[tab]
    if (groups !== undefined) {
      const sections = groups.map(({ id, title, sections: members }) => {
        const shown = here.filter(({ id }) => members.includes(id))
        return shown.length === 0 ? null : (
          <RecordTabGroup key={id} id={id} title={title}>
            {shown.map(block)}
          </RecordTabGroup>
        )
      })
      return tab === 'configuration' ? (
        <RecordSections
          title={
            props.embeddedTab === undefined
              ? 'Configuration sections'
              : 'MDM configuration sections'
          }
        >
          {sections}
        </RecordSections>
      ) : (
        <RecordTabGroups>{sections}</RecordTabGroups>
      )
    }
    const body = here.map(block)
    // The verified workspace presents both sources and setup tasks together.
    if (tab !== 'overview' || props.embeddedTab !== undefined) return body
    return (
      <div className="device-record__overview">
        <div className="device-record__overview-main">{body}</div>
        <aside
          className="device-record__overview-side"
          aria-label="Device summary"
        >
          <EnrolmentOverviewSide
            detail={detail}
            api={props.actionApi ?? ownerApi}
          />
        </aside>
      </div>
    )
  }
  const actionControls = (
    <div id={actionsId} hidden={!actionsOpen} data-enrolment-actions>
      <DeviceActions
        {...props}
        actionVisit={actionVisit}
        review={review === 'retire' ? null : review}
        onSearchReviewHandled={onSearchReviewHandled}
        deviceName={model.title}
      />
    </div>
  )
  if (props.embeddedTab !== undefined)
    return (
      <>
        <CheckInWarning detail={detail} />
        <PublishedButton
          type="button"
          variant="secondary"
          onClick={onRefresh}
          disabled={busy}
        >
          Refresh MDM enrolment
        </PublishedButton>
        <PublishedButton
          type="button"
          aria-controls={actionsId}
          aria-expanded={actionsOpen}
          disabled={busy && actionsOpen}
          onClick={() =>
            setActionsAt(actionsOpen ? null : { locationKey: location.key })
          }
        >
          MDM actions
        </PublishedButton>
        {actionControls}
        {renderTab(props.embeddedTab)}
      </>
    )
  return (
    <DeviceRecordFrame
      key={detail.enrolment.enrolmentId}
      model={model}
      actionPanel={
        <>
          <CheckInWarning detail={detail} />
          {detail.enrolment.platform === 'macos' &&
          detail.enrolment.state === 'active' &&
          detail.enrolment.enrolmentType === 'device' &&
          mayReviewLinks(
            hasCapability('device-groups.manage', 'fleet'),
            deviceGroupScoped,
            administrativeAuthority,
          ) ? (
            <SuggestedLinkReview
              record={{
                enrolmentId: detail.enrolment.enrolmentId,
                pending:
                  detail.enrolment.correlation === 'conflict' ||
                  detail.enrolment.correlation === 'high',
              }}
              onResolved={() => void props.onRefreshIdentity()}
            />
          ) : null}
          {props.workspaceUncertain && (
            <p role="status">
              No unique verified agent connection could be confirmed. This
              workspace shows the MDM record.
            </p>
          )}
          {actionControls}
        </>
      }
      renderTab={renderTab}
    />
  )
}

// The reverse ADE read uses the exact enrolment, not a serial match in the browser.
function useADEHardwareModel(detail: MDMFleetEnrolmentDetail) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const { enrolmentId, ade } = detail.enrolment
  const mayRead =
    ade &&
    detail.enrolment.state === 'active' &&
    !detail.personallyOwned &&
    hasCapability('fleet.read')
  const [read, setRead] = useState<{
    enrolmentId: string
    sessionIdentity: unknown
    model: { value: string; snapshotAt: string }
  } | null>(null)
  useEffect(() => {
    if (!mayRead) return
    let current = true
    void ownerApi.ade.forEnrolment(enrolmentId).then(
      ({ devices, asOf }) => {
        const model = devices
          .find(
            (device) => device.enrollment.active?.enrolmentId === enrolmentId,
          )
          ?.model?.trim()
        if (current && model)
          setRead({
            enrolmentId,
            sessionIdentity,
            model: { value: model, snapshotAt: asOf },
          })
      },
      () => {}, // The reported hardware name remains the fallback.
    )
    return () => {
      current = false
    }
  }, [enrolmentId, mayRead, sessionIdentity])
  return mayRead &&
    read?.enrolmentId === enrolmentId &&
    read.sessionIdentity === sessionIdentity
    ? read.model
    : null
}

// Messages to an iPhone or iPad whose management app has signed in.
function ManagementAppNotices({
  deviceId,
  name,
  active,
  pairedFetch,
}: {
  readonly deviceId: string
  readonly name: string
  readonly active: boolean
  readonly pairedFetch?: typeof fetch
}) {
  const { hasCapability } = useCapabilities()
  const canSend = active && hasCapability('operations.create')
  const canRead = hasCapability('operations.read')
  return canSend || canRead ? (
    <DeviceNoticePanel
      deviceId={deviceId}
      name={name}
      canSend={canSend}
      canRead={canRead}
      managementApp
      pairedFetch={pairedFetch}
    />
  ) : null
}

function sectionBody(
  id: EnrolmentRecordSectionId,
  props: EnrolmentRecordProps,
  deviceName: string,
) {
  const { detail, actionApi = ownerApi, pairedFetch } = props
  const enrolmentId = detail.enrolment.enrolmentId
  switch (id) {
    case 'effective-configuration':
      return <EffectiveConfigurationSection enrolmentId={enrolmentId} />
    case 'ownership':
      return <PersonalOwnershipNotice />
    case 'details':
      return (
        <>
          <Panel>
            <h2>Details</h2>
            <LogicalNameEditor
              detail={detail}
              pairedFetch={pairedFetch}
              onSaved={props.onNameSaved ?? props.onRefresh}
            />
            <FactList items={enrolmentDetailItems(detail)} />
            <EnrolmentIdentityReplacement
              detail={detail}
              deviceName={deviceName}
              api={actionApi}
              busy={props.busy}
              setBusy={props.setBusy}
              onRefresh={props.onRefreshIdentity}
            />
          </Panel>
          {detail.enrolment.enrolmentType === 'device' &&
          !detail.personallyOwned ? (
            <OperatorMetadataPanel
              id={enrolmentId}
              pairedFetch={pairedFetch}
              active={detail.enrolment.state === 'active'}
            />
          ) : null}
          {detail.managementApp !== undefined ? (
            <ManagementAppNotices
              deviceId={enrolmentId}
              pairedFetch={pairedFetch}
              name={deviceName}
              active={detail.enrolment.state === 'active'}
            />
          ) : null}
        </>
      )
    case 'setup-progress':
      if (props.embeddedTab !== undefined) return null
      return (
        <SetupProgressPanel
          key={`setup-progress-${enrolmentId}`}
          api={actionApi.setupProgress}
          source="enrolment"
          id={enrolmentId}
          recordSnapshot={detail}
        />
      )
    case 'groups':
      return (
        <EnrolmentGroups
          detail={detail.enrolment}
          deviceName={deviceName}
          readOnly={pairedFetch !== undefined}
        />
      )
    case 'reported-location':
      return detail.lostMode === null ? null : (
        <LastReportedLocation
          enrolmentId={enrolmentId}
          lostMode={detail.lostMode}
          api={actionApi}
        />
      )
    case 'lifecycle':
      return (
        <EnrolmentLifecycleActions
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          state={detail.enrolment.state}
          ade={detail.enrolment.ade}
          serialNumber={detail.enrolment.serialNumber}
          removeManagement={detail.removeManagement}
          api={actionApi}
          busy={props.busy}
          setBusy={props.setBusy}
          onConfirmationOpenChange={props.onNativeReview}
          notice={props.lifecycleNotice}
          reviewVisit={props.retireReviewVisit}
          settledRequestKeys={props.settledLifecycleKeys}
          onReviewHandled={props.onSearchReviewHandled}
          onCompleted={props.onLifecycleCompleted}
          onRefused={props.onLifecycleRefused}
        />
      )
    case 'mdm-inventory':
      return (
        <>
          <MDMInventory detail={detail} warningInHeader />
          {detail.sharedIpadRoster === undefined ? null : (
            <SharedIpadRosterSection roster={detail.sharedIpadRoster} />
          )}
        </>
      )
    case 'installed-applications':
      return (
        <>
          <ApplicationInventorySources
            enrolment={detail.enrolment}
            personallyOwned={detail.personallyOwned}
          />
          {detail.installedApplications === null ? (
            <EmptyState
              title="Installed applications unavailable"
              description="MDM installed application inventory is not available for this enrolment."
            />
          ) : (
            <InstalledApplications
              applications={detail.installedApplications}
              personallyOwned={detail.personallyOwned}
              enrolmentId={enrolmentId}
            />
          )}
        </>
      )
    case 'app-installs':
      return (
        <DeviceAppInstallsPanel
          key={`app-installs-${enrolmentId}`}
          enrolmentId={enrolmentId}
          api={actionApi.appsCatalogue}
        />
      )
    case 'app-auto-patch':
      return (
        <DeviceAppAutoPatchPanel
          key={`app-auto-patch-${enrolmentId}`}
          enrolmentId={enrolmentId}
        />
      )
    case 'self-service-requests':
      return (
        <DeviceManagedAppRequests
          key={`self-service-${enrolmentId}`}
          mac={{ enrolmentId }}
          api={actionApi.selfService}
        />
      )
    case 'certificates':
      return <DeviceCertificates certificates={detail.certificates} />
    case 'device-facts':
      // The linked agent read includes device and user channels. Keep that
      // larger inventory lazy, separate from the baseline and delivery views.
      if (props.verifiedAgentId !== undefined)
        return (
          <>
            <DeviceDeclarationsTab
              deviceId={props.verifiedAgentId}
              expectedEnrolmentId={enrolmentId}
              view="facts"
            />
            {detail.declarativeChannel?.statusFacts.some((fact) =>
              isMigrationProgressPath(fact.path),
            ) && <MigrationProgressPanel channel={detail.declarativeChannel} />}
          </>
        )
      return (
        <>
          {detail.declarativeStatus === 'unavailable' ? (
            <Panel>
              <h2>Declarative device facts</h2>
              <p>No current typed report. Unreported facts remain unknown.</p>
            </Panel>
          ) : (
            <TypedDeviceFacts facts={detail.deviceFacts} />
          )}
          {detail.enrolment.platform === 'ios' && !detail.personallyOwned && (
            <DeviceSystemHealth
              facts={detail.statusFacts}
              supervised={detail.enrolment.supervised}
            />
          )}
          <EnrolmentDeviceStatus detail={detail} />
          {detail.statusFacts !== undefined &&
            detail.statusFacts.length > 0 && (
              <Panel>
                <details>
                  <summary>Raw declarative status</summary>
                  <p>
                    These are individual device reports, not a complete
                    inventory. Observed times show when the server recorded each
                    fact.
                  </p>
                  <DeclarativeFactsTable
                    rows={detail.statusFacts}
                    caption="Raw declarative status facts"
                  />
                </details>
              </Panel>
            )}
        </>
      )
    case 'declarative-management':
      return (
        <EnrolmentDeclarations
          channel={detail.declarativeChannel}
          refresh={props.onRefreshDeclarations}
          queueRequests={props.queueRequests}
          sendSync={props.onSyncDeclarations}
        />
      )
    case 'profile-delivery':
      return <EnrolmentProfileDelivery enrolmentId={enrolmentId} />
    case 'activation-lock':
      return (
        <ActivationLockSection
          key={`activation-lock-${enrolmentId}`}
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          api={actionApi}
        />
      )
    case 'recovery-lock':
      return (
        <RecoveryLockSection
          key={`recovery-lock-${enrolmentId}`}
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          api={actionApi}
        />
      )
    case 'local-admin':
      return (
        <LocalAdminSection
          key={`local-admin-${enrolmentId}`}
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          api={actionApi}
        />
      )
    case 'filevault-recovery-key':
      return (
        <FileVaultRecoveryKeySection
          key={`filevault-recovery-key-${enrolmentId}`}
          enrolmentId={enrolmentId}
          deviceName={deviceName}
          locator={detail.fileVaultReveal}
          api={actionApi}
        />
      )
    case 'profile-deliveries':
      return <EnrolmentProfileDeliveryHistory enrolmentId={enrolmentId} />
    case 'package-delivery':
      return (
        <>
          <PackageDeliverySection
            key={`package-delivery-${enrolmentId}`}
            enrolmentId={enrolmentId}
            deviceName={deviceName}
            api={actionApi.packageDelivery}
            catalogue={actionApi.packageCatalogue}
            onAgentDelivery={props.onRefresh}
          />
          {(detail.agentPackages !== undefined ||
            detail.agentPackagesTruncated) && (
            <AgentPackageStatusPanel
              packages={detail.agentPackages ?? []}
              truncated={detail.agentPackagesTruncated === true}
            />
          )}
        </>
      )
    case 'posture':
      return <DevicePostureSection lookupId={enrolmentId} nativeRecord />
    case 'enrolment-history':
      return <EnrolmentHistory detail={detail} />
    case 'mdm-command-history':
      return <MDMCommandHistory enrolmentId={enrolmentId} api={actionApi} />
    case 'beta-policy':
      return detail.enrolment.serialNumber === null ? null : (
        <DeviceBetaPolicy
          key={enrolmentId}
          serialNumber={detail.enrolment.serialNumber}
          os={detail.enrolment.platform === 'macos' ? 'macOS' : 'iOS'}
          api={actionApi.ade}
        />
      )
    case 'ade-observations':
      return <ADEPanel api={actionApi.ade} enrolmentId={enrolmentId} />
  }
}

const noQualifiedReturnChoices =
  'No eligible re-enrolment method with a stored Wi-Fi profile could be verified.'
const noReturnProfiles: ReturnProfileChoices = { ade: [], profile: [] }

const macInventorySources = new Set([
  'content-cache.info',
  'content-cache.status',
  'content-cache.parents',
  'content-cache.peers',
  'screensharing.connection.group.unresolved-connection',
])

function reportedApp({ source, path, value, observedAt }: MDMDeclarativeFact) {
  if (
    source !== 'mdm.app' ||
    !value ||
    typeof value !== 'object' ||
    Array.isArray(value)
  )
    return []
  const app = value as Record<string, unknown>
  const identifier = app.identifier
  if (
    typeof identifier !== 'string' ||
    !identifier ||
    path !== `mdm.app[${identifier}]` ||
    '_removed' in app
  )
    return []
  const field = (key: string) =>
    typeof app[key] === 'string' ? app[key] : 'Not reported'
  return [
    {
      identifier,
      name: field('name'),
      version: field('version'),
      shortVersion: field('short-version'),
      externalVersion: field('external-version-id'),
      state: field('state'),
      observedAt,
    },
  ]
}

function EnrolmentDeviceStatus({
  detail,
}: {
  readonly detail: MDMFleetEnrolmentDetail
}) {
  const { enrolment, declarativeChannel: channel } = detail
  if (
    !channel ||
    channel.channel !== 'device' ||
    channel.enrolmentId !== enrolment.enrolmentId ||
    enrolment.state !== 'active' ||
    detail.personallyOwned ||
    enrolment.platform === 'ios'
  )
    return null
  const mac = enrolment.platform === 'macos'
  const device = enrolment.enrolmentType === 'device'
  const apps =
    device &&
    (enrolment.platform === 'tvos' ||
      enrolment.platform === 'visionos' ||
      (enrolment.platform === 'watchos' && enrolment.supervised))
      ? channel.statusFacts.flatMap(reportedApp)
      : []
  const eligibility =
    device && enrolment.platform === 'tvos' && enrolment.supervised === true
      ? channel.statusFacts.find(
          (fact) =>
            fact.source === 'enhanced-logging.noninteractive-eligibility' &&
            fact.path === fact.source &&
            typeof fact.value === 'boolean',
        )
      : undefined
  const rows = channel.statusFacts.filter(
    (fact) =>
      !isMigrationProgressPath(fact.path) &&
      (fact.source === 'management.client-capabilities' ||
        fact === eligibility ||
        (mac && macInventorySources.has(fact.source))),
  )
  const progress =
    mac &&
    channel.statusFacts.some((fact) => isMigrationProgressPath(fact.path))
  if (!rows.length && !progress && !apps.length) return null
  return (
    <>
      {apps.length > 0 && (
        <Panel>
          <h2>MDM-installed apps</h2>
          <p>
            Apps reported by mdm.app. Apps managed by declarations are not
            included.
          </p>
          <Table
            caption="MDM-installed apps"
            rows={apps}
            rowKey={(app) => app.identifier}
            empty="No current app reports."
            columns={[
              {
                key: 'identifier',
                header: 'Bundle identifier',
                render: (app) => app.identifier,
              },
              { key: 'name', header: 'Name', render: (app) => app.name },
              {
                key: 'version',
                header: 'Version',
                render: (app) => app.version,
              },
              {
                key: 'shortVersion',
                header: 'Short version',
                render: (app) => app.shortVersion,
              },
              {
                key: 'externalVersion',
                header: 'External version ID',
                render: (app) => app.externalVersion,
              },
              { key: 'state', header: 'State', render: (app) => app.state },
              {
                key: 'observedAt',
                header: 'Received',
                render: (app) => (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: app.observedAt }}
                  />
                ),
              },
            ]}
          />
        </Panel>
      )}
      {rows.length > 0 && (
        <Panel>
          <h2>Device status reports</h2>
          <p>
            {mac
              ? 'Content Caching, unresolved Screen Sharing connections and client capabilities'
              : 'Client capabilities'}{' '}
            appear when reported. Times show when the server received each fact,
            not when a setting took effect.
          </p>
          {eligibility && (
            <p>
              Non-interactive logging eligibility reports whether the device can
              collect logs without interaction. It does not show whether logging
              is running or start collection.
            </p>
          )}
          <DeclarativeFactsTable rows={rows} />
        </Panel>
      )}
      {progress && <MigrationProgressPanel channel={channel} />}
    </>
  )
}

function isReturnCandidate(detail: MDMFleetEnrolmentDetail) {
  const { enrolment } = detail
  return (
    enrolment.state === 'active' &&
    enrolment.platform === 'ios' &&
    enrolment.enrolmentType === 'device' &&
    enrolment.supervised === true &&
    !detail.personallyOwned
  )
}

async function readReturnChoices(
  detail: MDMFleetEnrolmentDetail,
  mayChooseProfile: boolean,
  signal: AbortSignal,
): Promise<{ profiles: ReturnProfileChoices; reason: string | null }> {
  const { enrolment } = detail
  try {
    const current = await ownerApi.getMDMEnrolment(enrolment.enrolmentId, {
      returnToServiceChoices: true,
      signal,
    })
    if (current.enrolment.serialNumber !== enrolment.serialNumber) {
      return {
        profiles: noReturnProfiles,
        reason:
          'The enrolled serial number changed. Refresh the enrolment before trying again.',
      }
    }
    const action = current.actions.find(
      ({ action }) => action === 'return-to-service',
    )
    const qualified = isReturnCandidate(current) && action?.available === true
    const profiles = {
      ade:
        qualified && current.enrolment.ade ? (action.wifiProfiles ?? []) : [],
      profile:
        qualified && mayChooseProfile ? (action.profileWifiProfiles ?? []) : [],
    }
    return {
      profiles,
      reason:
        profiles.ade.length > 0 || profiles.profile.length > 0
          ? null
          : (action?.reason ?? noQualifiedReturnChoices),
    }
  } catch {
    return {
      profiles: noReturnProfiles,
      reason:
        'Could not check Return to Service availability. Refresh the enrolment to try again.',
    }
  }
}

// Choices belong to this Actions visit and its exact enrolment snapshot. Closing
// Actions, refreshing the record or leaving the session also discards the draft.
function useReturnChoices(
  detail: MDMFleetEnrolmentDetail,
  actionVisit: object | null,
) {
  const { hasCapability, administrativeAuthority, sessionIdentity } =
    useCapabilities()
  const mayChooseProfile =
    administrativeAuthority && hasCapability('identity.manage', 'fleet')
  const mayRead =
    hasCapability('device.destructive') &&
    isReturnCandidate(detail) &&
    (detail.enrolment.ade || mayChooseProfile)
  const [read, setRead] = useState<{
    detail: MDMFleetEnrolmentDetail
    actionVisit: object
    sessionIdentity: object
    signal: AbortSignal
    profiles: ReturnProfileChoices
    reason: string | null
    refresh: () => Promise<ReturnProfileChoices>
  } | null>(null)
  useEffect(() => {
    if (!mayRead || actionVisit === null) return
    const controller = new AbortController()
    const { signal } = controller
    const refresh = async () => {
      const choices = await readReturnChoices(detail, mayChooseProfile, signal)
      if (!signal.aborted)
        setRead({
          detail,
          actionVisit,
          sessionIdentity,
          signal,
          refresh,
          ...choices,
        })
      return choices.profiles
    }
    void refresh()
    return () => controller.abort()
  }, [detail, actionVisit, mayRead, mayChooseProfile, sessionIdentity])
  return mayRead &&
    read?.detail === detail &&
    read.actionVisit === actionVisit &&
    read.sessionIdentity === sessionIdentity
    ? read
    : null
}

const disruptiveMDMActions = new Set(['restart', 'shutdown', 'lock'])
const destructiveMDMActions = new Set([
  'erase',
  'clear-passcode',
  'return-to-service',
])
const actionCategories = [
  {
    title: 'Queued commands',
    matches: (action: string) =>
      !disruptiveMDMActions.has(action) && !destructiveMDMActions.has(action),
  },
  {
    title: 'Disruptive commands',
    matches: (action: string) => disruptiveMDMActions.has(action),
  },
  {
    title: 'Destructive and recovery commands',
    matches: (action: string) => destructiveMDMActions.has(action),
  },
]

function DeviceActions({
  actionApi = ownerApi,
  detail,
  actionVisit,
  review,
  onSearchReviewHandled,
  busy,
  setBusy,
  notice,
  onReviewQueue,
  setNotice,
  destructive,
  setDestructive,
  onRun,
  onConfirmPower,
  deviceName,
}: EnrolmentRecordProps & {
  readonly deviceName: string
  readonly actionVisit: object | null
  readonly review?: 'lock' | 'erase' | 'restart' | 'declarative-sync' | null
}) {
  const enrolmentId = detail.enrolment.enrolmentId
  const [command, setCommand] = useState<
    PowerAction | 'declarative-sync' | null
  >(null)
  const returnChoices = useReturnChoices(detail, actionVisit)
  const [returnVisit, setReturnVisit] = useState<AbortSignal | null>(null)
  const returnOpen =
    returnVisit !== null && returnChoices?.signal === returnVisit
  const actions = detail.actions.map((item) => {
    if (item.action !== 'return-to-service') return item
    const available =
      returnChoices !== null &&
      (returnChoices.profiles.ade.length > 0 ||
        returnChoices.profiles.profile.length > 0)
    return {
      ...item,
      available,
      reason: available
        ? null
        : (returnChoices?.reason ?? item.reason ?? noQualifiedReturnChoices),
    }
  })
  function openAction(action: string) {
    if (
      busy ||
      !actions.some((item) => item.action === action && item.available)
    )
      return
    if (
      action === 'restart' ||
      action === 'shutdown' ||
      action === 'declarative-sync'
    ) {
      onReviewQueue(action)
      setCommand(action)
    } else if (action === 'return-to-service' && returnChoices !== null) {
      setNotice('')
      setReturnVisit(returnChoices.signal)
    } else if (isDestructiveAction(action)) {
      setNotice('')
      setDestructive(action)
    } else if (action === 'inventory') {
      onRun(action)
    }
  }
  useEffect(() => {
    if (!actionVisit || !review) return
    // Only consume a search intent once its destination has committed.
    // A replaced route or session cancels the pending hand-off.
    let current = true
    queueMicrotask(() => {
      if (!current) return
      onSearchReviewHandled?.()
      if (!actions.some((item) => item.action === review && item.available)) {
        setNotice('This device action is no longer available.')
        return
      }
      openAction(review)
    })
    return () => {
      current = false
    }
  })
  return (
    <>
      <Panel>
        <section aria-label="Device actions">
          <h2>Device actions</h2>
          <p>
            Availability is checked by the server. Queued requests do not prove
            device execution.
          </p>
          {detail.lostMode !== null && (
            <LostModeActions
              enrolmentId={enrolmentId}
              deviceName={deviceName}
              lostMode={detail.lostMode}
              api={actionApi}
              busy={busy}
              setBusy={setBusy}
            />
          )}
          {actionCategories.map(({ title, matches }) => {
            const offered = actions.filter(({ action }) => matches(action))
            return offered.length === 0 ? null : (
              <section
                className="device-record__action-category"
                aria-label={title}
                key={title}
              >
                <h3>{title}</h3>
                <ul className="device-record__action-grid">
                  {offered.map((item) => (
                    <li key={item.action}>
                      <PublishedButton
                        variant={
                          isDestructiveAction(item.action) ||
                          item.action === 'return-to-service'
                            ? 'destructive'
                            : 'outline'
                        }
                        disabled={!item.available || busy}
                        onClick={() => openAction(item.action)}
                        aria-describedby={
                          item.reason === null
                            ? undefined
                            : `reason-${item.action}`
                        }
                      >
                        {actionLabels[item.action]}
                      </PublishedButton>
                      {item.reason !== null && (
                        <p id={`reason-${item.action}`}>{item.reason}</p>
                      )}
                    </li>
                  ))}
                </ul>
              </section>
            )
          })}
          <p role="status">{command === null ? notice : ''}</p>
          <ConfirmWithBlastRadius
            open={command !== null}
            title={
              command === 'declarative-sync'
                ? 'Request declarative sync?'
                : command === 'shutdown'
                  ? 'Shut down device?'
                  : 'Restart device?'
            }
            actionLabel={command === null ? '' : actionLabels[command]}
            object={{
              kind: 'MDM enrolment',
              name: `${deviceName} enrolment ${enrolmentId}`,
            }}
            blastRadius="This one enrolled device only."
            impact={{
              kind: 'fleet-change',
              description:
                command === 'declarative-sync'
                  ? 'The device will be asked to synchronise its declarations on check-in.'
                  : command === 'shutdown'
                    ? 'The device will go offline when it runs the command. Someone may need to turn it back on.'
                    : 'The device may be briefly unavailable when it runs the command.',
            }}
            busy={busy}
            confirmDisabled={
              !detail.actions.some(
                ({ action, available }) => action === command && available,
              )
            }
            onCancel={() => {
              if (!busy) setCommand(null)
            }}
            onConfirm={() => {
              if (command === null || busy) return
              if (command === 'declarative-sync') {
                setCommand(null)
                onRun(command)
                return
              }
              void onConfirmPower(command).then((queued) => {
                if (queued) setCommand(null)
              })
            }}
          >
            <p role="status">{notice}</p>
          </ConfirmWithBlastRadius>
          {detail.inventoryAnswers !== undefined && (
            <section aria-label="Last inventory answers">
              <h3>Last inventory answers</h3>
              <p>Use Refresh enrolment to check for new answers.</p>
              <FactList
                items={Object.entries(inventoryAnswerLabels).flatMap(
                  ([key, label]) => {
                    const answer =
                      detail.inventoryAnswers?.[key as MDMInventoryQueryType]
                    if (answer === undefined) return []
                    return [
                      {
                        key,
                        label,
                        value:
                          answer === null ? (
                            'Not yet received'
                          ) : (
                            <Timestamp
                              value={{ kind: 'rfc3339', value: answer }}
                            />
                          ),
                      },
                    ]
                  },
                )}
              />
            </section>
          )}
          <DestructiveCommandDialog
            key={`${enrolmentId}:${detail.enrolment.serialNumber ?? ''}:${returnOpen ? 'return' : 'ordinary'}`}
            action={returnOpen ? 'return-to-service' : destructive}
            enrolmentId={enrolmentId}
            deviceName={deviceName}
            serialNumber={detail.enrolment.serialNumber}
            copySerial
            platform={detail.enrolment.platform}
            returnToService={
              returnOpen ? (returnChoices ?? undefined) : undefined
            }
            api={actionApi}
            busy={busy}
            setBusy={setBusy}
            onClose={() => {
              if (returnOpen) setReturnVisit(null)
              else setDestructive(null)
            }}
            onNotice={setNotice}
          />
          {detail.settingsCommands !== null && (
            <SettingsCommandActions
              key={enrolmentId}
              enrolmentId={enrolmentId}
              deviceName={deviceName}
              settingsCommands={detail.settingsCommands}
              api={actionApi}
              busy={busy}
              setBusy={setBusy}
            />
          )}
        </section>
      </Panel>
    </>
  )
}

const inventoryLabels: Readonly<Record<string, string>> = {
  AvailableDeviceCapacity: 'Available storage',
  DeviceCapacity: 'Total storage',
  DeviceName: 'Device name',
  WiFiMAC: 'Wi-Fi MAC address',
  BluetoothMAC: 'Bluetooth MAC address',
  EthernetMAC: 'Ethernet MAC address',
  HostName: 'Hostname',
  LocalHostName: 'Local hostname',
  BatteryLevel: 'Battery level',
  IsCloudBackupEnabled: 'iCloud backup',
  LastCloudBackupDate: 'Last iCloud backup',
  BuildVersion: 'OS build',
  DataRoamingEnabled: 'Data roaming',
  IsActivationLockEnabled: 'Activation Lock',
  IsMDMLostModeEnabled: 'Managed Lost Mode',
  IsMultiUser: 'Shared iPad mode',
  AuthenticatedTemporarySession: 'Authenticated Guest Mode',
  UseManagedAccountPasswordAsDevicePasscode:
    'Managed Apple Account password used as guest passcode',
  IsNetworkTethered: 'Network tethering',
  IsSupervised: 'Supervision',
  ModelName: 'Hardware model name',
  OSVersion: 'OS version',
  PersonalHotspotEnabled: 'Personal Hotspot',
  ProductName: 'Product identifier',
  ServiceSubscriptions: 'Cellular subscriptions',
  TimeZone: 'Time zone',
}

function inventoryLabel(name: string): string {
  return (
    inventoryLabels[name] ??
    name
      .replace(/([A-Z]+)([A-Z][a-z])/gu, '$1 $2')
      .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
  )
}

const storageGigabytes = new Intl.NumberFormat(undefined, {
  maximumFractionDigits: 1,
})

function inventoryDisplayFacts(
  items: MDMFleetEnrolmentDetail['inventory']['items'],
) {
  const available = items.find(
    (item) => item.name === 'AvailableDeviceCapacity',
  )
  const total = items.find((item) => item.name === 'DeviceCapacity')
  const combined =
    available?.kind === 'gigabytes' &&
    total?.kind === 'gigabytes' &&
    available.state === 'reported' &&
    total.state === 'reported' &&
    available.observedAt === total.observedAt &&
    typeof available.value === 'number' &&
    typeof total.value === 'number'
      ? `${storageGigabytes.format(available.value)} GB of ${storageGigabytes.format(total.value)} GB`
      : null
  return items.flatMap((item) =>
    item === total && combined !== null
      ? []
      : [{ ...item, storage: item === available ? combined : null }],
  )
}

const batteryPercentage = new Intl.NumberFormat(undefined, {
  style: 'percent',
  maximumFractionDigits: 2,
})

function inventoryScalar(
  name: string,
  kind: string,
  value: string | number | boolean,
) {
  if (kind === 'gigabytes' && typeof value === 'number')
    return `${storageGigabytes.format(value)} GB`
  if (name === 'BatteryLevel' && typeof value === 'number')
    return batteryPercentage.format(value)
  if (name === 'IsCloudBackupEnabled')
    return value === true ? 'Enabled' : 'Disabled'
  if (kind === 'date' && typeof value === 'string')
    return <Timestamp value={{ kind: 'rfc3339', value }} />
  return typeof value === 'boolean' ? (value ? 'Yes' : 'No') : String(value)
}

export function MDMInventory({
  detail,
  warningInHeader = false,
}: {
  readonly warningInHeader?: boolean
  readonly detail: MDMFleetEnrolmentDetail
}) {
  return (
    <Panel>
      <h2>MDM inventory</h2>
      {!warningInHeader && <CheckInWarning detail={detail} />}
      <p>
        Inventory values come from acknowledged Device Information command
        results. Observation times show when the server received those results.
        Missing fields remain unknown. Group rules treat old storage, network,
        battery and backup readings as unknown, even when they are shown here.
      </p>
      {detail.inventory.status === 'unavailable' ? (
        <p>No inventory with proven current command ownership is available.</p>
      ) : (
        <div className="device-record__inventory-grid">
          {inventoryDisplayFacts(detail.inventory.items).map((item) => (
            <section key={item.name} aria-label={inventoryLabel(item.name)}>
              <h3>{inventoryLabel(item.name)}</h3>
              {typeof item.value === 'object' ? (
                <>
                  <p>Report state: {item.value.state}</p>
                  {item.value.items === null ? (
                    <p>
                      Invalid cellular subscription report; availability is
                      unknown.
                    </p>
                  ) : item.value.items.length === 0 ? (
                    <p>Reported empty subscription list.</p>
                  ) : (
                    item.value.items.map((subscription, index) => (
                      <FactList
                        key={index}
                        items={Object.entries(subscription).map(
                          ([key, value]) => ({
                            key,
                            label: inventoryLabel(key),
                            value: String(value),
                          }),
                        )}
                      />
                    ))
                  )}
                </>
              ) : (
                <p>
                  {item.storage ??
                    inventoryScalar(item.name, item.kind, item.value)}
                </p>
              )}
              <p>
                Observed:{' '}
                <Timestamp
                  value={{ kind: 'rfc3339', value: item.observedAt }}
                />
              </p>
              {(() => {
                const newer = supersedingTypedFact(
                  detail,
                  item.name,
                  item.observedAt,
                )
                return newer === null ? null : (
                  <p>
                    Superseded: the typed device fact {newer.value}, observed{' '}
                    <Timestamp
                      value={{ kind: 'rfc3339', value: newer.observedAt }}
                    />
                    , is current.
                  </p>
                )
              })()}
            </section>
          ))}
        </div>
      )}
    </Panel>
  )
}

export function MDMEnrolmentDetailPage() {
  const { enrolmentId } = useParams()
  // Scope the read, action state and callbacks to this visit, not just to
  // the enrolment ID. Returning to an ID must not revive an old callback.
  return <EnrolmentDetail key={enrolmentId} enrolmentId={enrolmentId} />
}

export function VerifiedMDMRecordTab({
  agentDeviceId,
  onLifecycleCompleted,
  onLifecycleUncertain,
  queueRequests,
  reviewRefused,
  settledLifecycleKeys,
  verified,
  detail,
  tab,
}: {
  readonly detail: MDMFleetEnrolmentDetail
  readonly verified: boolean
  readonly agentDeviceId: string
  readonly queueRequests: EnrolmentQueueRequests
  readonly reviewRefused: boolean
  readonly settledLifecycleKeys?: ReadonlySet<string>
  readonly tab: DeviceRecordTabId
  readonly onLifecycleCompleted: EnrolmentRecordProps['onLifecycleCompleted']
  readonly onLifecycleUncertain: (request: PendingLifecycleReceipt) => void
}) {
  return (
    <EnrolmentDetail
      key={detail.enrolment.enrolmentId}
      enrolmentId={detail.enrolment.enrolmentId}
      embedded={{
        detail,
        tab,
        verified,
        agentDeviceId,
        queueRequests,
        reviewRefused,
        settledLifecycleKeys,
        onLifecycleCompleted,
        onLifecycleUncertain,
      }}
    />
  )
}

function EnrolmentDetail({
  enrolmentId,
  embedded,
}: {
  readonly enrolmentId: string | undefined
  readonly embedded?: {
    readonly onLifecycleCompleted: EnrolmentRecordProps['onLifecycleCompleted']
    readonly onLifecycleUncertain: (request: PendingLifecycleReceipt) => void
    readonly agentDeviceId: string
    readonly queueRequests: EnrolmentQueueRequests
    readonly reviewRefused: boolean
    readonly settledLifecycleKeys?: ReadonlySet<string>
    readonly verified: boolean
    readonly detail: MDMFleetEnrolmentDetail
    readonly tab: DeviceRecordTabId
  }
}) {
  const location = useLocation()
  const { appleMDMDisabled, hasCapability, sessionIdentity } = useCapabilities()
  const [nativeReview, setNativeReview] = useState(false)
  const keepNativeVisit = useCallback((open: boolean) => {
    if (open) setNativeReview(true)
  }, [])
  const [localRead, setLocalRead] = useState<{
    baseline: MDMFleetEnrolmentDetail | undefined
    detail: MDMFleetEnrolmentDetail
  } | null>(null)
  const initial = embedded?.detail
  const initialRef = useRef(initial)
  useLayoutEffect(() => {
    initialRef.current = initial
  }, [initial])
  const detail =
    localRead && localRead.baseline === initial
      ? localRead.detail
      : (initial ?? null)
  const [state, setState] = useState<'loading' | 'ready' | 'failed'>(
    embedded === undefined ? 'loading' : 'ready',
  )
  const currentRecord =
    embedded === undefined &&
    state === 'ready' &&
    !appleMDMDisabled &&
    hasCapability('fleet.read') &&
    detail?.enrolment.enrolmentId === enrolmentId &&
    detail?.enrolment.platform === 'macos' &&
    detail.enrolment.state === 'active' &&
    detail.enrolment.enrolmentType === 'device'
      ? detail
      : null
  const workspaceLink = useVerifiedDeviceWorkspace(
    'enrolment',
    enrolmentId,
    currentRecord,
  )
  const agentId = embedded?.agentDeviceId
  const onLifecycleUncertain = embedded?.onLifecycleUncertain
  const submit = usePairedEnrolmentSubmit(
    ownerApi,
    agentId,
    enrolmentId,
    sessionIdentity,
    embedded?.verified,
  )
  const pairedFetch = useCallback<typeof fetch>(
    (input, init) => {
      const method =
        init?.method ?? (input instanceof Request ? input.method : 'GET')
      return method.toUpperCase() === 'GET'
        ? fetch(input, init)
        : submit(() => fetch(input, init))
    },
    [submit],
  )
  const pairedApi = useMemo<OwnerApiClient | undefined>(() => {
    if (agentId === undefined) return undefined
    return {
      ...createOwnerApiClient({ fetch: pairedFetch }),
      queueDestructiveCommand(...args) {
        const [target, request] = args
        const action =
          request.command === 'DeviceLock'
            ? 'lock'
            : request.command === 'ClearPasscode'
              ? 'clear-passcode'
              : request.returnToService === undefined
                ? 'erase'
                : 'return-to-service'
        return submit(
          () => ownerApi.queueDestructiveCommand(...args),
          target,
          action,
        )
      },
      retireMDMEnrolment(target, key) {
        return submit(async () => {
          try {
            return await ownerApi.retireMDMEnrolment(target, key)
          } catch (error) {
            if (isUncertainLifecycleResult(error))
              onLifecycleUncertain?.({
                action: 'retire',
                enrolmentId: target,
                key,
              })
            throw error
          }
        }, target)
      },
      releaseMDMEnrolmentChannel(target, key) {
        return submit(async () => {
          try {
            return await ownerApi.releaseMDMEnrolmentChannel(target, key)
          } catch (error) {
            if (isUncertainLifecycleResult(error))
              onLifecycleUncertain?.({
                action: 'release',
                enrolmentId: target,
                key,
              })
            throw error
          }
        }, target)
      },
    }
  }, [agentId, pairedFetch, submit, onLifecycleUncertain])
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<ReactNode>('')
  const showNotice = (message: string, commandUuid?: string) => {
    setNotice(
      commandUuid === undefined || enrolmentId === undefined ? (
        message
      ) : (
        <>
          {message}{' '}
          <MDMCommandReceiptLink
            enrolmentId={enrolmentId}
            commandUuid={commandUuid}
          />
        </>
      ),
    )
  }
  const [destructive, setDestructive] = useState<DestructiveAction | null>(null)
  const [lifecycleNotice, setLifecycleNotice] = useState<ReactNode>('')
  const visit = useRef<{ active: boolean; generation: number } | null>(null)
  const [nativeQueueRequests] = useState<EnrolmentQueueRequests>(
    () => new Map(),
  )
  const queueRequests = embedded?.queueRequests ?? nativeQueueRequests
  const reviewQueue = (action: PowerAction | 'declarative-sync') => {
    const prior = queueRequests.get(`${enrolmentId}:${action}`)
    const unknown =
      action === 'declarative-sync' ? unknownSyncOutcome : unknownPowerOutcome
    setNotice(prior?.uncertain ? unknown : '')
  }
  // A release or retirement changes the enrolment's state. After one, the
  // detail is re-read in place: the page keeps the last detail on screen (so
  // the dialog and its result do not unmount) and a failed re-read is reported
  // beside the result instead of replacing the page with an error.
  const load = useCallback(
    async (
      mode: 'replace' | 'lifecycle' | 'declarations' | 'identity' = 'replace',
    ) => {
      const current = visit.current
      if (!current?.active) return false
      const baseline = initialRef.current
      const request = ++current.generation
      if (mode === 'replace') setState('loading')
      try {
        if (enrolmentId === undefined) throw new Error('Missing enrolment')
        const next = await ownerApi.getMDMEnrolment(enrolmentId)
        if (!current.active || request !== current.generation) return false
        setLocalRead({ baseline, detail: next })
        setState('ready')
        return true
      } catch {
        if (!current.active || request !== current.generation) return false
        if (mode === 'lifecycle')
          setLifecycleNotice((current) =>
            `${current} The refreshed enrolment state could not be loaded; use Refresh enrolment to check it.`.trim(),
          )
        else if (mode === 'replace') setState('failed')
        return false
      }
    },
    [enrolmentId],
  )
  const standalone = embedded === undefined
  useEffect(() => {
    const current = { active: true, generation: 0 }
    visit.current = current
    void Promise.resolve().then(() => {
      if (standalone && current.active && current.generation === 0) void load()
    })
    return () => {
      current.active = false
    }
  }, [load, standalone])
  const run = async (action: string) => {
    const current = visit.current
    if (
      (action !== 'inventory' && action !== 'declarative-sync') ||
      !current?.active ||
      enrolmentId === undefined ||
      busy ||
      detail?.enrolment.enrolmentId !== enrolmentId ||
      !detail?.actions.some((item) => item.action === action && item.available)
    )
      return
    const generation = current.generation
    const stillCurrent = () =>
      current.active && generation === current.generation
    const targetAction = `${enrolmentId}:${action}`
    const syncRequest =
      action === 'declarative-sync'
        ? (queueRequests.get(targetAction) ?? {
            key: crypto.randomUUID(),
            uncertain: false,
            inFlight: false,
          })
        : null
    if (syncRequest?.inFlight) return
    if (syncRequest) {
      syncRequest.inFlight = true
      queueRequests.set(targetAction, syncRequest)
    }
    setBusy(true)
    setNotice('')
    try {
      const queue = () =>
        syncRequest
          ? ownerApi.syncDeclarativeManagement(enrolmentId, syncRequest.key)
          : ownerApi.refreshMDMInventory(enrolmentId)
      const commandUuid = await (embedded
        ? submit(queue, enrolmentId, action)
        : queue())
      if (syncRequest) queueRequests.delete(targetAction)
      if (stillCurrent())
        showNotice(
          action === 'inventory'
            ? 'Inventory requested. Queries already pending were reused. Answers update only after the device replies.'
            : 'Request accepted into the queue. Device acknowledgement and fresh facts are still pending.',
          commandUuid,
        )
    } catch (error) {
      const unverified = error instanceof UnverifiedEnrolmentPair
      const uncertain = !unverified && !isMDMQueueRefusal(error, action)
      if (syncRequest) {
        syncRequest.uncertain ||= uncertain
        if (!syncRequest.uncertain) queueRequests.delete(targetAction)
      }
      if (stillCurrent())
        setNotice(
          unverified
            ? unverifiedPairMessage
            : syncRequest?.uncertain
              ? unknownSyncOutcome
              : uncertain
                ? unknownInventoryOutcome
                : 'Request was not accepted. Refresh availability and authenticate again if required.',
        )
    } finally {
      // A newer read supersedes the notice, not this visit's busy action.
      if (syncRequest) syncRequest.inFlight = false
      setBusy(false)
    }
  }
  const confirmPower = async (action: PowerAction): Promise<boolean> => {
    const current = visit.current
    if (
      !current?.active ||
      enrolmentId === undefined ||
      busy ||
      detail === null ||
      detail.enrolment.enrolmentId !== enrolmentId ||
      !detail.actions.some((item) => item.action === action && item.available)
    )
      return false
    const targetAction = `${enrolmentId}:${action}`
    const request = queueRequests.get(targetAction) ?? {
      key: crypto.randomUUID(),
      uncertain: false,
      inFlight: false,
    }
    if (request.inFlight) {
      setNotice('The request for this action is still pending.')
      return false
    }
    request.inFlight = true
    queueRequests.set(targetAction, request)
    setBusy(true)
    setNotice('')
    try {
      const queue = () =>
        queueRemoteOperation(
          enrolmentId,
          powerCommands[action],
          '',
          request.key,
        )
      const commandUuid = await (embedded
        ? submit(queue, enrolmentId, action)
        : queue())
      queueRequests.delete(targetAction)
      if (!current.active) return false
      showNotice(
        'Request queued. Device execution is not confirmed.',
        commandUuid,
      )
      return true
    } catch (error) {
      if (error instanceof UnverifiedEnrolmentPair) {
        if (current.active) setNotice(unverifiedPairMessage)
        return false
      }
      const failure = remoteOperationFailure(error)
      if (failure.kind === 'unknown') request.uncertain = true
      if (!current.active) return false
      setNotice(
        request.uncertain
          ? unknownPowerOutcome
          : failure.kind === 'refused'
            ? failure.message
            : 'The request was not authorised.',
      )
      return false
    } finally {
      request.inFlight = false
      setBusy(false)
    }
  }
  const lifecycleCompleted: EnrolmentRecordProps['onLifecycleCompleted'] = (
    completedId,
    message,
    key,
  ) => {
    if (completedId !== enrolmentId) return
    // A poll can hide the embedded record while a submitted request settles.
    // The agent visit owns its receipt regardless of the current proof.
    if (embedded) {
      embedded.onLifecycleCompleted(completedId, message, key)
      return
    }
    if (!visit.current?.active) return
    setLifecycleNotice(message)
    void load('lifecycle')
  }
  const lifecycleRefused = (refusedId: string) => {
    if (!visit.current?.active || refusedId !== enrolmentId) return
    setLifecycleNotice('')
    void load('lifecycle')
  }
  // A native action owns this history visit, including any lost response
  // and retry key. A later pairing must not navigate away from its result.
  if (
    workspaceLink?.kind === 'verified' &&
    !nativeReview &&
    (enrolmentId === undefined ||
      deviceReviewFromState(location.state, enrolmentId) === null) &&
    !busy &&
    destructive === null &&
    notice === '' &&
    lifecycleNotice === ''
  )
    return (
      <Navigate
        replace
        to={{
          pathname: deviceRecordHref('agent', workspaceLink.deviceId),
          search: location.search,
          hash: location.hash,
        }}
        state={location.state}
      />
    )
  if (
    state === 'ready' &&
    detail !== null &&
    detail.enrolment.enrolmentId === enrolmentId
  )
    return (
      <Activity mode={embedded?.verified === false ? 'hidden' : 'visible'}>
        <EnrolmentRecord
          detail={detail}
          reviewRefused={embedded?.reviewRefused}
          embeddedTab={embedded?.tab}
          actionApi={pairedApi}
          settledLifecycleKeys={embedded?.settledLifecycleKeys}
          pairedFetch={embedded ? pairedFetch : undefined}
          onNativeReview={embedded ? undefined : keepNativeVisit}
          verifiedAgentId={
            embedded?.verified ? embedded.agentDeviceId : undefined
          }
          workspaceUncertain={workspaceLink?.kind === 'uncertain'}
          busy={busy || embedded?.verified === false}
          setBusy={setBusy}
          notice={notice}
          setNotice={showNotice}
          destructive={destructive}
          setDestructive={setDestructive}
          lifecycleNotice={embedded ? undefined : lifecycleNotice}
          onRun={(action) => void run(action)}
          onReviewQueue={reviewQueue}
          onConfirmPower={confirmPower}
          onRefresh={() => void load()}
          onNameSaved={() => void load('lifecycle')}
          onRefreshDeclarations={() => load('declarations')}
          queueRequests={queueRequests}
          onSyncDeclarations={(target, requestKey) => {
            if (target !== enrolmentId)
              return Promise.reject(new UnverifiedEnrolmentPair())
            const queue = () =>
              ownerApi.syncDeclarativeManagement(target, requestKey)
            return embedded
              ? submit(queue, target, 'declarative-sync')
              : queue()
          }}
          onRefreshIdentity={() => load('identity')}
          onLifecycleCompleted={lifecycleCompleted}
          onLifecycleRefused={lifecycleRefused}
        />
      </Activity>
    )
  if (embedded !== undefined)
    return state === 'loading' ? (
      <DataLoadingState label="Loading MDM enrolment detail" rows={3} />
    ) : (
      <DataErrorState
        subject="MDM enrolment"
        unchanged="No current enrolment detail is available."
        action={
          <PublishedButton onClick={() => void load()}>
            Retry enrolment
          </PublishedButton>
        }
      />
    )
  return (
    <section className="console-page" aria-labelledby="mdm-detail-title">
      <header className="console-page__header">
        <h1 id="mdm-detail-title">MDM device enrolment</h1>
        <PublishedButton
          type="button"
          variant="secondary"
          onClick={() => void load()}
          disabled={state === 'loading' || busy}
        >
          Refresh enrolment
        </PublishedButton>
      </header>
      {state === 'failed' || (state === 'ready' && detail === null) ? (
        <DataErrorState
          subject="MDM enrolment"
          unchanged="No current enrolment detail is available."
          action={
            <PublishedButton type="button" onClick={() => void load()}>
              Retry enrolment
            </PublishedButton>
          }
        />
      ) : (
        <DataLoadingState label="Loading MDM enrolment detail" rows={3} />
      )}
    </section>
  )
}
