import {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react'
import ubuntuLimits from '../../../../api/device-facts-v5-limits.v1.json' with { type: 'json' }
import {
  OwnerApiError,
  type DeviceFacts,
  type DevicePlatform,
  type LinuxDeviceFactsRecord,
  type MacDeviceFactsRecord,
  type MDMDeviceRead,
  type UbuntuSecurityUpdates,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { humanDuration } from '../../lib/timestamps'
import {
  Button,
  DataEmptyState,
  DataErrorState,
  DataLoadingState,
  Panel,
  PartialFailureState,
  Table,
  Timestamp,
} from '../../components'
import {
  FileVaultRecoverySettingsLink,
  FileVaultRotationAction,
} from './filevault-rotation-action'
import { UbuntuSecurityUpdateActions } from './ubuntu-security-update-actions'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import { correlationAuthorLabel } from '../mdm-package-catalogue/correlation-author'
import { failureCausePresentation } from '../releases/release-presentation'
import type { DeviceUpdateAssignmentV1 } from '../releases/releases-api'
import {
  factBoolean,
  formatDeviceBytes,
  linuxHomebrewPrefix,
  ownerApi,
  PostureItem,
  reportedText,
  SummaryItem,
  type LoadState,
  releasesApi,
} from './device-detail-shared'

// A v1 report or an omitted pair means the endpoint did not collect prefix
// observations, which is not absence.
export function homebrewPrefixText(facts: MacDeviceFactsRecord): string {
  if (
    facts.hashRevision === 'brewmdm.device-facts/v1' ||
    facts.homebrewPrefixObservations === undefined
  )
    return 'Not collected'
  const pair = facts.homebrewPrefixObservations
  return `/opt/homebrew ${pair.optHomebrew} · /usr/local ${pair.usrLocal}`
}

function commandLineToolsText(facts: MacDeviceFactsRecord): string {
  if (facts.hashRevision !== 'brewmdm.device-facts/v4') return 'Not collected'
  const tools = facts.commandLineTools
  switch (tools.state) {
    case 'installed': {
      const version =
        tools.version === null
          ? 'Version unavailable'
          : `Receipt version ${tools.version}`
      return `Installed · ${version} · ${tools.path}`
    }
    case 'not-installed':
      return 'Not installed'
    case 'incomplete':
      return 'Incomplete'
    case 'undetermined':
      return 'Undetermined'
  }
}

export function DeviceFactsPanel({
  deviceId,
  platform,
}: {
  readonly deviceId: string
  readonly platform?: DevicePlatform
}) {
  const [facts, setFacts] = useState<DeviceFacts | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const requestGeneration = useRef(0)
  const loadedDeviceId = useRef(deviceId)
  const load = useCallback(async () => {
    const generation = ++requestGeneration.current
    const deviceChanged = loadedDeviceId.current !== deviceId
    loadedDeviceId.current = deviceId
    if (deviceChanged) setFacts(null)
    setState('loading')
    try {
      const loaded = await ownerApi.getDeviceFacts(deviceId)
      if (generation !== requestGeneration.current) return
      setFacts(loaded)
      setState('ready')
    } catch (error) {
      if (generation !== requestGeneration.current) return
      if (error instanceof OwnerApiError && error.status === 404) {
        setFacts(null)
        setState('ready')
      } else {
        setState('failed')
      }
    }
  }, [deviceId])
  const invalidateRequests = useCallback(() => {
    requestGeneration.current++
  }, [])
  useEffect(() => {
    void load()
    return invalidateRequests
  }, [invalidateRequests, load])
  if (
    (state === 'loading' && facts === null) ||
    (facts !== null && facts.deviceId !== deviceId)
  )
    return <DataLoadingState label="Loading device facts" rows={3} />
  if (state === 'failed' && facts === null)
    return (
      <DataErrorState
        subject="device facts"
        unchanged="The accepted device report remains unavailable."
      />
    )
  if (platform === 'linux') {
    const value = linuxRecord(facts)
    const supported =
      value?.operatingSystem.distributionId === 'ubuntu' &&
      value.operatingSystem.version === '24.04'
    const panel = (
      <>
        <LinuxDeviceFactsPanel
          value={value}
          refreshing={state === 'loading'}
          onRefresh={() => void load()}
        />
        {!supported ? null : state === 'loading' ? (
          <DataLoadingState
            label="Refreshing Ubuntu security updates"
            rows={1}
          />
        ) : (
          <UbuntuSecurityUpdatesPanel
            deviceId={deviceId}
            report={
              state === 'failed'
                ? { state: 'unavailable' }
                : value?.hashRevision === 'brewmdm.device-facts/v5'
                  ? value.ubuntuSecurityUpdates
                  : null
            }
          />
        )}
      </>
    )
    if (state !== 'failed') return panel
    return (
      <PartialFailureState
        missing="Device facts refresh"
        retainedCount={1}
        action={
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Try again
          </Button>
        }
      >
        {panel}
      </PartialFailureState>
    )
  }
  if (facts === null)
    return (
      <DataEmptyState
        kind="no-data"
        subject="device facts"
        description="This device has not reported facts yet."
      />
    )
  const value = facts.facts
  // A Linux record on a Mac is a server fault; never draw it as Mac posture.
  if ('platform' in value && value.platform === 'linux')
    return (
      <DataErrorState
        subject="device facts"
        unchanged="The report does not match this device's platform."
      />
    )
  const content = (
    <>
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Device inventory</p>
            <h2 className="ui-panel__title">
              {reportedText(
                value.hardware.marketingName ?? value.hardware.modelIdentifier,
                'Device facts',
              )}
            </h2>
          </div>
          <Button
            variant="secondary"
            disabled={state === 'loading'}
            onClick={() => void load()}
          >
            Refresh facts
          </Button>
        </header>
        <p className="fleet-muted">
          Collected{' '}
          <Timestamp value={{ kind: 'rfc3339', value: facts.collectedAt }} />.
        </p>
        <dl className="fleet-summary">
          <SummaryItem
            label="macOS"
            value={`${value.operatingSystem.version} (${value.operatingSystem.build})`}
          />
          <SummaryItem
            label="Model"
            value={reportedText(value.hardware.modelIdentifier)}
          />
          <SummaryItem
            label="Architecture"
            value={value.hardware.architecture}
          />
          <SummaryItem
            label="Homebrew prefixes"
            value={homebrewPrefixText(value)}
          />
          <SummaryItem
            label="Command Line Tools"
            value={commandLineToolsText(value)}
          />
          <SummaryItem label="Chip" value={reportedText(value.hardware.chip)} />
          <SummaryItem
            label="Serial number"
            value={reportedText(value.hardware.serialNumber)}
          />
          <SummaryItem
            label="Memory"
            value={formatDeviceBytes(value.hardware.physicalMemoryBytes)}
          />
          <SummaryItem
            label="Storage"
            value={`${formatDeviceBytes(value.hardware.storageFreeBytes)} free of ${formatDeviceBytes(value.hardware.storageCapacityBytes)}`}
          />
          <SummaryItem
            label="Last boot"
            value={
              value.runtime.lastBootAt === null ? (
                'Not reported'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: value.runtime.lastBootAt }}
                />
              )
            }
          />
          <SummaryItem
            label="Locale / time zone"
            value={`${reportedText(value.runtime.locale)} / ${reportedText(value.runtime.timeZone)}`}
          />
        </dl>
      </Panel>
      <Panel>
        <section
          className="fleet-posture"
          aria-labelledby="endpoint-posture-title"
        >
          <header className="fleet-section__header">
            <div>
              <h3 id="endpoint-posture-title" className="fleet-section__title">
                Security posture
              </h3>
              <p className="fleet-muted">
                Reported by the device. BrewMDM does not enforce these settings.
              </p>
            </div>
          </header>
          <div className="fleet-posture__grid">
            <PostureItem
              label="SIP"
              value={factBoolean(
                value.security.systemIntegrityProtectionEnabled,
              )}
              healthy={value.security.systemIntegrityProtectionEnabled}
            />
            <PostureItem
              label="FileVault"
              value={factBoolean(value.security.fileVaultEnabled)}
              healthy={value.security.fileVaultEnabled}
            />
            <PostureItem
              label="Gatekeeper"
              value={factBoolean(value.security.gatekeeperEnabled)}
              healthy={value.security.gatekeeperEnabled}
            />
            <PostureItem
              label="Firewall"
              value={factBoolean(value.security.firewallEnabled)}
              healthy={value.security.firewallEnabled}
            />
            <PostureItem
              label="Secure Boot"
              value={value.security.secureBoot ?? 'Not reported'}
              healthy={value.security.secureBoot === 'full'}
            />
            <PostureItem
              label="XProtect version"
              value={reportedText(value.security.xprotectVersion)}
              healthy={value.security.xprotectVersion !== null}
            />
          </div>
        </section>
      </Panel>
      <Panel>
        <section aria-labelledby="daemon-privacy-grants-title">
          <header className="fleet-section__header">
            <div>
              <h3
                id="daemon-privacy-grants-title"
                className="fleet-section__title"
              >
                Daemon privacy grants
              </h3>
              <p className="fleet-muted">
                Reported by the device. An undetermined result means the probe
                could not decide; it is different from a grant that was not
                collected.
              </p>
            </div>
          </header>
          {value.security.daemonPrivacyGrants === undefined ? (
            <p className="fleet-muted">Not collected by this device.</p>
          ) : (
            <dl className="fleet-summary">
              <SummaryItem
                label="Full Disk Access"
                value={privacyGrantPresentation(
                  value.security.daemonPrivacyGrants.fullDiskAccess,
                )}
              />
              <SummaryItem
                label="App Management"
                value={privacyGrantPresentation(
                  value.security.daemonPrivacyGrants.appManagement,
                )}
              />
            </dl>
          )}
        </section>
      </Panel>
    </>
  )
  if (state === 'failed')
    return (
      <PartialFailureState
        missing="Device facts refresh"
        retainedCount={1}
        action={
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Try again
          </Button>
        }
      >
        {content}
      </PartialFailureState>
    )
  return content
}

export function privacyGrantPresentation(
  value: 'granted' | 'denied' | 'undetermined',
): string {
  if (value === 'undetermined') return 'Undetermined'
  return value === 'granted' ? 'Granted' : 'Denied'
}

export function MDMDevicePanel({
  deviceId,
  mayRevealFileVault,
}: {
  readonly deviceId: string
  readonly mayRevealFileVault: boolean
}) {
  const session = useCapabilities()
  const mayReadCommands = session.hasCapability('fleet.read')
  const [value, setValue] = useState<MDMDeviceRead | null>(null)
  const [state, setState] = useState<LoadState>('loading')
  const generation = useRef(0)
  const load = useCallback(async () => {
    const request = ++generation.current
    try {
      const loaded = await ownerApi.getDeviceMDM(deviceId)
      if (request !== generation.current) return
      setValue(loaded)
      setState('ready')
    } catch {
      if (request !== generation.current) return
      setState('failed')
    }
  }, [deviceId])
  const invalidateRequests = useCallback(() => {
    generation.current++
  }, [])
  useEffect(() => {
    let cancelled = false
    void Promise.resolve().then(() => {
      if (!cancelled) void load()
    })
    return () => {
      cancelled = true
      invalidateRequests()
    }
  }, [invalidateRequests, load])
  if (state === 'loading' && value === null)
    return <DataLoadingState label="Loading MDM provider facts" rows={3} />
  if (state === 'failed' && value === null)
    return (
      <DataErrorState
        subject="MDM provider facts"
        unchanged="The device facts already shown remain available."
      />
    )
  if (value === null) return null
  if (value.deviceId !== deviceId)
    return <DataLoadingState label="Loading MDM provider facts" rows={3} />
  const mdm = value.mdm
  const enrolmentId = correlatedMDMEnrolmentId(mdm)
  return (
    <Panel>
      <section aria-labelledby="mdm-provider-title">
        <header className="fleet-section__header">
          <div>
            <h3 id="mdm-provider-title" className="fleet-section__title">
              MDM provider
            </h3>
            <p className="fleet-muted">
              A link connects the agent to an MDM enrolment. It does not prove
              who owns the Mac.
            </p>
          </div>
          <Button
            variant="secondary"
            disabled={state === 'loading'}
            onClick={() => {
              setState('loading')
              void load()
            }}
          >
            Refresh MDM
          </Button>
          {enrolmentId !== null && (
            <Button
              variant="secondary"
              href={`/devices/enrolments/${encodeURIComponent(enrolmentId)}`}
            >
              Open MDM device record
            </Button>
          )}
          {consoleLinkVisible('mdm-enrolments', session) ? (
            <Button variant="secondary" href={consoleHref('mdm-enrolments')}>
              Review uncorrelated enrolments
            </Button>
          ) : null}
        </header>
        {mdm.conflictingReport ? (
          <p>
            Conflicting report. This agent reports the serial number of a Mac
            already linked to another agent. The confirmed link stays in place.
          </p>
        ) : mdm.status === 'unavailable' ? (
          <p className="fleet-muted">
            No MDM provider snapshot is available for this device.
          </p>
        ) : (
          <dl className="fleet-summary">
            <SummaryItem
              label="Model"
              value={reportedText(mdm.modelIdentifier)}
            />
            <SummaryItem
              label="Operating system"
              value={reportedText(mdm.operatingSystem)}
            />
            <SummaryItem
              label="OS version"
              value={reportedText(mdm.osVersion)}
            />
            <SummaryItem
              label="Platform support"
              value={
                mdm.supportFlags.some(
                  (flag) => flag.code === 'unsupported_os_floor',
                )
                  ? 'Unsupported - requires macOS 27.0 or later'
                  : 'Supported'
              }
            />
            <SummaryItem
              label="Agent link"
              value={mdmCorrelationPresentation(
                mdm.correlation?.status ?? 'uncorrelated',
              )}
            />
            {mdm.correlationAuthor === undefined ? null : (
              <SummaryItem
                label="Latest manual correlation by"
                value={correlationAuthorLabel(mdm.correlationAuthor)}
              />
            )}
          </dl>
        )}
        {mdm.fileVault ? (
          <section aria-labelledby="filevault-verdict-title">
            <h4 id="filevault-verdict-title">FileVault recovery custody</h4>
            <p>
              {mdm.fileVault.state === 'escrow_unusable' &&
              mdm.fileVault.lastRejectionReason === 'escrow_capacity_exceeded'
                ? 'Escrow anomaly unresolved: this Mac reported a key that was not stored'
                : mdm.fileVault.state.replaceAll('_', ' ')}{' '}
              -{' '}
              {mdm.fileVault.recoverable
                ? 'Recovery key confirmed on the current enrolment'
                : 'Not verified recoverable'}
            </p>
            <p>
              Anomaly: {mdm.fileVault.anomalyOpen ? 'open' : 'none'}; revealed
              since rotation:{' '}
              {mdm.fileVault.revealedSinceRotation ? 'yes' : 'no'}
            </p>
            <p>
              Scheduled key rotation:{' '}
              {mdm.fileVault.rotationIntervalMonths === null
                ? 'off'
                : `every ${mdm.fileVault.rotationIntervalMonths} ${mdm.fileVault.rotationIntervalMonths === 1 ? 'month' : 'months'}`}
              {mdm.fileVault.nextRotationDueAt === null ? null : (
                <>
                  ; next due{' '}
                  <Timestamp
                    value={{
                      kind: 'rfc3339',
                      value: mdm.fileVault.nextRotationDueAt,
                    }}
                  />
                  {mdm.fileVault.rotationOverdue ? ' (overdue)' : null}
                </>
              )}
            </p>
            <FileVaultRotationAction
              key={deviceId}
              action={mdm.fileVaultRotation}
              enrolmentId={enrolmentId}
              mayReadCommands={mayReadCommands}
              refreshing={state !== 'ready'}
              onRefresh={load}
            />
            <FileVaultRecoverySettingsLink
              mdm={mdm}
              mayReveal={mayRevealFileVault}
            />
            {mdm.fileVault.anomalyOpen ? (
              <p>
                An Owner may resolve an anomaly after confirming how many held
                recovery keys will be destroyed. No key reveal is available
                here.
              </p>
            ) : null}
          </section>
        ) : null}
        <MDMProfileList profiles={mdm.profiles} />
        {value.agent === null ? null : <MDMAgentFacts agent={value.agent} />}
      </section>
    </Panel>
  )
}

function MDMProfileList({
  profiles,
}: {
  readonly profiles: MDMDeviceRead['mdm']['profiles']
}) {
  return (
    <>
      <h4 className="fleet-section__title">MDM-reported installed profiles</h4>
      {profiles.status === 'unavailable' ? (
        <p className="fleet-muted">
          The MDM provider has not returned a ProfileList result.
        </p>
      ) : profiles.items.length === 0 ? (
        <p className="fleet-muted">
          The MDM provider reported no installed profiles.
        </p>
      ) : (
        <dl className="fleet-summary">
          {profiles.items.map((profile) => (
            <SummaryItem
              key={`${profile.identifier}:${profile.uuid}`}
              label={reportedText(profile.displayName, profile.identifier)}
              value={`${profileSourcePresentation(profile.source)} · ${profile.managed ? 'Managed' : 'Unmanaged'}`}
            />
          ))}
        </dl>
      )}
    </>
  )
}

function MDMAgentFacts({
  agent,
}: {
  readonly agent: NonNullable<MDMDeviceRead['agent']>
}) {
  return (
    <>
      <h4 className="fleet-section__title">
        MDM facts attributed to this device
      </h4>
      <p className="fleet-muted">
        Collected{' '}
        <Timestamp value={{ kind: 'rfc3339', value: agent.collectedAt }} />.
      </p>
      <h5 className="fleet-section__title">Installed profiles</h5>
      {agent.profiles.status === 'unavailable' ? (
        <p className="fleet-muted">
          Installed profiles were not collected by this device.
        </p>
      ) : agent.profiles.items.length === 0 ? (
        <p className="fleet-muted">
          No installed configuration profiles were reported.
        </p>
      ) : (
        <dl className="fleet-summary">
          {agent.profiles.items.map((profile) => (
            <SummaryItem
              key={`${profile.identifier}:${profile.uuid}`}
              label={reportedText(profile.displayName, profile.identifier)}
              value={profileSourcePresentation(profile.source)}
            />
          ))}
        </dl>
      )}
      <h5 className="fleet-section__title">Daemon privacy grants</h5>
      {agent.privacyGrants.status === 'not-collected' ? (
        <p className="fleet-muted">Not collected by this device.</p>
      ) : (
        <dl className="fleet-summary">
          <SummaryItem
            label="Full Disk Access"
            value={privacyGrantPresentation(
              agent.privacyGrants.fullDiskAccess ?? 'undetermined',
            )}
          />
          <SummaryItem
            label="App Management"
            value={privacyGrantPresentation(
              agent.privacyGrants.appManagement ?? 'undetermined',
            )}
          />
        </dl>
      )}
    </>
  )
}

export function mdmCorrelationPresentation(
  value: 'verified' | 'high' | 'uncorrelated' | 'conflict',
): string {
  if (value === 'verified') return 'Verified'
  if (value === 'high') return 'Suggested link'
  if (value === 'conflict') return 'Conflict'
  return 'Uncorrelated'
}

export function profileSourcePresentation(
  value: 'raw_upload' | 'enrolment' | 'other',
): string {
  if (value === 'raw_upload') return 'Raw upload'
  if (value === 'enrolment') return 'Enrolment'
  return 'Other'
}

export function DeviceUpdateStatus({
  deviceId,
}: {
  readonly deviceId: string
}) {
  const [assignment, setAssignment] = useState<DeviceUpdateAssignmentV1 | null>(
    null,
  )
  const [failed, setFailed] = useState(false)
  useEffect(() => {
    let active = true
    void releasesApi
      .getDeviceUpdateAssignment(deviceId)
      .then((value) => {
        if (active) setAssignment(value)
      })
      .catch(() => {
        if (active) setFailed(true)
      })
    return () => {
      active = false
    }
  }, [deviceId])
  if (failed)
    return (
      <DataErrorState
        subject="agent update status"
        unchanged="Refresh this device to retry."
      />
    )
  if (assignment === null)
    return (
      <Panel>
        <header className="ui-panel__header">
          <div className="ui-panel__heading">
            <p className="ui-panel__eyebrow">Agent update</p>
            <h2 className="ui-panel__title">No attributed assignment</h2>
          </div>
        </header>
      </Panel>
    )
  const cause = assignment.failureCause ?? assignment.lastRefusalCause
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Agent update</p>
          <h2 className="ui-panel__title">
            {assignment.version} · {assignment.state}
          </h2>
        </div>
      </header>
      <dl className="fleet-summary">
        <SummaryItem label="Ring" value={assignment.ring} />
        <SummaryItem
          label="Terminal stage"
          value={
            assignment.failureStage === null
              ? 'None'
              : failureCausePresentation(assignment.failureStage)
          }
        />
        <SummaryItem
          label="Terminal failure"
          value={
            assignment.failureCause === null
              ? 'None'
              : failureCausePresentation(assignment.failureCause)
          }
        />
        <SummaryItem
          label="Last refusal stage"
          value={
            assignment.lastRefusalStage === null
              ? 'None'
              : failureCausePresentation(assignment.lastRefusalStage)
          }
        />
        <SummaryItem
          label="Last refusal"
          value={
            assignment.lastRefusalCause === null
              ? 'None'
              : failureCausePresentation(assignment.lastRefusalCause)
          }
        />
        <SummaryItem
          label="Refusal count"
          value={String(assignment.refusalCount)}
        />
        <SummaryItem
          label="Diagnosis"
          value={
            assignment.state === 'assigned' && assignment.refusalCount > 0
              ? `Stuck: ${cause === null ? 'refusal reported' : failureCausePresentation(cause)}`
              : assignment.state === 'assigned'
                ? 'Quiet: no refusal reported'
                : 'Terminal or staged assignment'
          }
        />
      </dl>
    </Panel>
  )
}

const linuxSecurityLabels: Readonly<Record<string, string>> = {
  enabled: 'Enabled',
  disabled: 'Disabled',
  'not-uefi': 'Not a UEFI system',
  none: 'None',
  integrity: 'Integrity',
  confidentiality: 'Confidentiality',
  enforcing: 'Enforcing',
  permissive: 'Permissive',
  'not-active': 'Not active',
  'dm-crypt': 'Encrypted (dm-crypt)',
  unknown: 'Unknown',
}

function linuxRecord(facts: DeviceFacts | null): LinuxDeviceFactsRecord | null {
  const value = facts?.facts
  return value !== undefined &&
    'platform' in value &&
    value.platform === 'linux'
    ? value
    : null
}

function LinuxDeviceFactsPanel({
  value,
  refreshing,
  onRefresh,
}: {
  readonly value: LinuxDeviceFactsRecord | null
  readonly refreshing: boolean
  readonly onRefresh: () => void
}) {
  return (
    <Panel>
      <header className="ui-panel__header">
        <div className="ui-panel__heading">
          <p className="ui-panel__eyebrow">Device inventory</p>
          <h2 className="ui-panel__title">Device facts</h2>
        </div>
        <Button variant="secondary" disabled={refreshing} onClick={onRefresh}>
          Refresh facts
        </Button>
      </header>
      {value === null ? (
        <p className="fleet-muted">
          Distribution, version and architecture are not available for this
          device yet.
        </p>
      ) : (
        <p className="fleet-muted">
          Collected{' '}
          <Timestamp value={{ kind: 'rfc3339', value: value.collectedAt }} />.
        </p>
      )}
      <dl className="fleet-summary">
        <SummaryItem label="Platform" value="Linux" />
        <SummaryItem label="Homebrew prefix" value={linuxHomebrewPrefix} />
        {value === null ? null : (
          <>
            <SummaryItem
              label="Distribution"
              value={reportedText(value.operatingSystem.distributionId)}
            />
            <SummaryItem
              label="Distribution version"
              value={reportedText(value.operatingSystem.version)}
            />
            <SummaryItem
              label="Kernel"
              value={value.operatingSystem.kernelRelease}
            />
            <SummaryItem
              label="Uptime at collection"
              value={
                value.runtime.uptimeSeconds === null
                  ? 'Not reported'
                  : humanDuration(value.runtime.uptimeSeconds)
              }
            />
            <SummaryItem
              label="Last boot"
              value={
                value.runtime.lastBootAt === null ? (
                  'Not reported'
                ) : (
                  <Timestamp
                    value={{ kind: 'rfc3339', value: value.runtime.lastBootAt }}
                  />
                )
              }
            />
            <SummaryItem
              label="Architecture"
              value={value.hardware.architecture}
            />
            <SummaryItem
              label="Model"
              value={reportedText(value.hardware.modelIdentifier)}
            />
            <SummaryItem
              label="Chip"
              value={reportedText(value.hardware.chip)}
            />
            <SummaryItem
              label="Memory"
              value={formatDeviceBytes(value.hardware.physicalMemoryBytes)}
            />
            <SummaryItem
              label="Free storage"
              value={formatDeviceBytes(value.hardware.storageFreeBytes)}
            />
            <SummaryItem
              label="UEFI Secure Boot"
              value={linuxSecurityLabels[value.security.uefiSecureBoot]}
            />
            <SummaryItem
              label="Kernel lockdown"
              value={linuxSecurityLabels[value.security.kernelLockdown]}
            />
            <SummaryItem
              label="SELinux"
              value={linuxSecurityLabels[value.security.selinux]}
            />
            <SummaryItem
              label="AppArmor"
              value={linuxSecurityLabels[value.security.appArmor]}
            />
            <SummaryItem
              label="Root volume"
              value={linuxSecurityLabels[value.security.rootVolumeEncryption]}
            />
          </>
        )}
        <SummaryItem label="Serial number" value="Not applicable" />
        <SummaryItem label="Apple security posture" value="Not applicable" />
      </dl>
    </Panel>
  )
}

function UbuntuSecurityUpdatesPanel({
  deviceId,
  report,
}: {
  readonly deviceId: string
  readonly report: UbuntuSecurityUpdates | null
}) {
  const fallback =
    report?.state === 'complete' ? (
      <UbuntuUpdateObservation report={report} />
    ) : (
      <p className="fleet-muted">
        {report === null
          ? 'Not reported'
          : report.state === 'stale'
            ? 'Stale'
            : 'Unavailable'}
      </p>
    )
  return (
    <section aria-label="Ubuntu security updates">
      <Panel as="div">
        <header className="ui-panel__header">
          <h2 className="ui-panel__title">Ubuntu security updates</h2>
        </header>
        <UbuntuSecurityUpdateActions deviceId={deviceId} fallback={fallback} />
      </Panel>
    </section>
  )
}

const eligibilityLabels = {
  eligible: 'Eligible',
  held: 'Held',
  blocked: 'Blocked',
}

function UbuntuUpdateObservation({
  report,
}: {
  readonly report: Extract<UbuntuSecurityUpdates, { state: 'complete' }>
}) {
  // Index expiry is exclusive. The observation is still valid at the age limit.
  const staleAt = Math.min(
    Date.parse(report.indexExpiresAt),
    Date.parse(report.observedAt) +
      ubuntuLimits.maximumAssessmentAgeSeconds * 1000 +
      1,
  )
  const subscribe = useCallback(
    (check: () => void) => {
      const remaining = staleAt - Date.now()
      if (remaining <= 0) return () => {}
      const timer = window.setTimeout(check, remaining)
      document.addEventListener('visibilitychange', check)
      return () => {
        window.clearTimeout(timer)
        document.removeEventListener('visibilitychange', check)
      }
    },
    [staleAt],
  )
  const expired = () => Date.now() >= staleAt
  const stale = useSyncExternalStore(subscribe, expired, expired)
  return (
    <>
      <p className="fleet-muted">
        Observed{' '}
        <time className="ui-machine-value" dateTime={report.observedAt}>
          {report.observedAt.replace('T', ' ').replace('Z', ' UTC')}
        </time>
      </p>
      {stale ? (
        <p>Stale</p>
      ) : report.updates.length === 0 ? (
        <p>No updates</p>
      ) : (
        <Table
          caption="Security updates for installed Ubuntu packages"
          columns={[
            { key: 'name', header: 'Package', render: (row) => row.name },
            {
              key: 'architecture',
              header: 'Package architecture',
              render: (row) => row.architecture,
            },
            {
              key: 'installed',
              header: 'Installed version',
              render: (row) => row.installed,
            },
            {
              key: 'candidate',
              header: 'Candidate version',
              render: (row) => row.candidate,
            },
            {
              key: 'eligibility',
              header: 'Eligibility',
              render: (row) => eligibilityLabels[row.eligibility],
            },
          ]}
          rows={report.updates}
          rowKey={(row) => `${row.name}:${row.architecture}`}
          layout="cards"
          density="dense"
        />
      )}
    </>
  )
}
