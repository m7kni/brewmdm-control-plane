import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { Popover, PopoverContent, PopoverTrigger } from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import {
  OwnerApiError,
  type DeviceSummary,
  type MDMDeclarativeChannel,
  type MDMDeviceRead,
  type OwnerApiClient,
} from '../../admin-api'
import type { AuthClient, SessionRole } from '../../auth-client'
import type { ConsoleCapability } from '../../auth/CapabilityContext'
import { Button, ConfirmWithBlastRadius, Panel } from '../../components'
import { DeviceRevocationControl } from '../../device-actions'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import type { EnrolmentQueueRequests } from '../device-record/paired-enrolment-write'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'
import {
  queueDeclarativeSync,
  unknownSyncOutcome,
} from '../mdm-enrolments/mdm-queue-outcome'
import { RunScriptOnDeviceAction } from '../managed-scripts/DeviceScriptRunsSection'
import { readCSRFCookie } from '../../lib/csrf-cookie'
import { LinkedEnrolmentActions } from './linked-enrolment-actions'

export type RemoteOperationFailure =
  | { readonly kind: 'refused'; readonly message: string }
  | { readonly kind: 'unknown' }

// Only a lost or malformed answer can hide a queued command. A status below 500
// is the server saying it did not queue.
export function remoteOperationFailure(error: unknown): RemoteOperationFailure {
  if (!(error instanceof ConsoleAPIError)) return { kind: 'unknown' }
  const cause = error.cause
  if (cause.kind !== 'http-status' || cause.status >= 500)
    return { kind: 'unknown' }
  return { kind: 'refused', message: consoleAPIErrorMessage(error) }
}

export interface DeviceActionsMenuProps {
  readonly deviceId: string
  readonly deviceName: string
  readonly platform: DeviceSummary['platform']
  readonly authorityStatus?: DeviceSummary['authorityStatus']
  readonly retiredAt?: string | null
  readonly role: SessionRole
  readonly administrativeAuthority: boolean
  readonly hasCapability: (capability: ConsoleCapability) => boolean
  readonly deviceGroupScoped?: boolean
  readonly appleMDMDisabled?: boolean
  readonly refreshing: boolean
  readonly onRefresh: () => void
  readonly onRevoked: () => void
  readonly client: AuthClient
  readonly api: OwnerApiClient
  readonly queueRequests?: EnrolmentQueueRequests
}

export function DeviceActionsMenu({
  deviceId,
  deviceName,
  platform,
  authorityStatus = 'active',
  retiredAt = null,
  role,
  administrativeAuthority,
  hasCapability,
  deviceGroupScoped = false,
  appleMDMDisabled = false,
  refreshing,
  onRefresh,
  onRevoked,
  client,
  api,
  queueRequests,
}: DeviceActionsMenuProps) {
  const [open, setOpen] = useState(false)
  const [opened, setOpened] = useState(false)
  // Each Refresh device also re-reads what the MDM channel offers.
  const [mdmAttempt, setMDMAttempt] = useState(0)
  const refreshMDM = useCallback(
    () => setMDMAttempt((current) => current + 1),
    [],
  )
  // Sync, Setup Assistant release and revocation need an administrative preset.
  // Linux has no MDM channel. Its formula controls live on the Software tab.
  const linux = platform === 'linux'
  const showMDMFleetChange =
    !linux &&
    !appleMDMDisabled &&
    (administrativeAuthority ||
      (platform === 'macos' && hasCapability('mdm.remote-operations')))
  const canRunScript =
    platform === 'macos' &&
    hasCapability('scripts.run') &&
    (!deviceGroupScoped || hasCapability('fleet.read'))
  const showFleetChange = showMDMFleetChange || canRunScript
  const canDiscoverInventory =
    !appleMDMDisabled &&
    platform === 'macos' &&
    hasCapability('operations.create')
  const allowDestructive = hasCapability('device.destructive')
  const allowRetirement = hasCapability('identity.manage')
  const allowLostMode = hasCapability('mdm.lost-mode.manage')
  const showLinkedActions =
    !linux &&
    !appleMDMDisabled &&
    authorityStatus === 'active' &&
    (allowDestructive || allowRetirement || allowLostMode)
  const { read, outcome } = useDeviceMDMRead(
    api,
    deviceId,
    mdmAttempt,
    opened && (showMDMFleetChange || canDiscoverInventory || showLinkedActions),
  )
  const inventoryEnrolmentId =
    open && canDiscoverInventory && outcome === 'read' && read !== null
      ? verifiedInventoryEnrolmentId(read.mdm)
      : null
  // A link inside the record leaves this page mounted, so the menu that
  // covers its destination closes itself.
  const close = () => setOpen(false)
  const trigger = useRef<HTMLButtonElement>(null)
  // The host element is created once, with the state, so no effect has to set it.
  // Server rendering has no document and never opens the popover, so it stays null there.
  const [content] = useState<HTMLDivElement | null>(() =>
    typeof document === 'undefined' ? null : document.createElement('div'),
  )
  // Keep the action subtree mounted while the popover's own portal is closed.
  // In particular, an uncertain remote-operation outcome must survive reopening.
  const attachContent = useCallback(
    (host: HTMLDivElement | null) => {
      if (host && content) host.appendChild(content)
    },
    [content],
  )
  // Confirmations render into the body, outside the popover, so a press on
  // their backdrop is an outside press to the popover. While any confirmation
  // is open (or just closed by this very event) the popover stays put: the
  // press cancels the confirmation and nothing else.
  const confirmations = useRef(new Map<string, number | null>())
  const setConfirmation = useCallback((key: string, isOpen: boolean) => {
    const pending = confirmations.current.get(key)
    if (pending) window.clearTimeout(pending)
    if (isOpen) confirmations.current.set(key, null)
    else if (confirmations.current.has(key))
      confirmations.current.set(
        key,
        window.setTimeout(() => confirmations.current.delete(key), 0),
      )
  }, [])
  const onRevokeConfirmation = useCallback(
    (isOpen: boolean) => setConfirmation('revoke', isOpen),
    [setConfirmation],
  )
  const onRemoteConfirmation = useCallback(
    (isOpen: boolean) => setConfirmation('remote', isOpen),
    [setConfirmation],
  )
  const onScriptConfirmation = useCallback(
    (isOpen: boolean) => setConfirmation('script', isOpen),
    [setConfirmation],
  )
  const onLinkedConfirmation = useCallback(
    (isOpen: boolean) => setConfirmation('linked-mdm', isOpen),
    [setConfirmation],
  )
  return (
    <Popover
      open={open}
      onOpenChange={(next) => {
        if (!next && confirmations.current.size > 0) return
        if (next) {
          if (opened && (canDiscoverInventory || showLinkedActions))
            refreshMDM()
          setOpened(true)
        }
        setOpen(next)
      }}
    >
      <PopoverTrigger
        ref={trigger}
        className={actionClassName({ variant: 'outline' })}
      >
        Actions
      </PopoverTrigger>
      <PopoverContent
        align="end"
        className="w-96 max-w-[calc(100vw-2rem)] max-h-[var(--available-height)] overflow-y-auto"
      >
        <div ref={attachContent} />
      </PopoverContent>
      {opened && content
        ? createPortal(
            <div role="region" aria-label="Device actions">
              <Panel>
                <section aria-label="Safe actions">
                  <h2 className="fleet-section__title">Safe</h2>
                  <div className="fleet-actions">
                    <Button
                      variant="secondary"
                      disabled={refreshing}
                      onClick={() => {
                        onRefresh()
                        refreshMDM()
                      }}
                    >
                      {refreshing ? 'Refreshing device…' : 'Refresh device'}
                    </Button>
                    {linux && hasCapability('operations.create') ? (
                      <Button
                        variant="secondary"
                        href={deviceRecordHref('agent', deviceId, 'software')}
                        onClick={close}
                      >
                        Manage formulae
                      </Button>
                    ) : null}
                    {hasCapability('policy.read') ? (
                      <Button
                        variant="secondary"
                        href={`/devices/${encodeURIComponent(deviceId)}/effective-policy`}
                        onClick={close}
                      >
                        Explain effective policy
                      </Button>
                    ) : null}
                    {!linux &&
                    !appleMDMDisabled &&
                    hasCapability('fleet.read') ? (
                      <>
                        <Button
                          variant="secondary"
                          href={`/devices/${encodeURIComponent(deviceId)}/effective-configuration`}
                          onClick={close}
                        >
                          Effective configuration
                        </Button>
                        <Button
                          variant="secondary"
                          href={`/devices/${encodeURIComponent(deviceId)}?tab=configuration&section=declarations`}
                          onClick={close}
                        >
                          Review MDM declarations
                        </Button>
                      </>
                    ) : null}
                  </div>
                </section>
                {inventoryEnrolmentId !== null ||
                (!linux && hasCapability('operations.create')) ? (
                  <section aria-label="Queued commands">
                    <h2 className="fleet-section__title">Queued commands</h2>
                    <div className="fleet-actions">
                      {inventoryEnrolmentId !== null ? (
                        <InventoryRequestLink
                          key={inventoryEnrolmentId}
                          api={api}
                          enrolmentId={inventoryEnrolmentId}
                          onFollow={close}
                        />
                      ) : null}
                      {!linux && hasCapability('operations.create') ? (
                        <Button
                          variant="secondary"
                          href={`/activity?create=1&targetEndpointId=${encodeURIComponent(deviceId)}`}
                          onClick={close}
                        >
                          Run operation
                        </Button>
                      ) : null}
                    </div>
                  </section>
                ) : null}
                {showFleetChange ? (
                  <section aria-label="Fleet change">
                    <h2 className="fleet-section__title">Fleet change</h2>
                    {canRunScript ? (
                      <div className="fleet-actions">
                        <RunScriptOnDeviceAction
                          deviceId={deviceId}
                          deviceName={deviceName}
                          portal
                          onConfirmationOpenChange={onScriptConfirmation}
                        />
                      </div>
                    ) : null}
                    {showMDMFleetChange ? (
                      <MDMActions
                        key={deviceId}
                        deviceId={deviceId}
                        deviceName={deviceName}
                        api={api}
                        read={read}
                        queueRequests={queueRequests}
                        outcome={outcome}
                        onRetry={refreshMDM}
                        administrativeAuthority={administrativeAuthority}
                        hasCapability={hasCapability}
                        onConfirmationOpenChange={onRemoteConfirmation}
                      />
                    ) : null}
                  </section>
                ) : null}
                {showLinkedActions ? (
                  <LinkedEnrolmentActions
                    deviceId={deviceId}
                    deviceName={deviceName}
                    mdm={outcome === 'read' ? (read?.mdm ?? null) : null}
                    pending={outcome === null}
                    failed={outcome === 'failed'}
                    api={api}
                    allowDestructive={allowDestructive}
                    allowRetirement={allowRetirement}
                    allowLostMode={allowLostMode}
                    canBrowse={
                      !deviceGroupScoped && hasCapability('fleet.read')
                    }
                    onFollow={close}
                    onRetry={refreshMDM}
                    onConfirmationOpenChange={onLinkedConfirmation}
                  />
                ) : null}
                {administrativeAuthority ||
                (role !== 'auditor' && role !== 'custom') ? (
                  <section aria-label="Destructive actions">
                    <h2 className="fleet-section__title">Destructive</h2>
                    {authorityStatus === 'revoked' ? (
                      <p className="fleet-muted">
                        Device authority is already revoked. Use{' '}
                        {retiredAt !== null
                          ? 'Erase retired device data'
                          : 'Erase device data'}{' '}
                        to permanently delete collected device data.
                      </p>
                    ) : administrativeAuthority ? (
                      <DeviceRevocationControl
                        client={client}
                        deviceId={deviceId}
                        deviceName={deviceName}
                        onRevoked={onRevoked}
                        portalConfirmation
                        onConfirmationOpenChange={onRevokeConfirmation}
                      />
                    ) : (
                      <>
                        <Button variant="destructive" disabled>
                          Revoke device authority
                        </Button>
                        <p className="fleet-muted">
                          Only an Owner or Admin can revoke device authority.
                        </p>
                      </>
                    )}
                  </section>
                ) : null}
                <Button
                  variant="outline"
                  onClick={() => {
                    setOpen(false)
                    trigger.current?.focus()
                  }}
                >
                  Close actions
                </Button>
              </Panel>
            </div>,
            content,
          )
        : null}
    </Popover>
  )
}

/** A deployment may have a likely match without a verified binding. */
export function verifiedInventoryEnrolmentId(
  mdm: MDMDeviceRead['mdm'],
): string | null {
  return mdm.correlation?.status === 'verified'
    ? correlatedMDMEnrolmentId(mdm)
    : null
}

function InventoryRequestLink({
  api,
  enrolmentId,
  onFollow,
}: {
  readonly api: OwnerApiClient
  readonly enrolmentId: string
  readonly onFollow: () => void
}) {
  const [offered, setOffered] = useState(false)
  useEffect(() => {
    let active = true
    void api.getMDMEnrolment(enrolmentId).then(
      (detail) => {
        if (active)
          setOffered(
            detail.enrolment.platform === 'macos' &&
              detail.actions.some(
                ({ action, available }) => action === 'inventory' && available,
              ),
          )
      },
      () => {
        if (active) setOffered(false)
      },
    )
    return () => {
      active = false
    }
  }, [api, enrolmentId])
  return offered ? (
    <Button
      variant="secondary"
      href={deviceRecordHref('enrolment', enrolmentId, 'overview')}
      onClick={onFollow}
    >
      Request MDM inventory
    </Button>
  ) : null
}

const remoteActions = [
  ['RestartDevice', 'Restart device'],
  ['ShutDownDevice', 'Shut down device'],
  ['EnableRemoteDesktop', 'Enable Remote Desktop'],
  ['DisableRemoteDesktop', 'Disable Remote Desktop'],
  ['UnlockUserAccount', 'Unlock user account'],
  ['DeleteUser', 'Delete user account'],
] as const

// Commands that carry the one local account name the admin enters.
function namesAccount(command: RemoteAction[0]): boolean {
  return command === 'UnlockUserAccount' || command === 'DeleteUser'
}

// DeviceConfigured releases an Automated Device Enrollment device waiting in
// Setup Assistant. It is offered only when the device read says the release is
// available for this exact enrolment; the server re-proves it.
const setupAssistantReleaseAction = [
  'DeviceConfigured',
  'Release from Setup Assistant',
] as const

type RemoteAction =
  (typeof remoteActions)[number] | typeof setupAssistantReleaseAction

type RemoteSelection = {
  readonly action: RemoteAction
  readonly enrolmentId: string
}

type MDMReadOutcome = 'read' | 'absent' | 'failed'
type RemoteAuthority = Pick<DeviceActionsMenuProps, 'hasCapability'> & {
  readonly administrativeAuthority: boolean
}

/** The actions shown and the state of any confirmation on the captured enrolment. */
export function remoteActionsView(
  mdm: MDMDeviceRead['mdm'] | undefined,
  target: MDMDeclarativeChannel | undefined,
  releaseQueued: boolean,
  outcome: MDMReadOutcome | null,
  selected: RemoteSelection | null,
  { administrativeAuthority, hasCapability }: RemoteAuthority,
) {
  const actions: RemoteAction[] = []
  if (target !== undefined) {
    if (
      hasCapability('mdm.remote-operations') &&
      mdm?.status === 'observed' &&
      mdm.supportFlags.length === 0
    ) {
      // Use supervision evidence for this enrolment, not device correlation.
      const supervised =
        target.supervisionKnown === true && target.supervised === true
      actions.push(
        ...remoteActions.filter(
          ([command]) =>
            command === 'RestartDevice' ||
            (hasCapability('device.destructive') &&
              (supervised ||
                (command !== 'EnableRemoteDesktop' &&
                  command !== 'DisableRemoteDesktop' &&
                  command !== 'DeleteUser'))),
        ),
      )
    }
    const release = mdm?.setupAssistantRelease
    if (
      administrativeAuthority &&
      release?.available &&
      release.ade &&
      release.awaitingConfiguration === true &&
      release.enrolmentId === target.enrolmentId &&
      !releaseQueued
    )
      actions.push(setupAssistantReleaseAction)
  }

  if (selected === null) return { actions, confirmation: 'none' } as const
  if (outcome === null) return { actions, confirmation: 'paused' } as const
  const stillEligible =
    outcome === 'read' &&
    selected.enrolmentId === target?.enrolmentId &&
    actions.some(([command]) => command === selected.action[0])
  return {
    actions,
    confirmation: stillEligible ? 'ready' : 'withdrawn',
  } as const
}

/** What the menu says when the MDM read offers nothing to send. */
export function noMDMActionsMessage(deviceChannelCount: number): string {
  if (deviceChannelCount === 0)
    return 'No MDM device channel is linked to this device, so no MDM command is available.'
  if (deviceChannelCount > 1)
    return 'More than one MDM device channel is linked to this device, so no MDM command is offered.'
  return 'The linked MDM device channel accepts no command in its current state.'
}

export function useDeviceMDMRead(
  api: OwnerApiClient,
  deviceId: string,
  attempt: number,
  enabled: boolean,
) {
  const [result, setResult] = useState<{
    readonly attempt: number
    readonly read: MDMDeviceRead | null
    readonly outcome: MDMReadOutcome
  } | null>(null)
  useEffect(() => {
    if (!enabled) return
    let active = true
    void api
      .getDeviceMDM(deviceId)
      .then((value) => {
        if (active) setResult({ attempt, read: value, outcome: 'read' })
      })
      .catch((error: unknown) => {
        if (!active) return
        // A 404 is a server without the MDM read, which no retry changes.
        const absent = error instanceof OwnerApiError && error.status === 404
        // Retain the last read for display, but a remote confirmation
        // requires a successful current read.
        setResult((current) => ({
          attempt,
          read: absent ? null : (current?.read ?? null),
          outcome: absent ? 'absent' : 'failed',
        }))
      })
    return () => {
      active = false
    }
  }, [api, attempt, deviceId, enabled])
  return {
    read: result?.read ?? null,
    outcome: result?.attempt === attempt ? result.outcome : null,
  }
}

function MDMActions({
  deviceId,
  deviceName,
  api,
  read,
  outcome,
  onRetry,
  administrativeAuthority,
  hasCapability,
  onConfirmationOpenChange,
  queueRequests,
}: {
  readonly deviceId: string
  readonly deviceName: string
  readonly api: OwnerApiClient
  readonly read: MDMDeviceRead | null
  readonly outcome: MDMReadOutcome | null
  readonly onRetry: () => void
  readonly onConfirmationOpenChange: (open: boolean) => void
  readonly queueRequests?: EnrolmentQueueRequests
} & RemoteAuthority) {
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [unknownOutcome, setUnknownOutcome] = useState(false)
  const [selected, setSelected] = useState<RemoteSelection | null>(null)
  const [userName, setUserName] = useState('')
  const [releaseQueued, setReleaseQueued] = useState(false)
  const [receipt, setReceipt] = useState<{
    enrolmentId: string
    commandUuid: string
  } | null>(null)
  const [key, setKey] = useState<string | null>(null)
  const [localQueueRequests] = useState<EnrolmentQueueRequests>(() => new Map())
  const requests = queueRequests ?? localQueueRequests
  const [syncStatus, setSyncStatus] = useState<{
    requests: EnrolmentQueueRequests
    enrolmentId: string
    message: string
    commandUuid?: string
  } | null>(null)
  const userInputId = useId()
  const confirming = selected !== null
  useEffect(() => {
    onConfirmationOpenChange(confirming)
    return () => onConfirmationOpenChange(false)
  }, [confirming, onConfirmationOpenChange])
  const channels = read?.mdm.declarative.channels ?? []
  const deviceChannels = channels.filter(
    (channel) => channel.channel === 'device',
  )
  // Never infer an enrolment target from correlation or pick among ambiguous channels.
  const target = deviceChannels.length === 1 ? deviceChannels[0] : undefined
  const syncChannels =
    administrativeAuthority && outcome === 'read' && read?.deviceId === deviceId
      ? channels.filter(
          (channel) =>
            channel.enabled &&
            channel.capabilities === 'advertised' &&
            !channel.preSyncRefusal.refused,
        )
      : []
  const { actions, confirmation } = remoteActionsView(
    read?.mdm,
    target,
    releaseQueued,
    outcome,
    selected,
    { administrativeAuthority, hasCapability },
  )
  const canConfirmRemote = confirmation === 'ready'

  // A pending read pauses confirmation. If it cannot prove the same command
  // is still offered on the same enrolment, discard that consent permanently.
  if (!busy && confirmation === 'withdrawn') {
    setSelected(null)
    setKey(null)
    setUserName('')
    setMessage(
      'The MDM target or its eligibility could not be confirmed. Nothing was queued. Choose the action again if it is still available.',
    )
  }

  const offersNothing = syncChannels.length === 0 && actions.length === 0
  let readMessage = ''
  if (outcome === 'failed') readMessage = 'MDM actions could not be loaded.'
  else if (outcome === 'absent')
    readMessage = 'MDM is not available for this device.'
  else if (read === null) readMessage = 'Loading MDM actions…'
  else if (offersNothing)
    readMessage = noMDMActionsMessage(deviceChannels.length)
  const currentSync =
    syncStatus?.requests === requests &&
    syncChannels.some(
      (channel) => channel.enrolmentId === syncStatus.enrolmentId,
    )
      ? syncStatus
      : null
  const status = [message, currentSync?.message, readMessage]
    .filter(Boolean)
    .join(' ')
  const commandReceipt =
    receipt ??
    (currentSync?.commandUuid && target?.enrolmentId === currentSync.enrolmentId
      ? {
          enrolmentId: currentSync.enrolmentId,
          commandUuid: currentSync.commandUuid,
        }
      : null)
  async function sync(enrolmentId: string) {
    if (
      busy ||
      !syncChannels.some((channel) => channel.enrolmentId === enrolmentId)
    )
      return
    setBusy(true)
    setMessage('')
    setReceipt(null)
    setSyncStatus(null)
    try {
      const result = await queueDeclarativeSync(
        requests,
        enrolmentId,
        (requestKey) => api.syncDeclarativeManagement(enrolmentId, requestKey),
      )
      if (result.kind === 'pending') return
      setSyncStatus({
        requests,
        enrolmentId,
        message:
          result.kind === 'queued'
            ? 'DDM sync queued. This is not proof that the device applied declarations.'
            : result.kind === 'unknown'
              ? unknownSyncOutcome
              : 'DDM sync was not queued. Check your session and channel state before retrying.',
        ...(result.kind === 'queued'
          ? { commandUuid: result.commandUuid }
          : {}),
      })
    } finally {
      setBusy(false)
    }
  }
  function openRemoteConfirmation(action: RemoteAction, enrolmentId: string) {
    setSyncStatus(null)
    setSelected({ action, enrolmentId })
    setKey(crypto.randomUUID())
    setUserName('')
  }
  async function submitRemote() {
    if (
      !canConfirmRemote ||
      selected === null ||
      key === null ||
      busy ||
      unknownOutcome
    )
      return
    const { action, enrolmentId } = selected
    if (namesAccount(action[0]) && userName.trim() === '') {
      setMessage(
        action[0] === 'DeleteUser'
          ? 'Enter the local account name before confirming the deletion.'
          : 'Enter the local account name before confirming the unlock.',
      )
      return
    }
    setBusy(true)
    setMessage('')
    setReceipt(null)
    try {
      const commandUuid = await queueRemoteOperation(
        enrolmentId,
        action[0],
        userName,
        key,
      )
      setReceipt({ enrolmentId, commandUuid })
      if (action[0] === 'DeviceConfigured') setReleaseQueued(true)
      setMessage(
        `${action[1]} queued for ${deviceName}. Queued does not mean executed.`,
      )
      setSelected(null)
      setKey(null)
      setUserName('')
    } catch (error) {
      const failure = remoteOperationFailure(error)
      if (failure.kind === 'unknown') {
        // Keep the original key and do not offer a fresh request after an uncertain outcome.
        setUnknownOutcome(true)
        setSelected(null)
        setMessage(
          'The MDM operation outcome is unknown. Do not send it again. Review command history before taking further action.',
        )
      } else {
        // A definite refusal queued nothing: the next attempt is a new request.
        const label = action[1]
        setSelected(null)
        setKey(null)
        setUserName('')
        setMessage(`${label} was not queued. ${failure.message}`)
      }
    } finally {
      setBusy(false)
    }
  }
  return (
    <section aria-label="MDM actions">
      <p className="fleet-muted">
        The server rechecks your permissions and the device's eligibility.
        Commands are queued, not immediately executed.
      </p>
      {syncChannels.length === 0 ? null : (
        <section aria-label="Queued MDM sync">
          <h3>Queued MDM sync</h3>
          <div className="fleet-actions">
            {syncChannels.map((channel) => (
              <Button
                key={channel.enrolmentId}
                variant="secondary"
                disabled={busy}
                onClick={() => void sync(channel.enrolmentId)}
              >
                DDM sync ({channel.channel} channel)
              </Button>
            ))}
          </div>
        </section>
      )}
      {target == null
        ? null
        : [
            { title: 'Disruptive MDM commands', destructive: false },
            { title: 'Destructive MDM commands', destructive: true },
          ].map(({ title, destructive }) => {
            const group = actions.filter(
              ([command]) => (command === 'DeleteUser') === destructive,
            )
            return group.length === 0 ? null : (
              <section aria-label={title} key={title}>
                <h3>{title}</h3>
                <div className="fleet-actions">
                  {group.map((action) => (
                    <Button
                      key={action[0]}
                      variant={destructive ? 'destructive' : 'secondary'}
                      disabled={busy || unknownOutcome || outcome === 'failed'}
                      onClick={() =>
                        openRemoteConfirmation(action, target.enrolmentId)
                      }
                    >
                      {action[1]}…
                    </Button>
                  ))}
                </div>
              </section>
            )
          })}
      {selected ? (
        <ConfirmWithBlastRadius
          open
          title={
            selected.action[0] === 'DeleteUser'
              ? `Delete a user account on ${deviceName}?`
              : `${selected.action[1]}?`
          }
          actionLabel={selected.action[1]}
          object={{ kind: 'Device', name: deviceName }}
          blastRadius={`Only ${deviceName}, device ID ${deviceId}, on the linked MDM enrolment ${selected.enrolmentId}.`}
          impact={{
            kind: 'irreversible',
            description:
              selected.action[0] === 'DeviceConfigured'
                ? 'Sends DeviceConfigured through MDM. The device leaves the Remote Management pane and continues Setup Assistant.'
                : selected.action[0] === 'DeleteUser'
                  ? deleteUserDescription(userName, deviceName)
                  : `${selected.action[1]} through MDM. This can interrupt work or change remote access.`,
            notUndone:
              selected.action[0] === 'DeleteUser'
                ? 'The console cannot restore a deleted account. Cancelling after the command is queued does not recall it.'
                : 'Cancelling after the command is queued does not recall it.',
          }}
          typedConfirmation={
            selected.action[0] === 'DeleteUser' ? deviceName : undefined
          }
          busy={busy}
          confirmDisabled={
            !canConfirmRemote ||
            (namesAccount(selected.action[0]) && userName.trim() === '')
          }
          portal
          onCancel={() => {
            setSelected(null)
            setKey(null)
            setUserName('')
          }}
          onConfirm={() => void submitRemote()}
        >
          {namesAccount(selected.action[0]) ? (
            <>
              <label htmlFor={userInputId}>Local account name</label>
              <input
                id={userInputId}
                value={userName}
                disabled={busy}
                onChange={(event) => setUserName(event.target.value)}
                autoComplete="off"
              />
            </>
          ) : null}
        </ConfirmWithBlastRadius>
      ) : null}
      {status ? (
        <p role="status" aria-live="polite">
          {status}
          {commandReceipt && (
            <>
              {' '}
              <MDMCommandReceiptLink {...commandReceipt} />
            </>
          )}
        </p>
      ) : null}
      {outcome === 'failed' ? (
        <Button variant="outline" size="sm" onClick={onRetry}>
          Try again
        </Button>
      ) : null}
    </section>
  )
}

/** What the deletion confirmation says, naming the account and the Mac. */
export function deleteUserDescription(
  userName: string,
  deviceName: string,
): string {
  const account = userName.trim()
  return `${account === '' ? 'Deletes the local account you name' : `Deletes the local account "${account}"`} from ${deviceName} through MDM. macOS refuses to delete the last administrator account, and Apple offers no forced deletion on a Mac.`
}

export async function queueRemoteOperation(
  enrolmentId: string,
  command: RemoteAction[0],
  userName: string,
  idempotencyKey: string,
): Promise<string> {
  const csrf = readCSRFCookie(document.cookie)
  if (!csrf) throw ConsoleAPIError.fromHTTPStatus(401)
  let response: Response
  try {
    response = await fetch(
      `/api/v1/mdm/enrolments/${encodeURIComponent(enrolmentId)}/remote-operations`,
      {
        method: 'POST',
        credentials: 'same-origin',
        redirect: 'error',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRF-Token': csrf,
          'Idempotency-Key': idempotencyKey,
        },
        body: JSON.stringify({
          command,
          ...(namesAccount(command) ? { userName: userName.trim() } : {}),
        }),
      },
    )
  } catch (error) {
    throw ConsoleAPIError.fromTransportFailure(error) ?? error
  }
  if (response.status !== 202)
    throw await ConsoleAPIError.fromHTTPResponse(response)
  const requestId = response.headers.get('X-Request-ID')
  let receipt: Record<string, unknown>
  try {
    receipt = (await response.json()) as Record<string, unknown>
  } catch {
    throw ConsoleAPIError.invalidResponse(requestId)
  }
  if (
    receipt.enrolmentId !== enrolmentId ||
    receipt.command !== command ||
    receipt.state !== 'queued' ||
    typeof receipt.commandUuid !== 'string' ||
    !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(
      receipt.commandUuid,
    ) ||
    typeof receipt.requestedAt !== 'string'
  )
    throw ConsoleAPIError.invalidResponse(requestId)
  return receipt.commandUuid
}
