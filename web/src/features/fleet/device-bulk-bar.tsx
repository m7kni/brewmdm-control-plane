import { NativeSelect } from '@m7kni/ui'
import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import { OwnerApiError, type OwnerApiClient } from '../../admin-api'
import type { ConsoleCapability } from '../../auth-client'
import { Button, ConfirmWithBlastRadius, Field } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { stepUpRequiredCode } from '../../lib/step-up'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'
import {
  DestructiveCommandDialog,
  type DestructiveAction,
} from '../mdm-enrolments/destructive-commands'
import {
  deviceNameRequest,
  settingsCommandLimits,
} from '../mdm-enrolments/settings-commands'
import type { AllDevicesRow } from './all-devices-model'
import {
  nativeMDMTarget,
  readMDMInBatches,
  resolveMDMTargets,
  type MDMTarget,
  type MDMTargetCache,
} from './all-devices-sources'
import { queueRemoteOperation } from './device-actions-menu'
import type {
  DeviceGroup,
  DeviceGroupsAPI,
  DeviceGroupRevision,
} from './device-groups-api'
import { groupRevisionSaveFailureMessage } from './device-groups-panel'
import { useAppRemovalReview } from './group-app-removals'
import {
  editableStaticGroup,
  groupRevisionInput,
  groupRosterInput,
  groupRosterKeys,
  groupRosterTarget,
} from './group-roster'
import {
  BulkCommandDeliveryList,
  type BulkCommandReceipt,
} from './bulk-command-delivery'
import { BulkTagActions } from './device-bulk-tags'
import { BulkExclusions, type BulkExcludedDevice } from './bulk-selection'
import { BulkRunScriptAction } from './device-bulk-run-script'
import type { ManagedScriptsApiClient } from '../managed-scripts/managed-scripts-api'
import type { DeviceDetailsClient } from './device-details-api'
import {
  BulkDestructiveDialog,
  type BulkDestructiveTarget,
} from './device-bulk-destructive'
import {
  DeviceRetirementControl,
  retiredDevicesMessage,
} from './device-retirement-control'

export const fleetBulkSelectionLimit = 100
const fleetBulkMDMResultLimit = 250

const fleetCommands = [
  {
    command: 'RestartDevice',
    label: 'Restart',
    permission: 'restart',
    platform: 'macos-or-ios',
  },
  {
    command: 'ShutDownDevice',
    label: 'Shut down',
    permission: 'shutdown',
    platform: 'macos',
  },
  {
    command: 'EnableLostMode',
    label: 'Enable Lost Mode',
    permission: 'lostMode',
    platform: 'ios',
  },
  {
    command: 'DisableLostMode',
    label: 'Disable Lost Mode',
    permission: 'lostMode',
    platform: 'ios',
  },
] as const

type FleetCommand = (typeof fleetCommands)[number]
type FleetMDMRead = Pick<
  OwnerApiClient,
  | 'getDeviceMDMIdentity'
  | 'getMDMEnrolment'
  | 'getMDMCommandHistory'
  | 'queueLostModeCommand'
>

type ReviewedTarget = {
  readonly row: AllDevicesRow
} & (
  | { readonly kind: 'eligible'; readonly enrolmentId: string }
  | { readonly kind: 'skipped'; readonly reason: string }
)

function canUseFleetCommand(row: AllDevicesRow, item: FleetCommand) {
  return (
    row.selectable &&
    (row.mdm !== null || row.managementValue === 'both') &&
    (row.platformValue === 'macos'
      ? item.platform !== 'ios'
      : item.platform !== 'macos' &&
        (row.platformValue === 'ios' || row.platformValue === 'ipados'))
  )
}

async function readFleetCommandTarget(
  api: FleetMDMRead,
  row: AllDevicesRow,
  command: FleetCommand,
  current = () => true,
): Promise<ReviewedTarget> {
  const skip = (reason: string): ReviewedTarget => ({
    row,
    kind: 'skipped',
    reason,
  })
  if (!canUseFleetCommand(row, command))
    return skip('No supported active MDM enrolment.')
  const { targets } = await resolveMDMTargets(api, [row])
  const target = targets[0]
  if (target === undefined || !current())
    return skip('Could not resolve an active MDM enrolment.')
  const kind = command.command
  if (kind === 'EnableLostMode' || kind === 'DisableLostMode') {
    try {
      const detail = await api.getMDMEnrolment(target.enrolmentId, {
        view: 'eligibility',
      })
      const action = detail.lostMode?.actions.find(
        ({ action }) =>
          action ===
          (kind === 'EnableLostMode'
            ? 'enable-lost-mode'
            : 'disable-lost-mode'),
      )
      if (!action?.available)
        return skip(action?.reason ?? 'Lost Mode is not available.')
    } catch {
      return skip('Could not read Lost Mode eligibility.')
    }
  } else {
    try {
      const detail = await api.getMDMEnrolment(target.enrolmentId, {
        view: 'eligibility',
      })
      const action = detail.actions.find(
        ({ action }) =>
          action === (kind === 'RestartDevice' ? 'restart' : 'shutdown'),
      )
      if (detail.enrolment.platform !== target.platform || !action?.available)
        return skip(action?.reason ?? `${command.label} is not available.`)
    } catch {
      return skip(
        `Could not check whether ${command.label.toLowerCase()} is available.`,
      )
    }
  }
  return { row, kind: 'eligible', enrolmentId: target.enrolmentId }
}

interface BulkCommandResult {
  readonly key: string
  readonly name: string
  readonly enrolmentId: string | null
  readonly outcome: string
  readonly receipt: BulkCommandReceipt | null
}

function bulkCommandRefusal(error: unknown) {
  const failure = error instanceof OwnerApiError ? error.failure : error
  const cause = failure instanceof ConsoleAPIError ? failure.cause : null
  const status =
    error instanceof OwnerApiError
      ? error.status
      : cause?.kind === 'http-status'
        ? cause.status
        : null
  if (cause?.kind === 'http-status' && cause.code === stepUpRequiredCode)
    return {
      outcome: 'Refused: sign-in confirmation did not complete.',
      stop: true,
    }
  if (status === 401)
    return { outcome: 'Refused: session unavailable.', stop: true }
  if (status === 400 || status === 403 || status === 404 || status === 409)
    return {
      outcome: `Refused by the command service (HTTP ${status}).`,
      stop: false,
    }
  return {
    outcome: 'Queue outcome unknown. Check before resending.',
    stop: false,
  }
}

/** Reviews one exact set of fleet rows and invokes their existing producers. */
export function FleetMDMBulkActions({
  checkedRows,
  hiddenRows = [],
  resultRows,
  resultLabel,
  resultComplete,
  groupReview,
  reviewContext = '',
  permissions,
  api,
  isCurrentSession,
}: {
  readonly checkedRows: readonly AllDevicesRow[]
  readonly hiddenRows?: readonly BulkExcludedDevice[]
  readonly resultRows: readonly AllDevicesRow[]
  readonly resultLabel: string | null
  readonly resultComplete: boolean
  readonly groupReview?: {
    readonly revision: DeviceGroupRevision
    readonly summary: string
    readonly read: DeviceGroupsAPI['read']
  } | null
  readonly reviewContext?: string
  readonly permissions: Readonly<Record<FleetCommand['permission'], boolean>>
  readonly api: FleetMDMRead
  readonly isCurrentSession: () => boolean
}) {
  const [staleGroup, setStaleGroup] = useState<string | null>(null)
  const [reviewScope, setScope] = useState<{
    readonly kind: 'checked' | 'result'
    readonly context: string
  } | null>(null)
  const scope =
    reviewScope?.context === reviewContext
      ? reviewScope.kind
      : checkedRows.length > 0
        ? 'checked'
        : null
  if (reviewScope !== null && reviewScope.context !== reviewContext)
    setScope(null)
  const [choice, setChoice] = useState<{
    readonly command: FleetCommand
    readonly signature: string
    readonly targets: readonly ReviewedTarget[] | null
  } | null>(null)
  const [message, setMessage] = useState('')
  const [reviewedCount, setReviewedCount] = useState(0)
  const [sendProgress, setSendProgress] = useState<{
    readonly completed: number
    readonly total: number
  } | null>(null)
  const busy = sendProgress !== null
  const [results, setResults] = useState<{
    readonly eligible: number
    readonly skipped: number
    readonly submitted: number
    readonly outcomes: readonly BulkCommandResult[]
  } | null>(null)
  const running = useRef(false)
  const reviewing = useRef<symbol | null>(null)
  const reviewReads = useRef(Promise.resolve())
  const active = useRef(false)
  const messageId = useId()
  useLayoutEffect(() => {
    active.current = true
    return () => {
      active.current = false
    }
  }, [])

  const resultAllowed =
    resultLabel !== null &&
    resultComplete &&
    resultRows.length > 0 &&
    resultRows.length <= fleetBulkMDMResultLimit
  const rows =
    scope === 'result' && resultAllowed
      ? resultRows
      : scope === 'checked'
        ? checkedRows
        : []
  const scopeLabel = scope === 'result' ? resultLabel : 'Checked devices'
  const group = scope === 'result' ? groupReview : null
  const signature = JSON.stringify([
    reviewContext,
    group?.summary,
    group?.revision.membershipDigest,
    scope,
    scopeLabel,
    hiddenRows.map(({ key }) => key),
    rows.map(({ key, platformValue, managementValue, selectable, agent }) => [
      key,
      agent?.ddmFacts?.enrolmentId,
      platformValue,
      managementValue,
      selectable,
    ]),
  ])
  const reviewAllowed =
    choice === null || permissions[choice.command.permission]
  const review =
    choice !== null && choice.signature === signature && reviewAllowed
      ? choice
      : null
  // A withdrawn review cannot reopen if its selection later reappears.
  if (choice !== null && review === null) setChoice(null)
  const targets = review?.targets ?? null
  const command = review?.command ?? null
  const eligible =
    targets?.filter((target) => target.kind === 'eligible').length ?? 0
  const offered = fleetCommands.filter((item) => permissions[item.permission])
  useLayoutEffect(() => {
    return () => {
      reviewing.current = null
    }
  }, [signature, reviewAllowed])

  async function currentGroup() {
    if (!group) return true
    try {
      const { revision } = await group.read(group.revision.groupId)
      return (
        revision.revision === group.revision.revision &&
        revision.membershipDigest === group.revision.membershipDigest
      )
    } catch {
      return false
    }
  }

  function withdrawGroup() {
    setStaleGroup(reviewContext)
    setScope(null)
    setChoice(null)
  }

  async function prepare(command: FleetCommand) {
    if (running.current || !active.current || !isCurrentSession()) return
    const request = Symbol('bulk review')
    reviewing.current = request
    const pending = { command, signature, targets: null }
    setChoice(pending)
    setMessage('')
    setReviewedCount(0)
    const current = () =>
      active.current && reviewing.current === request && isCurrentSession()
    if (group && !(await currentGroup())) {
      if (current()) withdrawGroup()
      return
    }
    if (!current()) return
    // A replacement review waits for the previous review's in-flight reads.
    const reads = reviewReads.current.then(() =>
      readMDMInBatches(
        rows,
        async (row) => {
          const target = await readFleetCommandTarget(
            api,
            row,
            command,
            current,
          )
          if (current()) setReviewedCount((count) => count + 1)
          return target
        },
        current,
      ),
    )
    reviewReads.current = reads.then(
      () => undefined,
      () => undefined,
    )
    const reviewed = await reads
    if (!current()) return

    const seen = new Set<string>()
    const prepared = reviewed.map((target): ReviewedTarget => {
      if (target.kind === 'skipped') return target
      const advertised = target.row.agent?.ddmFacts?.enrolmentId
      if (group && advertised && advertised !== target.enrolmentId)
        return {
          row: target.row,
          kind: 'skipped',
          reason:
            'The MDM enrolment differs from the inventory. Refresh before reviewing again.',
        }
      if (seen.has(target.enrolmentId))
        return {
          row: target.row,
          kind: 'skipped',
          reason: 'This enrolment is already in the review.',
        }
      seen.add(target.enrolmentId)
      return target
    })
    setChoice((choice) =>
      choice === pending ? { ...pending, targets: prepared } : choice,
    )
  }
  const setReviewScope = (next: 'checked' | 'result') => {
    reviewing.current = null
    setScope({ kind: next, context: reviewContext })
    setChoice(null)
    setMessage('')
  }

  async function send() {
    const text = message.trim()
    if (
      command === null ||
      targets === null ||
      eligible === 0 ||
      running.current ||
      !active.current ||
      !isCurrentSession() ||
      (command.command === 'EnableLostMode' && text === '')
    )
      return
    running.current = true
    const submission = Symbol('bulk submission')
    reviewing.current = submission
    setSendProgress({
      completed: 0,
      total: targets.length + (scope === 'checked' ? hiddenRows.length : 0),
    })
    // The app's in-session step-up prompt can now take focus on its own.
    setChoice(null)
    setResults(null)
    const exclusions = scope === 'checked' ? hiddenRows : []
    const outcomes: BulkCommandResult[] = exclusions.map(
      ({ key, name, reason }) => ({
        key,
        name,
        outcome: `Skipped: ${reason}`,
        enrolmentId: null,
        receipt: null,
      }),
    )
    let skipped = targets.length - eligible + exclusions.length
    let submitted = 0
    const current = () => active.current && isCurrentSession()
    const record = (
      row: AllDevicesRow,
      outcome: string,
      receipt: BulkCommandResult['receipt'] = null,
    ) => {
      outcomes.push({
        key: row.key,
        name: row.name,
        enrolmentId: row.mdm?.enrolmentId ?? null,
        outcome,
        receipt,
      })
      if (current())
        setSendProgress({
          completed: outcomes.length,
          total: targets.length + exclusions.length,
        })
    }
    let stopped = false
    try {
      if (group) {
        const confirmed = await currentGroup()
        if (!current() || reviewing.current !== submission) return
        if (!confirmed) {
          withdrawGroup()
          return
        }
      }
      // Send one target at a time. A refused step-up stops the rest of the
      // batch rather than raising one confirmation prompt per device.
      for (const target of targets) {
        if (!current()) return
        const { row } = target
        if (target.kind === 'skipped') {
          record(row, `Skipped: ${target.reason}`)
          continue
        }
        if (stopped) {
          record(
            row,
            'Not sent after a session or sign-in confirmation refusal.',
          )
          continue
        }
        // Recheck the producer's inputs, but never substitute a new channel
        // or add a target that was skipped when the operator confirmed.
        const fresh = await readFleetCommandTarget(api, row, command)
        if (!current()) return
        if (
          fresh.kind === 'skipped' ||
          fresh.enrolmentId !== target.enrolmentId
        ) {
          skipped++
          record(
            row,
            `Skipped: ${fresh.kind === 'skipped' ? fresh.reason : 'The active MDM enrolment changed after review.'}`,
          )
          continue
        }
        const id = target.enrolmentId
        const kind = command.command
        submitted++
        try {
          const key = crypto.randomUUID()
          const commandUuid =
            kind === 'EnableLostMode'
              ? await api.queueLostModeCommand(
                  id,
                  { command: kind, message: text },
                  key,
                )
              : kind === 'DisableLostMode'
                ? await api.queueLostModeCommand(id, { command: kind }, key)
                : await queueRemoteOperation(id, kind, '', key)
          record(row, 'Queued.', {
            enrolmentId: id,
            commandUuid,
          })
        } catch (error) {
          const { outcome, stop } = bulkCommandRefusal(error)
          record(row, outcome)
          stopped = stop
        }
      }
    } finally {
      running.current = false
      if (current()) {
        if (outcomes.length > 0)
          setResults({ eligible, skipped, submitted, outcomes })
        setSendProgress(null)
        setMessage('')
      }
    }
  }

  const canReviewChecked = checkedRows.some(
    (row) => row.platformValue !== 'linux',
  )
  if (
    (offered.length === 0 || (!canReviewChecked && resultLabel === null)) &&
    results === null &&
    !busy
  )
    return null
  return (
    <>
      {groupReview && staleGroup === reviewContext ? (
        <p role="alert">
          Could not confirm the reviewed group revision. No commands sent.
          Refresh the inventory and review the group again.
        </p>
      ) : null}
      {resultLabel !== null ? (
        <Button
          variant="secondary"
          size="sm"
          disabled={busy || !resultAllowed || staleGroup === reviewContext}
          disabledReason={
            !resultComplete
              ? 'Load or refresh all matching device pages before using the full result.'
              : resultRows.length > fleetBulkMDMResultLimit
                ? `Narrow this result to at most ${fleetBulkMDMResultLimit} devices.`
                : resultRows.length === 0
                  ? 'There are no matching devices.'
                  : undefined
          }
          onClick={() => setReviewScope('result')}
        >
          {resultComplete
            ? resultRows.length === 1
              ? `Review 1 device in ${resultLabel}`
              : `Review all ${resultRows.length} devices in ${resultLabel}`
            : `Review full result for ${resultLabel}`}
        </Button>
      ) : null}
      {rows.length > 0 ? (
        <div
          role="group"
          aria-label={`MDM commands for ${scopeLabel ?? 'devices'}`}
        >
          {offered.map((item) => (
            <span
              key={item.command}
              className={
                item.permission === 'restart' ? undefined : 'fleet-bulk-risk'
              }
            >
              <Button
                variant="secondary"
                size="sm"
                disabled={
                  busy || !rows.some((row) => canUseFleetCommand(row, item))
                }
                onClick={() => void prepare(item)}
              >
                {item.label}
              </Button>
            </span>
          ))}
        </div>
      ) : null}
      {review !== null && targets === null ? (
        <>
          <p role="status">{`Checking MDM enrolments: ${reviewedCount} of ${rows.length} devices checked.`}</p>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              reviewing.current = null
              setChoice(null)
            }}
          >
            Cancel review
          </Button>
        </>
      ) : null}
      {command !== null && targets !== null ? (
        <ConfirmWithBlastRadius
          open
          title={`${command.label} on multiple devices?`}
          actionLabel={`Queue ${command.label}`}
          object={{ kind: 'Selection', name: scopeLabel ?? 'Devices' }}
          blastRadius={`${group ? group.summary + '. ' : ''}${targets.length + (scope === 'checked' ? hiddenRows.length : 0)} devices reviewed. Eligible: ${eligible}. Skipped: ${targets.length - eligible + (scope === 'checked' ? hiddenRows.length : 0)}. Only the listed eligible enrolments can be submitted.`}
          impact={{
            kind: 'fleet-change',
            description:
              command.command === 'EnableLostMode'
                ? 'Eligible devices lock and show your message until Lost Mode is disabled.'
                : 'Commands are queued for delivery when devices check in.',
          }}
          busy={busy}
          confirmDisabled={
            eligible === 0 ||
            (command.command === 'EnableLostMode' && message.trim() === '')
          }
          onCancel={() => setChoice(null)}
          onConfirm={send}
        >
          <ul
            className="fleet-bulk-targets"
            aria-label="Reviewed MDM targets"
            tabIndex={0}
          >
            {targets.map((target) => (
              <li key={target.row.key}>
                {target.row.name}:{' '}
                {target.kind === 'eligible'
                  ? `Eligible (${target.enrolmentId})`
                  : `Skipped: ${target.reason}`}
              </li>
            ))}
          </ul>
          {scope === 'checked' ? <BulkExclusions devices={hiddenRows} /> : null}
          {command.command === 'EnableLostMode' ? (
            <Field label="Lock screen message" id={messageId}>
              <input
                id={messageId}
                value={message}
                disabled={busy}
                onChange={(event) => setMessage(event.target.value)}
              />
            </Field>
          ) : null}
        </ConfirmWithBlastRadius>
      ) : null}
      {sendProgress !== null ? (
        <p role="status">{`Sending MDM commands: ${sendProgress.completed} of ${sendProgress.total} devices processed.`}</p>
      ) : results !== null ? (
        <details open>
          <summary>
            Bulk MDM command results ({results.outcomes.length})
          </summary>
          <p>{`Eligible at review: ${results.eligible}. Skipped: ${results.skipped}. Submitted: ${results.submitted}.`}</p>
          <BulkCommandDeliveryList
            api={api}
            label="Bulk MDM command results"
            items={results.outcomes.map(
              ({ key, name, enrolmentId, outcome, receipt }) => ({
                key,
                content: `${name}: ${outcome}${enrolmentId ? ` Enrolment: ${enrolmentId}` : ''}`,
                receipt,
              }),
            )}
          />
        </details>
      ) : null}
    </>
  )
}

type MDMBulkCommand =
  'inventory' | 'declarative-sync' | 'rename' | 'bluetooth-on' | 'bluetooth-off'
type GroupAction = 'add' | 'remove'

const mdmBulkCommandLabels: Record<MDMBulkCommand, string> = {
  inventory: 'Request inventory',
  'declarative-sync': 'Request declarative sync',
  rename: 'Set device name',
  'bluetooth-on': 'Enable Bluetooth',
  'bluetooth-off': 'Disable Bluetooth',
}
const destructiveLabels: Record<DestructiveAction, string> = {
  lock: 'Lock',
  erase: 'Erase',
  'clear-passcode': 'Clear passcode',
}

export function operationTargetHref(deviceIDs: readonly string[]): string {
  const parameters = new URLSearchParams({ create: '1' })
  for (const deviceID of [...new Set(deviceIDs)].sort())
    parameters.append('targetEndpointId', deviceID)
  return `/activity?${parameters}`
}

/** The checked rows each bulk action can act on; the rest are named, not dropped. */
export function bulkTargets(rows: readonly AllDevicesRow[]) {
  const agents = rows.flatMap((row) =>
    row.agent !== null && row.agent.authorityStatus === 'active'
      ? [row.agent]
      : [],
  )
  return { agents }
}

export interface DevicesBulkBarProps {
  readonly rows: readonly AllDevicesRow[]
  readonly hiddenRows?: readonly BulkExcludedDevice[]
  readonly hasCapability: (capability: ConsoleCapability) => boolean
  readonly deviceGroupScoped?: boolean
  readonly offerRename?: boolean
  readonly api: Pick<
    OwnerApiClient,
    | 'getDevice'
    | 'retireDevices'
    | 'refreshMDMInventory'
    | 'syncDeclarativeManagement'
    | 'queueDestructiveCommand'
    | 'queueSettingsCommand'
    | 'getDeviceMDMIdentity'
    | 'getMDMEnrolment'
    | 'getMDMCommandHistory'
  >
  readonly groupsAPI: Pick<DeviceGroupsAPI, 'read' | 'revise' | 'appRemovals'>
  readonly tagsLocked?: boolean
  readonly tagsClient?: Pick<DeviceDetailsClient, 'changeTags'>
  readonly scriptsClient?: Pick<ManagedScriptsApiClient, 'list' | 'runNow'>
  readonly groups: readonly DeviceGroup[]
  readonly groupDirectoryIncomplete?: boolean
  readonly sourceGroup?: DeviceGroup
  /** Page-lifetime MDM target cache; the page clears it on Refresh. */
  readonly mdmTargetCache: MDMTargetCache
  readonly onChanged: () => Promise<void>
  readonly onClear: () => void
  readonly onOpenOperation?: (href: string) => void
  /** Results outlive the bar: retiring clears the selection that shows it. */
  readonly onNotice: (notice: string, receiptLinks?: ReactNode) => void
}

/** The only place list actions start; each confirms in its existing dialog. */
export function DevicesBulkBar({
  rows,
  hiddenRows = [],
  hasCapability,
  deviceGroupScoped = false,
  offerRename = false,
  api,
  groupsAPI,
  tagsLocked = false,
  tagsClient,
  scriptsClient,
  groups,
  groupDirectoryIncomplete,
  sourceGroup,
  mdmTargetCache,
  onChanged,
  onClear,
  onOpenOperation,
  onNotice: setNotice,
}: DevicesBulkBarProps) {
  const platform = rows[0]?.platformValue
  const allowedSelection =
    platform != null &&
    rows.length <= fleetBulkSelectionLimit &&
    rows.every((row) => row.selectable && row.platformValue === platform)
  const { agents } = bulkTargets(allowedSelection ? rows : [])
  const noAgent = rows.flatMap(({ key, name, agent }) =>
    agent === null || agent.authorityStatus !== 'active'
      ? [{ key, name, reason: 'No active agent enrolment.' }]
      : [],
  )
  const operationHref = operationTargetHref(agents.map(({ id }) => id))
  const [operationReview, setOperationReview] = useState(false)
  const agentPlatform = platform === 'macos' || platform === 'linux'
  const canRetire =
    allowedSelection && agentPlatform && hasCapability('device.revoke')
  // Linux formula operations require one device on the direct route.
  const canRunOperation =
    allowedSelection &&
    platform === 'macos' &&
    hasCapability('operations.create')
  const groupTargets = rows.flatMap(groupRosterTarget)
  const canGroup = allowedSelection && hasCapability('device-groups.manage')
  const canChangeGroup = canGroup && groupTargets.length === rows.length
  const canInventory =
    allowedSelection &&
    platform !== 'linux' &&
    hasCapability('operations.create')
  // The capability gates the controls; the server checks authority and
  // eligibility per enrolment. A refusal is reported as not queued.
  const canSync =
    allowedSelection &&
    platform !== 'linux' &&
    hasCapability('mdm.remote-operations')
  const canDestroy =
    allowedSelection &&
    platform !== 'linux' &&
    hasCapability('device.destructive')
  // Bulk rename sends the native request. Do not use the page's cached
  // endpoint correlations as rename targets, even in a mixed selection.
  const nativeRenameTargets = [
    ...new Map(
      rows.flatMap((row) => {
        const target = row.agent === null ? nativeMDMTarget(row) : null
        return target === null ? [] : [[target.enrolmentId, target] as const]
      }),
    ).values(),
  ]
  const canRename =
    offerRename &&
    allowedSelection &&
    nativeRenameTargets.length > 0 &&
    (platform === 'macos' || platform === 'ios' || platform === 'ipados')
  // Bluetooth is a Settings item for iPhone and iPad; the server decides
  // supervision and issued rights per device.
  const canBluetooth = canSync && (platform === 'ios' || platform === 'ipados')
  const discoverMDM =
    allowedSelection && (canInventory || canSync || canDestroy || canRename)
  // MDM channels are resolved for the exact checked rows; a result for an
  // earlier selection is never shown against this one.
  const signature = rows.map((row) => row.key).join('\u0000')
  const [resolution, setResolution] = useState<{
    readonly signature: string
    readonly targets: readonly MDMTarget[]
    readonly unresolved: number
  } | null>(null)
  useEffect(() => {
    let cancelled = false
    if (!discoverMDM) return
    void resolveMDMTargets(api, rows, mdmTargetCache, () => !cancelled).then(
      (result) => {
        if (!cancelled) setResolution({ signature, ...result })
      },
    )
    return () => {
      cancelled = true
    }
    // rows is keyed by signature; api is a module-level client.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [discoverMDM, signature])
  const currentResolution =
    discoverMDM && resolution?.signature === signature ? resolution : null
  const resolving = discoverMDM && currentResolution === null
  const mdm = currentResolution?.targets ?? []
  const unresolvedMDM = currentResolution?.unresolved ?? 0
  const [mdmMenuOpen, setMDMMenuOpen] = useState(false)
  const [mdmCommand, setMDMCommand] = useState<MDMBulkCommand | null>(null)
  const [renameChoice, setRenameChoice] = useState<{
    readonly signature: string
    readonly targets: readonly MDMTarget[]
  } | null>(null)
  const [deviceName, setDeviceName] = useState('')
  const deviceNameId = useId()
  const renameRequest = deviceNameRequest(deviceName)
  const renameSignature = JSON.stringify([
    signature,
    nativeRenameTargets.map(({ enrolmentId }) => enrolmentId),
  ])
  const renameReview =
    canRename && renameChoice?.signature === renameSignature
      ? renameChoice
      : null
  if (renameChoice !== null && renameReview === null) setRenameChoice(null)
  const commandTargets =
    mdmCommand === 'rename' ? (renameReview?.targets ?? []) : mdm
  const serverDecides =
    mdmCommand === 'rename' ||
    mdmCommand === 'bluetooth-on' ||
    mdmCommand === 'bluetooth-off'
  const unused = new Set(commandTargets.map(({ enrolmentId }) => enrolmentId))
  const mdmExcluded = rows.flatMap(({ key, name, agent, mdm: enrolled }) => {
    const enrolledId =
      enrolled?.enrolmentId ??
      (agent === null ? null : mdmTargetCache.get(agent.id))
    const reason =
      mdmCommand === 'rename' && agent !== null
        ? 'Bulk rename uses native MDM records only.'
        : enrolledId != null && unused.delete(enrolledId)
          ? null
          : enrolledId != null &&
              commandTargets.some(
                ({ enrolmentId }) => enrolmentId === enrolledId,
              )
            ? 'This enrolment is already listed.'
            : 'No eligible active MDM enrolment.'
    return reason === null ? [] : [{ key, name, reason }]
  })
  const mdmReviewCounts = `${serverDecides ? 'Targeted' : 'Eligible'}: ${commandTargets.length}. Skipped: ${mdmExcluded.length + hiddenRows.length}.`
  const [destructiveChoice, setDestructive] = useState<{
    readonly action: DestructiveAction
    readonly resolution: NonNullable<typeof resolution>
    readonly review: { readonly serialNumber: string | null } | null
  } | null>(null)
  const destructive =
    canDestroy && destructiveChoice?.resolution === currentResolution
      ? destructiveChoice
      : null
  // Discard the choice, not just the dialog. Returning to the same selection
  // must not revive a review, even while the original detail read is pending.
  if (destructiveChoice !== null && destructive === null) setDestructive(null)
  const [bulkDestructiveChoice, setBulkDestructive] = useState<{
    readonly action: DestructiveAction
    readonly resolution: NonNullable<typeof resolution>
    readonly targets: readonly BulkDestructiveTarget[] | null
  } | null>(null)
  const bulkDestructive =
    canDestroy && bulkDestructiveChoice?.resolution === currentResolution
      ? bulkDestructiveChoice
      : null
  if (bulkDestructiveChoice !== null && bulkDestructive === null)
    setBulkDestructive(null)
  const [mdmBusy, setMDMBusy] = useState(false)
  const [verifiedCount, setVerifiedCount] = useState(0)
  const [commandProgress, setCommandProgress] = useState<{
    readonly completed: number
    readonly total: number
  } | null>(null)
  const verifyingDestructive = useRef<symbol | null>(null)
  useLayoutEffect(() => {
    return () => {
      verifyingDestructive.current = null
    }
  }, [currentResolution, canDestroy])
  const [groupChoice, setGroupChoice] = useState<{
    action: GroupAction
    signature: string
  } | null>(null)
  const groupAction =
    canChangeGroup && groupChoice?.signature === signature
      ? groupChoice.action
      : null
  const [groupId, setGroupId] = useState('')
  const [groupBusy, setGroupBusy] = useState(false)
  const [groupFailure, setGroupFailure] = useState('')
  const removals = useAppRemovalReview(groupsAPI)
  const editableGroups = (
    sourceGroup === undefined ||
    groups.some((group) => group.id === sourceGroup.id)
      ? groups
      : [...groups, sourceGroup]
  ).filter(editableStaticGroup)
  const groupActionLabel =
    groupAction === 'remove' ? 'Remove from group' : 'Add to group'
  const retireLimit = adminLimits.endpointRetirementMaximumDevices
  // Exactly one checked row, resolved to exactly one channel.
  const target =
    rows.length === 1 && mdm.length === 1 && unresolvedMDM === 0
      ? mdm[0]!
      : null

  // Several checked devices, every one resolved to its own active channel.
  const bulkReady =
    rows.length > 1 && mdm.length === rows.length && unresolvedMDM === 0

  async function reviewBulkDestructive(action: DestructiveAction) {
    if (!canDestroy || mdmBusy || !bulkReady || currentResolution === null)
      return
    const choice = { action, resolution: currentResolution, targets: null }
    const request = Symbol()
    verifyingDestructive.current = request
    const current = () => verifyingDestructive.current === request
    setBulkDestructive(choice)
    setMDMBusy(true)
    setVerifiedCount(0)
    setNotice('')
    try {
      // Read every enrolment afresh; one that is not current voids the whole
      // review, so the count the admin confirms is the count that is sent.
      const fresh = await resolveMDMTargets(api, rows, undefined, current)
      if (!current()) return
      const expected = new Set(mdm.map((item) => item.enrolmentId))
      if (
        fresh.unresolved !== 0 ||
        fresh.targets.length !== expected.size ||
        fresh.targets.some((item) => !expected.has(item.enrolmentId))
      )
        throw new Error('Enrolment selection changed')
      const verified = await readMDMInBatches(
        fresh.targets,
        async (item): Promise<BulkDestructiveTarget> => {
          const { enrolment } = await api.getMDMEnrolment(item.enrolmentId, {
            view: 'eligibility',
          })
          const serial = enrolment.serialNumber
          if (
            item.platform === null ||
            enrolment.enrolmentId !== item.enrolmentId ||
            enrolment.state !== 'active' ||
            enrolment.platform !== item.platform ||
            serial === null ||
            serial === '' ||
            /[^!-~]/.test(serial)
          )
            throw new Error('Enrolment is no longer current')
          if (current()) setVerifiedCount((count) => count + 1)
          return {
            enrolmentId: item.enrolmentId,
            name: item.name,
            platform: item.platform,
            serialNumber: serial,
          }
        },
        current,
      )
      if (current())
        setBulkDestructive((pending) =>
          pending === choice ? { ...choice, targets: verified } : pending,
        )
    } catch {
      if (!current()) return
      setBulkDestructive((current) => (current === choice ? null : current))
      setNotice(
        'Could not verify every selected MDM enrolment. Nothing was sent. Refresh the device list and try again.',
      )
    } finally {
      setMDMBusy(false)
    }
  }

  async function reviewDestructiveCommand(action: DestructiveAction) {
    if (!canDestroy || mdmBusy || target === null || currentResolution === null)
      return
    const choice = { action, resolution: currentResolution, review: null }
    setDestructive(choice)
    setMDMBusy(true)
    setNotice('')
    try {
      // Do not use the page's cached agent correlation as evidence for the
      // destructive dialog, or silently switch to a newly correlated channel.
      const fresh = await resolveMDMTargets(api, rows)
      if (fresh.targets[0]?.enrolmentId !== target.enrolmentId)
        throw new Error('Enrolment selection changed')
      const { enrolment } = await api.getMDMEnrolment(target.enrolmentId, {
        view: 'eligibility',
      })
      if (
        enrolment.enrolmentId !== target.enrolmentId ||
        enrolment.state !== 'active' ||
        enrolment.platform !== target.platform
      )
        throw new Error('Enrolment is no longer current')
      setDestructive((current) =>
        current === choice
          ? { ...choice, review: { serialNumber: enrolment.serialNumber } }
          : current,
      )
    } catch {
      setDestructive((current) => (current === choice ? null : current))
      setNotice(
        'Could not verify the selected MDM enrolment. Refresh the device list and try again.',
      )
    } finally {
      setMDMBusy(false)
    }
  }

  async function sendMDMCommand(command: MDMBulkCommand) {
    if (mdmBusy || commandTargets.length === 0) return
    let send: (id: string) => Promise<string>
    switch (command) {
      case 'rename': {
        if (renameReview === null || renameRequest === null) return
        send = (id) =>
          api.queueSettingsCommand(id, renameRequest, crypto.randomUUID())
        break
      }
      case 'bluetooth-on':
      case 'bluetooth-off': {
        if (!canBluetooth) return
        const enabled = command === 'bluetooth-on'
        send = (id) =>
          api.queueSettingsCommand(
            id,
            { command: 'Settings', item: 'Bluetooth', enabled },
            crypto.randomUUID(),
          )
        break
      }
      case 'inventory':
        if (!canInventory) return
        send = (id) => api.refreshMDMInventory(id)
        break
      case 'declarative-sync':
        if (!canSync) return
        send = (id) => api.syncDeclarativeManagement(id)
        break
      default:
        return
    }
    setMDMBusy(true)
    setCommandProgress({ completed: 0, total: commandTargets.length })
    setNotice('')
    const results = await Promise.allSettled(
      commandTargets.map(async (item) => {
        try {
          return await send(item.enrolmentId)
        } finally {
          setCommandProgress((progress) =>
            progress === null
              ? null
              : { ...progress, completed: progress.completed + 1 },
          )
        }
      }),
    )
    setCommandProgress(null)
    const receipts: {
      enrolmentId: string
      commandUuid: string
      identity: string
    }[] = []
    const refused: string[] = []
    const unknown: string[] = []
    for (const [index, result] of results.entries()) {
      const { name, enrolmentId } = commandTargets[index]!
      const suffix = ` · ${enrolmentId}`
      // MDM-only row names already include their exact enrolment ID.
      const identity = name.endsWith(suffix) ? name : `${name}${suffix}`
      if (result.status === 'fulfilled') {
        receipts.push({ enrolmentId, commandUuid: result.value, identity })
        continue
      }
      const status =
        result.reason instanceof OwnerApiError ? result.reason.status : null
      // Only the routes' explicit admission refusals rule out a queue insert.
      // Transport failures, invalid receipts and server failures do not.
      if (
        status === 400 ||
        status === 401 ||
        status === 403 ||
        status === 404 ||
        (status === 409 && command !== 'inventory')
      )
        refused.push(identity)
      else unknown.push(identity)
    }
    setMDMBusy(false)
    setMDMCommand(null)
    const accepted = receipts.length
    setNotice(
      `${mdmBulkCommandLabels[command]}. ${mdmReviewCounts} Submitted: ${results.length}.` +
        ` Requests were accepted into the queue for ${accepted} of ${commandTargets.length} MDM device${commandTargets.length === 1 ? '' : 's'}.` +
        (accepted > 0
          ? ' Device acknowledgement is still pending at queue acceptance.'
          : '') +
        (refused.length === 0
          ? ''
          : ` Refused for ${refused.length} (${refused.join(', ')}); those requests were not queued.`) +
        (unknown.length === 0
          ? ''
          : ` Queue outcome unknown for ${unknown.length} (${unknown.join(', ')}). These requests may already be queued. Do not resend them until you verify whether they were queued.`),
      receipts.length === 0 ? undefined : (
        <BulkCommandDeliveryList
          api={api}
          items={receipts.map(({ enrolmentId, commandUuid, identity }) => ({
            key: enrolmentId,
            content: `${identity}:`,
            receipt: { enrolmentId, commandUuid },
          }))}
        />
      ),
    )
  }

  async function changeMembership(action: GroupAction) {
    const group = editableGroups.find((item) => item.id === groupId)
    if (!canChangeGroup || group === undefined || groupBusy) return
    setGroupBusy(true)
    setGroupFailure('')
    try {
      const current = await groupsAPI.read(group.id)
      if (!editableStaticGroup(current.group)) {
        setGroupFailure(
          'This group no longer has editable membership. Nothing was saved.',
        )
        return
      }
      const existing = new Set(groupRosterKeys(current.revision))
      const changed = groupTargets.filter(
        ({ key }) => existing.has(key) === (action === 'remove'),
      )
      if (
        changed.length === 0 ||
        (action === 'remove' && changed.length !== groupTargets.length)
      ) {
        setGroupFailure(
          action === 'remove'
            ? 'Not every selected device belongs to this group. Nothing was saved.'
            : 'Every selected device already belongs to this group. Nothing was saved.',
        )
        return
      }
      for (const { key } of changed) {
        if (action === 'add') existing.add(key)
        else existing.delete(key)
      }
      const roster = [...existing]
      if (
        action === 'remove' &&
        !(await removals.review(current.group, groupRosterInput(roster)))
      ) {
        setGroupChoice(null)
        return
      }
      await groupsAPI.revise(
        group.id,
        groupRevisionInput(current.group, current.revision, roster),
        crypto.randomUUID(),
      )
      setGroupChoice(null)
      setGroupId('')
      setNotice(
        `${action === 'add' ? 'Added' : 'Removed'} ${changed.length} device${changed.length === 1 ? '' : 's'} ${action === 'add' ? 'to' : 'from'} ${current.group.name}: ${changed.map(({ name }) => name).join(', ')}.`,
      )
      await onChanged()
    } catch (error) {
      setGroupFailure(groupRevisionSaveFailureMessage(error))
    } finally {
      setGroupBusy(false)
    }
  }

  return (
    <>
      <p className="fleet-bulk-bar__count" role="status">
        {rows.length + hiddenRows.length} device
        {rows.length + hiddenRows.length === 1 ? '' : 's'} checked
        {!allowedSelection
          ? ' Select devices from one platform for other actions.'
          : ''}
      </p>
      {canRunOperation ? (
        <Button
          variant="secondary"
          size="sm"
          href={rows.length + hiddenRows.length > 1 ? undefined : operationHref}
          onClick={
            rows.length + hiddenRows.length > 1
              ? () => setOperationReview(true)
              : undefined
          }
          disabled={agents.length === 0}
          disabledReason="Operations run on agent-enrolled devices."
        >
          Run operation
        </Button>
      ) : null}
      <ConfirmWithBlastRadius
        open={operationReview && canRunOperation}
        title="Review devices for this operation"
        actionLabel="Continue to operation"
        object={{ kind: 'Selection', name: `${agents.length} agent devices` }}
        blastRadius={`Only the listed agent devices will be offered in the operation form. Skipped: ${noAgent.length + hiddenRows.length}.`}
        impact={{
          kind: 'fleet-change',
          description: 'Choose and confirm the operation on the next screen.',
        }}
        onCancel={() => setOperationReview(false)}
        onConfirm={() => {
          if (agents.length > 0) onOpenOperation?.(operationHref)
        }}
        confirmDisabled={agents.length === 0}
      >
        <ul
          aria-label="Devices for the operation"
          className="fleet-bulk-targets"
        >
          {rows
            .filter(({ agent }) => agent?.authorityStatus === 'active')
            .map(({ key, name }) => (
              <li key={key}>{name}</li>
            ))}
        </ul>
        <BulkExclusions devices={[...hiddenRows, ...noAgent]} />
      </ConfirmWithBlastRadius>
      {canInventory || canSync || canRename || canBluetooth ? (
        <div className="fleet-bulk-bar__menu">
          <Button
            variant="secondary"
            size="sm"
            disabled={mdm.length === 0 || mdmBusy}
            disabledReason={
              resolving
                ? 'Resolving the checked devices’ MDM channels.'
                : mdm.length === 0
                  ? 'None of the checked devices has an active MDM enrolment.'
                  : undefined
            }
            onClick={() => setMDMMenuOpen(!mdmMenuOpen)}
          >
            Send MDM command
          </Button>
          {mdmMenuOpen && mdm.length > 0 ? (
            <div
              className="fleet-bulk-bar__menu-items"
              role="group"
              aria-label="MDM commands"
            >
              {canInventory ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setMDMMenuOpen(false)
                    setMDMCommand('inventory')
                  }}
                >
                  {mdmBulkCommandLabels.inventory}
                </Button>
              ) : null}
              {canSync ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setMDMMenuOpen(false)
                    setMDMCommand('declarative-sync')
                  }}
                >
                  {mdmBulkCommandLabels['declarative-sync']}
                </Button>
              ) : null}
              {canRename ? (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setDeviceName('')
                    setRenameChoice({
                      signature: renameSignature,
                      targets: nativeRenameTargets,
                    })
                    setMDMMenuOpen(false)
                    setMDMCommand('rename')
                  }}
                >
                  {mdmBulkCommandLabels.rename}
                </Button>
              ) : null}
              {canBluetooth
                ? (['bluetooth-on', 'bluetooth-off'] as const).map(
                    (command) => (
                      <Button
                        key={command}
                        variant="ghost"
                        size="sm"
                        onClick={() => {
                          setMDMMenuOpen(false)
                          setMDMCommand(command)
                        }}
                      >
                        {mdmBulkCommandLabels[command]}
                      </Button>
                    ),
                  )
                : null}
            </div>
          ) : null}
        </div>
      ) : null}
      <div className="fleet-bulk-risk fleet-bulk-bar__menu-items">
        {canRetire && agents.length > retireLimit ? (
          <Button
            variant="destructive"
            size="sm"
            disabled
            disabledReason={`Retire supports at most ${retireLimit} agent devices at a time.`}
          >
            Retire
          </Button>
        ) : canRetire ? (
          <DeviceRetirementControl
            devices={agents}
            resolveDevice={api.getDevice}
            retireDevices={api.retireDevices}
            onRetired={async (result) => {
              setNotice(
                retiredDevicesMessage(result.receipt.members.length, agents),
              )
              onClear()
              await onChanged()
            }}
          />
        ) : null}
        {canDestroy
          ? (Object.keys(destructiveLabels) as DestructiveAction[]).map(
              (action) => (
                <Button
                  key={action}
                  variant="ghost"
                  size="sm"
                  disabled={(target === null && !bulkReady) || mdmBusy}
                  disabledReason="Check devices that each have one active MDM enrolment."
                  onClick={() => {
                    void (bulkReady
                      ? reviewBulkDestructive(action)
                      : reviewDestructiveCommand(action))
                  }}
                >
                  {destructiveLabels[action]}
                </Button>
              ),
            )
          : null}
      </div>
      {bulkDestructive?.targets === null ? (
        <p role="status">{`Verifying MDM enrolments: ${verifiedCount} of ${bulkDestructive.resolution.targets.length} devices verified.`}</p>
      ) : destructive?.review === null ? (
        <p role="status">Verifying the selected MDM enrolment…</p>
      ) : null}
      {canGroup
        ? (['add', 'remove'] as const).map((action) => (
            <Button
              key={action}
              variant="secondary"
              size="sm"
              disabled={!canChangeGroup || groupBusy}
              disabledReason="Select devices with an active, unambiguous identity."
              onClick={() => {
                setGroupFailure('')
                setGroupId(
                  action === 'remove' &&
                    sourceGroup !== undefined &&
                    editableGroups.some((group) => group.id === sourceGroup.id)
                    ? sourceGroup.id
                    : '',
                )
                setGroupChoice({ action, signature })
              }}
            >
              {action === 'add' ? 'Add to group' : 'Remove from group'}
            </Button>
          ))
        : null}
      {allowedSelection && hasCapability('fleet.metadata.manage') ? (
        tagsLocked ? (
          <p>
            Tags are read-only because changing who can manage devices requires
            fleet-wide access.
          </p>
        ) : (
          <BulkTagActions
            rows={rows}
            hiddenRows={hiddenRows}
            client={tagsClient}
            onChanged={onChanged}
            onNotice={setNotice}
          />
        )
      ) : null}
      {allowedSelection &&
      platform === 'macos' &&
      hasCapability('scripts.run') &&
      (!deviceGroupScoped || hasCapability('fleet.read')) ? (
        <BulkRunScriptAction
          rows={rows}
          hiddenRows={hiddenRows}
          client={scriptsClient}
          onNotice={setNotice}
        />
      ) : null}
      <Button variant="ghost" size="sm" onClick={onClear}>
        Clear selection
      </Button>
      <ConfirmWithBlastRadius
        open={
          mdmCommand !== null &&
          (mdmCommand !== 'rename' || renameReview !== null)
        }
        title={
          mdmCommand === null
            ? ''
            : `${mdmBulkCommandLabels[mdmCommand]} on ${commandTargets.length} device${commandTargets.length === 1 ? '' : 's'}?`
        }
        actionLabel={
          mdmCommand === null ? '' : mdmBulkCommandLabels[mdmCommand]
        }
        object={{
          kind:
            commandTargets.length === 1 ? 'MDM enrolment' : 'MDM enrolment set',
          name: `${commandTargets.length} exact enrolment ${commandTargets.length === 1 ? 'ID' : 'IDs'}`,
        }}
        blastRadius={`${mdmReviewCounts} The console will submit requests only for the listed MDM enrolments.`}
        impact={{
          kind: 'fleet-change',
          description:
            'Each device is asked for the request through its MDM channel. Availability is checked by the server per device; queued requests do not prove device execution.',
        }}
        busy={mdmBusy}
        confirmDisabled={mdmCommand === 'rename' && renameRequest === null}
        onCancel={() => setMDMCommand(null)}
        onConfirm={() => {
          if (mdmCommand !== null) void sendMDMCommand(mdmCommand)
        }}
      >
        {commandProgress !== null ? (
          <p role="status">{`Sending MDM commands: ${commandProgress.completed} of ${commandProgress.total} devices processed.`}</p>
        ) : null}
        {mdmCommand === 'rename' ? (
          <Field
            id={deviceNameId}
            label="Device name"
            hint="Every listed device is asked to use this same name. Macs and supervised iPhones and iPads must have issued permission to change it."
          >
            <input
              value={deviceName}
              disabled={mdmBusy}
              maxLength={settingsCommandLimits.deviceNameBytes}
              onChange={(event) => setDeviceName(event.target.value)}
            />
          </Field>
        ) : null}
        {mdmCommand === 'bluetooth-on' || mdmCommand === 'bluetooth-off' ? (
          <p>
            Only supervised iPhones and iPads with issued permission to change
            settings accept this. Others are refused and listed in the result.
          </p>
        ) : null}
        <BulkExclusions devices={[...hiddenRows, ...mdmExcluded]} />
        <ul
          className="fleet-bulk-targets"
          aria-label="Exact MDM devices for this command"
          tabIndex={0}
        >
          {commandTargets.map((item) => (
            <li key={item.enrolmentId}>
              {item.name} <code>{item.enrolmentId}</code>
            </li>
          ))}
        </ul>
      </ConfirmWithBlastRadius>
      {bulkDestructive?.targets == null ? null : (
        <BulkDestructiveDialog
          key={bulkDestructive.targets.map((item) => item.enrolmentId).join()}
          action={bulkDestructive.action}
          targets={bulkDestructive.targets}
          reviewNotes={<BulkExclusions devices={hiddenRows} />}
          api={api}
          busy={mdmBusy}
          setBusy={setMDMBusy}
          onClose={() => setBulkDestructive(null)}
          onNotice={setNotice}
        />
      )}
      {target === null || !destructive?.review ? null : (
        <DestructiveCommandDialog
          key={target.enrolmentId}
          action={destructive.action}
          enrolmentId={target.enrolmentId}
          deviceName={target.name}
          serialNumber={destructive.review.serialNumber}
          platform={target.platform}
          reviewNotes={<BulkExclusions devices={hiddenRows} />}
          api={api}
          busy={mdmBusy}
          setBusy={setMDMBusy}
          onClose={() => setDestructive(null)}
          onNotice={(message, commandUuid) =>
            setNotice(
              message,
              commandUuid === undefined ? undefined : (
                <MDMCommandReceiptLink
                  enrolmentId={target.enrolmentId}
                  commandUuid={commandUuid}
                />
              ),
            )
          }
        />
      )}
      {removals.dialog}
      <ConfirmWithBlastRadius
        open={groupAction !== null && removals.dialog === null}
        title={
          groupAction === 'remove'
            ? `Remove ${groupTargets.length} device${groupTargets.length === 1 ? '' : 's'} from a group?`
            : `Add ${groupTargets.length} device${groupTargets.length === 1 ? '' : 's'} to a group?`
        }
        actionLabel={groupActionLabel}
        object={{
          kind: 'Device group',
          name:
            editableGroups.find((group) => group.id === groupId)?.name ??
            'No group chosen',
        }}
        blastRadius={`Only the ${groupTargets.length} checked device${groupTargets.length === 1 ? '' : 's'} listed here can be ${groupAction === 'remove' ? 'removed' : 'added'}; other memberships stay.`}
        impact={{
          kind: 'fleet-change',
          description:
            groupAction === 'remove'
              ? 'A new membership revision is published. Assignments targeting this group no longer reach these devices through this group.'
              : 'A new membership revision is published. Assignments targeting this group apply to added devices where supported.',
        }}
        busy={groupBusy}
        confirmDisabled={groupId === ''}
        onCancel={() => setGroupChoice(null)}
        onConfirm={() => {
          if (groupAction !== null) void changeMembership(groupAction)
        }}
      >
        <BulkExclusions devices={hiddenRows} />
        <Field id="devices-bulk-group" label="Group">
          <NativeSelect
            id="devices-bulk-group"
            value={groupId}
            disabled={groupBusy}
            onChange={(event) => setGroupId(event.target.value)}
          >
            <option value="">Choose a group</option>
            {editableGroups.map((group) => (
              <option key={group.id} value={group.id}>
                {group.name}
              </option>
            ))}
          </NativeSelect>
        </Field>
        {groupDirectoryIncomplete ? (
          <p className="fleet-muted">
            The group list is incomplete. Open Groups to find a missing group.
          </p>
        ) : editableGroups.length === 0 ? (
          <p className="fleet-muted">
            No console-managed group is available. Create one under Groups.
          </p>
        ) : null}
        <ul
          aria-label={
            groupAction === 'remove'
              ? 'Exact devices to remove'
              : 'Exact devices to add'
          }
        >
          {groupTargets.map(({ key, name }) => (
            <li key={key}>{name}</li>
          ))}
        </ul>
        {removals.checking}
        {groupFailure === '' ? null : (
          <p className="ui-text-danger" role="alert">
            {groupFailure}
          </p>
        )}
      </ConfirmWithBlastRadius>
    </>
  )
}
