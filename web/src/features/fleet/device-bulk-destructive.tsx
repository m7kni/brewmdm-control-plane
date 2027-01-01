import { useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import {
  OwnerApiError,
  type MDMDestructiveCommand,
  type MDMDestructiveRequest,
  type OwnerApiClient,
} from '../../admin-api'
import { ConfirmWithBlastRadius } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { deviceCountText } from '../../lib/device-count-text'
import { stepUpRequiredCode } from '../../lib/step-up'
import type { DestructiveAction } from '../mdm-enrolments/destructive-commands'
import { BulkCommandDeliveryList } from './bulk-command-delivery'

/** One verified enrolment: the serial is the one the server will compare. */
export interface BulkDestructiveTarget {
  readonly enrolmentId: string
  readonly name: string
  readonly platform: string
  readonly serialNumber: string
}

const commands: Record<DestructiveAction, MDMDestructiveCommand> = {
  lock: 'DeviceLock',
  erase: 'EraseDevice',
  'clear-passcode': 'ClearPasscode',
}
const verbs: Record<DestructiveAction, string> = {
  lock: 'LOCK',
  erase: 'ERASE',
  'clear-passcode': 'CLEAR PASSCODE',
}
const labels: Record<DestructiveAction, string> = {
  lock: 'Lock',
  erase: 'Erase',
  'clear-passcode': 'Clear passcode',
}

/** The one phrase a bulk command is confirmed with: the verb and the count. */
export function bulkDestructivePhrase(
  action: DestructiveAction,
  count: number,
): string {
  return `${verbs[action]} ${count} ${count === 1 ? 'DEVICE' : 'DEVICES'}`
}

/**
 * One confirmation for a verified set. The console then sends each target's
 * own reviewed serial, so the server still binds every command to the exact
 * enrolment and a stale review is refused per device.
 */
export function BulkDestructiveDialog({
  action,
  targets,
  reviewNotes,
  api,
  busy,
  setBusy,
  onClose,
  onNotice,
}: {
  readonly action: DestructiveAction
  readonly targets: readonly BulkDestructiveTarget[]
  readonly reviewNotes?: ReactNode
  readonly api: Pick<
    OwnerApiClient,
    'queueDestructiveCommand' | 'getMDMCommandHistory'
  >
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
  readonly onClose: () => void
  readonly onNotice: (notice: string, receipts?: ReactNode) => void
}) {
  const [confirmation, setConfirmation] = useState('')
  const [message, setMessage] = useState('')
  const [phoneNumber, setPhoneNumber] = useState('')
  const [pin, setPin] = useState('')
  const [preserveDataPlan, setPreserveDataPlan] = useState(false)
  const [disallowProximitySetup, setDisallowProximitySetup] = useState(false)
  const [processed, setProcessed] = useState(0)
  // One key per target for this opened dialog, so a retry replays a receipt.
  const keys = useRef(new Map<string, string>())
  const running = useRef(false)
  const active = useRef(true)
  useLayoutEffect(() => {
    active.current = true
    return () => {
      active.current = false
    }
  }, [])
  const ids = {
    message: useId(),
    phone: useId(),
    pin: useId(),
    phrase: useId(),
  }
  const count = targets.length
  const deviceCount = deviceCountText(count)
  const phrase = bulkDestructivePhrase(action, count)
  const mac = targets.every(({ platform }) => platform === 'macos')
  const ios = targets.every(({ platform }) => platform === 'ios')
  const pinValid = !(action === 'lock' && mac) || /^[0-9]{6}$/.test(pin)
  const ready = count > 0 && confirmation === phrase && pinValid

  async function confirm() {
    if (!ready || busy || running.current) return
    running.current = true
    setBusy(true)
    const queued: { target: BulkDestructiveTarget; commandUuid: string }[] = []
    const refused: string[] = []
    const unknown: string[] = []
    let stopped = false
    try {
      // One at a time: a refused sign-in confirmation stops the rest instead
      // of raising one prompt per device.
      for (const target of targets) {
        // Leaving the page abandons the rest of the batch.
        if (!active.current) break
        if (stopped) {
          refused.push(target.name)
          continue
        }
        const key = keys.current.get(target.enrolmentId) ?? crypto.randomUUID()
        keys.current.set(target.enrolmentId, key)
        const request: MDMDestructiveRequest = {
          command: commands[action],
          confirmation: `${verbs[action]} ${target.enrolmentId}`,
          confirmationSerial: target.serialNumber,
          ...(action === 'lock' && message.trim()
            ? { message: message.trim() }
            : {}),
          ...(action === 'lock' && phoneNumber.trim()
            ? { phoneNumber: phoneNumber.trim() }
            : {}),
          ...(action === 'lock' && mac ? { pin } : {}),
          ...(action === 'erase' && ios && preserveDataPlan
            ? { preserveDataPlan: true }
            : {}),
          ...(action === 'erase' && ios && disallowProximitySetup
            ? { disallowProximitySetup: true }
            : {}),
        }
        try {
          queued.push({
            target,
            commandUuid: await api.queueDestructiveCommand(
              target.enrolmentId,
              request,
              key,
            ),
          })
        } catch (error) {
          const status = error instanceof OwnerApiError ? error.status : null
          const failure = error instanceof OwnerApiError ? error.failure : null
          const declined =
            failure instanceof ConsoleAPIError &&
            failure.cause.kind === 'http-status' &&
            failure.cause.code === stepUpRequiredCode
          if (declined) {
            // A declined in-session prompt comes back as the original 403;
            // the rest of the batch must not raise one prompt per device.
            refused.push(target.name)
            stopped = true
          } else if (
            status === 400 ||
            status === 403 ||
            status === 404 ||
            status === 409
          )
            refused.push(target.name)
          else if (status === 401) {
            refused.push(target.name)
            stopped = true
          } else unknown.push(target.name)
        } finally {
          if (active.current) setProcessed((count) => count + 1)
        }
      }
    } finally {
      running.current = false
      setBusy(false)
    }
    if (!active.current) return
    onClose()
    onNotice(
      `${labels[action]} on ${deviceCount}. Accepted into the queue for ${queued.length} of ${count}.` +
        (queued.length > 0 ? ' Device acknowledgement is still pending.' : '') +
        (refused.length === 0
          ? ''
          : ` Refused for ${refused.length} (${refused.join(', ')}); those commands were not queued.`) +
        (unknown.length === 0
          ? ''
          : ` Queue outcome unknown for ${unknown.length} (${unknown.join(', ')}). Check before resending.`),
      queued.length === 0 ? undefined : (
        <BulkCommandDeliveryList
          api={api}
          items={queued.map(
            ({ target: { enrolmentId, name }, commandUuid }) => ({
              key: enrolmentId,
              content: `${name}:`,
              receipt: { enrolmentId, commandUuid },
            }),
          )}
        />
      ),
    )
  }

  return (
    <ConfirmWithBlastRadius
      open
      title={`${labels[action]} ${deviceCount}?`}
      actionLabel={`${labels[action]} ${deviceCount}`}
      object={{
        kind: 'MDM enrolment set',
        name: `${count} exact enrolment ${count === 1 ? 'ID' : 'IDs'}`,
      }}
      blastRadius={
        count === 1
          ? 'This checked device only, with the serial number the console just read from its enrolment.'
          : `These ${count} checked devices only, each with the serial number the console just read from its enrolment.`
      }
      impact={{
        kind: 'irreversible',
        description:
          action === 'erase'
            ? 'All data on each listed device is erased when it receives the command.'
            : action === 'lock'
              ? 'Each listed device locks as soon as it receives the command.'
              : 'The passcode on each listed device is removed using its escrowed unlock token.',
        notUndone:
          action === 'erase'
            ? 'Erased data cannot be recovered. Devices do not re-enrol by themselves.'
            : action === 'lock'
              ? 'The console cannot unlock a device. A Mac is unlocked only with the six-digit PIN you choose here; BrewMDM does not show it again.'
              : 'The console cannot restore a passcode.',
      }}
      busy={busy}
      confirmDisabled={!ready}
      onCancel={() => {
        if (!busy) onClose()
      }}
      onConfirm={() => void confirm()}
    >
      {reviewNotes}
      {busy ? (
        <p role="status">{`Sending MDM commands: ${processed} of ${count} devices processed.`}</p>
      ) : null}
      <ul
        className="fleet-bulk-targets"
        aria-label="Exact MDM devices for this command"
        tabIndex={0}
      >
        {targets.map((item) => (
          <li key={item.enrolmentId}>
            {item.name} <code>{item.serialNumber}</code>
          </li>
        ))}
      </ul>
      {action === 'lock' ? (
        <>
          <label htmlFor={ids.message}>Lock screen message (optional)</label>
          <input
            id={ids.message}
            value={message}
            maxLength={255}
            disabled={busy}
            autoComplete="off"
            onChange={(event) => setMessage(event.target.value)}
          />
          <label htmlFor={ids.phone}>Contact phone number (optional)</label>
          <input
            id={ids.phone}
            type="tel"
            value={phoneNumber}
            maxLength={255}
            disabled={busy}
            autoComplete="off"
            onChange={(event) => setPhoneNumber(event.target.value)}
          />
          {mac ? (
            <>
              <label htmlFor={ids.pin}>
                Six-digit unlock PIN for every Mac
              </label>
              <input
                id={ids.pin}
                type="password"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                value={pin}
                disabled={busy}
                autoComplete="off"
                onChange={(event) => setPin(event.target.value)}
              />
            </>
          ) : null}
        </>
      ) : null}
      {action === 'erase' && ios ? (
        <fieldset>
          <legend>Erase options</legend>
          <label>
            <input
              type="checkbox"
              checked={preserveDataPlan}
              disabled={busy}
              onChange={(event) => setPreserveDataPlan(event.target.checked)}
            />{' '}
            Keep the eSIM data plan
          </label>
          <label>
            <input
              type="checkbox"
              checked={disallowProximitySetup}
              disabled={busy}
              onChange={(event) =>
                setDisallowProximitySetup(event.target.checked)
              }
            />{' '}
            Skip Proximity Setup after the erase
          </label>
        </fieldset>
      ) : null}
      <p id={ids.phrase}>
        To confirm, type <code>{phrase}</code> exactly as shown.
      </p>
      <label htmlFor={`${ids.phrase}-input`}>Confirmation</label>
      <input
        id={`${ids.phrase}-input`}
        value={confirmation}
        disabled={busy}
        autoComplete="off"
        spellCheck={false}
        aria-describedby={ids.phrase}
        onChange={(event) => setConfirmation(event.target.value)}
      />
    </ConfirmWithBlastRadius>
  )
}
