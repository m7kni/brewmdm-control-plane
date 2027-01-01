import { type ReactNode, useId, useRef, useState } from 'react'
import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  OwnerApiError,
  type MDMDestructiveCommand,
  type MDMDestructiveRequest,
  type MDMReturnMode,
  type MDMReturnWiFiProfile,
  type OwnerApiClient,
} from '../../admin-api'
import { ConfirmWithBlastRadius, Field, IdentifierCopy } from '../../components'

export type DestructiveAction = 'lock' | 'erase' | 'clear-passcode'
type SingleDeviceDestructiveAction = DestructiveAction | 'return-to-service'

export type ReturnProfileChoices = Readonly<
  Record<MDMReturnMode, readonly MDMReturnWiFiProfile[]>
>

const returnModeLabels: Record<MDMReturnMode, string> = {
  ade: 'Automated Device Enrollment',
  profile: 'Profile-based re-enrolment',
}

export const destructiveActions: readonly DestructiveAction[] = [
  'lock',
  'erase',
  'clear-passcode',
]

export function isDestructiveAction(
  action: string,
): action is DestructiveAction {
  return (destructiveActions as readonly string[]).includes(action)
}

const commands: Record<DestructiveAction, MDMDestructiveCommand> = {
  lock: 'DeviceLock',
  erase: 'EraseDevice',
  'clear-passcode': 'ClearPasscode',
}

const verbs: Record<SingleDeviceDestructiveAction, string> = {
  lock: 'LOCK',
  erase: 'ERASE',
  'clear-passcode': 'CLEAR PASSCODE',
  'return-to-service': 'RETURN TO SERVICE',
}

// Keep the command and route UUID bound separately from what the operator types.
function destructiveConfirmationPhrase(
  action: SingleDeviceDestructiveAction,
  enrolmentId: string,
): string {
  return `${verbs[action]} ${enrolmentId}`
}

const copy: Record<
  SingleDeviceDestructiveAction,
  {
    readonly title: (device: string) => string
    readonly actionLabel: string
    readonly description: string
    readonly notUndone: string
  }
> = {
  lock: {
    title: (device) => `Lock ${device}?`,
    actionLabel: 'Lock device',
    description:
      'The device locks as soon as it receives the command. Anyone using it loses access until it is unlocked.',
    notUndone:
      'The console cannot unlock the device. A Mac is unlocked only with the six-digit PIN you choose here; BrewMDM does not keep or show it again, so record it before you continue.',
  },
  erase: {
    title: (device) => `Erase ${device}?`,
    actionLabel: 'Erase device',
    description:
      'All data on the device is erased when it receives the command. An acknowledgement from the device means it accepted the command, not that the erase was observed.',
    notUndone:
      'Erased data cannot be recovered. This is an ordinary erase and does not request Return to Service. A Mac is sent DoNotObliterate, so it never falls back to obliterating the disk.',
  },
  'clear-passcode': {
    title: (device) => `Clear the passcode on ${device}?`,
    actionLabel: 'Clear passcode',
    description:
      'The device passcode is removed using the unlock token the device escrowed when it enrolled. Anyone holding the device can then open it.',
    notUndone:
      'The console cannot restore the passcode. The user sets a new one on the device.',
  },
  'return-to-service': {
    title: (device) => `Return ${device} to Service?`,
    actionLabel: 'Erase and return to service',
    description:
      'This request erases the device and tells it to join the selected Wi-Fi network and re-enrol through Automated Device Enrollment.',
    notUndone:
      'Erased data cannot be recovered. A queued request does not prove that the device erased or re-enrolled.',
  },
}

const accepted =
  'Request accepted into the queue. Device acknowledgement is still pending and does not prove the effect.'
const failureCopy = {
  refused:
    'Request was not accepted. Check the confirmation, refresh availability and authenticate again if required.',
  unknown:
    'Could not confirm whether the command was queued. Retry here without changing the request to reuse the same request key.',
  stale:
    'Wi-Fi choices changed or the re-enrolment method could not be verified. No command was sent. Choose a current profile and confirm the serial again.',
  staleUnknown:
    'Wi-Fi choices changed or the re-enrolment method could not be verified. No command was sent again. Check command history for the earlier request.',
}
type SubmissionFailure = keyof typeof failureCopy

function classifyFailure(error: unknown): SubmissionFailure {
  if (error instanceof OwnerApiError) {
    switch (error.status) {
      case 400:
      case 401:
      case 403:
      case 409:
        return 'refused'
    }
  }
  return 'unknown'
}

export function DestructiveCommandDialog({
  action,
  enrolmentId,
  deviceName,
  serialNumber,
  copySerial = false,
  portal = false,
  platform,
  returnToService,
  reviewNotes,
  api,
  busy,
  setBusy,
  onClose,
  onNotice,
}: {
  readonly action: SingleDeviceDestructiveAction | null
  readonly enrolmentId: string
  readonly deviceName: string
  readonly serialNumber: string | null
  readonly copySerial?: boolean
  readonly portal?: boolean
  readonly platform: string | null
  readonly returnToService?: {
    readonly profiles: ReturnProfileChoices
    readonly reason: string | null
    readonly signal: AbortSignal
    readonly refresh: () => Promise<ReturnProfileChoices>
  }
  readonly reviewNotes?: ReactNode
  readonly api: Pick<OwnerApiClient, 'queueDestructiveCommand'>
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
  readonly onClose: () => void
  readonly onNotice: (notice: string, commandUuid?: string) => void
}) {
  const [confirmation, setConfirmation] = useState('')
  const [message, setMessage] = useState('')
  const [phoneNumber, setPhoneNumber] = useState('')
  const [pin, setPin] = useState('')
  const [preserveDataPlan, setPreserveDataPlan] = useState(false)
  const [disallowProximitySetup, setDisallowProximitySetup] = useState(false)
  const [mode, setMode] = useState<MDMReturnMode | ''>(() =>
    returnToService !== undefined &&
    returnToService.profiles.ade.length > 0 &&
    returnToService.profiles.profile.length === 0
      ? 'ade'
      : '',
  )
  const [wifiProfileId, setWiFiProfileId] = useState('')
  const [failure, setFailure] = useState<SubmissionFailure | null>(null)
  const key = useRef<string | null>(null)
  const ids = {
    confirmation: useId(),
    message: useId(),
    phone: useId(),
    pin: useId(),
    pinHelp: useId(),
    phrase: useId(),
    returnMode: useId(),
    wifiProfile: useId(),
  }
  const mac = platform === 'macos'
  const ios = platform === 'ios'
  const isReturn = action === 'return-to-service'
  const offeredModes = (['ade', 'profile'] as const).filter(
    (method) => (returnToService?.profiles[method].length ?? 0) > 0,
  )
  const wifiProfiles =
    mode === '' ? [] : (returnToService?.profiles[mode] ?? [])
  const selectedProfile = wifiProfiles.find(({ id }) => id === wifiProfileId)
  const resetReturnConfirmation = () => {
    setWiFiProfileId('')
    setConfirmation('')
    key.current = null
  }
  const reset = () => {
    setConfirmation('')
    setMessage('')
    setPhoneNumber('')
    setPin('')
    setPreserveDataPlan(false)
    setDisallowProximitySetup(false)
    setWiFiProfileId('')
    setFailure(null)
    key.current = null
  }
  // A changed request is a new request: it gets a new idempotency key, so a
  // retry after a lost response replays only the request it repeats.
  const edit = <T,>(set: (value: T) => void, value: T) => {
    key.current = null
    setFailure(null)
    set(value)
  }
  const editEraseOption = (set: (value: boolean) => void, value: boolean) => {
    setConfirmation('')
    edit(set, value)
  }
  const close = () => {
    if (busy) return
    reset()
    onClose()
  }
  const serial =
    serialNumber !== null && serialNumber !== '' && !/[^!-~]/.test(serialNumber)
      ? serialNumber
      : null
  const pinValid = !(action === 'lock' && mac) || /^[0-9]{6}$/.test(pin)
  const ready =
    action !== null &&
    serial !== null &&
    confirmation === serial &&
    pinValid &&
    (!isReturn || (ios && selectedProfile !== undefined))
  const confirm = async () => {
    if (action === null || busy || !ready) return
    setBusy(true)
    const confirmationFields = {
      confirmation: destructiveConfirmationPhrase(action, enrolmentId),
      confirmationSerial: confirmation,
    }
    const availability = isReturn ? returnToService : undefined
    try {
      let request: MDMDestructiveRequest
      if (isReturn) {
        if (
          availability === undefined ||
          mode === '' ||
          selectedProfile === undefined
        )
          return
        const current = await availability.refresh()
        if (availability.signal.aborted) return
        if (
          !current[mode].some(
            ({ id, name }) =>
              id === selectedProfile.id && name === selectedProfile.name,
          )
        ) {
          resetReturnConfirmation()
          setFailure(failure === 'unknown' ? 'staleUnknown' : 'stale')
          return
        }
        request = {
          ...confirmationFields,
          command: 'EraseDevice',
          returnToService: { mode, wifiProfileId: selectedProfile.id },
        }
      } else {
        request = {
          ...confirmationFields,
          command: commands[action],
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
      }
      // An unchanged retry (including step-up) reuses the original request key.
      key.current ??= crypto.randomUUID()
      const commandUuid = await api.queueDestructiveCommand(
        enrolmentId,
        request,
        key.current,
        availability?.signal,
      )
      if (availability?.signal.aborted) return
      reset()
      onNotice(accepted, commandUuid)
      onClose()
    } catch (error) {
      if (availability?.signal.aborted) return
      const result = classifyFailure(error)
      // A refused replay says nothing about an earlier attempt with this key.
      setFailure(failure === 'unknown' ? 'unknown' : result)
      if (
        availability !== undefined &&
        result === 'refused' &&
        failure !== 'unknown'
      ) {
        resetReturnConfirmation()
        await availability.refresh()
      }
    } finally {
      setBusy(false)
    }
  }
  const text = action === null ? null : copy[action]
  const description =
    isReturn && mode !== 'ade'
      ? mode === 'profile'
        ? 'This request erases the device and tells it to join the selected Wi-Fi network and re-enrol with a fresh enrolment profile. It does not keep apps, provision bootstrap escrow or retry enrolment.'
        : 'This request erases the device. Choose how it will re-enrol and which Wi-Fi network it should join.'
      : text?.description
  return (
    <ConfirmWithBlastRadius
      open={action !== null}
      portal={portal}
      title={text === null ? '' : text.title(deviceName)}
      actionLabel={text === null ? '' : text.actionLabel}
      object={{
        kind: 'MDM enrolment',
        name: `${deviceName} enrolment ${enrolmentId}`,
      }}
      blastRadius="This one enrolled device only. No other device is affected."
      impact={
        text === null
          ? { kind: 'fleet-change', description: '' }
          : {
              kind: 'irreversible',
              description: description ?? text.description,
              notUndone: text.notUndone,
            }
      }
      busy={busy}
      confirmDisabled={!ready}
      onCancel={close}
      onConfirm={() => void confirm()}
    >
      {reviewNotes}
      {action === 'lock' ? (
        <>
          <label htmlFor={ids.message}>Lock screen message (optional)</label>
          <input
            id={ids.message}
            value={message}
            maxLength={255}
            disabled={busy}
            autoComplete="off"
            onChange={(event) => edit(setMessage, event.target.value)}
          />
          <label htmlFor={ids.phone}>Contact phone number (optional)</label>
          <input
            id={ids.phone}
            type="tel"
            value={phoneNumber}
            maxLength={255}
            disabled={busy}
            autoComplete="off"
            onChange={(event) => edit(setPhoneNumber, event.target.value)}
          />
          {mac ? (
            <>
              <label htmlFor={ids.pin}>Six-digit unlock PIN</label>
              <input
                id={ids.pin}
                type="password"
                inputMode="numeric"
                pattern="[0-9]{6}"
                maxLength={6}
                value={pin}
                disabled={busy}
                autoComplete="off"
                aria-describedby={ids.pinHelp}
                onChange={(event) => edit(setPin, event.target.value)}
              />
              <p id={ids.pinHelp}>
                Choose six digits. You need them to unlock the Mac; BrewMDM does
                not store them in readable form or show them again.
              </p>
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
              onChange={(event) =>
                editEraseOption(setPreserveDataPlan, event.target.checked)
              }
            />{' '}
            Keep the eSIM data plan
          </label>
          <label>
            <input
              type="checkbox"
              checked={disallowProximitySetup}
              disabled={busy}
              onChange={(event) =>
                editEraseOption(setDisallowProximitySetup, event.target.checked)
              }
            />{' '}
            Skip Proximity Setup after the erase
          </label>
        </fieldset>
      ) : null}
      {isReturn ? (
        <>
          {mode !== 'ade' || offeredModes.includes('profile') ? (
            <Field id={ids.returnMode} label="Re-enrolment method">
              <NativeSelect
                id={ids.returnMode}
                value={mode !== '' && offeredModes.includes(mode) ? mode : ''}
                disabled={busy || offeredModes.length === 0}
                onChange={(event) => {
                  const next =
                    offeredModes.find(
                      (method) => method === event.target.value,
                    ) ?? ''
                  resetReturnConfirmation()
                  edit(setMode, next)
                }}
              >
                <NativeSelectOption value="">
                  Choose a re-enrolment method
                </NativeSelectOption>
                {offeredModes.map((method) => (
                  <NativeSelectOption key={method} value={method}>
                    {returnModeLabels[method]}
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            </Field>
          ) : null}
          <Field
            id={ids.wifiProfile}
            label="Wi-Fi profile"
            hint={returnToService?.reason ?? undefined}
          >
            <NativeSelect
              id={ids.wifiProfile}
              value={wifiProfileId}
              disabled={busy || wifiProfiles.length === 0}
              onChange={(event) => {
                setConfirmation('')
                edit(setWiFiProfileId, event.target.value)
              }}
            >
              <NativeSelectOption value="">
                Choose a Wi-Fi profile
              </NativeSelectOption>
              {wifiProfiles.map(({ id, name }) => (
                <NativeSelectOption key={id} value={id}>
                  {wifiProfiles.some(
                    (profile) => profile.id !== id && profile.name === name,
                  )
                    ? `${name} (${id})`
                    : name}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </Field>
        </>
      ) : null}
      {serial === null ? (
        <p role="alert">
          No usable serial number is recorded for this enrolment. Refresh the
          enrolment before trying again.
        </p>
      ) : (
        <>
          <p id={ids.phrase}>
            To confirm, type the device serial number{' '}
            {copySerial &&
            (action === 'lock' || action === 'erase' || isReturn) ? (
              <IdentifierCopy label="serial" value={serial} />
            ) : (
              <code>{serial}</code>
            )}{' '}
            exactly as shown.
          </p>
          <label htmlFor={ids.confirmation}>Confirmation</label>
          <input
            id={ids.confirmation}
            value={confirmation}
            disabled={busy}
            autoComplete="off"
            spellCheck={false}
            aria-describedby={ids.phrase}
            onChange={(event) => edit(setConfirmation, event.target.value)}
          />
        </>
      )}
      {busy && action !== null ? (
        <p role="status">
          Waiting for the server to confirm whether the command was queued.
          {ios && (action === 'lock' || action === 'erase')
            ? ' It may first ask the device to refresh its OS version.'
            : ''}
        </p>
      ) : null}
      {!busy && failure !== null ? (
        <p role="alert">{failureCopy[failure]}</p>
      ) : null}
    </ConfirmWithBlastRadius>
  )
}
