import { NativeSelect } from '@m7kni/ui'
import { useId, useRef, useState } from 'react'
import {
  OwnerApiError,
  type MDMFleetSettingsCommands,
  type MDMSettingsCommandAction,
  type MDMSettingsCommandRequest,
  type MDMSharedDeviceSettings,
  type OwnerApiClient,
} from '../../admin-api'
import limits from '../../../../api/mdm-settings-limits.v1.json' with { type: 'json' }
import { Button, ConfirmWithBlastRadius, Dialog } from '../../components'
import { timeZoneNames } from '../../lib/time-zones'
import { MDMCommandReceiptLink } from './MDMCommandHistory'

// Every input bound below is read from the limits file, the only source of a
// protocol bound; the server admits against the same file.
export const settingsCommandLimits = {
  deviceNameBytes: limits.deviceNameUtf8Bytes,
  timeZoneBytes: limits.timeZoneAsciiBytes,
  wallpaperBytes: limits.wallpaperImageBytes,
  esimServerUrlBytes: limits.esimServerUrlAsciiBytes,
  confirmationBytes: limits.confirmationAsciiBytes,
  userNameBytes: limits.userNameUtf8Bytes,
  sharedDeviceIntegerMaximum: limits.sharedDeviceIntegerMaximum,
  sessionTimeoutMinimumSeconds: limits.sharedDeviceSessionTimeoutMinimumSeconds,
  autoLockMinimumSeconds: limits.sharedDeviceAutoLockMinimumSeconds,
  passcodeGracePeriodMaximumSeconds:
    limits.sharedDevicePasscodeGracePeriodMaximumSeconds,
  domainCount: limits.managedAppleAccountDomainCount,
  domainBytes: limits.managedAppleAccountDomainAsciiBytes,
} as const

function mebibytes(bytes: number): string {
  return String(bytes / 1048576) + ' MiB'
}

// BMC-0135.08: the iOS Settings items and device commands an Owner queues from
// the enrolment record. The server decides availability and rechecks every
// request; this component only collects the closed request.
export const settingsCommandLabels: Record<MDMSettingsCommandAction, string> = {
  'device-name': 'Set device name',
  'time-zone': 'Set time zone',
  wallpaper: 'Set wallpaper',
  'data-roaming': 'Set data roaming',
  'personal-hotspot': 'Set Personal Hotspot',
  bluetooth: 'Set Bluetooth',
  'app-analytics': 'Set app analytics sharing',
  'diagnostic-submission': 'Set diagnostic submission',
  'refresh-cellular-plans': 'Refresh cellular plans',
  'clear-restrictions-password': 'Clear Screen Time passcode',
  'shared-device-configuration': 'Configure Shared iPad',
  'log-out-user': 'Sign out current user',
  'delete-user': 'Delete Shared iPad user',
}

const order: readonly MDMSettingsCommandAction[] = [
  'device-name',
  'time-zone',
  'wallpaper',
  'data-roaming',
  'personal-hotspot',
  'bluetooth',
  'app-analytics',
  'diagnostic-submission',
  'refresh-cellular-plans',
  'clear-restrictions-password',
  'shared-device-configuration',
  'log-out-user',
  'delete-user',
]

const booleanSettingLabels = {
  'data-roaming': 'Data roaming on',
  'personal-hotspot': 'Personal Hotspot on',
  bluetooth: 'Bluetooth on',
  'app-analytics': 'Share app analytics with developers',
  'diagnostic-submission': 'Send diagnostics to Apple',
} as const

// The Shared iPad configuration form: every field is text, and an empty field
// is not sent, so the device keeps its current value for that key.
export interface SharedDeviceForm {
  readonly quotaSizeMegabytes: string
  readonly residentUsers: string
  readonly userSessionTimeoutSeconds: string
  readonly temporarySessionTimeoutSeconds: string
  readonly temporarySessionOnly: '' | 'true' | 'false'
  readonly authenticatedGuest: '' | 'true' | 'false'
  readonly guestPasswordAsPasscode: '' | 'true' | 'false'
  readonly managedAppleAccountDomains: string
  readonly onlineAuthenticationGracePeriodDays: string
  readonly skipLanguageAndLocaleSetup: '' | 'true' | 'false'
  readonly passcodeLockGracePeriodSeconds: string
  readonly autoLockTimeSeconds: string
}

export const emptySharedDeviceForm: SharedDeviceForm = {
  quotaSizeMegabytes: '',
  residentUsers: '',
  userSessionTimeoutSeconds: '',
  temporarySessionTimeoutSeconds: '',
  temporarySessionOnly: '',
  authenticatedGuest: '',
  guestPasswordAsPasscode: '',
  managedAppleAccountDomains: '',
  onlineAuthenticationGracePeriodDays: '',
  skipLanguageAndLocaleSetup: '',
  passcodeLockGracePeriodSeconds: '',
  autoLockTimeSeconds: '',
}

// Apple's documented PasscodeLockGracePeriod values; the device rounds any
// other value down to one of these.
export const passcodeGracePeriodChoices: readonly {
  readonly seconds: number
  readonly label: string
}[] = [
  { seconds: 0, label: 'Immediately' },
  { seconds: 60, label: 'After 1 minute' },
  { seconds: 300, label: 'After 5 minutes' },
  { seconds: 900, label: 'After 15 minutes' },
  { seconds: 3600, label: 'After 1 hour' },
  { seconds: 14400, label: 'After 4 hours' },
]

// sharedDeviceSettings maps the form to the request object. It returns null
// when no field is set or a value is outside Apple's range; the server checks
// every value again.
export function sharedDeviceSettings(
  form: SharedDeviceForm,
): MDMSharedDeviceSettings | null {
  const maximum = settingsCommandLimits.sharedDeviceIntegerMaximum
  let invalid = false
  const integer = (
    text: string,
    minimum: number,
    zero: boolean,
    ceiling = maximum,
  ): number | undefined => {
    const value = text.trim()
    if (value === '') return undefined
    const number = /^\d+$/.test(value) ? Number(value) : NaN
    if ((zero && number === 0) || (number >= minimum && number <= ceiling))
      return number
    invalid = true
    return undefined
  }
  const flag = (value: '' | 'true' | 'false') =>
    value === '' ? undefined : value === 'true'
  const timeout = settingsCommandLimits.sessionTimeoutMinimumSeconds
  const domains = form.managedAppleAccountDomains
    .split(/[\s,]+/)
    .filter((domain) => domain !== '')
  if (
    domains.length > settingsCommandLimits.domainCount ||
    new Set(domains.map((domain) => domain.toLowerCase())).size !==
      domains.length ||
    domains.some(
      (domain) =>
        domain.length > settingsCommandLimits.domainBytes ||
        !/^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/.test(
          domain,
        ),
    )
  )
    invalid = true
  const enabled = flag(form.authenticatedGuest)
  const usePassword = flag(form.guestPasswordAsPasscode)
  const settings: Record<string, unknown> = {
    authenticatedTemporarySession:
      enabled === undefined
        ? undefined
        : enabled && usePassword !== undefined
          ? { enabled, useManagedAccountPasswordAsDevicePasscode: usePassword }
          : { enabled },
    quotaSizeMegabytes: integer(form.quotaSizeMegabytes, 1, false),
    residentUsers: integer(form.residentUsers, 1, false),
    userSessionTimeoutSeconds: integer(
      form.userSessionTimeoutSeconds,
      timeout,
      true,
    ),
    temporarySessionTimeoutSeconds: integer(
      form.temporarySessionTimeoutSeconds,
      timeout,
      true,
    ),
    temporarySessionOnly: flag(form.temporarySessionOnly),
    managedAppleAccountDomains: domains.length === 0 ? undefined : domains,
    onlineAuthenticationGracePeriodDays: integer(
      form.onlineAuthenticationGracePeriodDays,
      1,
      true,
    ),
    skipLanguageAndLocaleSetup: flag(form.skipLanguageAndLocaleSetup),
    passcodeLockGracePeriodSeconds: integer(
      form.passcodeLockGracePeriodSeconds,
      0,
      true,
      settingsCommandLimits.passcodeGracePeriodMaximumSeconds,
    ),
    autoLockTimeSeconds: integer(
      form.autoLockTimeSeconds,
      settingsCommandLimits.autoLockMinimumSeconds,
      false,
    ),
  }
  for (const key of Object.keys(settings))
    if (settings[key] === undefined) delete settings[key]
  if (invalid || Object.keys(settings).length === 0) return null
  return settings as MDMSharedDeviceSettings
}

// A Shared iPad user name as UserList reports it: trimmed, bounded, no
// control characters.
export function deleteUserRequest(
  userName: string,
  deleteAllUsers: boolean,
  forceDeletion: boolean,
): MDMSettingsCommandRequest | null {
  if (deleteAllUsers)
    return { command: 'DeleteUser', deleteAllUsers: true, forceDeletion }
  const name = userName.trim()
  if (
    name === '' ||
    new TextEncoder().encode(name).length >
      settingsCommandLimits.userNameBytes ||
    /\p{Cc}/u.test(name)
  )
    return null
  return { command: 'DeleteUser', userName: name, forceDeletion }
}

// The server compares this phrase byte for byte with the target enrolment.
export function clearRestrictionsConfirmationPhrase(enrolmentId: string) {
  return `CLEAR RESTRICTIONS PASSWORD ${enrolmentId}`
}

const accepted =
  'Request accepted into the queue. Device acknowledgement is still pending and does not prove the effect.'
const failureCopy = {
  refused:
    'Request was not accepted. Check the values, refresh availability and authenticate again if required.',
  unknown:
    'Could not confirm whether the command was queued. Retry here without changing the request to reuse the same request key.',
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

// Only the newest file read may update state. begin() starts a read and
// supersedes every earlier one; invalidate() (a dialog reset) supersedes all.
export function createReadGuard() {
  let generation = 0
  return {
    begin(): () => boolean {
      const mine = ++generation
      return () => mine === generation
    },
    invalidate(): void {
      generation++
    },
  }
}

// Standard base64 of the file bytes, as the route expects.
export async function wallpaperBase64(file: Blob): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer())
  let binary = ''
  for (let index = 0; index < bytes.length; index += 0x8000)
    binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000))
  return btoa(binary)
}

export function deviceNameRequest(
  input: string,
): Extract<MDMSettingsCommandRequest, { item: 'DeviceName' }> | null {
  const deviceName = input.trim()
  if (
    deviceName === '' ||
    new TextEncoder().encode(deviceName).length >
      settingsCommandLimits.deviceNameBytes ||
    /[\p{Cc}\p{Cs}\uFFFD-\uFFFF]/u.test(deviceName)
  )
    return null
  return { command: 'Settings', item: 'DeviceName', deviceName }
}

export function settingsCommandRequest(
  action: MDMSettingsCommandAction,
  values: {
    readonly deviceName: string
    readonly timeZone: string
    readonly image: string
    readonly screen: 'lock' | 'home' | 'both'
    readonly enabled: boolean
    readonly esimServerUrl: string
    readonly confirmation: string
    readonly sharedDevice?: SharedDeviceForm
    readonly userName?: string
    readonly deleteAllUsers?: boolean
    readonly forceDeletion?: boolean
  },
): MDMSettingsCommandRequest | null {
  switch (action) {
    case 'device-name':
      return deviceNameRequest(values.deviceName)
    case 'time-zone':
      return values.timeZone.trim() === ''
        ? null
        : {
            command: 'Settings',
            item: 'TimeZone',
            timeZone: values.timeZone.trim(),
          }
    case 'wallpaper':
      return values.image === ''
        ? null
        : {
            command: 'Settings',
            item: 'Wallpaper',
            image: values.image,
            screen: values.screen,
          }
    case 'data-roaming':
      return {
        command: 'Settings',
        item: 'DataRoaming',
        enabled: values.enabled,
      }
    case 'personal-hotspot':
      return {
        command: 'Settings',
        item: 'PersonalHotspot',
        enabled: values.enabled,
      }
    case 'bluetooth':
      return {
        command: 'Settings',
        item: 'Bluetooth',
        enabled: values.enabled,
      }
    case 'app-analytics':
      return {
        command: 'Settings',
        item: 'AppAnalytics',
        enabled: values.enabled,
      }
    case 'diagnostic-submission':
      return {
        command: 'Settings',
        item: 'DiagnosticSubmission',
        enabled: values.enabled,
      }
    case 'refresh-cellular-plans':
      return values.esimServerUrl.trim().startsWith('https://')
        ? {
            command: 'RefreshCellularPlans',
            esimServerUrl: values.esimServerUrl.trim(),
          }
        : null
    case 'clear-restrictions-password':
      return values.confirmation === ''
        ? null
        : {
            command: 'ClearRestrictionsPassword',
            confirmation: values.confirmation,
          }
    case 'shared-device-configuration': {
      const sharedDevice = sharedDeviceSettings(
        values.sharedDevice ?? emptySharedDeviceForm,
      )
      return sharedDevice === null
        ? null
        : {
            command: 'Settings',
            item: 'SharedDeviceConfiguration',
            sharedDevice,
          }
    }
    case 'log-out-user':
      return { command: 'LogOutUser' }
    case 'delete-user':
      return deleteUserRequest(
        values.userName ?? '',
        values.deleteAllUsers ?? false,
        values.forceDeletion ?? false,
      )
  }
}

const sharedDeviceNumberFields: readonly {
  readonly key:
    | 'quotaSizeMegabytes'
    | 'residentUsers'
    | 'userSessionTimeoutSeconds'
    | 'temporarySessionTimeoutSeconds'
    | 'onlineAuthenticationGracePeriodDays'
    | 'autoLockTimeSeconds'
  readonly label: string
}[] = [
  { key: 'quotaSizeMegabytes', label: 'Storage for each user (MB)' },
  { key: 'residentUsers', label: 'Expected number of users' },
  {
    key: 'userSessionTimeoutSeconds',
    label: `Sign out an idle user after (seconds, at least ${settingsCommandLimits.sessionTimeoutMinimumSeconds}; 0 for never; iPadOS 14.5 or later)`,
  },
  {
    key: 'temporarySessionTimeoutSeconds',
    label: `End an idle temporary session after (seconds, at least ${settingsCommandLimits.sessionTimeoutMinimumSeconds}; 0 for never; iPadOS 14.5 or later)`,
  },
  {
    key: 'onlineAuthenticationGracePeriodDays',
    label:
      'Days a returning user may sign in offline (0 to always authenticate online; iPadOS 16 or later)',
  },
  {
    key: 'autoLockTimeSeconds',
    label: `Auto-Lock after (seconds, at least ${settingsCommandLimits.autoLockMinimumSeconds}; iPadOS 17 or later)`,
  },
]

const sharedDeviceFlagFields: readonly {
  readonly key:
    | 'temporarySessionOnly'
    | 'skipLanguageAndLocaleSetup'
    | 'authenticatedGuest'
    | 'guestPasswordAsPasscode'
  readonly label: string
}[] = [
  {
    key: 'temporarySessionOnly',
    label: 'Offer only temporary sessions (iPadOS 14.5 or later)',
  },
  {
    key: 'authenticatedGuest',
    label:
      'Allow Managed Apple Account sign-in for temporary sessions (Authenticated Guest Mode, iPadOS 27.3 or later). The iPad deletes session data at sign-out.',
  },
  {
    key: 'guestPasswordAsPasscode',
    label:
      'Use the Managed Apple Account password as the guest device passcode (native authentication only, unavailable with federation)',
  },
  {
    key: 'skipLanguageAndLocaleSetup',
    label:
      'Use the device language and region for new users (iPadOS 16.2 or later)',
  },
]

export function SettingsCommandActions({
  enrolmentId,
  deviceName,
  settingsCommands,
  api,
  busy,
  setBusy,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly settingsCommands: MDMFleetSettingsCommands
  readonly api: Pick<OwnerApiClient, 'queueSettingsCommand'>
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
}) {
  const [selected, setSelected] = useState<MDMSettingsCommandAction | null>(
    null,
  )
  const [name, setName] = useState('')
  const [timeZone, setTimeZone] = useState('')
  const [image, setImage] = useState('')
  const [imageError, setImageError] = useState('')
  const [screen, setScreen] = useState<'lock' | 'home' | 'both'>('both')
  const [enabled, setEnabled] = useState(false)
  const [esimServerUrl, setESIMServerUrl] = useState('')
  const [confirmation, setConfirmation] = useState('')
  const [sharedDevice, setSharedDevice] = useState<SharedDeviceForm>(
    emptySharedDeviceForm,
  )
  const [userName, setUserName] = useState('')
  const [deleteAllUsers, setDeleteAllUsers] = useState(false)
  const [forceDeletion, setForceDeletion] = useState(false)
  const [failure, setFailure] = useState<SubmissionFailure | null>(null)
  const [notice, setNotice] = useState('')
  const [receipt, setReceipt] = useState<string | null>(null)
  const key = useRef<string | null>(null)
  const reads = useRef(createReadGuard())
  const ids = {
    name: useId(),
    zone: useId(),
    zones: useId(),
    image: useId(),
    screen: useId(),
    enabled: useId(),
    url: useId(),
    urlHelp: useId(),
    confirmation: useId(),
    phrase: useId(),
    shared: useId(),
    userName: useId(),
  }
  const byAction = new Map(
    settingsCommands.actions.map((item) => [item.action, item]),
  )
  const reset = () => {
    setName('')
    setTimeZone('')
    setImage('')
    setImageError('')
    setScreen('both')
    setEnabled(false)
    setESIMServerUrl('')
    setConfirmation('')
    setSharedDevice(emptySharedDeviceForm)
    setUserName('')
    setDeleteAllUsers(false)
    setForceDeletion(false)
    setFailure(null)
    key.current = null
    reads.current.invalidate()
  }
  // A changed request is a new request: it gets a new idempotency key, so a
  // retry after a lost response replays only the request it repeats.
  const edit = <T,>(set: (value: T) => void, value: T) => {
    key.current = null
    setFailure(null)
    set(value)
  }
  const close = () => {
    if (busy) return
    reset()
    setSelected(null)
  }
  const phrase = clearRestrictionsConfirmationPhrase(enrolmentId)
  const request =
    selected === null
      ? null
      : settingsCommandRequest(selected, {
          deviceName: name,
          timeZone,
          image,
          screen,
          enabled,
          esimServerUrl,
          confirmation,
          sharedDevice,
          userName,
          deleteAllUsers,
          forceDeletion,
        })
  const selectedItem = selected === null ? undefined : byAction.get(selected)
  const ready =
    selectedItem?.available === true &&
    request !== null &&
    (selected !== 'clear-restrictions-password' || confirmation === phrase)
  const submit = async () => {
    if (selected === null || request === null || busy || !ready) return
    key.current ??= crypto.randomUUID()
    setBusy(true)
    try {
      const commandUuid = await api.queueSettingsCommand(
        enrolmentId,
        request,
        key.current,
      )
      reset()
      setSelected(null)
      setNotice(accepted)
      setReceipt(commandUuid)
    } catch (error) {
      // A refused replay says nothing about an earlier attempt with this key.
      setFailure((previous) =>
        previous === 'unknown' ? previous : classifyFailure(error),
      )
    } finally {
      setBusy(false)
    }
  }
  const status = (
    <>
      {busy && selected !== null ? (
        <p role="status">
          Waiting for the server to confirm whether the command was queued.
        </p>
      ) : null}
      {!busy && failure !== null ? (
        <p role="alert">{failureCopy[failure]}</p>
      ) : null}
    </>
  )
  return (
    <section aria-label="Device settings">
      <h3>Device settings</h3>
      <p>
        One-time settings and commands for this device. The user may change a
        setting again on the device.
      </p>
      <ul
        aria-label="Device settings actions"
        className="device-record__action-grid"
      >
        {order.map((action) => {
          const item = byAction.get(action)
          if (item === undefined) return null
          return (
            <li key={action}>
              <Button
                variant={
                  action === 'clear-restrictions-password' ||
                  action === 'delete-user'
                    ? 'destructive'
                    : 'secondary'
                }
                disabled={!item.available || busy}
                aria-describedby={
                  item.reason === null ? undefined : `reason-settings-${action}`
                }
                onClick={() => {
                  reset()
                  setNotice('')
                  setReceipt(null)
                  setSelected(action)
                }}
              >
                {settingsCommandLabels[action]}
              </Button>
              {item.reason !== null && (
                <p id={`reason-settings-${action}`}>{item.reason}</p>
              )}
            </li>
          )
        })}
      </ul>
      <p role="status">
        {notice}
        {receipt && (
          <>
            {' '}
            <MDMCommandReceiptLink
              enrolmentId={enrolmentId}
              commandUuid={receipt}
            />
          </>
        )}
      </p>
      <Dialog
        open={
          selected !== null &&
          selected !== 'clear-restrictions-password' &&
          selected !== 'delete-user'
        }
        title={
          selected === null
            ? ''
            : `${settingsCommandLabels[selected]} on ${deviceName}`
        }
        onClose={close}
        actions={
          <>
            <Button variant="secondary" disabled={busy} onClick={close}>
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={busy || !ready}
              onClick={() => void submit()}
            >
              {selected === null ? '' : settingsCommandLabels[selected]}
            </Button>
          </>
        }
      >
        {selected === 'device-name' ? (
          <>
            <label htmlFor={ids.name}>Device name</label>
            <input
              id={ids.name}
              value={name}
              maxLength={settingsCommandLimits.deviceNameBytes}
              disabled={busy || !selectedItem?.available}
              autoComplete="off"
              onChange={(event) => edit(setName, event.target.value)}
            />
            <p>
              {selectedItem?.reason ??
                'Available on eligible Macs and supervised iPhones and iPads.'}
            </p>
          </>
        ) : null}
        {selected === 'time-zone' ? (
          <>
            <label htmlFor={ids.zone}>Time zone (IANA name)</label>
            <input
              id={ids.zone}
              value={timeZone}
              list={ids.zones}
              maxLength={settingsCommandLimits.timeZoneBytes}
              disabled={busy}
              autoComplete="off"
              spellCheck={false}
              placeholder="Europe/London"
              onChange={(event) => edit(setTimeZone, event.target.value)}
            />
            <datalist id={ids.zones}>
              {timeZoneNames().map((zone) => (
                <option key={zone} value={zone} />
              ))}
            </datalist>
            <p>
              Turns off automatic time zone on the device. It fails if a
              restriction forces automatic date and time.
            </p>
          </>
        ) : null}
        {selected === 'wallpaper' ? (
          <>
            <label htmlFor={ids.image}>
              Image (PNG or JPEG, up to{' '}
              {mebibytes(settingsCommandLimits.wallpaperBytes)})
            </label>
            <input
              id={ids.image}
              type="file"
              accept="image/png,image/jpeg"
              disabled={busy}
              onChange={(event) => {
                const file = event.target.files?.[0]
                const isCurrent = reads.current.begin()
                edit(setImage, '')
                setImageError('')
                if (file === undefined) return
                if (file.size > settingsCommandLimits.wallpaperBytes) {
                  setImageError(
                    'The image is larger than ' +
                      mebibytes(settingsCommandLimits.wallpaperBytes) +
                      '.',
                  )
                  return
                }
                void wallpaperBase64(file).then(
                  (encoded) => {
                    if (isCurrent()) edit(setImage, encoded)
                  },
                  () => {
                    if (isCurrent())
                      setImageError('The image could not be read.')
                  },
                )
              }}
            />
            {imageError === '' ? null : <p role="alert">{imageError}</p>}
            <label htmlFor={ids.screen}>Where</label>
            <NativeSelect
              id={ids.screen}
              value={screen}
              disabled={busy}
              onChange={(event) =>
                edit(setScreen, event.target.value as 'lock' | 'home' | 'both')
              }
            >
              <option value="both">Lock Screen and Home Screen</option>
              <option value="lock">Lock Screen</option>
              <option value="home">Home Screen</option>
            </NativeSelect>
          </>
        ) : null}
        {selected === 'data-roaming' ||
        selected === 'personal-hotspot' ||
        selected === 'bluetooth' ||
        selected === 'app-analytics' ||
        selected === 'diagnostic-submission' ? (
          <>
            <label>
              <input
                id={ids.enabled}
                type="checkbox"
                checked={enabled}
                disabled={busy}
                onChange={(event) => edit(setEnabled, event.target.checked)}
              />{' '}
              {booleanSettingLabels[selected]}
            </label>
            {selected === 'bluetooth' ? (
              <p>Available on supervised iPhones and iPads.</p>
            ) : null}
            {selected === 'data-roaming' ? (
              <p>
                Applies to the primary SIM. Turning data roaming on also turns
                on voice roaming.
              </p>
            ) : null}
          </>
        ) : null}
        {selected === 'refresh-cellular-plans' ? (
          <>
            <label htmlFor={ids.url}>Carrier eSIM server URL</label>
            <input
              id={ids.url}
              type="url"
              value={esimServerUrl}
              maxLength={settingsCommandLimits.esimServerUrlBytes}
              disabled={busy}
              autoComplete="off"
              spellCheck={false}
              aria-describedby={ids.urlHelp}
              placeholder="https://"
              onChange={(event) => edit(setESIMServerUrl, event.target.value)}
            />
            <p id={ids.urlHelp}>
              The HTTPS address your carrier gives you. The device asks it for
              active eSIM cellular plans.
            </p>
          </>
        ) : null}
        {selected === 'shared-device-configuration' ? (
          <fieldset aria-describedby={ids.shared}>
            <legend>Shared iPad settings</legend>
            <p id={ids.shared}>
              Leave a field empty to keep the value on the device. Each setting
              needs the iPadOS version Apple names for it; the server refuses a
              setting the device's version does not support.
            </p>
            {sharedDeviceNumberFields.map((field) => (
              <label key={field.key}>
                {field.label}
                <input
                  inputMode="numeric"
                  value={sharedDevice[field.key]}
                  disabled={busy}
                  autoComplete="off"
                  onChange={(event) =>
                    edit(setSharedDevice, {
                      ...sharedDevice,
                      [field.key]: event.target.value,
                    })
                  }
                />
              </label>
            ))}
            <label>
              Passcode required after the screen locks (iPadOS 17 or later)
              <NativeSelect
                value={sharedDevice.passcodeLockGracePeriodSeconds}
                disabled={busy}
                onChange={(event) =>
                  edit(setSharedDevice, {
                    ...sharedDevice,
                    passcodeLockGracePeriodSeconds: event.target.value,
                  })
                }
              >
                <option value="">Keep current</option>
                {passcodeGracePeriodChoices.map((choice) => (
                  <option key={choice.seconds} value={String(choice.seconds)}>
                    {choice.label}
                  </option>
                ))}
              </NativeSelect>
            </label>
            {sharedDeviceFlagFields
              .filter(
                (field) =>
                  field.key !== 'guestPasswordAsPasscode' ||
                  sharedDevice.authenticatedGuest === 'true',
              )
              .map((field) => (
                <label key={field.key}>
                  {field.label}
                  <NativeSelect
                    value={sharedDevice[field.key]}
                    disabled={busy}
                    onChange={(event) =>
                      edit(setSharedDevice, {
                        ...sharedDevice,
                        [field.key]: event.target.value as
                          '' | 'true' | 'false',
                      })
                    }
                  >
                    <option value="">Keep current</option>
                    <option value="true">Yes</option>
                    <option value="false">No</option>
                  </NativeSelect>
                </label>
              ))}
            <label>
              Managed Apple Account sign-in domains (iPadOS 16 or later), up to{' '}
              {settingsCommandLimits.domainCount}, separated by commas or spaces
              <textarea
                value={sharedDevice.managedAppleAccountDomains}
                disabled={busy}
                autoComplete="off"
                spellCheck={false}
                onChange={(event) =>
                  edit(setSharedDevice, {
                    ...sharedDevice,
                    managedAppleAccountDomains: event.target.value,
                  })
                }
              />
            </label>
          </fieldset>
        ) : null}
        {selected === 'log-out-user' ? (
          <p>
            Signs out the user on this Shared iPad. The device then pauses MDM
            commands for up to 2 minutes while it returns to the sign-in screen.
          </p>
        ) : null}
        {status}
      </Dialog>
      <ConfirmWithBlastRadius
        open={selected === 'delete-user'}
        title={`Delete ${deleteAllUsers ? 'every user' : 'a user'} on ${deviceName}?`}
        actionLabel="Delete Shared iPad user"
        object={{
          kind: 'MDM enrolment',
          name: `${deviceName} enrolment ${enrolmentId}`,
        }}
        blastRadius="This one Shared iPad only. No other device is affected."
        impact={{
          kind: 'irreversible',
          description: deleteAllUsers
            ? 'The device attempts to delete every user account and its local data from this Shared iPad.'
            : 'The named user account and its local data is removed from this Shared iPad. The device refuses a user who is signed in.',
          notUndone: forceDeletion
            ? 'Data still waiting to sync to iCloud is deleted too and cannot be recovered.'
            : 'A user with data still waiting to sync is kept, and the device reports an error.',
        }}
        busy={busy}
        confirmDisabled={!ready}
        onCancel={close}
        onConfirm={() => void submit()}
      >
        <label>
          <input
            type="checkbox"
            checked={deleteAllUsers}
            disabled={busy}
            onChange={(event) => edit(setDeleteAllUsers, event.target.checked)}
          />{' '}
          Delete every user
        </label>
        {deleteAllUsers ? null : (
          <>
            <label htmlFor={ids.userName}>
              User name, as the device lists it
            </label>
            <input
              id={ids.userName}
              value={userName}
              disabled={busy}
              autoComplete="off"
              spellCheck={false}
              onChange={(event) => edit(setUserName, event.target.value)}
            />
          </>
        )}
        <label>
          <input
            type="checkbox"
            checked={forceDeletion}
            disabled={busy}
            onChange={(event) => edit(setForceDeletion, event.target.checked)}
          />{' '}
          Also delete data still waiting to sync
        </label>
        {status}
      </ConfirmWithBlastRadius>
      <ConfirmWithBlastRadius
        open={selected === 'clear-restrictions-password'}
        title={`Clear the Screen Time passcode on ${deviceName}?`}
        actionLabel="Clear Screen Time passcode"
        object={{
          kind: 'MDM enrolment',
          name: `${deviceName} enrolment ${enrolmentId}`,
        }}
        blastRadius="This one supervised device only. No other device is affected."
        impact={{
          kind: 'irreversible',
          description:
            'The Screen Time (restrictions) passcode is cleared. If Screen Time shares its settings through iCloud, Screen Time is turned off and its restrictions are cleared; otherwise only the passcode is cleared and Screen Time stays on.',
          notUndone:
            'The console cannot restore the passcode or the restrictions. The command fails for a child in an iCloud family.',
        }}
        busy={busy}
        confirmDisabled={!ready}
        onCancel={close}
        onConfirm={() => void submit()}
      >
        <p id={ids.phrase}>
          To confirm, type <code>{phrase}</code> exactly.
        </p>
        <label htmlFor={ids.confirmation}>Confirmation</label>
        <input
          id={ids.confirmation}
          value={confirmation}
          maxLength={settingsCommandLimits.confirmationBytes}
          disabled={busy}
          autoComplete="off"
          spellCheck={false}
          aria-describedby={ids.phrase}
          onChange={(event) => edit(setConfirmation, event.target.value)}
        />
        {status}
      </ConfirmWithBlastRadius>
    </section>
  )
}
