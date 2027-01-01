import { useEffect, useId, useRef, useState } from 'react'
import type {
  MDMFleetLostMode,
  MDMLocation,
  MDMLostModeAction,
  MDMLostModeCommand,
  OwnerApiClient,
} from '../../admin-api'
import { Button, Dialog, Timestamp } from '../../components'
import { MDMCommandReceiptLink } from './MDMCommandHistory'

const commandActions: readonly {
  readonly action: Exclude<MDMLostModeAction, 'read-location'>
  readonly command: MDMLostModeCommand
  readonly label: string
}[] = [
  {
    action: 'enable-lost-mode',
    command: 'EnableLostMode',
    label: 'Enable Lost Mode',
  },
  {
    action: 'play-lost-mode-sound',
    command: 'PlayLostModeSound',
    label: 'Play Lost Mode sound',
  },
  {
    action: 'request-location',
    command: 'DeviceLocation',
    label: 'Request device location',
  },
  {
    action: 'disable-lost-mode',
    command: 'DisableLostMode',
    label: 'Disable Lost Mode',
  },
]

const accepted =
  'Request accepted into the queue. Device acknowledgement and fresh facts are still pending.'
const refused =
  'Request was not accepted. Refresh availability and authenticate again if required.'

export function LostModeActions({
  enrolmentId,
  deviceName,
  lostMode,
  api,
  busy,
  setBusy,
  portal = false,
  onConfirmationOpenChange,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly lostMode: MDMFleetLostMode
  readonly api: OwnerApiClient
  readonly busy: boolean
  readonly setBusy: (busy: boolean) => void
  readonly portal?: boolean
  readonly onConfirmationOpenChange?: (open: boolean) => void
}) {
  const [selected, setSelected] = useState<
    (typeof commandActions)[number] | null
  >(null)
  const confirming = selected !== null
  useEffect(() => {
    onConfirmationOpenChange?.(confirming)
    return () => onConfirmationOpenChange?.(false)
  }, [confirming, onConfirmationOpenChange])
  const [message, setMessage] = useState('')
  const [phoneNumber, setPhoneNumber] = useState('')
  const [footnote, setFootnote] = useState('')
  const [notice, setNotice] = useState('')
  const [receipt, setReceipt] = useState<string | null>(null)
  const key = useRef<string | null>(null)
  const messageId = useId()
  const phoneId = useId()
  const footnoteId = useId()
  const byAction = new Map(lostMode.actions.map((item) => [item.action, item]))
  const close = () => {
    setSelected(null)
    key.current = null
  }
  const confirm = async () => {
    if (selected === null || key.current === null || busy) return
    if (
      selected.command === 'EnableLostMode' &&
      message.trim() === '' &&
      phoneNumber.trim() === ''
    )
      return
    setBusy(true)
    setNotice('')
    setReceipt(null)
    try {
      const commandUuid = await api.queueLostModeCommand(
        enrolmentId,
        selected.command === 'EnableLostMode'
          ? {
              command: selected.command,
              ...(message.trim() ? { message: message.trim() } : {}),
              ...(phoneNumber.trim()
                ? { phoneNumber: phoneNumber.trim() }
                : {}),
              ...(footnote.trim() ? { footnote: footnote.trim() } : {}),
            }
          : { command: selected.command },
        key.current,
      )
      setNotice(accepted)
      setReceipt(commandUuid)
      setMessage('')
      setPhoneNumber('')
      setFootnote('')
    } catch {
      setNotice(refused)
    } finally {
      setBusy(false)
      close()
    }
  }
  return (
    <>
      <ul aria-label="Lost Mode actions" className="device-record__action-grid">
        {commandActions.map((entry) => {
          const item = byAction.get(entry.action)
          if (item === undefined) return null
          return (
            <li key={entry.action}>
              <Button
                variant={
                  entry.action === 'enable-lost-mode'
                    ? 'destructive'
                    : 'secondary'
                }
                disabled={!item.available || busy}
                aria-describedby={
                  item.reason === null ? undefined : `reason-${entry.action}`
                }
                onClick={() => {
                  key.current = crypto.randomUUID()
                  setSelected(entry)
                }}
              >
                {entry.label}
              </Button>
              {item.reason !== null && (
                <p id={`reason-${entry.action}`}>{item.reason}</p>
              )}
            </li>
          )
        })}
      </ul>
      {lostMode.parked.length > 0 && (
        <ul aria-label="Parked commands">
          {lostMode.parked.map((item) => (
            <li key={item.commandUuid}>
              <code>{item.command}</code> Parked: the device is in Lost Mode and
              refused this command. Disable Lost Mode, then re-queue.{' '}
              <Timestamp value={{ kind: 'rfc3339', value: item.parkedAt }} />
            </li>
          ))}
        </ul>
      )}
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
        open={selected !== null}
        portal={portal}
        title={selected === null ? '' : `${selected.label} on ${deviceName}?`}
        onClose={close}
        actions={
          <>
            <Button variant="secondary" disabled={busy} onClick={close}>
              Cancel
            </Button>
            <Button
              variant={
                selected?.command === 'EnableLostMode'
                  ? 'destructive'
                  : 'primary'
              }
              disabled={
                busy ||
                (selected?.command === 'EnableLostMode' &&
                  message.trim() === '' &&
                  phoneNumber.trim() === '')
              }
              onClick={() => void confirm()}
            >
              {selected?.label}
            </Button>
          </>
        }
      >
        {selected?.command === 'EnableLostMode' ? (
          <>
            <p>
              The device locks and shows your message until Lost Mode is
              disabled.
            </p>
            <label htmlFor={messageId}>Lock screen message</label>
            <input
              id={messageId}
              value={message}
              maxLength={255}
              disabled={busy}
              autoComplete="off"
              onChange={(event) => setMessage(event.target.value)}
            />
            <label htmlFor={phoneId}>Contact phone number</label>
            <input
              id={phoneId}
              type="tel"
              value={phoneNumber}
              maxLength={255}
              disabled={busy}
              autoComplete="off"
              onChange={(event) => setPhoneNumber(event.target.value)}
            />
            <label htmlFor={footnoteId}>Footnote</label>
            <input
              id={footnoteId}
              value={footnote}
              maxLength={255}
              disabled={busy}
              autoComplete="off"
              onChange={(event) => setFootnote(event.target.value)}
            />
          </>
        ) : null}
      </Dialog>
    </>
  )
}

// Opening the panel is the read, and the server audits every read, so the fix
// is fetched only on an explicit open and never prefetched or cached.
export function LastReportedLocation({
  enrolmentId,
  lostMode,
  api,
}: {
  readonly enrolmentId: string
  readonly lostMode: MDMFleetLostMode
  readonly api: OwnerApiClient
}) {
  const action = lostMode.actions.find(
    (item) => item.action === 'read-location',
  )
  const [state, setState] = useState<
    | { readonly kind: 'closed' | 'loading' | 'failed' | 'absent' }
    | { readonly kind: 'present'; readonly location: MDMLocation }
  >({ kind: 'closed' })
  if (action === undefined) return null
  return (
    <details
      onToggle={(event) => {
        if (!event.currentTarget.open) {
          setState({ kind: 'closed' })
          return
        }
        if (!action.available) return
        setState({ kind: 'loading' })
        api
          .getMDMLocation(enrolmentId)
          .then((location) =>
            setState(
              location === null
                ? { kind: 'absent' }
                : { kind: 'present', location },
            ),
          )
          .catch(() => setState({ kind: 'failed' }))
      }}
    >
      <summary>Last reported location</summary>
      {!action.available ? (
        <p>{action.reason}</p>
      ) : state.kind === 'present' ? (
        <>
          <p>
            {state.location.latitude}, {state.location.longitude}{' '}
            <Timestamp
              value={{
                kind: 'rfc3339',
                value: state.location.reportedAt ?? state.location.receivedAt,
              }}
            />
          </p>
          <p>
            Retained until{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: state.location.retainedUntil }}
            />
            . Every view is recorded in the audit log.
          </p>
        </>
      ) : state.kind === 'absent' ? (
        <p>Not reported</p>
      ) : state.kind === 'failed' ? (
        <p role="status">{refused}</p>
      ) : null}
    </details>
  )
}
