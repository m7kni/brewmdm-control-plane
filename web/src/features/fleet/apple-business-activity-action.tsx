import { useConsoleQuery } from '../../lib/use-console-query'
import { Input } from '@m7kni/ui'
import { useRef, useState } from 'react'
import { Button, Dialog, Field, Timestamp } from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import {
  createAppleBusinessActivityAPI,
  type AppleBusinessActivityAPI,
  type AppleBusinessActivity,
  type AppleBusinessDevice,
} from './apple-business-activity-api'

const defaultAPI = createAppleBusinessActivityAPI()

export function AppleBusinessDeviceLookup({
  api = defaultAPI,
}: {
  readonly api?: AppleBusinessActivityAPI
}) {
  // Mount on demand, then keep the lookup and action result when closed.
  const [open, setOpen] = useState<boolean | null>(null)
  const [serial, setSerial] = useState('')
  const [selection, setSelection] = useState<{
    serial: string
    device: AppleBusinessDevice
  } | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const connection = useConsoleQuery({
    key: 'apple-business-activity-connection',
    load: api.connected,
  })
  if (connection.state.status !== 'ready' || !connection.state.data) return null

  async function lookup() {
    const serialNumber = serial.trim()
    if (loading || serialNumber === '') return
    setLoading(true)
    setSelection(null)
    setError('')
    try {
      setSelection({
        serial: serialNumber,
        device: await api.lookup(serialNumber),
      })
    } catch (failure) {
      setError(appleBusinessError(failure))
    } finally {
      setLoading(false)
    }
  }

  return (
    <>
      <Button variant="secondary" onClick={() => setOpen(true)}>
        Find Apple Business device
      </Button>
      {open === null ? null : (
        <CreateDrawer
          open={open}
          title="Find Apple Business device"
          onClose={() => setOpen(false)}
        >
          <p>
            Find a device in the synced Apple Business organisation to assign it
            to or unassign it from this service, or manage its migration.
          </p>
          <form
            onSubmit={(event) => {
              event.preventDefault()
              void lookup()
            }}
          >
            <Field
              id="apple-business-device-serial"
              label="Apple Business serial number"
            >
              <Input
                autoComplete="off"
                required
                disabled={loading || selection !== null}
                value={serial}
                onChange={(event) => setSerial(event.target.value)}
              />
            </Field>
            {selection === null ? (
              <Button type="submit" disabled={loading}>
                Find device
              </Button>
            ) : (
              <Button
                type="button"
                variant="secondary"
                onClick={(event) => {
                  // Clearing swaps this button back to a submit control.
                  // Do not let the same click trigger another lookup.
                  event.preventDefault()
                  setSelection(null)
                }}
              >
                Clear selection
              </Button>
            )}
          </form>
          {error === '' ? null : <p role="alert">{error}</p>}
          {selection === null ? null : (
            <AppleBusinessDeviceActions
              api={api}
              serial={selection.serial}
              device={selection.device}
            />
          )}
        </CreateDrawer>
      )}
    </>
  )
}

export function AppleBusinessDeviceActions({
  api,
  serial,
  device,
}: {
  readonly api: AppleBusinessActivityAPI
  readonly serial: string
  readonly device: AppleBusinessDevice
}) {
  const submitting = useRef(false)
  const [draft, setDraft] = useState('')
  const [confirmation, setConfirmation] =
    useState<AppleBusinessActivity | null>(null)
  const [busy, setBusy] = useState(false)
  const [locked, setLocked] = useState(false)
  const [feedback, setFeedback] = useState('')

  function dismissConfirmation() {
    if (!submitting.current) setConfirmation(null)
  }

  async function send() {
    if (confirmation === null || submitting.current || locked) return
    submitting.current = true
    setBusy(true)
    setFeedback('')
    try {
      switch (await api.submit(device, confirmation)) {
        case 'submitted':
          setLocked(true)
          setFeedback(
            'Apple accepted the request. This does not confirm that the change is complete. Check Apple Business for the result.',
          )
          break
        case 'unknown':
          setLocked(true)
          setFeedback(
            'The result is unknown. Check Apple Business before sending any further request.',
          )
          break
        case 'refused':
          setFeedback(
            'The request was refused. Check the device, its migration and its destination in Apple Business.',
          )
          break
      }
    } catch (error) {
      if (
        !(error instanceof ConsoleAPIError) ||
        error.cause.kind !== 'http-status' ||
        error.cause.status >= 500
      ) {
        setLocked(true)
        setFeedback(
          'The result is unknown. Check Apple Business before sending any further request.',
        )
      } else {
        setFeedback(appleBusinessError(error))
      }
    } finally {
      setConfirmation(null)
      setBusy(false)
      submitting.current = false
    }
  }

  if (
    !device.canAssign &&
    !device.canUnassign &&
    !device.canSchedule &&
    !device.canManage
  )
    return (
      <p>
        No Apple Business actions are available for this device in the latest
        sync.
      </p>
    )

  return (
    <div
      onKeyDown={(event) => {
        if (event.key !== 'Escape' || confirmation === null) return
        // While reviewing, Escape returns to lookup rather than closing it.
        event.preventDefault()
        event.stopPropagation()
        dismissConfirmation()
      }}
    >
      {device.canAssign ? (
        <Button
          type="button"
          variant="secondary"
          disabled={busy || locked}
          onClick={() => setConfirmation({ action: 'assign' })}
        >
          Assign to this service
        </Button>
      ) : null}
      {device.canUnassign ? (
        <Button
          type="button"
          variant="secondary"
          disabled={busy || locked}
          onClick={() => setConfirmation({ action: 'unassign' })}
        >
          Unassign from this service
        </Button>
      ) : null}
      {device.deadline === null ? null : (
        <p>
          Last synced deadline:{' '}
          <Timestamp value={{ kind: 'rfc3339', value: device.deadline }} />
        </p>
      )}
      {!device.canSchedule && !device.canManage ? null : (
        <form
          onSubmit={(event) => {
            event.preventDefault()
            if (submitting.current || locked) return
            const date = new Date(draft)
            if (!Number.isFinite(date.getTime())) return
            setConfirmation({
              action: device.canSchedule ? 'schedule' : 'update',
              deadline: date.toISOString(),
            })
          }}
        >
          <Field
            id="apple-business-migration-deadline"
            label="Deadline (local time)"
          >
            <Input
              type="datetime-local"
              required
              disabled={busy || locked}
              value={draft}
              onChange={(event) => setDraft(event.target.value)}
            />
          </Field>
          <Button type="submit" variant="secondary" disabled={busy || locked}>
            {device.canSchedule ? 'Schedule migration' : 'Change deadline'}
          </Button>
          {device.canManage ? (
            <Button
              type="button"
              variant="secondary"
              disabled={busy || locked}
              onClick={() => setConfirmation({ action: 'cancel' })}
            >
              Cancel migration
            </Button>
          ) : null}
        </form>
      )}
      {/* Keep the confirmation in the drawer's stacking context. */}
      <Dialog
        open={confirmation !== null}
        title={
          confirmation?.action === 'assign'
            ? 'Assign this device to this service?'
            : confirmation?.action === 'unassign'
              ? 'Unassign this device from this service?'
              : confirmation?.action === 'cancel'
                ? 'Cancel this migration?'
                : confirmation?.action === 'schedule'
                  ? 'Schedule this migration?'
                  : 'Change the migration deadline?'
        }
        onClose={dismissConfirmation}
        actions={
          <>
            <Button
              variant="secondary"
              disabled={busy}
              onClick={dismissConfirmation}
            >
              Go back
            </Button>
            <Button disabled={busy} onClick={() => void send()}>
              Confirm
            </Button>
          </>
        }
      >
        <p>Apple Business serial number: {serial}</p>
        <p>Destination service ID: {device.destinationServerId}</p>
        {confirmation?.action === 'assign' ? (
          <p>
            Apple will be asked to assign this device to this service. The
            device uses this service the next time it goes through Setup
            Assistant.
          </p>
        ) : confirmation?.action === 'unassign' ? (
          <p>
            Apple will be asked to remove this device’s assignment to this
            service. Apple Business no longer sends it to this service the next
            time it goes through Setup Assistant.
          </p>
        ) : confirmation?.action === 'cancel' ? (
          <p>
            Apple will be asked to stop the in-progress migration for this
            device.
          </p>
        ) : confirmation !== null ? (
          <>
            <p>
              Deadline:{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: confirmation.deadline }}
              />
            </p>
            {confirmation.action === 'schedule' ? (
              <p>
                Apple will be asked to assign this device to this service and
                schedule its migration.
              </p>
            ) : (
              <p>
                Moving the deadline earlier can remove the user’s option to
                defer the migration.
              </p>
            )}
          </>
        ) : null}
      </Dialog>
      {feedback === '' ? null : <p role="status">{feedback}</p>}
    </div>
  )
}

function appleBusinessError(error: unknown): string {
  if (!(error instanceof ConsoleAPIError))
    return 'The browser could not complete the request.'
  if (error.cause.kind === 'http-status') {
    switch (error.cause.status) {
      case 400:
        return 'Check the serial number or choose a future deadline within the range Apple allows.'
      case 409:
        return 'The device could not be uniquely found or the destination changed. Clear the selection and look up the device again.'
      case 503:
        return 'Apple Business actions are unavailable. Check the connection in Settings.'
    }
  }
  return consoleAPIErrorMessage(error, 'write')
}
