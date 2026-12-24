import { useEffect, useState } from 'react'
import { AuthClientError, type AuthClient } from './auth-client'
import { Button, ConfirmWithBlastRadius } from './components'

type RequestState = 'idle' | 'loading' | 'succeeded' | 'failed'
export interface DeviceRevocationControlProps {
  readonly client: AuthClient
  readonly deviceId: string
  readonly deviceName: string
  readonly disabled?: boolean
  readonly onRevoked?: () => void
  readonly onSessionInvalidated?: () => void
  // For a control inside a popover: the confirmation renders into the body, and
  // the host hears whether it is open.
  readonly portalConfirmation?: boolean
  readonly onConfirmationOpenChange?: (open: boolean) => void
}

export function DeviceRevocationControl({
  client,
  deviceId,
  deviceName,
  disabled = false,
  onRevoked,
  onSessionInvalidated,
  portalConfirmation = false,
  onConfirmationOpenChange,
}: DeviceRevocationControlProps) {
  const [confirming, setConfirming] = useState(false)
  const [state, setState] = useState<RequestState>('idle')
  const [idempotencyKey, setIdempotencyKey] = useState<string | null>(null)

  useEffect(() => {
    onConfirmationOpenChange?.(confirming)
    return () => onConfirmationOpenChange?.(false)
  }, [confirming, onConfirmationOpenChange])

  async function revoke() {
    if (idempotencyKey === null) return
    setState('loading')
    try {
      await client.revokeDevice(deviceId, idempotencyKey)
      setState('succeeded')
      setConfirming(false)
      setIdempotencyKey(null)
      onRevoked?.()
    } catch (error) {
      invalidateIfUnauthenticated(error, onSessionInvalidated)
      setState('failed')
    }
  }

  const requestBusy = state === 'loading'
  const actionDisabled = disabled || requestBusy || state === 'succeeded'

  return (
    <div>
      {state === 'succeeded' ? null : (
        <Button
          variant="destructive"
          type="button"
          disabled={actionDisabled}
          onClick={() => {
            setConfirming(true)
            setIdempotencyKey(crypto.randomUUID())
          }}
        >
          Revoke device
        </Button>
      )}
      <ConfirmWithBlastRadius
        open={confirming}
        title="Revoke device authority?"
        actionLabel={state === 'loading' ? 'Revoking device…' : 'Revoke device'}
        object={{ kind: 'Device', name: deviceName }}
        blastRadius="This device identity only. Other fleet members retain authority."
        impact={{
          kind: 'irreversible',
          description:
            'The device can no longer authenticate or submit managed state under this identity.',
          notUndone:
            'Previously accepted inventory, audit evidence, and changes made on the device remain recorded.',
        }}
        busy={requestBusy}
        portal={portalConfirmation}
        onCancel={() => {
          setConfirming(false)
          setIdempotencyKey(null)
        }}
        onConfirm={() => void revoke()}
      />
      <RequestNotice
        state={state}
        failure="The device was not revoked. Try again after checking your session."
        success="Device revoked."
      />
    </div>
  )
}

function RequestNotice({
  state,
  failure,
  success,
}: {
  readonly state: RequestState
  readonly failure: string
  readonly success: string
}) {
  if (state === 'idle') return null
  if (state === 'loading')
    return (
      <p role="status" aria-live="polite">
        Working…
      </p>
    )
  if (state === 'succeeded')
    return success === '' ? null : (
      <p role="status" aria-live="polite">
        {success}
      </p>
    )
  return (
    <p className="ui-text-danger" role="alert">
      {failure}
    </p>
  )
}

function invalidateIfUnauthenticated(
  error: unknown,
  callback: (() => void) | undefined,
) {
  if (error instanceof AuthClientError && error.kind === 'unauthenticated')
    callback?.()
}
