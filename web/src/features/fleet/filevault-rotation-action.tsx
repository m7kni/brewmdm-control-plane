import { useRef, useState } from 'react'
import {
  OwnerApiError,
  type MDMDeviceRead,
  type MDMFileVaultRotation,
  type MDMFileVaultRotationReceipt,
} from '../../admin-api'
import { Button, Dialog } from '../../components'
import { consoleAPIErrorIsStepUp } from '../../lib/console-api-error'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import { correlatedMDMEnrolmentId } from '../mdm-configuration/load-device-mdm-identity'
import { MDMCommandReceiptLink } from '../mdm-enrolments/MDMCommandHistory'
import { ownerApi } from './device-detail-shared'

export function FileVaultRecoverySettingsLink({
  mdm,
  mayReveal,
}: {
  readonly mdm: MDMDeviceRead['mdm']
  readonly mayReveal: boolean
}) {
  const enrolmentId = mayReveal ? correlatedMDMEnrolmentId(mdm) : null
  if (enrolmentId === null) return null
  return (
    <Button
      variant="secondary"
      href={deviceRecordHref('enrolment', enrolmentId, 'configuration', {
        section: 'recovery',
      })}
    >
      Open FileVault recovery settings
    </Button>
  )
}

export function fileVaultRotationFailure(error: unknown): string {
  if (error instanceof OwnerApiError) {
    if (error.status === 403) {
      if (error.failure !== null && consoleAPIErrorIsStepUp(error.failure))
        return 'No rotation was queued. Try again and confirm your sign-in when asked.'
      return 'This session is not authorised to rotate the recovery key. Only an Owner or Admin can request rotation.'
    }
    if (error.status === 409)
      return 'Key rotation was refused because the device or escrow state changed. Refresh MDM before retrying.'
    if (error.status === 503)
      return 'Key rotation is unavailable. The request outcome is not confirmed; refresh MDM before retrying.'
  }
  return 'The key rotation request outcome is not confirmed. Refresh MDM before retrying.'
}

export function FileVaultRotationAction({
  action,
  enrolmentId,
  mayReadCommands,
  refreshing,
  onRefresh,
}: {
  readonly action: MDMFileVaultRotation | undefined
  readonly enrolmentId: string | null
  readonly mayReadCommands: boolean
  readonly refreshing: boolean
  readonly onRefresh: () => Promise<void>
}) {
  const [pending, setPending] = useState(false)
  const [receipt, setReceipt] = useState<MDMFileVaultRotationReceipt | null>(
    null,
  )
  const [feedback, setFeedback] = useState<string | null>(null)
  const [failed, setFailed] = useState(false)
  const [confirmationFor, setConfirmationFor] = useState<string | null>(null)
  const submitting = useRef(false)
  const confirming =
    action?.available === true && confirmationFor === action.deviceChannelId
  async function rotate() {
    if (submitting.current || refreshing || !action?.available || !confirming)
      return
    setConfirmationFor(null)
    submitting.current = true
    setPending(true)
    setReceipt(null)
    setFeedback(null)
    setFailed(false)
    try {
      const queued = await ownerApi.rotateFileVaultKey(action.deviceChannelId)
      setFeedback(
        'Key rotation queued. This does not confirm execution or a new escrowed key. Refresh MDM to check progress.',
      )
      await onRefresh()
      if (mayReadCommands && queued.enrolmentId === enrolmentId)
        setReceipt(queued)
    } catch (error) {
      setFailed(true)
      setFeedback(fileVaultRotationFailure(error))
      await onRefresh()
    } finally {
      submitting.current = false
      setPending(false)
    }
  }
  return (
    <div>
      {action === undefined ? null : (
        <>
          {action.state === null ? null : (
            <p>Latest key rotation: {action.state.replaceAll('_', ' ')}.</p>
          )}
          <Button
            variant="secondary"
            disabled={pending || refreshing || !action.available}
            onClick={() => setConfirmationFor(action.deviceChannelId)}
          >
            {pending ? 'Requesting key rotation…' : 'Rotate recovery key'}
          </Button>
          {action.reason === null ? null : <p>{action.reason}</p>}
          <Dialog
            open={confirming}
            title="Rotate this Mac’s recovery key?"
            onClose={() => setConfirmationFor(null)}
            actions={
              <>
                <Button
                  variant="secondary"
                  onClick={() => setConfirmationFor(null)}
                >
                  Cancel
                </Button>
                <Button
                  disabled={refreshing || pending}
                  onClick={() => void rotate()}
                >
                  Queue rotation
                </Button>
              </>
            }
          >
            <p>
              If the Mac applies the command, it replaces its current recovery
              key. Rotation is complete only after the new key is escrowed and
              verified.
            </p>
          </Dialog>
        </>
      )}
      {feedback === null ? null : (
        <p role={failed ? 'alert' : 'status'}>{feedback}</p>
      )}
      {!pending &&
      !refreshing &&
      mayReadCommands &&
      receipt !== null &&
      receipt.enrolmentId === enrolmentId &&
      receipt.deviceChannelId === action?.deviceChannelId ? (
        <MDMCommandReceiptLink
          enrolmentId={receipt.enrolmentId}
          commandUuid={receipt.commandUuid}
        />
      ) : null}
    </div>
  )
}
