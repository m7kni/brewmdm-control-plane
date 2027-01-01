import { useRef, useState } from 'react'
import type { OwnerApiClient } from '../../admin-api'
import { Button } from '../../components'
import {
  recoverEnrolmentLifecycleReceipt,
  type PendingLifecycleReceipt,
} from '../mdm-enrolments/enrolment-lifecycle'

export function LifecycleReceiptRecovery({
  request,
  api,
  onRecovered,
  onDismiss,
}: {
  readonly request: PendingLifecycleReceipt
  readonly api: Pick<
    OwnerApiClient,
    'retireMDMEnrolment' | 'releaseMDMEnrolmentChannel'
  >
  readonly onRecovered: (
    enrolmentId: string,
    message: string,
    requestKey: string,
  ) => void
  readonly onDismiss: (key: string) => void
}) {
  const inFlight = useRef(false)
  const [busy, setBusy] = useState(false)
  const [failed, setFailed] = useState(false)
  const action = request.action === 'retire' ? 'retirement' : 'release'

  async function recover() {
    if (inFlight.current) return
    inFlight.current = true
    setBusy(true)
    setFailed(false)
    try {
      const message = await recoverEnrolmentLifecycleReceipt(api, request)
      onRecovered(request.enrolmentId, message, request.key)
    } catch {
      setFailed(true)
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  return (
    <section aria-label={`Check MDM ${action} receipt`}>
      <p role="status">
        The outcome of the {action} is unknown for MDM enrolment{' '}
        <code>{request.enrolmentId}</code>. Check for a receipt from the
        original request.
      </p>
      {failed ? (
        <p role="alert">
          The receipt could not be recovered. Check the current enrolment before
          taking another action.
        </p>
      ) : null}
      <Button
        variant="secondary"
        size="sm"
        disabled={busy}
        onClick={() => void recover()}
      >
        Check receipt
      </Button>
      <Button
        variant="ghost"
        size="sm"
        disabled={busy}
        onClick={() => onDismiss(request.key)}
      >
        Dismiss
      </Button>
    </section>
  )
}
