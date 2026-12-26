import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { flushSync } from 'react-dom'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import {
  OwnerApiError,
  mdmSecretRevealReasonCodes,
  type MDMFileVaultRecoveryKeyReveal,
  type MDMFileVaultRevealLocator,
  type MDMSecretRevealReasonCode,
  type OwnerApiClient,
} from '../../admin-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Dialog, Panel, Timestamp } from '../../components'
import {
  secretRevealEpoch,
  secretRevealSessionLive,
  subscribeSecretRevealInvalidation,
} from '../../lib/secret-reveal-gate'
import { reasonLabels } from './activation-lock'
import {
  FileVaultAgentApproval,
  type FileVaultApprovalApi,
} from './filevault-agent-approval'

// The server decides every reveal on the current session's shared step-up
// window. If it returns step-up-required, the shared prompt confirms in place
// before retrying the same reason-only request. The key is never cached,
// stored, logged or put in a URL.

type FileVaultRevealApi = Pick<
  OwnerApiClient,
  'revealFileVaultRecoveryKeyInWindow'
>

// A shown key is hidden after the reveal assertion lifetime from the limits
// file (api/admin-api-limits.v1.json).
export const fileVaultKeyDisplayMilliseconds =
  adminLimits.mdmSecretRevealAssertionLifetimeSeconds * 1000

export const fileVaultRevealText = {
  unavailable:
    'Recovery key reveal is not available for this enrolment. It is offered only for the current device enrolment of a managed Mac.',
  finish:
    'The server refused this reveal. Your role or session may have changed, or this Mac’s current key cannot be revealed now. Nothing was revealed. Start again.',
  stepUp:
    'This reveal needs a recent confirmation of your sign-in. Choose Reveal again and confirm when asked. Nothing was revealed.',
  signedOut: 'Your session has ended. Sign in again. Nothing was revealed.',
  unknown:
    'The reveal outcome is unknown. The key was not shown. The server may have recorded the reveal in the audit log.',
  stoppedBefore:
    'The reveal was stopped before it was sent. Nothing was revealed.',
  stoppedAfter:
    'The reveal was stopped after it was sent. The key was not shown. The server may have recorded the reveal in the audit log.',
  hidden: 'The recovery key was hidden. Revealing it again is audited again.',
} as const

function status(error: unknown): number | null {
  return error instanceof OwnerApiError ? error.status : null
}

function refusal(error: unknown): string {
  const code = status(error)
  if (code === 401) return fileVaultRevealText.signedOut
  if (code === 403) {
    const cause =
      error instanceof OwnerApiError &&
      error.failure?.cause.kind === 'http-status'
        ? error.failure.cause.code
        : ''
    if (cause === 'step-up-required') return fileVaultRevealText.stepUp
    return fileVaultRevealText.finish
  }
  if (code === 400) return fileVaultRevealText.finish
  // 503, a lost response or a response that is not a current-key success for
  // this Mac: the server may have committed, so never say nothing happened.
  return fileVaultRevealText.unknown
}

export function FileVaultRecoveryKeySection({
  enrolmentId,
  deviceName,
  locator,
  api,
}: {
  readonly enrolmentId: string
  readonly deviceName: string
  readonly locator: MDMFileVaultRevealLocator | undefined
  readonly api: FileVaultRevealApi & FileVaultApprovalApi
}) {
  const { hasCapability, deviceGroupScoped, sessionIdentity } =
    useCapabilities()
  // The mounted locator supplies the offer; the user ID limits the picker
  // to credentials issued by the signed-in user.
  const ownerId =
    'userId' in sessionIdentity && typeof sessionIdentity.userId === 'string'
      ? sessionIdentity.userId
      : null
  const headingId = useId()
  const [open, setOpen] = useState(false)
  const [notice, setNotice] = useState('')
  if (!hasCapability('device-secrets.reveal') || deviceGroupScoped) return null
  return (
    <Panel>
      <section aria-labelledby={headingId}>
        <h2 id={headingId}>FileVault recovery key</h2>
        {locator === undefined ? (
          <p>{fileVaultRevealText.unavailable}</p>
        ) : (
          <>
            <p>
              The personal recovery key unlocks this Mac’s startup disk. The
              server stores it encrypted; each reveal needs a reason and a
              recent confirmation of your sign-in, and is recorded in the audit
              log.
            </p>
            <Button
              variant="destructive"
              onClick={() => {
                setNotice('')
                setOpen(true)
              }}
            >
              Reveal recovery key
            </Button>
            {ownerId !== null &&
              locator.agentRevealApprovalAvailable === true && (
                <FileVaultAgentApproval
                  key={`${enrolmentId}:${locator.deviceChannelId}:${ownerId}`}
                  enrolmentId={enrolmentId}
                  deviceChannelId={locator.deviceChannelId}
                  deviceName={deviceName}
                  ownerId={ownerId}
                  api={api}
                />
              )}
            <p role="status">{notice}</p>
            <RevealDialog
              key={`${enrolmentId}:${locator.deviceChannelId}`}
              open={open}
              deviceChannelId={locator.deviceChannelId}
              deviceName={deviceName}
              api={api}
              onClose={(message) => {
                setOpen(false)
                setNotice(message)
              }}
            />
          </>
        )}
      </section>
    </Panel>
  )
}

type Stage =
  | { readonly kind: 'choose' }
  | { readonly kind: 'submitting' }
  | { readonly kind: 'refused'; readonly message: string }
  | { readonly kind: 'shown'; readonly reveal: MDMFileVaultRecoveryKeyReveal }

interface Attempt {
  readonly controller: AbortController
  readonly epoch: number
  readonly deviceChannelId: string
  readonly reason: MDMSecretRevealReasonCode
  dispatched: boolean
}

function RevealDialog({
  open,
  deviceChannelId,
  deviceName,
  api,
  onClose,
}: {
  readonly open: boolean
  readonly deviceChannelId: string
  readonly deviceName: string
  readonly api: FileVaultRevealApi
  readonly onClose: (notice: string) => void
}) {
  const [reason, setReason] = useState<MDMSecretRevealReasonCode | ''>('')
  const [stage, setStage] = useState<Stage>({ kind: 'choose' })
  const reasonId = useId()
  const keyId = useId()
  const attempt = useRef<Attempt | null>(null)
  const shown = useRef(false)
  const displayTimer = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  )
  const onCloseRef = useRef(onClose)
  useEffect(() => {
    onCloseRef.current = onClose
  }, [onClose])

  // Detaches the attempt and forgets the key. It never touches React state,
  // so an unmount can run it too.
  const detach = useCallback((): string => {
    const current = attempt.current
    attempt.current = null
    current?.controller.abort()
    if (displayTimer.current !== undefined) clearTimeout(displayTimer.current)
    displayTimer.current = undefined
    const wasShown = shown.current
    shown.current = false
    if (wasShown) return fileVaultRevealText.hidden
    if (current === null) return ''
    return current.dispatched
      ? fileVaultRevealText.stoppedAfter
      : fileVaultRevealText.stoppedBefore
  }, [])

  // Every invalidating event: the attempt is detached and any key cleared
  // from the page synchronously, before anything else runs.
  const invalidate = useCallback(
    (closeDialog: boolean, notice?: string) => {
      const message = detach()
      flushSync(() => {
        setStage({ kind: 'choose' })
        setReason('')
        if (closeDialog) onCloseRef.current(notice ?? message)
      })
    },
    [detach],
  )

  useEffect(() => {
    if (!open) return
    const hide = () => invalidate(true)
    const visibility = () => {
      if (document.visibilityState !== 'visible') invalidate(true)
    }
    const unsubscribe = subscribeSecretRevealInvalidation(hide)
    window.addEventListener('pagehide', hide)
    document.addEventListener('visibilitychange', visibility)
    return () => {
      unsubscribe()
      window.removeEventListener('pagehide', hide)
      document.removeEventListener('visibilitychange', visibility)
    }
  }, [invalidate, open])

  // Unmount (navigation away, another tab, another enrolment): detach only.
  useEffect(() => () => void detach(), [detach])

  const live = (current: Attempt) => {
    if (
      attempt.current !== current ||
      current.controller.signal.aborted ||
      current.epoch !== secretRevealEpoch() ||
      document.visibilityState !== 'visible'
    ) {
      return false
    }
    // An awaited continuation can run before the expiry timer gets its turn.
    if (secretRevealSessionLive()) return true
    invalidate(true)
    return false
  }

  const reveal = async () => {
    if (reason === '' || attempt.current !== null) return
    if (!secretRevealSessionLive()) {
      setStage({ kind: 'refused', message: fileVaultRevealText.signedOut })
      return
    }
    const current: Attempt = {
      controller: new AbortController(),
      epoch: secretRevealEpoch(),
      deviceChannelId,
      reason,
      dispatched: false,
    }
    attempt.current = current
    const refuse = (message: string) => {
      if (!live(current)) return
      attempt.current = null
      setStage({ kind: 'refused', message })
    }
    // The last check before dispatch, in the same turn as the request.
    if (!live(current)) return
    current.dispatched = true
    setStage({ kind: 'submitting' })
    let revealed: MDMFileVaultRecoveryKeyReveal
    try {
      revealed = await api.revealFileVaultRecoveryKeyInWindow(
        current.deviceChannelId,
        current.reason,
        current.controller.signal,
      )
    } catch (error) {
      refuse(refusal(error))
      return
    }
    if (!live(current)) return
    attempt.current = null
    if (revealed.deviceChannelId !== current.deviceChannelId) {
      setStage({ kind: 'refused', message: fileVaultRevealText.unknown })
      return
    }
    shown.current = true
    displayTimer.current = setTimeout(
      () => invalidate(true, fileVaultRevealText.hidden),
      fileVaultKeyDisplayMilliseconds,
    )
    setStage({ kind: 'shown', reveal: revealed })
  }

  const close = () => invalidate(true)
  const working = stage.kind === 'submitting'
  return (
    <Dialog
      dirty={stage.kind !== 'shown' && reason !== ''}
      open={open}
      title={`Reveal the FileVault recovery key for ${deviceName}?`}
      onClose={close}
      actions={
        stage.kind === 'shown' ? (
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="secondary" onClick={close}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={reason === '' || working}
              loading={working}
              onClick={() => void reveal()}
            >
              Reveal
            </Button>
          </>
        )
      }
    >
      {stage.kind === 'shown' ? (
        <>
          <p id={keyId}>
            Recovery key, shown once. It is hidden when you close this dialog,
            leave the page or sign out, and after{' '}
            {adminLimits.mdmSecretRevealAssertionLifetimeSeconds} seconds.
            Revealing it again is audited again.
          </p>
          <p>
            <code aria-describedby={keyId} data-testid="filevault-recovery-key">
              {stage.reveal.recoveryKey}
            </code>
          </p>
          {stage.reveal.state === 'stale' ? (
            <p role="alert">
              This key is stale: the Mac has not confirmed it since it was
              escrowed, so it may differ from the key the Mac now holds.
            </p>
          ) : null}
          {stage.reveal.state === 'rotation_pending' ? (
            <p role="alert">
              A rotation of this key is pending. The key keeps working until the
              Mac reports its new key.
            </p>
          ) : null}
          <p>
            Escrowed{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: stage.reveal.escrowedAt }}
            />
          </p>
        </>
      ) : (
        <>
          <p>
            Each reveal needs a reason and is recorded in the audit log. If your
            sign-in was not confirmed in the last few minutes you are asked to
            confirm it first; after that, reveals do not ask again while
            elevated access lasts. Confirm with your identity provider in the
            sign-in window when asked. Only the current key can be revealed.
          </p>
          <label htmlFor={reasonId}>Reason</label>
          <NativeSelect
            id={reasonId}
            value={reason}
            onChange={(event) => {
              // A changed reason ends the attempt in flight.
              if (attempt.current !== null) invalidate(false)
              setReason(event.target.value as MDMSecretRevealReasonCode | '')
              setStage({ kind: 'choose' })
            }}
          >
            <option value="">Choose a reason</option>
            {mdmSecretRevealReasonCodes.map((code) => (
              <option key={code} value={code}>
                {reasonLabels[code]}
              </option>
            ))}
          </NativeSelect>
          {working ? <p role="status">Revealing…</p> : null}
          {stage.kind === 'refused' ? (
            <p role="alert">{stage.message}</p>
          ) : null}
        </>
      )}
    </Dialog>
  )
}
