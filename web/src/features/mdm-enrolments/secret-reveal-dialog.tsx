import { NativeSelect, NativeSelectOption } from '@m7kni/ui'
import {
  useCallback,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { flushSync } from 'react-dom'
import adminLimits from '../../../../api/admin-api-limits.v1.json' with { type: 'json' }
import {
  mdmSecretRevealReasonCodes,
  type MDMSecretRevealReasonCode,
} from '../../admin-api'
import { Button, Dialog } from '../../components'
import {
  secretRevealEpoch,
  secretRevealSessionLive,
  subscribeSecretRevealInvalidation,
} from '../../lib/secret-reveal-gate'
import { AccessField } from '../access/access-presentation'
import { reasonLabels } from './secret-reveal-reasons'

type Stage<T> =
  | { readonly kind: 'choose' }
  | { readonly kind: 'working' }
  | { readonly kind: 'refused'; readonly message: string }
  | { readonly kind: 'revealed'; readonly value: T }

type RevealRequest<T> = (reason: MDMSecretRevealReasonCode) => Promise<T>

const displayMilliseconds =
  adminLimits.mdmSecretRevealAssertionLifetimeSeconds * 1000

function useRevealDialog<T>(
  request: RevealRequest<T>,
  refusal: (error: unknown) => string,
  onClose: () => void,
) {
  const [reason, setReason] = useState<MDMSecretRevealReasonCode | ''>('')
  const [stage, setStage] = useState<Stage<T>>({ kind: 'choose' })
  const attempt = useRef<number | null>(null)
  const displayTimer = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  )
  const closeRef = useRef(onClose)
  useLayoutEffect(() => {
    closeRef.current = onClose
  }, [onClose])

  const invalidate = useCallback(() => {
    attempt.current = null
    // Close the mounted dialog before the event that ended this view returns.
    flushSync(() => closeRef.current())
  }, [])

  useLayoutEffect(() => {
    const visibility = () => {
      if (document.visibilityState !== 'visible') invalidate()
    }
    const unsubscribe = subscribeSecretRevealInvalidation(invalidate)
    document.addEventListener('visibilitychange', visibility)
    window.addEventListener('pagehide', invalidate)
    return () => {
      attempt.current = null
      clearTimeout(displayTimer.current)
      unsubscribe()
      document.removeEventListener('visibilitychange', visibility)
      window.removeEventListener('pagehide', invalidate)
    }
  }, [invalidate])

  function live(epoch: number) {
    if (attempt.current !== epoch) return false
    if (
      secretRevealEpoch() === epoch &&
      secretRevealSessionLive() &&
      document.visibilityState === 'visible'
    )
      return true
    invalidate()
    return false
  }

  async function reveal() {
    if (reason === '' || attempt.current !== null) return
    if (!secretRevealSessionLive()) {
      setStage({
        kind: 'refused',
        message: 'Your session has ended. Sign in again. Nothing was revealed.',
      })
      return
    }
    const epoch = secretRevealEpoch()
    attempt.current = epoch
    if (!live(epoch)) return
    setStage({ kind: 'working' })
    let value: T
    try {
      value = await request(reason)
    } catch (error) {
      if (live(epoch)) {
        attempt.current = null
        setStage({ kind: 'refused', message: refusal(error) })
      }
      return
    }
    if (!live(epoch)) return
    attempt.current = null
    displayTimer.current = setTimeout(invalidate, displayMilliseconds)
    setStage({ kind: 'revealed', value })
  }

  return {
    stage,
    reason,
    selectReason: (value: MDMSecretRevealReasonCode | '') => {
      setReason(value)
      if (stage.kind === 'refused') setStage({ kind: 'choose' })
    },
    reveal,
    close: () => {
      if (attempt.current === null) onClose()
    },
  }
}

/** Mount for one open reveal; onClose must unmount it. */
export function SecretRevealDialog<T>({
  title,
  description,
  actionLabel,
  workingLabel,
  request,
  refusal,
  refusalSuffix,
  renderRevealed,
  onClose,
}: {
  readonly title: string
  readonly description: ReactNode
  readonly actionLabel: string
  readonly workingLabel: string
  readonly request: RevealRequest<T>
  readonly refusal: (error: unknown) => string
  readonly refusalSuffix?: string
  readonly renderRevealed: (value: T, descriptionId: string) => ReactNode
  readonly onClose: () => void
}) {
  const { stage, reason, selectReason, reveal, close } = useRevealDialog(
    request,
    refusal,
    onClose,
  )
  const reasonId = useId()
  const descriptionId = useId()
  const working = stage.kind === 'working'
  return (
    <Dialog
      busy={working}
      dirty={stage.kind !== 'revealed' && reason !== ''}
      open
      title={title}
      onClose={close}
      actions={
        stage.kind === 'revealed' ? (
          <Button variant="primary" onClick={close}>
            Done
          </Button>
        ) : (
          <>
            <Button variant="secondary" disabled={working} onClick={close}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={reason === '' || working}
              loading={working}
              onClick={() => void reveal()}
            >
              {actionLabel}
            </Button>
          </>
        )
      }
    >
      {stage.kind === 'revealed' ? (
        renderRevealed(stage.value, descriptionId)
      ) : (
        <>
          <p>{description}</p>
          <AccessField id={reasonId} label="Reason">
            <NativeSelect
              value={reason}
              disabled={working}
              onChange={(event) =>
                selectReason(
                  event.target.value as MDMSecretRevealReasonCode | '',
                )
              }
            >
              <NativeSelectOption value="">Choose a reason</NativeSelectOption>
              {mdmSecretRevealReasonCodes.map((code) => (
                <NativeSelectOption key={code} value={code}>
                  {reasonLabels[code]}
                </NativeSelectOption>
              ))}
            </NativeSelect>
          </AccessField>
          {working ? <p role="status">{workingLabel}</p> : null}
          {stage.kind === 'refused' ? (
            <p role="alert">
              {stage.message}
              {refusalSuffix}
            </p>
          ) : null}
        </>
      )}
    </Dialog>
  )
}
