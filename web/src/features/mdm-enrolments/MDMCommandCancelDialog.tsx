import { ConfirmWithBlastRadius } from '../../components'

export type MDMCancellationTarget =
  | { readonly kind: 'all' }
  | {
      readonly kind: 'one'
      readonly commandUuid: string
      readonly requestType: string
    }

export function MDMCommandCancelDialog({
  enrolmentId,
  target,
  busy,
  disabled,
  onClose,
  onConfirm,
}: {
  readonly enrolmentId: string
  readonly target: MDMCancellationTarget | null
  readonly busy: boolean
  readonly disabled: boolean
  readonly onClose: () => void
  readonly onConfirm: (target: MDMCancellationTarget) => void
}) {
  if (target === null) return null
  const all = target.kind === 'all'
  return (
    <ConfirmWithBlastRadius
      open
      title={
        all ? 'Cancel all pending commands?' : `Cancel ${target.requestType}?`
      }
      actionLabel={all ? 'Cancel all pending' : 'Cancel command'}
      object={{ kind: 'MDM enrolment', name: enrolmentId }}
      blastRadius={
        all
          ? 'Pending commands across all pages on this enrolment.'
          : 'Only this command.'
      }
      impact={{
        kind: 'fleet-change',
        description:
          'This removes pending deliveries. It cannot recall a command already sent to the device.',
      }}
      busy={busy}
      confirmDisabled={disabled}
      onCancel={onClose}
      onConfirm={() => onConfirm(target)}
    />
  )
}
