import { useId, useRef, useState, type ReactNode } from 'react'

import { Button, Input } from '@m7kni/ui'

import { Dialog } from './dialog'

export type ConfirmationImpact =
  | {
      readonly kind: 'fleet-change'
      readonly description: string
    }
  | {
      readonly kind: 'irreversible'
      readonly description: string
      readonly notUndone: string
    }

export interface ConfirmWithBlastRadiusProps {
  readonly open: boolean
  readonly title: string
  readonly actionLabel: string
  readonly object: {
    readonly kind: string
    readonly name: string
  }
  readonly blastRadius: string
  readonly impact: ConfirmationImpact
  readonly children?: ReactNode
  readonly busy?: boolean
  readonly typedConfirmation?: string
  // Holds the confirm button back when the action stopped being possible
  // while the dialog was open, for example after a refreshed state refuses it.
  readonly confirmDisabled?: boolean
  // Render the dialog into document.body, for a confirmation opened from
  // inside a popover.
  readonly portal?: boolean
  readonly onCancel: () => void
  readonly onConfirm: () => void
}

export function ConfirmWithBlastRadius(props: ConfirmWithBlastRadiusProps) {
  if (!props.open) return null
  return (
    <OpenConfirmation
      key={JSON.stringify([
        props.typedConfirmation,
        props.object.kind,
        props.object.name,
      ])}
      {...props}
    />
  )
}

function OpenConfirmation({
  open,
  title,
  actionLabel,
  object,
  blastRadius,
  impact,
  children,
  busy = false,
  confirmDisabled = false,
  typedConfirmation,
  portal = false,
  onCancel,
  onConfirm,
}: ConfirmWithBlastRadiusProps) {
  const cancelRef = useRef<HTMLButtonElement>(null)
  const typedId = useId()
  const matchId = useId()
  const [typedValue, setTypedValue] = useState('')
  const matches =
    typedConfirmation === undefined || typedValue === typedConfirmation
  const canConfirm = !busy && !confirmDisabled && matches
  return (
    <Dialog
      dirty={false}
      open={open}
      title={title}
      initialFocusRef={cancelRef}
      backdropClassName="ui-confirm"
      portal={portal}
      busy={busy}
      onClose={() => {
        if (!busy) onCancel()
      }}
      actions={
        <>
          <span className="ui-confirm__escape">
            {busy ? 'Esc is unavailable while submitting' : 'Esc to cancel'}
          </span>
          <Button
            ref={cancelRef}
            variant="secondary"
            disabled={busy}
            onClick={() => {
              if (!busy) onCancel()
            }}
          >
            Cancel
          </Button>
          <Button
            variant={impact.kind === 'irreversible' ? 'destructive' : 'default'}
            busy={busy}
            disabled={!canConfirm}
            onClick={() => {
              if (canConfirm) onConfirm()
            }}
          >
            {actionLabel}
          </Button>
        </>
      }
    >
      <p>{impact.description}</p>
      {impact.kind === 'irreversible' ? (
        <p>
          <strong>What is not undone:</strong> {impact.notUndone}
        </p>
      ) : null}
      <div className="ui-confirm__blast-radius">
        <p>
          <strong>{object.kind}:</strong> <code>{object.name}</code>
        </p>
        <p>
          <strong>Blast radius:</strong> {blastRadius}
        </p>
      </div>
      {children}
      {typedConfirmation !== undefined ? (
        <div className="ui-confirm__typed">
          <label htmlFor={typedId}>Type {typedConfirmation} to confirm</label>
          <Input
            id={typedId}
            value={typedValue}
            disabled={busy}
            onChange={(event) => setTypedValue(event.target.value)}
            aria-describedby={matchId}
            autoComplete="off"
            spellCheck={false}
          />
          <p id={matchId} role="status">
            {matches
              ? canConfirm
                ? '■ Matches. The action is now available.'
                : '■ Matches.'
              : 'The value must match exactly.'}
          </p>
        </div>
      ) : null}
    </Dialog>
  )
}
