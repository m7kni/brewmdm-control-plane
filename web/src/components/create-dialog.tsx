import {
  useEffect,
  useId,
  useRef,
  type FormEvent,
  type ReactNode,
  type RefObject,
} from 'react'
import { Button } from '@m7kni/ui'

import { Dialog } from './dialog'

const firstField =
  'input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled])'

export type CreateDialogProps = {
  readonly open: boolean
  readonly title: string
  readonly description?: ReactNode
  readonly submitLabel: string
  readonly dirty?: boolean
  /** Mixed forms compare their picker state separately from the visible fields. */
  readonly targetsChanged?: boolean
  readonly busy?: boolean
  readonly submitDisabled?: boolean
  /** Failure from the last submit. The fields stay as entered. */
  readonly error?: ReactNode
  readonly initialFocusRef?: RefObject<HTMLElement | null>
  readonly onSubmit: () => void
  readonly onClose: () => void
  readonly children: ReactNode
}

/**
 * The create flow for a list page. Closing unmounts the fields, so a page that
 * must keep a draft holds the field values itself.
 */
export function CreateDialog({
  open,
  title,
  description,
  submitLabel,
  dirty,
  targetsChanged,
  busy = false,
  submitDisabled = false,
  error,
  initialFocusRef,
  onSubmit,
  onClose,
  children,
}: CreateDialogProps) {
  const formId = useId()
  const formRef = useRef<HTMLFormElement>(null)
  const close = () => {
    if (!busy) onClose()
  }

  // Runs after Dialog's own focus effect, which picks its close button.
  useEffect(() => {
    if (!open || initialFocusRef) return
    formRef.current?.querySelector<HTMLElement>(firstField)?.focus()
  }, [initialFocusRef, open])

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (!busy && !submitDisabled) onSubmit()
  }

  return (
    <Dialog
      open={open}
      dirty={dirty}
      targetsChanged={targetsChanged}
      title={title}
      initialFocusRef={initialFocusRef}
      backdropClassName="console-create-dialog"
      onClose={close}
      busy={busy}
      actions={(requestClose) => (
        <>
          <Button variant="secondary" disabled={busy} onClick={requestClose}>
            Cancel
          </Button>
          <Button
            type="submit"
            form={formId}
            busy={busy}
            disabled={busy || submitDisabled}
          >
            {submitLabel}
          </Button>
        </>
      )}
    >
      <form
        className="console-create-dialog__form"
        id={formId}
        ref={formRef}
        onSubmit={submit}
      >
        {description === undefined ? null : <p>{description}</p>}
        {children}
        {error === undefined || error === null ? null : (
          <p className="console-create-dialog__error" role="alert">
            {error}
          </p>
        )}
      </form>
    </Dialog>
  )
}
