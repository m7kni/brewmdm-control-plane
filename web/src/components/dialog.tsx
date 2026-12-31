import {
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
  type RefObject,
} from 'react'
import { createPortal } from 'react-dom'
import { Button } from '@m7kni/ui'
import { useBusyOverlay, useUnsavedChanges } from './unsaved-changes'
import { useEditedFields } from './use-edited-fields'

const focusableSelector = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  // A disabled control is never focusable, whatever tabindex it carries; the
  // published Button keeps tabindex="0" next to its native disabled.
  '[tabindex]:not([tabindex="-1"]):not([disabled])',
].join(',')

export type DialogProps = {
  readonly open: boolean
  readonly title: string
  readonly children: ReactNode
  readonly actions?: ReactNode | ((requestClose: () => void) => ReactNode)
  // Omit for ordinary fields. Pass the editor state for multi-step forms,
  // or false for transient searches and comparisons.
  readonly dirty?: boolean
  /** The route guard confirms a close that changes the UnsavedQuery identity. */
  readonly closesByQuery?: boolean
  /** Mixed forms compare their picker state separately from the visible fields. */
  readonly targetsChanged?: boolean
  readonly onClose: () => void
  readonly initialFocusRef?: RefObject<HTMLElement | null>
  readonly backdropClassName?: string
  // Render into document.body instead of in place. A dialog opened inside a
  // transformed ancestor (a popover) is otherwise positioned and covered by
  // that ancestor's box, not the viewport.
  readonly portal?: boolean
  // A request is in flight: Escape, the backdrop and the close button wait.
  readonly busy?: boolean
}

export function isTopModal(dialog: HTMLElement | null) {
  // Only an open modal can own the keyboard: a closed drawer keeps its
  // hidden modal panel mounted (portalled after the app root).
  const modals = Array.from(
    document.querySelectorAll<HTMLElement>(
      '[role="dialog"][aria-modal="true"]',
    ),
  ).filter((modal) => modal.closest('[hidden]') === null)
  return modals.at(-1) === dialog
}

export function Dialog(props: DialogProps) {
  return props.open ? <OpenDialog {...props} /> : null
}

function OpenDialog({
  dirty,
  closesByQuery = false,
  targetsChanged,
  title,
  children,
  actions,
  onClose,
  initialFocusRef,
  backdropClassName,
  portal = false,
  busy = false,
}: DialogProps) {
  const dialogRef = useRef<HTMLDivElement>(null)
  const onCloseRef = useRef(onClose)
  const titleId = useId()
  const edited = useEditedFields(
    dialogRef,
    dirty === undefined,
    targetsChanged !== undefined,
  )
  const { requestClose, question } = useOverlayDismissal({
    open: true,
    closesByQuery,
    dirty: dirty ?? (targetsChanged || edited),
    busy,
    onClose,
  })

  useLayoutEffect(() => {
    onCloseRef.current = requestClose
  }, [requestClose])

  useLayoutEffect(() => {
    const dialog = dialogRef.current
    if (!dialog) return
    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null
    const focusable = () =>
      Array.from(dialog.querySelectorAll<HTMLElement>(focusableSelector))
    ;(initialFocusRef?.current ?? focusable()[0])?.focus()
    const onKeyDown = (event: KeyboardEvent) => {
      if (!isTopModal(dialog)) return
      if (event.key === 'Escape') {
        event.preventDefault()
        onCloseRef.current()
        return
      }
      if (event.key !== 'Tab') return
      const controls = focusable()
      if (controls.length === 0) {
        event.preventDefault()
        dialog.focus()
        return
      }
      const first = controls[0]
      const last = controls.at(-1)
      if (!dialog.contains(document.activeElement)) {
        event.preventDefault()
        ;(event.shiftKey ? last : first)?.focus()
      } else if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last?.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first.focus()
      }
    }
    // A disabled submitting control can hand focus back to body. Keep the
    // active modal's Escape and Tab handling alive during that interval.
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      if (previouslyFocused?.isConnected) previouslyFocused.focus()
    }
  }, [initialFocusRef])

  const backdrop = (
    <div
      className={`ui-dialog-backdrop${backdropClassName ? ` ${backdropClassName}` : ''}`}
      role="presentation"
      onMouseDown={(event) => {
        if (!busy && event.target === event.currentTarget) requestClose()
      }}
    >
      <div
        className="ui-dialog"
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
      >
        <header className="ui-dialog__header">
          <h2 className="ui-dialog__title" id={titleId}>
            {title}
          </h2>
          <button
            className="ui-dialog__close"
            type="button"
            onClick={requestClose}
            disabled={busy}
            aria-label={`Close ${title}`}
          >
            ×
          </button>
        </header>
        <div>{children}</div>
        {actions ? (
          <footer className="ui-dialog__actions">
            {typeof actions === 'function' ? actions(requestClose) : actions}
          </footer>
        ) : null}
      </div>
    </div>
  )
  return (
    <>
      {portal && typeof document !== 'undefined'
        ? createPortal(backdrop, document.body)
        : backdrop}
      {question}
    </>
  )
}

export function DiscardChangesDialog({
  open,
  message = 'You have changes that are not saved. Leaving now loses them.',
  discardLabel,
  onKeep,
  onDiscard,
}: {
  readonly open: boolean
  readonly message?: string | undefined
  readonly discardLabel: string
  readonly onKeep: () => void
  readonly onDiscard: () => void
}) {
  const keep = useRef<HTMLButtonElement>(null)
  return (
    <Dialog
      open={open}
      portal
      title="Discard unsaved changes?"
      initialFocusRef={keep}
      onClose={onKeep}
      actions={
        <>
          <Button variant="secondary" onClick={onDiscard}>
            {discardLabel}
          </Button>
          <Button ref={keep} onClick={onKeep}>
            Keep editing
          </Button>
        </>
      }
    >
      <p>{message}</p>
    </Dialog>
  )
}

// Local dismissals and router navigation share the same dirty and busy state.
// A query-driven close is itself a navigation and must ask only once.
export function useOverlayDismissal({
  open,
  dirty,
  busy,
  onClose,
  closesByQuery = false,
}: {
  open: boolean
  dirty: boolean
  busy: boolean
  onClose: () => void
  closesByQuery?: boolean
}) {
  const [asking, setAsking] = useState(false)
  // The same prompt can still receive events until React commits its close.
  const pending = useRef(false)
  function answer(discard: boolean) {
    if (!pending.current) return
    pending.current = false
    setAsking(false)
    if (discard) onClose()
  }
  useUnsavedChanges(open && dirty)
  useBusyOverlay(open && busy)
  function requestClose() {
    if (busy) return
    if (dirty && !closesByQuery) {
      pending.current = true
      setAsking(true)
    } else onClose()
  }
  return {
    requestClose,
    question:
      open && asking && !busy ? (
        <DiscardChangesDialog
          open
          discardLabel="Discard"
          onKeep={() => answer(false)}
          onDiscard={() => answer(true)}
        />
      ) : null,
  }
}
