import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ReactNode,
} from 'react'
import { createPortal } from 'react-dom'
import { BusyScope, UnsavedScope } from './unsaved-changes'
import { isTopModal, useOverlayDismissal } from './dialog'
import './create-drawer.css'

// A disabled control is never focusable, whatever tabindex it carries; the
// published Button keeps tabindex="0" next to its native disabled.
const focusable =
  'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), a[href], summary, [tabindex]:not([tabindex="-1"]):not([disabled]), [contenteditable="true"]'

/**
 * Keeps a draft mounted while the user returns to the list. Where closing
 * throws the input away, `dirty` (input held by the opener) or
 * `discardsOnClose` (input held by forms inside) makes dismissal ask first.
 * While `busy`, or while a form inside reports a request in flight, it stays
 * open; any question about unsaved input comes after.
 */
export function CreateDrawer({
  open,
  title,
  onClose,
  dirty = false,
  discardsOnClose = false,
  busy = false,
  closesByQuery = false,
  children,
}: {
  readonly open: boolean
  readonly title: string
  readonly onClose: () => void
  readonly dirty?: boolean
  readonly discardsOnClose?: boolean
  /** A request is in flight: Escape, the backdrop and the close button wait. */
  readonly busy?: boolean
  /**
   * `onClose` only changes search parameters, so the route guard asks the
   * question and the drawer must not ask a second one.
   */
  readonly closesByQuery?: boolean
  readonly children: ReactNode
}) {
  const titleID = useId()
  const panel = useRef<HTMLDivElement>(null)
  const [held, setHeld] = useState(0)
  const claim = useCallback(() => {
    setHeld((count) => count + 1)
    return () => setHeld((count) => count - 1)
  }, [])
  const [working, setWorking] = useState(0)
  const claimBusy = useCallback(() => {
    setWorking((count) => count + 1)
    return () => setWorking((count) => count - 1)
  }, [])
  const inFlight = busy || working > 0
  const { requestClose, question } = useOverlayDismissal({
    open,
    dirty: dirty || (discardsOnClose && held > 0),
    busy: inFlight,
    closesByQuery,
    onClose,
  })
  const closeRef = useRef(requestClose)

  useEffect(() => {
    closeRef.current = requestClose
  })

  useEffect(() => {
    if (!open) return
    const previouslyFocused = document.activeElement as HTMLElement | null
    const current = panel.current
    // The drawer is portalled beside the app, not inside it. Inert only the
    // app root so a dialog portalled above the drawer remains interactive.
    const appRoot = document.getElementById('root')
    const wasInert = appRoot?.inert ?? false
    if (appRoot) appRoot.inert = true
    const controls = () =>
      Array.from(
        current?.querySelectorAll<HTMLElement>(focusable) ?? [],
      ).filter(
        (element) =>
          element.getClientRects().length > 0 && !element.closest('[inert]'),
      )
    const initial =
      controls().find((element) =>
        element.matches('input, select, textarea, [contenteditable="true"]'),
      ) ?? controls()[0]
    initial?.focus()
    const onKeyDown = (event: KeyboardEvent) => {
      // A dialog rendered inside the panel also passes contains(). Only the
      // frontmost modal should dismiss a draft or move keyboard focus.
      if (
        event.defaultPrevented ||
        (event.key !== 'Escape' && event.key !== 'Tab') ||
        !isTopModal(current)
      )
        return
      if (event.key === 'Escape') {
        if (
          current?.contains(document.activeElement) ||
          document.activeElement === document.body
        ) {
          event.preventDefault()
          closeRef.current()
        }
        return
      }
      if (!current?.contains(document.activeElement)) {
        // A nested dialog may have its own portal and focus trap.
        if (document.activeElement?.closest('[role="dialog"]')) return
        event.preventDefault()
        const first = controls()[0]
        if (first) first.focus()
        else current?.focus()
        return
      }
      const entries = controls()
      const first = entries[0]
      const last = entries.at(-1)
      if (!first || !last) {
        event.preventDefault()
        current?.focus()
      } else if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first.focus()
      }
    }
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('keydown', onKeyDown)
      if (appRoot) appRoot.inert = wasInert
      if (previouslyFocused?.isConnected) previouslyFocused.focus()
    }
  }, [open])

  const content = (
    <div className="ui-create-drawer" hidden={!open}>
      <div
        className="ui-create-drawer__backdrop"
        onClick={requestClose}
        aria-hidden="true"
      />
      <div
        ref={panel}
        className="ui-create-drawer__panel"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleID}
        tabIndex={-1}
      >
        <header className="ui-create-drawer__header">
          <h2 className="ui-dialog__title" id={titleID}>
            {title}
          </h2>
          <button
            type="button"
            onClick={requestClose}
            disabled={inFlight}
            aria-label={`Close ${title}`}
          >
            ×
          </button>
        </header>
        <BusyScope value={claimBusy}>
          <UnsavedScope value={claim}>{children}</UnsavedScope>
        </BusyScope>
      </div>
      {question}
    </div>
  )
  return typeof document === 'undefined'
    ? content
    : createPortal(content, document.body)
}
