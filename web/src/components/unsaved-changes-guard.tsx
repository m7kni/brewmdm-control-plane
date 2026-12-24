import {
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react'
import {
  UNSAFE_DataRouterContext,
  useBlocker,
  useLocation,
  type Blocker,
} from 'react-router'

import { DiscardChangesDialog } from './dialog'
import {
  hasBusyOverlay,
  hasUnsavedChanges,
  leavingLosesInput,
  subscribeUnsavedChanges,
  unsavedChangesMessage,
} from './unsaved-changes'

function RouteBlocker({
  dirty,
  busy,
}: {
  readonly dirty: boolean
  readonly busy: boolean
}) {
  const { pathname } = useLocation()
  const blocker = useBlocker(({ currentLocation, nextLocation }) =>
    leavingLosesInput(currentLocation, nextLocation),
  )
  // Each held page change is a new blocker and is answered once. The router
  // renders its own update late, so an answered one can still look blocked
  // here, and answering it again throws.
  const answered = useRef<Blocker | null>(null)
  // Keep editing must give the field back in the click update. Waiting for
  // the router transition leaves the backdrop in the way of the next input.
  const [dismissed, setDismissed] = useState<Blocker | null>(null)
  const answer = useCallback(
    (choice: 'proceed' | 'reset') => {
      if (blocker.state !== 'blocked' || answered.current === blocker) return
      answered.current = blocker
      blocker[choice]()
    },
    [blocker],
  )
  // A request that saved the input leaves nothing to ask about, so the page
  // change held while it was in flight goes ahead.
  useEffect(() => {
    if (!dirty && !busy) answer('proceed')
  }, [answer, dirty, busy])
  return (
    <DiscardChangesDialog
      open={
        blocker.state === 'blocked' && blocker !== dismissed && dirty && !busy
      }
      message={unsavedChangesMessage()}
      discardLabel={
        blocker.location?.pathname === pathname
          ? 'Discard'
          : 'Discard and leave'
      }
      onKeep={() => {
        setDismissed(blocker)
        answer('reset')
      }}
      onDiscard={() => answer('proceed')}
    />
  )
}

/** Mounted once, in the console shell. */
export function UnsavedChangesGuard() {
  const dirty = useSyncExternalStore(
    subscribeUnsavedChanges,
    hasUnsavedChanges,
    () => false,
  )
  const busy = useSyncExternalStore(
    subscribeUnsavedChanges,
    hasBusyOverlay,
    () => false,
  )
  // Blocking needs a data router, which the console always has.
  const router = useContext(UNSAFE_DataRouterContext)
  useEffect(() => {
    if (!dirty) return
    const warn = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])
  // Stays mounted when nothing is unsaved, to release a held page change.
  return router !== null ? <RouteBlocker dirty={dirty} busy={busy} /> : null
}
