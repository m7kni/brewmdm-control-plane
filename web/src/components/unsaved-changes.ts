import { createContext, useContext, useLayoutEffect } from 'react'

// Every mounted editor with unsaved input holds one entry. A router allows one
// blocker, so the guard in the console shell reads them all from here.
const entries = new Map<
  symbol,
  { message: string | undefined; identity: QueryIdentity | null }
>()
const listeners = new Set<() => void>()
const emit = () => {
  for (const listener of listeners) listener()
}

export const hasUnsavedChanges = () => entries.size > 0

/**
 * What a URL keeps mounted, for editors opened or reset by search parameters
 * or a fragment. A value that changes means the editor is lost.
 */
export type QueryIdentity = (query: URLSearchParams, hash?: string) => string

/** Editors inside take their query identity from the nearest provider. */
export const UnsavedQuery = createContext<QueryIdentity | null>(null)

type Place = {
  readonly pathname: string
  readonly search: string
  readonly hash?: string
}

// Drawers and dialogs with a request in flight. While one is, leaving waits and
// the question about unsaved input comes after.
const busyEntries = new Map<symbol, QueryIdentity | null>()

/**
 * True when moving from one place to the other loses unsaved input, or the
 * answer to a request in flight.
 */
export function leavingLosesInput(from: Place, to: Place) {
  const identities = [
    ...[...entries.values()].map(({ identity }) => identity),
    ...busyEntries.values(),
  ]
  if (from.pathname !== to.pathname) return identities.length > 0
  const before = new URLSearchParams(from.search)
  const after = new URLSearchParams(to.search)
  return identities.some(
    (identity) =>
      identity !== null &&
      identity(before, from.hash) !== identity(after, to.hash),
  )
}

/** The most specific wording any editor gave, if one did. */
export const unsavedChangesMessage = () =>
  [...entries.values()].find(({ message }) => message !== undefined)?.message

export function subscribeUnsavedChanges(listener: () => void) {
  listeners.add(listener)
  return () => {
    listeners.delete(listener)
  }
}

/** Lets a drawer learn that something inside it has unsaved input. */
export const UnsavedScope = createContext<(() => () => void) | null>(null)

export const hasBusyOverlay = () => busyEntries.size > 0

/** Lets a drawer learn that something inside it has a request in flight. */
export const BusyScope = createContext<(() => () => void) | null>(null)

/** Says this drawer, dialog or form inside one is waiting for a request. */
export function useBusyOverlay(busy: boolean) {
  const claim = useContext(BusyScope)
  const identity = useContext(UnsavedQuery)
  useLayoutEffect(() => {
    if (!busy) return
    const entry = Symbol()
    busyEntries.set(entry, identity)
    emit()
    const release = claim?.()
    return () => {
      busyEntries.delete(entry)
      emit()
      release?.()
    }
  }, [busy, claim, identity])
}

/**
 * Says this editor holds input that leaving would lose. Leaving the page or
 * reloading then asks first, and so does a URL change that alters the
 * editor's `UnsavedQuery` identity.
 */
export function useUnsavedChanges(dirty: boolean, message?: string) {
  const claim = useContext(UnsavedScope)
  // Providers pass module-level functions, so this does not churn.
  const identity = useContext(UnsavedQuery)
  useLayoutEffect(() => {
    if (!dirty) return
    const entry = Symbol()
    entries.set(entry, { message, identity })
    emit()
    const release = claim?.()
    return () => {
      entries.delete(entry)
      emit()
      release?.()
    }
  }, [dirty, message, claim, identity])
}
