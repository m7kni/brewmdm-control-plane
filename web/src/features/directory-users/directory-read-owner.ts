import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import type { TableSort } from '../../components'

export type DirectorySortKey =
  'displayName' | 'userName' | 'directoryActive' | 'currentDevices'

// Like the matching export handoff, personal search text belongs to this
// session object alone. A return always reads fresh rows from the first page.
export const directoryListControls = new WeakMap<
  object,
  { readonly search: string; readonly sort: TableSort<DirectorySortKey> | null }
>()

type ReadOwner = {
  readonly session: object | null
  readonly key: number
  readonly canRead: boolean
}

// The key belongs to this mounted page, not to the operator or the route.
export function directoryReadOwner(
  previous: ReadOwner | null,
  session: object | null,
): ReadOwner {
  if (previous !== null && previous.session === session) return previous
  return { session, key: (previous?.key ?? -1) + 1, canRead: session !== null }
}

export function refuseDirectoryRead(
  current: ReadOwner,
  source: ReadOwner,
): ReadOwner {
  return current === source && current.canRead
    ? { ...current, key: current.key + 1, canRead: false }
    : current
}

export function useDirectoryReadOwner() {
  const { sessionIdentity, hasCapability } = useCapabilities()
  const session = hasCapability('fleet.metadata.read') ? sessionIdentity : null
  const [previous, setOwner] = useState(() => directoryReadOwner(null, session))
  const owner = directoryReadOwner(previous, session)
  if (owner !== previous) setOwner(owner)
  useLayoutEffect(() => {
    if (!owner.canRead) directoryListControls.delete(sessionIdentity)
  }, [owner.canRead, sessionIdentity])
  const onDenied = useCallback(() => {
    setOwner((current) => refuseDirectoryRead(current, owner))
  }, [owner])
  return { owner, onDenied }
}

// First-page, retry and cursor reads all retire at the same commit boundary.
export function useDirectoryPageRead(
  canRead: boolean,
  read: (signal: AbortSignal, after?: string) => Promise<void>,
) {
  const active = useRef<AbortController | null>(null)
  const retire = useCallback(() => {
    active.current?.abort()
    active.current = null
  }, [])
  useLayoutEffect(() => {
    if (!canRead) return
    const first = new AbortController()
    active.current = first
    void Promise.resolve().then(() => {
      if (!first.signal.aborted) void read(first.signal)
    })
    return retire
  }, [canRead, read, retire])

  return (after?: string) => {
    if (active.current === null) return
    active.current.abort()
    const next = new AbortController()
    active.current = next
    void read(next.signal, after)
  }
}
