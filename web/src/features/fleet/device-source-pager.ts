import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useSyncExternalStore,
} from 'react'
import {
  ConsoleAPIError,
  consoleAPIErrorIsPermission,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import type { QueryState } from '../../lib/use-console-query'

export interface DeviceSourcePage<T> {
  readonly items: readonly T[]
  readonly nextCursor: string | null
}

type ReadPage<T> = (
  cursor?: string,
) => Promise<DeviceSourcePage<T> & { readonly sourceUnavailable?: true }>
type SourceState<T> =
  | (QueryState<DeviceSourcePage<T>> & { readonly stale?: true })
  | { readonly status: 'unavailable' }
type Refusal = { readonly status: 'error'; readonly failure: ConsoleAPIError }
type SourceAuthority = {
  refusal: Refusal | null
  readonly invalidate: Set<() => void>
}

const loading = { status: 'loading' } as const
// A refusal belongs to the source and authority session, not its current
// cursor, refresh, list filter, or mount. No session is kept alive by this map.
const authorities = new WeakMap<object, WeakMap<object, SourceAuthority>>()

function sourceAuthority(session: object, source: object): SourceAuthority {
  let sources = authorities.get(session)
  if (sources === undefined) {
    sources = new WeakMap()
    authorities.set(session, sources)
  }
  let authority = sources.get(source)
  if (authority === undefined) {
    authority = { refusal: null, invalidate: new Set() }
    sources.set(source, authority)
  }
  return authority
}

function sourceData<T>(state: SourceState<T>): DeviceSourcePage<T> | null {
  return state.status === 'ready' || state.status === 'partial'
    ? state.data
    : null
}

function createPager<T>(
  authority: SourceAuthority,
  enabled: boolean,
  read: ReadPage<T>,
  identify: (item: T) => string,
  subject: string,
) {
  let state: SourceState<T> = loading
  let active: { running: boolean } | null = null
  let retryFirst = false
  const cursors = new Set<string>()
  const listeners = new Set<() => void>()
  const publish = (next: SourceState<T>) => {
    state = next
    for (const notify of listeners) notify()
  }
  const invalidate = () => {
    active = null
    cursors.clear()
    publish(loading)
  }

  const readPage = async (first: boolean) => {
    const request = active
    const cursor = first ? undefined : sourceData(state)?.nextCursor
    if (
      request === null ||
      authority.refusal !== null ||
      request.running ||
      (!first && state.status === 'unavailable') ||
      cursor === null
    )
      return
    request.running = true
    const current = () => active === request && authority.refusal === null
    publish(
      state.status === 'ready' || state.status === 'partial'
        ? {
            ...state,
            refreshing: true,
            ...(first ? { stale: true as const } : {}),
          }
        : loading,
    )

    try {
      if (!current()) return
      const next = await read(cursor)
      if (!current()) return
      retryFirst = false
      if (first) cursors.clear()
      if (next.sourceUnavailable) {
        cursors.clear()
        publish({ status: 'unavailable' })
        return
      }
      if (next.nextCursor !== null && cursors.has(next.nextCursor))
        throw ConsoleAPIError.invalidResponse()
      const items = new Map<string, T>(
        first
          ? undefined
          : sourceData(state)?.items.map((item) => [identify(item), item]),
      )
      for (const item of next.items) items.set(identify(item), item)
      if (next.nextCursor !== null) cursors.add(next.nextCursor)
      publish({
        status: 'ready',
        data: { items: [...items.values()], nextCursor: next.nextCursor },
        refreshing: false,
      })
    } catch (error: unknown) {
      const failure =
        toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
      // A response from a retired page scope can still revoke its own
      // authority session. It cannot revoke any other session.
      if (consoleAPIErrorIsPermission(failure)) {
        if (authority.refusal === null) {
          authority.refusal = { status: 'error', failure }
          for (const clear of authority.invalidate) clear()
        }
        return
      }
      if (!current()) return
      if (
        cursor === undefined &&
        failure.cause.kind === 'http-status' &&
        failure.cause.status === 404
      ) {
        // A deployment may not serve this source at all. A missing next
        // page, however, must not silently look like the end of the list.
        retryFirst = false
        cursors.clear()
        publish({
          status: 'ready',
          data: { items: [], nextCursor: null },
          refreshing: false,
        })
        return
      }
      const data = sourceData(state)
      retryFirst = first
      publish(
        data === null
          ? { status: 'error', failure }
          : {
              status: 'partial',
              data,
              failure,
              missing: first ? `The latest ${subject}` : `More ${subject}`,
              retainedCount: data.items.length,
              refreshing: false,
              ...(first ? { stale: true as const } : {}),
            },
      )
    } finally {
      request.running = false
    }
  }

  return {
    getSnapshot: () => (enabled ? (authority.refusal ?? state) : loading),
    subscribe(notify: () => void) {
      listeners.add(notify)
      return () => {
        listeners.delete(notify)
      }
    },
    start() {
      if (!enabled || authority.refusal !== null) return
      const activation = { running: false }
      active = activation
      authority.invalidate.add(invalidate)
      void Promise.resolve().then(() => {
        if (active === activation) void readPage(true)
      })
      return () => {
        authority.invalidate.delete(invalidate)
        active = null
        cursors.clear()
        retryFirst = false
        state = loading
      }
    },
    refresh() {
      if (active === null || authority.refusal !== null) return
      // Retire the in-flight page without dropping prior rows. A refusal still
      // revokes the source for this session, even from the retired request.
      active = { running: false }
      void readPage(true)
    },
    readNext: () => void readPage(retryFirst),
    advanceForSort(pageLimit: number) {
      // With a continuation, one distinct cursor has been saved per page.
      if (
        state.status === 'ready' &&
        !state.refreshing &&
        state.data.nextCursor !== null &&
        cursors.size < pageLimit
      )
        void readPage(false)
    },
  }
}

/** Read one page per action unless a sort requests bounded continuation. */
export function useDeviceSourcePager<T>(
  sessionIdentity: object,
  refresh: number,
  enabled: boolean,
  read: ReadPage<T>,
  identify: (item: T) => string,
  subject: string,
  sortPageLimit?: number,
) {
  const authority = useMemo(
    () => sourceAuthority(sessionIdentity, identify),
    [sessionIdentity, identify],
  )
  const pager = useMemo(
    () => createPager(authority, enabled, read, identify, subject),
    [authority, enabled, read, identify, subject],
  )
  const lastRefresh = useRef(refresh)
  useLayoutEffect(() => pager.start(), [pager])
  useLayoutEffect(() => {
    if (lastRefresh.current === refresh) return
    lastRefresh.current = refresh
    pager.refresh()
  }, [pager, refresh])
  const state = useSyncExternalStore(
    pager.subscribe,
    pager.getSnapshot,
    pager.getSnapshot,
  )
  useEffect(() => {
    if (state.status === 'ready' && sortPageLimit !== undefined)
      pager.advanceForSort(sortPageLimit)
  }, [pager, sortPageLimit, state])
  return { state, data: sourceData(state), readNext: pager.readNext }
}
