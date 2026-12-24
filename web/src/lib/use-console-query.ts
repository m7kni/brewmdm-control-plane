import type { ConsoleReadOptions } from './console-poll'
import { useConsolePoll } from './use-console-poll'
import { accessLost } from './use-live-page'
import { useCallback, useEffect, useRef, useState } from 'react'

import { ConsoleAPIError, toConsoleAPIError } from './console-api-error'

export type QueryState<T> =
  | { readonly status: 'loading' }
  | { readonly status: 'ready'; readonly data: T; readonly refreshing: boolean }
  | {
      readonly status: 'partial'
      readonly data: T
      readonly failure: ConsoleAPIError
      readonly missing: string
      readonly retainedCount: number
      readonly totalCount?: number
      readonly refreshing: boolean
    }
  | { readonly status: 'error'; readonly failure: ConsoleAPIError }

export type QueryLoad<T> = (signal: AbortSignal) => Promise<T>
type Poll<T> = (options: ConsoleReadOptions) => Promise<T>

export type QueryControllerOptions<T> = {
  readonly load: QueryLoad<T>
  readonly poll?: Poll<T>
  readonly onState: (state: QueryState<T>) => void
  /** Names what a failed refresh could not bring up to date. */
  readonly missing?: string
  /** Rows kept after a failed refresh; defaults to an array's length, else 1. */
  readonly count?: (data: T) => number
}

export type QueryController = {
  readonly reload: (options?: ConsoleReadOptions) => Promise<void>
  readonly stop: () => void
}

function defaultCount(data: unknown): number {
  return Array.isArray(data) ? data.length : 1
}

/** Owns request supersession, so a late response never replaces a newer one. */
export function createQueryController<T>({
  load,
  poll,
  onState,
  missing = 'The latest data',
  count = defaultCount,
}: QueryControllerOptions<T>): QueryController {
  let active: AbortController | null = null
  let stopped = false
  let retained: { readonly data: T } | null = null
  let current: QueryState<T> = { status: 'loading' }

  const publish = (state: QueryState<T>) => {
    current = state
    onState(state)
  }

  return {
    reload: async (options) => {
      if (stopped || (options?.background && active !== null)) return
      active?.abort()
      const controller = new AbortController()
      active = controller
      if (retained === null) publish({ status: 'loading' })
      else if (current.status === 'partial') {
        publish({ ...current, refreshing: true })
      } else publish({ status: 'ready', data: retained.data, refreshing: true })

      try {
        const data =
          options?.background && poll
            ? await poll(options)
            : await load(controller.signal)
        if (stopped || active !== controller) return
        active = null
        retained = { data }
        publish({ status: 'ready', data, refreshing: false })
      } catch (error) {
        if (stopped || active !== controller) return
        active = null
        if (options?.background && accessLost(error)) retained = null
        const failure =
          toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
        publish(
          retained === null
            ? { status: 'error', failure }
            : {
                status: 'partial',
                data: retained.data,
                failure,
                missing,
                retainedCount: count(retained.data),
                refreshing: false,
              },
        )
      }
    },
    stop: () => {
      stopped = true
      active?.abort()
    },
  }
}

export type UseConsoleQueryOptions<T> = {
  /** Identifies the resource: a new key never shows the previous key's data. */
  readonly key: string
  readonly load: QueryLoad<T>
  readonly poll?: Poll<T>
  readonly missing?: string
  readonly count?: (data: T) => number
}

export function useConsoleQuery<T>({
  key,
  poll,
  load,
  missing,
  count,
}: UseConsoleQueryOptions<T>): {
  readonly state: QueryState<T>
  readonly lastRead: Date | null
  readonly reload: () => void
} {
  const live = poll !== undefined
  const latest = useRef({ load, count, poll })
  const controller = useRef<QueryController | null>(null)
  const [stored, setStored] = useState<{
    readonly key: string
    readonly lastRead: Date | null
    readonly state: QueryState<T>
  } | null>(null)

  useEffect(() => {
    latest.current = { load, count, poll }
  })

  useEffect(() => {
    const next = createQueryController<T>({
      load: (signal) => latest.current.load(signal),
      poll: live ? (options) => latest.current.poll!(options) : undefined,
      count: (data) => (latest.current.count ?? defaultCount)(data),
      missing,
      onState: (state) => {
        const readAt =
          live && state.status === 'ready' && !state.refreshing
            ? new Date()
            : null
        setStored((previous) => ({
          key,
          state,
          lastRead:
            readAt ?? (previous?.key === key ? previous.lastRead : null),
        }))
      },
    })
    controller.current = next
    void next.reload()
    return () => next.stop()
  }, [key, missing, live])
  useConsolePoll((options) => controller.current?.reload(options), live)

  const reload = useCallback(() => {
    void controller.current?.reload()
  }, [])

  return {
    lastRead: stored?.key === key ? stored.lastRead : null,
    state:
      stored !== null && stored.key === key
        ? stored.state
        : { status: 'loading' },
    reload,
  }
}
