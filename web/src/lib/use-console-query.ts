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

export type QueryControllerOptions<T> = {
  readonly load: QueryLoad<T>
  readonly onState: (state: QueryState<T>) => void
  /** Names what a failed refresh could not bring up to date. */
  readonly missing?: string
  /** Rows kept after a failed refresh; defaults to an array's length, else 1. */
  readonly count?: (data: T) => number
}

export type QueryController = {
  readonly reload: () => Promise<void>
  readonly stop: () => void
}

function defaultCount(data: unknown): number {
  return Array.isArray(data) ? data.length : 1
}

/** Owns request supersession, so a late response never replaces a newer one. */
export function createQueryController<T>({
  load,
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
    reload: async () => {
      if (stopped) return
      active?.abort()
      const controller = new AbortController()
      active = controller
      if (retained === null) publish({ status: 'loading' })
      else if (current.status === 'partial') {
        publish({ ...current, refreshing: true })
      } else publish({ status: 'ready', data: retained.data, refreshing: true })

      try {
        const data = await load(controller.signal)
        if (stopped || active !== controller) return
        retained = { data }
        publish({ status: 'ready', data, refreshing: false })
      } catch (error) {
        if (stopped || active !== controller) return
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
  readonly missing?: string
  readonly count?: (data: T) => number
}

export function useConsoleQuery<T>({
  key,
  load,
  missing,
  count,
}: UseConsoleQueryOptions<T>): {
  readonly state: QueryState<T>
  readonly reload: () => void
} {
  const latest = useRef({ load, count })
  const controller = useRef<QueryController | null>(null)
  const [stored, setStored] = useState<{
    readonly key: string
    readonly state: QueryState<T>
  } | null>(null)

  useEffect(() => {
    latest.current = { load, count }
  })

  useEffect(() => {
    const next = createQueryController<T>({
      load: (signal) => latest.current.load(signal),
      count: (data) => (latest.current.count ?? defaultCount)(data),
      missing,
      onState: (state) => setStored({ key, state }),
    })
    controller.current = next
    void next.reload()
    return () => next.stop()
  }, [key, missing])

  const reload = useCallback(() => {
    void controller.current?.reload()
  }, [])

  return {
    state:
      stored !== null && stored.key === key
        ? stored.state
        : { status: 'loading' },
    reload,
  }
}
