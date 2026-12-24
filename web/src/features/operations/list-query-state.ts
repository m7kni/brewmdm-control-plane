import { ConsoleAPIError, toConsoleAPIError } from '../../lib/console-api-error'
import type { QueryState } from '../../lib/use-console-query'

/** The load states the Activity list pages keep beside their retained rows. */
export type ListLoadState = 'loading' | 'ready' | 'failed' | 'partial-failed'

/** What a failed read throws, as the error the shared boundary words. */
export function listFailure(error: unknown): ConsoleAPIError {
  return toConsoleAPIError(error) ?? ConsoleAPIError.invalidResponse()
}

/**
 * Maps a list page's own load state onto the shared query state, so the page
 * keeps its request ordering and polling while QueryBoundary owns the loading,
 * partial and error wording. Rows retained from an earlier read stay on screen
 * through a refresh; only a first load shows the skeleton.
 */
export function listQueryState<T>({
  state,
  items,
  failure,
  refreshing,
  missing,
}: {
  readonly state: ListLoadState
  readonly items: readonly T[]
  readonly failure: ConsoleAPIError | null
  readonly refreshing: boolean
  readonly missing: string
}): QueryState<readonly T[]> {
  switch (state) {
    case 'loading':
      return items.length === 0
        ? { status: 'loading' }
        : { status: 'ready', data: items, refreshing: true }
    case 'failed':
      return {
        status: 'error',
        failure: failure ?? ConsoleAPIError.invalidResponse(),
      }
    case 'partial-failed':
      return {
        status: 'partial',
        data: items,
        failure: failure ?? ConsoleAPIError.invalidResponse(),
        missing,
        retainedCount: items.length,
        refreshing,
      }
    case 'ready':
      return { status: 'ready', data: items, refreshing }
  }
}
