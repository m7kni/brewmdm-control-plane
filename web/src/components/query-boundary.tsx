import type { ReactNode } from 'react'

import { consoleAPIErrorIsPermission } from '../lib/console-api-error'
import type { QueryState } from '../lib/use-console-query'
import { Button } from './button'
import {
  DataErrorState,
  DataLoadingState,
  DataRefreshState,
  PartialFailureState,
  PermissionState,
} from './data-states'
import { RequestId } from './error-state'

export type QueryBoundaryProps<T> = {
  readonly state: QueryState<T>
  /** Plural noun used in the wording, such as "devices". */
  readonly subject: string
  /** Loaded data for which `view` replaces the children. */
  readonly empty: {
    readonly when: (data: T) => boolean
    readonly view: ReactNode
  }
  readonly capability?: string
  readonly unchanged?: string
  readonly onRetry?: () => void
  readonly children: (data: T) => ReactNode
}

/**
 * The one place a console read turns into loading, empty, permission, partial
 * or error UI. Only loaded data can reach `empty`, so a failure never reads as
 * "nothing here" or as a zero.
 */
export function QueryBoundary<T>({
  state,
  subject,
  empty,
  capability,
  unchanged = 'Nothing on the server was changed.',
  onRetry,
  children,
}: QueryBoundaryProps<T>) {
  const retry = onRetry ? (
    <Button variant="outline" size="sm" onClick={onRetry}>
      Try again
    </Button>
  ) : undefined
  const refreshLabel = `Refreshing ${subject}`

  switch (state.status) {
    case 'loading':
      return <DataLoadingState label={`Loading ${subject}`} />
    case 'ready':
      return (
        <DataRefreshState refreshing={state.refreshing} label={refreshLabel}>
          {empty.when(state.data) ? empty.view : children(state.data)}
        </DataRefreshState>
      )
    case 'partial':
      if (state.retainedCount === 0) {
        return (
          <DataErrorState
            subject={subject}
            failure={state.failure}
            capability={capability}
            unchanged={unchanged}
            action={retry}
          />
        )
      }
      return (
        <DataRefreshState refreshing={state.refreshing} label={refreshLabel}>
          <PartialFailureState
            missing={state.missing}
            failure={state.failure}
            capability={capability}
            retainedCount={state.retainedCount}
            totalCount={state.totalCount}
            action={retry}
          >
            {children(state.data)}
          </PartialFailureState>
        </DataRefreshState>
      )
    case 'error':
      if (capability && consoleAPIErrorIsPermission(state.failure)) {
        return (
          <>
            <PermissionState capability={capability} />
            {state.failure.cause.requestId ? (
              <RequestId requestId={state.failure.cause.requestId} />
            ) : null}
          </>
        )
      }
      return (
        <DataErrorState
          subject={subject}
          failure={state.failure}
          capability={capability}
          unchanged={unchanged}
          action={retry}
        />
      )
  }
}
