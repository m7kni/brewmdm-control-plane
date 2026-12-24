import { useEffect, useState, type ReactElement, type ReactNode } from 'react'
import {
  Alert,
  AlertAction,
  AlertDescription,
  AlertTitle,
  StatusWord,
} from '@m7kni/ui'

import {
  consoleAPIErrorIsPermission,
  consoleAPIErrorMessage,
  consoleAPIErrorRetryable,
  consoleHTTPStatusMessage,
  type ConsoleAPIError,
} from '../lib/console-api-error'
import { ErrorState, RequestId, RequiredPermission } from './error-state'
import { Icon } from './icon'
import { Skeleton } from './skeleton'

export type PartialFailureStateProps = {
  readonly missing: string
  readonly capability?: string
  readonly statusCode?: number
  readonly failure?: ConsoleAPIError
  readonly retainedCount: number
  readonly totalCount?: number
  readonly action?: ReactNode
  readonly children: ReactNode
}

export function PartialFailureState({
  missing,
  capability,
  statusCode,
  failure,
  retainedCount,
  totalCount,
  action,
  children,
}: PartialFailureStateProps) {
  const fallback =
    statusCode === undefined
      ? 'The request failed.'
      : consoleHTTPStatusMessage(statusCode, 'read')
  const detail =
    failure === undefined ? fallback : consoleAPIErrorMessage(failure, 'read')
  const permissionDenied =
    failure !== undefined && consoleAPIErrorIsPermission(failure)
  const retryable = failure === undefined || consoleAPIErrorRetryable(failure)
  const rows = retainedCount === 1 ? 'row' : 'rows'

  return (
    <section className="console-partial">
      <Alert
        variant={permissionDenied ? 'default' : 'warn'}
        role="status"
        aria-live="polite"
      >
        <Icon name={permissionDenied ? 'lock' : 'triangle-alert'} size={16} />
        <AlertTitle role="heading" aria-level={3}>
          Refresh is partial
        </AlertTitle>
        <AlertDescription>
          <p>
            {missing} could not be loaded - {detail} The {retainedCount} {rows}
            {' already shown remain available and are unchanged.'}
            {permissionDenied
              ? ' This session is not permitted to read this data.'
              : retryable
                ? ' Retry when ready.'
                : null}
          </p>
          {permissionDenied && capability ? (
            <RequiredPermission capability={capability} />
          ) : null}
          {failure?.cause.requestId ? (
            <RequestId requestId={failure.cause.requestId} />
          ) : null}
        </AlertDescription>
        {retryable && action ? <AlertAction>{action}</AlertAction> : null}
      </Alert>
      <div className="ui-partial-failure-state__retained">{children}</div>
      <p className="ui-partial-failure-state__summary">
        Showing {retainedCount}
        {totalCount === undefined ? '' : ` of ${totalCount}`} · Partial results
      </p>
    </section>
  )
}

export type DataErrorStateProps = {
  readonly subject: string
  readonly capability?: string
  readonly statusCode?: number
  readonly failure?: ConsoleAPIError
  readonly unchanged: string
  readonly action?: ReactNode
}

export function DataErrorState({
  subject,
  capability,
  statusCode,
  failure,
  unchanged,
  action,
}: DataErrorStateProps) {
  const fallback =
    statusCode === undefined
      ? 'The request failed.'
      : consoleHTTPStatusMessage(statusCode, 'read')
  return (
    <ErrorState
      title={`The ${subject} could not be loaded`}
      message={failure === undefined ? `${fallback} ${unchanged}` : unchanged}
      action={action}
      failure={failure}
      capability={capability}
      operation="read"
    />
  )
}

type NoDataEmptyStateProps = {
  readonly kind: 'no-data'
  readonly subject: string
  readonly description: string
  readonly action?: ReactNode
}

type NoMatchesEmptyStateProps = {
  readonly kind: 'no-matches'
  readonly subject: string
  readonly description: string
  readonly clearFiltersAction: ReactElement
  readonly action?: ReactNode
}

export type DataEmptyStateProps =
  | NoDataEmptyStateProps
  | NoMatchesEmptyStateProps
  | {
      readonly kind: 'nothing-running' | 'not-tracked'
      readonly description: string
      readonly subject?: string
    }
  | {
      readonly kind: 'first-run'
      readonly description: string
      readonly subject: string
      readonly enrollmentAction: ReactElement
    }

export function DataEmptyState(props: DataEmptyStateProps) {
  const { kind, subject, description } = props
  const action =
    kind === 'no-matches' ? (
      <div className="ui-data-empty-state__actions">
        {props.clearFiltersAction}
        {props.action}
      </div>
    ) : kind === 'first-run' ? (
      props.enrollmentAction
    ) : kind === 'no-data' ? (
      props.action
    ) : null

  // Only the message is a live region: announcing recovery controls, or
  // nesting them in a status region, is noise for assistive technology.
  return (
    <div className="ui-data-empty-state console-empty">
      <div role="status">
        {kind === 'nothing-running' ? <StatusWord status="ok" /> : null}
        {kind === 'no-matches' ? (
          <p>No {subject} match these filters</p>
        ) : kind === 'no-data' || kind === 'first-run' ? (
          <p>No {subject} yet</p>
        ) : null}
        <p>{description}</p>
      </div>
      {action}
    </div>
  )
}

export type DataLoadingStateProps = {
  readonly label: string
  readonly rows?: number
}

export function DataLoadingState({ label, rows = 5 }: DataLoadingStateProps) {
  const [visible, setVisible] = useState(false)
  useEffect(() => {
    const timer = window.setTimeout(() => setVisible(true), 200)
    return () => window.clearTimeout(timer)
  }, [])
  return (
    <section
      className="ui-data-loading"
      role="status"
      aria-busy="true"
      aria-label={label}
    >
      {visible ? (
        <>
          <div className="ui-data-loading__heading" aria-hidden="true">
            <Skeleton label={label} />
            <Skeleton label={label} />
          </div>
          <div className="ui-data-loading__rows" aria-hidden="true">
            {Array.from({ length: rows }, (_, row) => (
              <div className="ui-data-loading__row" key={row}>
                {Array.from({ length: 5 }, (_, column) => (
                  <Skeleton label={label} key={column} />
                ))}
              </div>
            ))}
          </div>
        </>
      ) : null}
    </section>
  )
}

export type DataRefreshStateProps = {
  readonly refreshing: boolean
  readonly label: string
  readonly children: ReactNode
}

/** Refresh never replaces an already loaded collection with first-load skeletons. */
export function DataRefreshState({
  refreshing,
  label,
  children,
}: DataRefreshStateProps) {
  return (
    <section
      aria-busy={refreshing || undefined}
      data-refreshing={refreshing || undefined}
    >
      {refreshing ? (
        <p className="console-freshness" role="status">
          {label}
        </p>
      ) : null}
      {children}
    </section>
  )
}

export type PermissionStateProps = { readonly capability: string }
export function PermissionState({ capability }: PermissionStateProps) {
  return (
    <section className="console-permission" role="status">
      <Icon name="lock" size={18} />
      <div>
        <p>This session is not permitted to read this data.</p>
        <RequiredPermission capability={capability} />
      </div>
    </section>
  )
}
