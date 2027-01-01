import { operationDeviceReturn, operationsReturnHref } from './activity-links'
import { useConsolePoll } from '../../lib/use-console-poll'
import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import {
  Link,
  useLocation,
  useNavigate,
  useParams,
  useSearchParams,
} from 'react-router'
import { Button } from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import {
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  Timestamp,
} from '../../components'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import { leftOutText } from '../../lib/left-out-macs'
import {
  createIntentKeyHolder,
  submitWithIntentKey,
} from '../../lib/intent-idempotency-key'
import {
  OperationRetryError,
  buildRetryOperationRequest,
  campaignPresentation,
  canCancelOperation,
  canRetryOperation,
  collectRetryableOperationTargets,
  operationErrorMessage,
  operationRetryErrorMessage,
  retryOperationActionLabel,
  retryOperationBreakdown,
} from './operation-presentation'
import {
  canonicalUUID,
  createOperationsApiClient,
  operationTargetFiltersFromSearchParams,
  operationTargetFiltersToSearchParams,
  type OperationDetailV1,
  type OperationTargetListFilters,
  type OperationTargetListSort,
  type OperationTargetV1,
  type OperationsApiClient,
} from './operations-api'
import {
  OperationDetailActions,
  FailureSummary,
  OperationDetailPanels,
  OperationFacts,
  OperationNotFound,
  OperationStateBadge,
  OperationTargetFilters,
  OperationsPermissionDenied,
  operationLabel,
  type ViewLoadState,
} from './operation-view'
import { listFailure } from './list-query-state'
import { downloadVisibleCSV } from './operations-surface-utils'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { mergePolledFirstPage } from '../../lib/poll-refresh'
import './operations.css'

type RetryDialogTarget =
  | { readonly kind: 'all' }
  | { readonly kind: 'single'; readonly target: OperationTargetV1 }

export function OperationDetailPage({
  api: providedApi,
}: { readonly api?: OperationsApiClient } = {}) {
  const { operationId } = useParams()
  const { state: navigationState } = useLocation()
  const navigate = useNavigate()
  const [parameters, setParameters] = useSearchParams()
  const { hasCapability } = useCapabilities()
  const api = useMemo(
    () => providedApi ?? createOperationsApiClient(),
    [providedApi],
  )
  const mayRead = hasCapability('operations.read')
  const mayCreate = hasCapability('operations.create')
  const mayCancel = hasCapability('operations.cancel')
  const [state, setState] = useState<ViewLoadState>('loading')
  const [operation, setOperation] = useState<OperationDetailV1 | null>(null)
  const operationRef = useRef<OperationDetailV1 | null>(null)
  const operationIdentityRef = useRef<string | null>(null)
  const targetsExtended = useRef(false)
  // A load failure is on screen: the next good read clears it, though a
  // cancellation notice is not one.
  const refreshFailureShown = useRef(false)
  const [message, setMessage] = useState('')
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null)
  const targetQueryKey = parameters.toString()
  const targetFilters = useMemo(
    () =>
      operationTargetFiltersFromSearchParams(
        new URLSearchParams(targetQueryKey),
      ),
    [targetQueryKey],
  )
  const [targetLoading, setTargetLoading] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [retryDialog, setRetryDialog] = useState<RetryDialogTarget | null>(null)
  const [retrying, setRetrying] = useState(false)
  const [retryError, setRetryError] = useState('')
  const retryIntentKey = useRef(createIntentKeyHolder())
  const collectedRetryTargets = useRef<readonly string[] | null>(null)
  const requestGeneration = useRef(0)
  const readsInFlight = useRef(0)
  const routeIdentity =
    operationId === undefined
      ? null
      : operationDetailResponseIdentity(operationId, targetQueryKey)
  const requestIdentity = useRef(routeIdentity)
  // A layout effect runs at commit, before any timer can fire against the new
  // route, so a poll started for the previous identity is superseded without
  // writing a ref while rendering.
  useLayoutEffect(() => {
    if (requestIdentity.current === routeIdentity) return
    requestIdentity.current = routeIdentity
    requestGeneration.current++
  }, [routeIdentity])
  const cancellationGeneration = useRef(0)

  const load = useCallback(
    async (
      nextFilters: OperationTargetListFilters = targetFilters,
      requestedMode: 'replace' | 'append' | 'poll' = 'replace',
      options?: ConsoleReadOptions,
    ) => {
      if (!mayRead || operationId === undefined) return
      const activeIdentity = operationDetailResponseIdentity(
        operationId,
        targetQueryKey,
      )
      if (
        requestedMode === 'poll' &&
        (readsInFlight.current > 0 ||
          requestIdentity.current !== activeIdentity)
      )
        return
      // The timer has nothing to merge into while no response has loaded for
      // this route (a failed first load), so it retries as a foreground read.
      const mode =
        requestedMode === 'poll' &&
        operationIdentityRef.current !== activeIdentity
          ? 'replace'
          : requestedMode
      const request = ++requestGeneration.current
      readsInFlight.current++
      // A new target filter keeps the operation on screen, marked busy, until
      // its first page arrives; only another operation starts from a skeleton.
      const retainedOperation = retainOperationForRoute(
        operationRef.current,
        operationId,
      )
      operationRef.current = retainedOperation
      if (mode === 'replace') setOperation(retainedOperation)
      if (mode === 'append') setTargetLoading(true)
      else if (mode === 'replace') setState('loading')
      if (mode !== 'poll') setMessage('')
      try {
        let next = await api.getOperation(operationId, nextFilters, options)
        if (request !== requestGeneration.current) return
        const current =
          operationIdentityRef.current === activeIdentity
            ? operationRef.current
            : null
        // Polling stops once the operation settles, so retained later-page
        // outcomes would never refresh: take the authoritative first page.
        const settled = next.state === 'terminal' || next.state === 'cancelled'
        // An append that is the first response to see the operation settle
        // would merge the new page into first-page outcomes read while it was
        // still running, and polling stops after it. Take the first page again
        // instead, with its own cursor.
        const settledByAppend =
          mode === 'append' &&
          settled &&
          current !== null &&
          current.state !== 'terminal' &&
          current.state !== 'cancelled'
        if (settledByAppend) {
          next = await api.getOperation(operationId, {
            ...nextFilters,
            cursor: undefined,
          })
          if (request !== requestGeneration.current) return
        }
        const polled =
          mode === 'poll' && current !== null
            ? mergePolledFirstPage(
                current.targets,
                next.targets,
                (item) => item.endpointId,
                targetsExtended.current,
                settled,
              )
            : null
        const value =
          mode === 'append' && current !== null && !settledByAppend
            ? {
                ...next,
                targets: mergeTargets(current.targets, next.targets),
              }
            : polled !== null && current !== null
              ? {
                  ...next,
                  targets: polled.items,
                  nextCursor: polled.keepCursor
                    ? current.nextCursor
                    : next.nextCursor,
                }
              : next
        operationIdentityRef.current = activeIdentity
        operationRef.current = value
        if (mode === 'append' && !settledByAppend)
          targetsExtended.current = true
        else if (
          mode === 'replace' ||
          settledByAppend ||
          (mode === 'poll' && settled)
        )
          targetsExtended.current = false
        setOperation(value)
        setState('ready')
        setFailure(null)
        if (refreshFailureShown.current) {
          refreshFailureShown.current = false
          setMessage('')
        }
        setLastUpdated(new Date())
      } catch (error) {
        if (request !== requestGeneration.current) return
        if (
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 404 &&
          mode !== 'append'
        ) {
          operationRef.current = null
          setOperation(null)
          setState('not-found')
          return
        }
        const cause =
          error instanceof ConsoleAPIError
            ? consoleAPIErrorMessage(error, 'read')
            : 'Unexpected client failure.'
        refreshFailureShown.current = true
        if (
          mode === 'append' &&
          operationIdentityRef.current === activeIdentity &&
          operationRef.current !== null
        ) {
          setState('ready')
          setMessage(
            `More target outcomes could not be loaded. ${cause} The loaded outcomes remain available; retry when ready.`,
          )
        } else if (
          operationIdentityRef.current === activeIdentity &&
          operationRef.current !== null
        ) {
          setState('ready')
          setMessage(operationRefreshFailureMessage(true, cause))
        } else {
          operationRef.current = null
          setOperation(null)
          setFailure(listFailure(error))
          setMessage('')
          setState('failed')
        }
      } finally {
        readsInFlight.current--
        if (request === requestGeneration.current) setTargetLoading(false)
      }
    },
    [api, mayRead, operationId, targetFilters, targetQueryKey],
  )

  useEffect(() => {
    void load()
    return () => {
      requestGeneration.current++
      cancellationGeneration.current++
      setCancelling(false)
      setConfirmCancel(false)
      setRetryDialog(null)
      setRetryError('')
      setRetrying(false)
      collectedRetryTargets.current = null
    }
  }, [load])

  useConsolePoll(
    (options) => load(targetFilters, 'poll', options),
    !targetLoading &&
      operation?.state !== 'terminal' &&
      operation?.state !== 'cancelled' &&
      !cancelling &&
      !retrying,
  )

  if (!mayRead) return <OperationsPermissionDenied title="Operation detail" />
  const origin: unknown = navigationState
  const displayedOperation =
    operationId === undefined
      ? null
      : retainOperationForRoute(operation, operationId)
  const campaign = displayedOperation?.campaign
  const auditQuery =
    hasCapability('audit.read') &&
    origin !== null &&
    typeof origin === 'object' &&
    'auditTimelineQuery' in origin &&
    typeof origin.auditTimelineQuery === 'string'
      ? new URLSearchParams(origin.auditTimelineQuery)
      : null
  // An operation's own record names its campaign. The URL only carries
  // the view and queue position to restore after visiting a device.
  const campaignView = parameters.get('campaignView')
  const hasCampaignView = campaignView === 'failed' || campaignView === 'all'
  const pendingCampaignId =
    displayedOperation === null &&
    origin !== null &&
    typeof origin === 'object' &&
    'campaignId' in origin &&
    canonicalUUID(origin.campaignId)
      ? origin.campaignId
      : undefined
  const campaignId = hasCampaignView
    ? (campaign?.campaignId ?? pendingCampaignId)
    : undefined
  const fromCampaign = campaignId !== undefined
  const campaignCursor = parameters.get('campaignCursor')
  const campaignQuery = new URLSearchParams()
  if (fromCampaign) {
    if (campaignView === 'failed') campaignQuery.set('failed', '1')
    if (canonicalUUID(campaignCursor))
      campaignQuery.set('cursor', campaignCursor)
  }
  const returnDestination =
    auditQuery !== null ? 'Audit log' : campaignId ? 'campaign' : 'Operations'
  const returnLink = (
    <Link
      aria-label={`Back to ${returnDestination}`}
      className={`${actionClassName({ variant: 'link', size: 'sm' })} operations-page__back-link`}
      data-slot="button"
      state={campaignId ? navigationState : undefined}
      to={
        auditQuery !== null
          ? consoleHref('audit-export', undefined, auditQuery)
          : campaignId
            ? consoleHref('campaign-detail', { campaignId }, campaignQuery)
            : operationsReturnHref(navigationState)
      }
    >
      <span aria-hidden="true">←</span> {returnDestination}
    </Link>
  )
  if (operationId === undefined)
    return <OperationNotFound returnLink={returnLink} />
  if (state === 'loading' && displayedOperation === null)
    return (
      <DetailPage
        eyebrow="Activity"
        title="Operation detail"
        actions={returnLink}
      >
        <DataLoadingState label="Loading operation" />
      </DetailPage>
    )
  if (state === 'not-found')
    return <OperationNotFound returnLink={returnLink} />
  if (state === 'failed' || displayedOperation === null)
    return (
      <DetailPage
        eyebrow="Activity"
        title="Operation detail"
        actions={returnLink}
      >
        <DataErrorState
          subject="operation"
          failure={failure ?? undefined}
          capability="operations.read"
          unchanged="Nothing on the server was changed."
          action={
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void load()}
            >
              Try again
            </Button>
          }
        />
      </DetailPage>
    )

  const loadedOperation = displayedOperation
  const showCancel = mayCancel && canCancelOperation(loadedOperation)
  const showRetry = mayCreate && canRetryOperation(loadedOperation)
  const retryableCount =
    loadedOperation.targetCounts.failed + loadedOperation.targetCounts.expired
  const busy = state === 'loading' || cancelling || retrying || targetLoading
  const retriedFromOperationId =
    origin !== null &&
    typeof origin === 'object' &&
    'retriedFromOperationId' in origin &&
    typeof origin.retriedFromOperationId === 'string' &&
    origin.retriedFromOperationId !== loadedOperation.operationId
      ? origin.retriedFromOperationId
      : null
  const createdLeftOut =
    origin !== null &&
    typeof origin === 'object' &&
    'createdLeftOut' in origin &&
    typeof origin.createdLeftOut === 'string'
      ? origin.createdLeftOut
      : null
  const targetSort = {
    key: targetFilters.sort ?? 'endpointId',
    direction:
      (targetFilters.direction ?? 'asc') === 'asc'
        ? ('ascending' as const)
        : ('descending' as const),
  }

  function openRetryDialog(target: RetryDialogTarget) {
    if (!mayCreate || !canRetryOperation(loadedOperation) || busy) return
    retryIntentKey.current = createIntentKeyHolder()
    collectedRetryTargets.current = null
    setRetryError('')
    setRetryDialog(target)
  }

  async function confirmRetry() {
    if (!mayCreate || retryDialog === null || retrying) return
    const dialogTarget = retryDialog
    const sourceOperation = loadedOperation
    const operationRequest = requestGeneration.current
    const sourceID = sourceOperation.operationId
    setRetrying(true)
    setRetryError('')
    try {
      const endpointIds =
        dialogTarget.kind === 'single'
          ? [dialogTarget.target.endpointId]
          : (collectedRetryTargets.current ??
            (await collectRetryableOperationTargets(api, sourceOperation)))
      if (endpointIds.length === 0)
        throw new OperationRetryError(
          'No failed or expired targets remain to retry.',
        )
      if (dialogTarget.kind === 'all')
        collectedRetryTargets.current = endpointIds
      const body = buildRetryOperationRequest(
        sourceOperation.operation,
        endpointIds,
      )
      const created = await submitWithIntentKey(
        retryIntentKey.current,
        JSON.stringify(body),
        (key) => api.createOperation(body, key),
      )
      if (
        requestGeneration.current !== operationRequest ||
        operationRef.current?.operationId !== sourceID
      )
        return
      setRetryDialog(null)
      const baseState =
        navigationState !== null && typeof navigationState === 'object'
          ? navigationState
          : {}
      const leftOutNotice = leftOutText(created.leftOut)
      void navigate(
        `/activity/operations/${encodeURIComponent(created.operationId)}`,
        {
          state: {
            ...baseState,
            retriedFromOperationId: sourceID,
            ...(leftOutNotice === null
              ? {}
              : { createdLeftOut: leftOutNotice }),
          },
        },
      )
    } catch (error) {
      if (
        requestGeneration.current !== operationRequest ||
        operationRef.current?.operationId !== sourceID
      )
        return
      setRetryError(
        operationRetryErrorMessage(error, sourceOperation.operation),
      )
    } finally {
      setRetrying(false)
    }
  }

  async function cancel() {
    if (!mayCancel || !canCancelOperation(loadedOperation)) return
    const cancellation = ++cancellationGeneration.current
    const operationRequest = requestGeneration.current
    const cancelledOperationID = loadedOperation.operationId
    setCancelling(true)
    setMessage('')
    refreshFailureShown.current = false
    try {
      const cancelled = await api.cancelOperation(loadedOperation.operationId)
      if (
        !shouldApplyOperationCancellation(
          cancellation,
          cancellationGeneration.current,
          operationRequest,
          requestGeneration.current,
          cancelledOperationID,
          operationRef.current?.operationId,
        )
      )
        return
      requestGeneration.current++
      operationRef.current = cancelled
      setOperation(cancelled)
      setLastUpdated(new Date())
      const filters = { sort: 'endpointId', direction: 'asc' } as const
      applyTargetFilters(filters)
      setConfirmCancel(false)
      setMessage('Cancellation was recorded.')
    } catch (error) {
      if (
        !shouldApplyOperationCancellation(
          cancellation,
          cancellationGeneration.current,
          operationRequest,
          requestGeneration.current,
          cancelledOperationID,
          operationRef.current?.operationId,
        )
      )
        return
      setConfirmCancel(false)
      setMessage(operationErrorMessage(error, 'cancel'))
    } finally {
      if (cancellation === cancellationGeneration.current) setCancelling(false)
    }
  }

  function operationViewQuery(filters: OperationTargetListFilters) {
    const query = operationTargetFiltersToSearchParams(filters)
    if (fromCampaign && hasCampaignView) {
      query.set('campaignView', campaignView)
      if (canonicalUUID(campaignCursor))
        query.set('campaignCursor', campaignCursor)
    }
    return query
  }

  function applyTargetFilters(filters: OperationTargetListFilters) {
    setParameters(operationViewQuery(filters), {
      state: navigationState,
      preventScrollReset: true,
    })
  }

  const deviceReturnTo = consoleHref(
    'operation-detail',
    { operationId: loadedOperation.operationId },
    operationViewQuery({
      ...targetFilters,
      sort: parameters.has('sort') ? targetFilters.sort : undefined,
      direction: parameters.has('direction')
        ? targetFilters.direction
        : undefined,
    }),
  )

  return (
    <>
      <DetailPage
        eyebrow="Activity"
        title="Operation detail"
        description={
          <span className="operations-page__detail-description">
            <span>
              {operationLabel(loadedOperation.operation.kind)}{' '}
              <span className="ui-machine-value">
                {loadedOperation.operation.target.identity}
              </span>
            </span>
            <OperationStateBadge
              operation={loadedOperation}
              showPrefix={false}
            />
            {campaign === undefined ? null : (
              <Link
                className="operations-page__link"
                state={fromCampaign ? navigationState : undefined}
                to={consoleHref(
                  'campaign-detail',
                  { campaignId: campaign.campaignId },
                  fromCampaign ? campaignQuery : undefined,
                )}
              >
                {campaignPresentation(campaign)}
              </Link>
            )}
          </span>
        }
        about={
          <p>
            Target outcomes show what the operation service recorded. An
            acknowledgement confirms receipt by the device agent. Open the
            device software inventory to check what was observed on the device.
          </p>
        }
        actions={
          <>
            {returnLink}
            <OperationDetailActions
              operation={loadedOperation}
              canCancel={mayCancel}
              canRetry={mayCreate}
              busy={busy}
              onRefresh={() => void load()}
              onRetryFailed={() => {
                if (showRetry) openRetryDialog({ kind: 'all' })
              }}
              onCancel={() => {
                if (showCancel) setConfirmCancel(true)
              }}
            />
          </>
        }
      >
        {retriedFromOperationId === null ? null : (
          <p className="operations-page__status" role="status">
            Operation recorded from retry of{' '}
            <Link
              to={`/activity/operations/${encodeURIComponent(retriedFromOperationId)}`}
            >
              {retriedFromOperationId}
            </Link>
            .{createdLeftOut === null ? '' : ` ${createdLeftOut}`}
          </p>
        )}
        <div className="operations-page__receipt-row">
          {lastUpdated === null ? null : (
            <p className="operations-page__status" role="status">
              Outcomes last read{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: lastUpdated.toISOString() }}
              />
              {busy ? ' · Refreshing' : ''}
              {(loadedOperation.state === 'terminal' ||
                loadedOperation.state === 'cancelled') &&
                ' · Updates stopped because the operation has ended.'}
            </p>
          )}
          <details className="operations-page__receipt">
            <summary>Operation record and CSV</summary>
            <div className="operations-page__receipt-content">
              <OperationFacts operation={loadedOperation} />
              <Button
                type="button"
                variant="outline"
                disabled={busy || loadedOperation.targets.length === 0}
                aria-describedby="operation-target-export-scope"
                onClick={() =>
                  downloadVisibleCSV(
                    `operation-${loadedOperation.operationId}-targets.csv`,
                    ['Endpoint ID', 'State', 'Attempts', 'Disposition'],
                    loadedOperation.targets.map((target) => [
                      target.endpointId,
                      target.state,
                      target.attemptCount,
                      target.terminalDisposition,
                    ]),
                  )
                }
              >
                Download visible CSV
              </Button>
              <span
                id="operation-target-export-scope"
                className="operations-page__muted"
              >
                Loaded targets only: device ID, state, attempts and disposition.
                Not diagnostic output.
              </span>
            </div>
          </details>
        </div>
        {message ? (
          <p
            className="operations-page__status"
            role={message === 'Cancellation was recorded.' ? 'status' : 'alert'}
            aria-live="polite"
          >
            {message}
          </p>
        ) : null}
        <OperationDetailPanels
          operation={loadedOperation}
          mayReadFleet={hasCapability('fleet.read')}
          deviceReturn={operationDeviceReturn(
            deviceReturnTo,
            navigationState,
            hasCapability('audit.read'),
          )}
          canRetry={mayCreate}
          targetSort={targetSort}
          targetBusy={targetLoading || state === 'loading'}
          retryBusy={cancelling || retrying}
          targetControls={
            <OperationTargetFilters
              filters={targetFilters}
              busy={busy}
              onApply={applyTargetFilters}
            />
          }
          onTargetSortChange={(next) => {
            const filters: OperationTargetListFilters = {
              ...targetFilters,
              sort: next.key as OperationTargetListSort,
              direction: next.direction === 'ascending' ? 'asc' : 'desc',
            }
            applyTargetFilters(filters)
          }}
          onRetryTarget={(target) => {
            if (showRetry) openRetryDialog({ kind: 'single', target })
          }}
        />
        {loadedOperation.nextCursor === null ? null : (
          <Button
            type="button"
            variant="outline"
            onClick={() =>
              void load(
                {
                  ...targetFilters,
                  cursor: loadedOperation.nextCursor ?? undefined,
                },
                'append',
              )
            }
            disabled={operationTargetPagingDisabled(state, targetLoading)}
          >
            {targetLoading ? 'Loading more targets…' : 'Load more targets'}
          </Button>
        )}
      </DetailPage>
      <ConfirmWithBlastRadius
        open={confirmCancel}
        title="Cancel operation"
        actionLabel={cancelling ? 'Cancelling…' : 'Cancel operation'}
        object={{
          kind: 'Operation',
          name:
            operationLabel(loadedOperation.operation.kind) +
            ' ' +
            loadedOperation.operation.target.identity,
        }}
        blastRadius="Every target in this operation that has not started."
        impact={{
          kind: 'fleet-change',
          description:
            'Targets already in progress remain governed by their current operation state.',
        }}
        busy={cancelling}
        onCancel={() => setConfirmCancel(false)}
        onConfirm={() => void cancel()}
      />
      <ConfirmWithBlastRadius
        open={retryDialog !== null}
        title={
          retryDialog?.kind === 'single'
            ? 'Retry operation on device'
            : retryOperationActionLabel(loadedOperation.targetCounts)
        }
        actionLabel={retrying ? 'Retrying…' : 'Retry operation'}
        object={{
          kind: `${loadedOperation.operation.target.kind === 'cask' ? 'Cask' : 'Formula'} ${operationLabel(loadedOperation.operation.kind).toLowerCase()}`,
          name: loadedOperation.operation.target.identity,
        }}
        blastRadius={
          retryDialog?.kind === 'single'
            ? `Device ${retryDialog.target.endpointName ?? retryDialog.target.endpointId} from operation ${loadedOperation.operation.target.identity}.`
            : `${retryableCount.toLocaleString('en-GB')} ${retryableCount === 1 ? 'device' : 'devices'} (${retryOperationBreakdown(loadedOperation.targetCounts)}) from operation ${loadedOperation.operation.target.identity}. Succeeded, cancelled, and authority-revoked targets are left out.`
        }
        impact={{
          kind: 'fleet-change',
          description:
            'caskUpgradePolicy' in loadedOperation.operation
              ? `Creates a new operation with the same command, package, and cask upgrade policy (${loadedOperation.operation.caskUpgradePolicy}).`
              : 'Creates a new operation with the same command and package for only the chosen devices.',
        }}
        busy={retrying}
        onCancel={() => {
          if (!retrying) {
            setRetryDialog(null)
            setRetryError('')
          }
        }}
        onConfirm={() => void confirmRetry()}
      >
        <FailureSummary
          groups={
            retryDialog?.kind === 'single'
              ? retryDialog.target.failureCause
                ? [{ ...retryDialog.target.failureCause, count: 1 }]
                : []
              : loadedOperation.failureGroups
          }
          kind={loadedOperation.operation.target.kind}
          canRetry
        />
        {retryError === '' ? null : (
          <p className="operations-page__status" role="alert">
            {retryError}
          </p>
        )}
      </ConfirmWithBlastRadius>
    </>
  )
}

/**
 * More targets can load only against the response the cursor came from. While
 * a replacement read (a new target filter or sort) is in flight the retained
 * operation still carries the previous query's cursor, which the server
 * rejects for another query.
 */
export function operationTargetPagingDisabled(
  state: ViewLoadState,
  targetLoading: boolean,
): boolean {
  return targetLoading || state === 'loading'
}

export { operationsReturnHref } from './activity-links'

export function retainOperationForRoute(
  operation: OperationDetailV1 | null,
  operationId: string,
): OperationDetailV1 | null {
  return operation?.operationId === operationId ? operation : null
}

export function operationDetailResponseIdentity(
  operationId: string,
  targetQueryKey: string,
): string {
  return `${operationId}\u0000${targetQueryKey}`
}

export function operationRefreshFailureMessage(
  hasDisplayedOperation: boolean,
  cause: string,
): string {
  if (hasDisplayedOperation)
    return `Operation refresh could not be completed. ${cause} The operation and target outcomes already shown remain available; retry when ready.`
  return `The operation could not be loaded. ${cause} Try again.`
}

export function shouldApplyOperationCancellation(
  cancellation: number,
  currentCancellation: number,
  operationRequest: number,
  currentOperationRequest: number,
  expectedOperationID: string,
  currentOperationID: string | undefined,
): boolean {
  return (
    cancellation === currentCancellation &&
    operationRequest === currentOperationRequest &&
    expectedOperationID === currentOperationID
  )
}

function mergeTargets(
  current: readonly OperationDetailV1['targets'][number][],
  next: readonly OperationDetailV1['targets'][number][],
): readonly OperationDetailV1['targets'][number][] {
  const byEndpointID = new Map(
    current.map((target) => [target.endpointId, target]),
  )
  for (const target of next) byEndpointID.set(target.endpointId, target)
  return [...byEndpointID.values()]
}
