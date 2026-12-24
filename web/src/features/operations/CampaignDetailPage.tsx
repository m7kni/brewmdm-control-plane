import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useParams } from 'react-router'
import { Button } from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import {
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  Table,
} from '../../components'
import { SegmentedMeter } from '../../components/segmented-meter'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { leftOutText } from '../../lib/left-out-macs'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import {
  createOperationsApiClient,
  type CampaignV1,
  type OperationsApiClient,
} from './operations-api'
import {
  OperationsPermissionDenied,
  operationLabel,
  operationMeterCounts,
} from './operation-view'
import { operationStatePresentation } from './operation-presentation'
import { listFailure } from './list-query-state'
import './operations.css'

export function CampaignDetailPage({
  client,
}: {
  readonly client?: OperationsApiClient
}) {
  const { campaignId = '' } = useParams()
  const { hasCapability } = useCapabilities()
  const api = useMemo(() => client ?? createOperationsApiClient(), [client])
  const mayRead = hasCapability('operations.read')
  const mayCancel = hasCapability('operations.cancel')
  const [campaign, setCampaign] = useState<CampaignV1 | null>(null)
  const [failure, setFailure] = useState<ReturnType<typeof listFailure> | null>(
    null,
  )
  const [message, setMessage] = useState('')
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelling, setCancelling] = useState(false)

  // Only the newest answer is shown: a read that a later read or a cancel
  // overtook is dropped.
  const requestGeneration = useRef(0)
  const readsInFlight = useRef(0)
  const load = useCallback(
    (options?: ConsoleReadOptions) => {
      if (!mayRead) return Promise.resolve()
      const request = ++requestGeneration.current
      readsInFlight.current++
      return api
        .getCampaign(campaignId, options)
        .then(
          (next) => {
            if (request !== requestGeneration.current) return
            setCampaign(next)
            setFailure(null)
          },
          (error: unknown) => {
            if (request === requestGeneration.current)
              setFailure(listFailure(error))
          },
        )
        .finally(() => {
          readsInFlight.current--
        })
    },
    [api, campaignId, mayRead],
  )

  useEffect(() => {
    void load()
  }, [load])

  // Another route can reuse this component, so never show the last campaign.
  const shown = campaign?.campaignId === campaignId ? campaign : null
  const finished = shown?.state === 'completed' || shown?.state === 'cancelled'

  useEffect(() => {
    if (finished) return
    const refreshWhenVisible = (options?: ConsoleReadOptions) => {
      if (!document.hidden && readsInFlight.current === 0) void load(options)
    }
    const refreshOnVisibility = () => refreshWhenVisible()
    const timer = window.setInterval(
      () => refreshWhenVisible({ background: true }),
      30_000,
    )
    document.addEventListener('visibilitychange', refreshOnVisibility)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refreshOnVisibility)
    }
  }, [load, finished])

  if (!mayRead) return <OperationsPermissionDenied title="Campaign detail" />

  const returnLink = (
    <Link
      className={actionClassName({ variant: 'link' })}
      data-slot="button"
      to="/activity"
    >
      Back to Operations
    </Link>
  )

  if (shown === null)
    return (
      <DetailPage
        eyebrow="Activity"
        title="Campaign detail"
        actions={returnLink}
      >
        {failure === null ? (
          <DataLoadingState label="Loading campaign" />
        ) : (
          <DataErrorState
            subject="campaign"
            failure={failure}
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
        )}
      </DetailPage>
    )

  async function cancel() {
    setCancelling(true)
    setMessage('')
    try {
      const cancelled = await api.cancelCampaign(campaignId)
      requestGeneration.current++
      setCampaign(cancelled)
      setFailure(null)
      setMessage('Cancellation was recorded.')
    } catch (error) {
      setMessage(campaignCancelFailure(error))
    } finally {
      setCancelling(false)
      setConfirmCancel(false)
    }
  }

  return (
    <>
      <DetailPage
        eyebrow="Activity"
        title="Campaign detail"
        description="One action sent to many devices, in batches. Each batch holds the outcomes for its devices."
        actions={
          <>
            {returnLink}
            <Link to="/activity?list=campaigns">All campaigns</Link>
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void load()}
            >
              Refresh
            </Button>
            {finished ? null : (
              <Button
                type="button"
                variant="destructive"
                disabled={!mayCancel || cancelling}
                onClick={() => setConfirmCancel(true)}
              >
                Cancel campaign
              </Button>
            )}
          </>
        }
      >
        {failure === null ? null : (
          <p className="operations-page__status" role="alert">
            The campaign could not be refreshed. What is shown is from the last
            good read.
          </p>
        )}
        {message === '' ? null : (
          <p className="operations-page__status" role="status">
            {message}
          </p>
        )}
        <CampaignProgress campaign={shown} />
      </DetailPage>
      <ConfirmWithBlastRadius
        open={confirmCancel}
        title="Cancel campaign"
        actionLabel={cancelling ? 'Cancelling…' : 'Cancel campaign'}
        object={{ kind: 'Campaign', name: shown.campaignId }}
        blastRadius={`Every one of the ${deviceCountText(shown.targetTotal)} that has not started.`}
        impact={{
          kind: 'fleet-change',
          description:
            'Devices already in progress remain governed by their current state.',
        }}
        busy={cancelling}
        onCancel={() => setConfirmCancel(false)}
        onConfirm={() => void cancel()}
      />
    </>
  )
}

export function CampaignProgress({
  campaign,
}: {
  readonly campaign: CampaignV1
}) {
  const [failedOnly, setFailedOnly] = useState(false)
  const batches = failedOnly
    ? campaign.children.filter((child) => child.targetCounts.failed > 0)
    : campaign.children
  const counts = campaign.targetCounts
  const meter = operationMeterCounts(counts)
  const skipped = skippedTargetsNotice(campaign.targetGroup?.skippedTargets)
  const leftOut = leftOutText(campaign.leftOut)
  return (
    <div className="operations-page__target-summary">
      <p>
        {operationLabel(campaign.operation.kind)}{' '}
        <code>{campaign.operation.target.identity}</code> on{' '}
        {deviceCountText(campaign.targetTotal)}
        {campaign.targetGroup === undefined
          ? ''
          : ` from the group ${campaign.targetGroup.name}`}
        . State: {campaignStateText[campaign.state]}.
      </p>
      <SegmentedMeter
        label="Campaign progress"
        {...meter}
        total={meter.total + counts.pending}
      />
      <p>
        {counts.succeeded} succeeded · {counts.failed} failed ·{' '}
        {counts.pending + counts.queued + counts.offered} waiting ·{' '}
        {counts.acknowledged + counts.running} in progress · {counts.cancelled}{' '}
        cancelled · {counts.expired} expired · {counts.targetAuthorityRevoked}{' '}
        authority revoked
      </p>
      {skipped === '' ? null : <p>{skipped}</p>}
      {leftOut === null ? null : <p>{leftOut}</p>}
      <h2>Batches</h2>
      <label>
        <input
          type="checkbox"
          checked={failedOnly}
          onChange={(event) => setFailedOnly(event.target.checked)}
        />{' '}
        Failed only
      </label>
      {batches.length === 0 ? (
        <p>
          {failedOnly ? 'No batches with failed devices.' : 'No batches yet.'}
        </p>
      ) : (
        <Table
          caption="Campaign batches"
          rows={batches}
          rowKey={(child) => child.operationId}
          columns={[
            {
              key: 'batchNumber',
              header: 'Device outcomes',
              primary: true,
              render: (child) => (
                <Link to={`/activity/operations/${child.operationId}`}>
                  Stage {child.stageNumber}, batch {child.batchNumber}
                </Link>
              ),
            },
            {
              key: 'state',
              header: 'State',
              render: (child) => operationStatePresentation(child),
            },
            {
              key: 'targetCounts',
              header: 'Failed',
              render: (child) => child.targetCounts.failed,
            },
          ]}
        />
      )}
    </div>
  )
}

export const campaignStateText: Record<CampaignV1['state'], string> = {
  active: 'Active',
  'awaiting-promotion': 'Waiting for the next stage',
  halted: 'Halted',
  completed: 'Completed',
  cancelled: 'Cancelled',
}

function deviceCountText(count: number): string {
  return count === 1 ? '1 device' : `${count.toLocaleString('en-GB')} devices`
}

function campaignCancelFailure(error: unknown): string {
  if (!(error instanceof ConsoleAPIError))
    return 'The campaign was not cancelled. Unexpected client failure.'
  if (error.cause.kind === 'http-status' && error.cause.status === 409)
    return 'This campaign can no longer be cancelled because its state changed.'
  return `The campaign was not cancelled. ${consoleAPIErrorMessage(error)}`
}
