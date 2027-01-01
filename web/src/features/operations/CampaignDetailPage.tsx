import { Timestamp } from '../../components/timestamp'
import { useConsolePoll } from '../../lib/use-console-poll'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useParams, useSearchParams } from 'react-router'
import { Button } from '@m7kni/ui'
import { actionClassName } from '../../components/action-class-name'
import {
  ConfirmWithBlastRadius,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  Table,
} from '../../components'
import { operationsReturnHref } from './activity-links'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { leftOutText } from '../../lib/left-out-macs'
import { skippedTargetsNotice } from '../../lib/skipped-targets'
import {
  canonicalUUID,
  createOperationsApiClient,
  type CampaignV1,
  type OperationsApiClient,
} from './operations-api'
import {
  OperationStateBadge,
  OperationsPermissionDenied,
  operationLabel,
} from './operation-view'
import { caskUpgradePolicyLabel } from './operation-presentation'
import { listFailure } from './list-query-state'
import './operations.css'

function CampaignReturnLinks() {
  const { state: navigationState } = useLocation()
  const [parameters] = useSearchParams()
  const list = new URLSearchParams({ list: 'campaigns' })
  const cursor = parameters.get('cursor')
  if (cursor) list.set('cursor', cursor)
  return (
    <>
      <Link
        className={actionClassName({ variant: 'link' })}
        data-slot="button"
        to={operationsReturnHref(navigationState)}
      >
        Back to Operations
      </Link>
      <Link to={consoleHref('operations', undefined, list)}>All campaigns</Link>
    </>
  )
}

export function CampaignDetailPage({
  client,
}: {
  readonly client?: OperationsApiClient
}) {
  const { campaignId = '' } = useParams()
  const session = useCapabilities()
  const api = useMemo(() => client ?? createOperationsApiClient(), [client])
  const mayRead = session.hasCapability('operations.read')
  const mayCancel = session.hasCapability('operations.cancel')
  const [campaign, setCampaign] = useState<CampaignV1 | null>(null)
  const [failure, setFailure] = useState<ReturnType<typeof listFailure> | null>(
    null,
  )
  const [lastRead, setLastRead] = useState<Date | null>(null)
  const [message, setMessage] = useState('')
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [confirmStopRemaining, setConfirmStopRemaining] = useState(false)
  const [stoppingRemaining, setStoppingRemaining] = useState(false)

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
            setLastRead(new Date())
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
  const mutating = cancelling || stoppingRemaining
  const canAct = shown !== null && !finished && shown.state !== 'stopping'

  useConsolePoll(
    (options) => (readsInFlight.current === 0 ? load(options) : undefined),
    !finished,
  )

  if (!mayRead) return <OperationsPermissionDenied title="Campaign detail" />

  const returnLink = <CampaignReturnLinks />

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

  async function stopRemaining() {
    setStoppingRemaining(true)
    setMessage('')
    try {
      const stopped = await api.stopRemainingCampaignBatches(campaignId)
      requestGeneration.current++
      setCampaign(stopped)
      setFailure(null)
      setMessage(
        stopped.state === 'stopping'
          ? 'Remaining batches were stopped. Devices already upgrading will finish and no new batch will start.'
          : 'Remaining batches were stopped and the campaign has ended.',
      )
    } catch (error) {
      setMessage(campaignStopRemainingFailure(error))
    } finally {
      setStoppingRemaining(false)
      setConfirmStopRemaining(false)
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

            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => void load()}
            >
              Refresh
            </Button>
            {canAct ? (
              <>
                <Button
                  type="button"
                  variant="outline"
                  disabled={!mayCancel || mutating}
                  onClick={() => setConfirmStopRemaining(true)}
                >
                  Stop remaining batches
                </Button>
                <Button
                  type="button"
                  variant="destructive"
                  disabled={!mayCancel || mutating}
                  onClick={() => setConfirmCancel(true)}
                >
                  Cancel campaign
                </Button>
              </>
            ) : null}
          </>
        }
      >
        {lastRead && (
          <p>
            Last read{' '}
            <Timestamp
              value={{ kind: 'rfc3339', value: lastRead.toISOString() }}
            />
            . {finished && 'Updates stopped because the campaign has ended.'}
          </p>
        )}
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
        <CampaignProgress
          campaign={shown}
          canOpenDevices={consoleLinkVisible('fleet-device', session)}
        />
      </DetailPage>
      <ConfirmWithBlastRadius
        open={confirmCancel}
        title="Cancel campaign"
        actionLabel={cancelling ? 'Cancelling…' : 'Cancel campaign'}
        object={{ kind: 'Campaign', name: shown.campaignId }}
        blastRadius={`All ${deviceCountText(shown.targetTotal)} in this campaign if none have started yet.`}
        impact={{
          kind: 'fleet-change',
          description:
            'All-or-nothing cancellation. Refused if any device is already running. To cancel waiting devices while running devices finish, use Stop remaining batches instead.',
        }}
        busy={cancelling}
        onCancel={() => setConfirmCancel(false)}
        onConfirm={() => void cancel()}
      />
      <ConfirmWithBlastRadius
        open={confirmStopRemaining}
        title="Stop remaining batches"
        actionLabel={stoppingRemaining ? 'Stopping…' : 'Stop remaining batches'}
        object={{ kind: 'Campaign', name: shown.campaignId }}
        blastRadius={`Every waiting device out of ${deviceCountText(shown.targetTotal)} and any later stages.`}
        impact={{
          kind: 'fleet-change',
          description:
            'Devices already upgrading finish. Waiting devices are cancelled and no new batch starts.',
        }}
        busy={stoppingRemaining}
        onCancel={() => setConfirmStopRemaining(false)}
        onConfirm={() => void stopRemaining()}
      />
    </>
  )
}

const eligibleDevicePreviewLimit = 50

export function CampaignProgress({
  campaign,
  canOpenDevices,
}: {
  readonly campaign: CampaignV1
  readonly canOpenDevices: boolean
}) {
  const [parameters, setParameters] = useSearchParams()
  const { state: navigationState } = useLocation()
  const failedOnly = parameters.get('failed') === '1'
  const campaignCursor = parameters.get('cursor')
  const batches = failedOnly
    ? campaign.children.filter((child) => child.targetCounts.failed > 0)
    : campaign.children
  const counts = campaign.targetCounts
  const skipped = skippedTargetsNotice(campaign.targetGroup?.skippedTargets)
  const leftOut = leftOutText(campaign.leftOut)
  const shownTargets = campaign.targets.slice(0, eligibleDevicePreviewLimit)
  const hiddenTargets = campaign.targets.length - shownTargets.length
  return (
    <div className="operations-page__target-summary">
      <p>
        {operationLabel(campaign.operation.kind)}{' '}
        <code>{campaign.operation.target.identity}</code> on{' '}
        {deviceCountText(campaign.targetTotal)}
        {campaign.targetGroup === undefined
          ? ''
          : ` from the group ${campaign.targetGroup.name}`}
        .{' '}
        {'caskUpgradePolicy' in campaign.operation
          ? `Cask upgrade mode: ${caskUpgradePolicyLabel(campaign.operation.caskUpgradePolicy)}. `
          : ''}
        State: {campaignStateText[campaign.state]}.
      </p>
      {campaign.state === 'stopping' ? (
        <p className="operations-page__status" role="status">
          Remaining batches were stopped. Devices already running will finish
          and no new batch will start.
        </p>
      ) : null}
      <p>
        <strong>
          {counts.succeeded} succeeded · {counts.failed} failed
        </strong>{' '}
        · {counts.pending + counts.queued + counts.offered} waiting ·{' '}
        {counts.acknowledged + counts.running} in progress · {counts.cancelled}{' '}
        cancelled · {counts.expired} expired · {counts.targetAuthorityRevoked}{' '}
        authority revoked
      </p>
      {skipped === '' ? null : <p>{skipped}</p>}
      {leftOut === null ? null : <p>{leftOut}</p>}
      {shownTargets.length === 0 ? null : (
        <details>
          <summary>
            Eligible devices ({deviceCountText(campaign.targetTotal)})
          </summary>
          <ul>
            {shownTargets.map((target) => (
              <li key={target.endpointId}>
                {canOpenDevices ? (
                  <Link
                    to={consoleHref('fleet-device', {
                      deviceId: target.endpointId,
                    })}
                  >
                    <code>{target.endpointId}</code>
                  </Link>
                ) : (
                  <code>{target.endpointId}</code>
                )}{' '}
                (stage {target.stageNumber})
              </li>
            ))}
          </ul>
          {hiddenTargets > 0 ? (
            <p>
              Showing the first {shownTargets.length.toLocaleString('en-GB')} of{' '}
              {campaign.targets.length.toLocaleString('en-GB')} eligible
              devices. Open each batch below for full device outcomes.
            </p>
          ) : null}
        </details>
      )}
      <h2>Batches</h2>
      <label>
        <input
          type="checkbox"
          checked={failedOnly}
          onChange={(event) => {
            const next = new URLSearchParams(parameters)
            if (event.target.checked) next.set('failed', '1')
            else next.delete('failed')
            setParameters(next, { state: navigationState })
          }}
        />{' '}
        Failed only
      </label>
      {counts.failed > 0 && (
        <p>
          Open a batch to inspect device outcomes and recorded evidence. Select
          Failed only to focus on failed targets before deciding whether to
          retry.
        </p>
      )}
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
                <Link
                  to={consoleHref(
                    'operation-detail',
                    { operationId: child.operationId },
                    {
                      state: failedOnly ? 'failed' : undefined,
                      campaignView: failedOnly ? 'failed' : 'all',
                      campaignCursor: canonicalUUID(campaignCursor)
                        ? campaignCursor
                        : undefined,
                    },
                  )}
                  state={{
                    ...navigationState,
                    campaignId: campaign.campaignId,
                  }}
                >
                  Stage {child.stageNumber}, batch {child.batchNumber}
                </Link>
              ),
            },
            {
              key: 'state',
              header: 'State',
              render: (child) => <OperationStateBadge operation={child} />,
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
  stopping: 'Stopping remaining batches',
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
    return 'This campaign could not be cancelled because its state changed or a device is already running. Use Stop remaining batches to stop waiting devices while running devices finish.'
  return `The campaign was not cancelled. ${consoleAPIErrorMessage(error)}`
}

function campaignStopRemainingFailure(error: unknown): string {
  if (!(error instanceof ConsoleAPIError))
    return 'Remaining batches were not stopped. Unexpected client failure.'
  if (error.cause.kind === 'http-status' && error.cause.status === 409)
    return 'Remaining batches could not be stopped because the campaign state changed.'
  return `Remaining batches were not stopped. ${consoleAPIErrorMessage(error)}`
}
