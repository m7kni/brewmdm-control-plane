import { deviceLocalTime } from '../../lib/timestamps'
import { DeviceResultsTable } from '../../components/device-results-table'
import { useEffect, useId, useRef, useState } from 'react'
import cohortLimits from '../../../../api/cohort-limits.v1.json' with { type: 'json' }
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Dialog, Field, Timestamp } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import type { LibraryItem } from './builder-client'
import { displayName } from './library-presentation'
import {
  confirmWithdrawal,
  prepareWithdrawal,
  type PreparedWithdrawal,
  type WithdrawalCounts,
  type WithdrawalReceipt,
  type WithdrawalSubmission,
} from './withdrawal-api'

const reasonLimit = cohortLimits.reasonUtf8Bytes
const reasonEncoder = new TextEncoder()
const reasonTooLong = (reason: string) =>
  reasonEncoder.encode(reason.trim()).length > reasonLimit
type State =
  | { readonly kind: 'idle' | 'loading' | 'submitting' }
  | {
      readonly kind: 'preview'
      readonly value: PreparedWithdrawal
      readonly reasons: readonly string[]
    }
  | {
      readonly kind: 'failure'
      readonly message: string
      readonly retry?: WithdrawalSubmission | 'preview'
    }
  | { readonly kind: 'done'; readonly value: WithdrawalReceipt }

function targetSummary(counts: WithdrawalCounts, devices: number): string {
  const total = counts.direct + counts.layer + counts.cohort
  return `${total} assignment ${total === 1 ? 'target' : 'targets'} across ${devices} ${devices === 1 ? 'device' : 'devices'} (${counts.direct} direct, ${counts.layer} layer, ${counts.cohort} cohort)`
}

function refusal(error: unknown, submission?: WithdrawalSubmission): State {
  const cause = error instanceof ConsoleAPIError ? error.cause : null
  if (cause?.kind === 'http-status') {
    const message = (() => {
      switch (cause.code) {
        case 'withdrawal-preview-stale':
          return 'This preview is no longer current. Preview again before confirming.'
        case 'withdrawal-layer-claim-cited':
          return 'A layer claim refers to this declaration. Remove that reference before withdrawing.'
        case 'withdrawal-target-blocked':
          return 'A target is blocked from withdrawal. No assignments were changed.'
        case 'withdrawal-code-owned':
          return 'A group assignment of this configuration comes from Git. No assignments were changed. An Owner can suspend its ownership from Group assignments on the Profiles page.'
        case 'withdrawal-removal-rights':
          return 'An enrolment does not allow profile removal. No assignments were changed.'
        case 'withdrawal-blocked-by-update-deadline':
          return 'The server did not accept the update-deadline approval. No assignments were changed. Preview again to review the current deadlines.'
        case 'withdrawal-too-large':
          return 'The server could not preview this many targets. No assignments were changed.'
        case 'invalid-withdrawal-request':
          return 'The server does not allow this configuration to be withdrawn here.'
      }
      if (cause.status === 401 || cause.status === 403)
        return 'This session cannot withdraw this configuration. No assignments were changed.'
      if (cause.status === 404)
        return 'The server could not find the configuration or preview. Preview again to check the current targets.'
      return null
    })()
    if (message !== null) return { kind: 'failure', message, retry: 'preview' }
  }
  return submission === undefined
    ? {
        kind: 'failure',
        message:
          'The withdrawal preview could not be loaded. No assignments were changed.',
        retry: 'preview',
      }
    : {
        kind: 'failure',
        message:
          'The server did not confirm the result. Retry the same withdrawal to check its outcome.',
        retry: submission,
      }
}

export function ConfigurationWithdrawal(props: {
  readonly item: LibraryItem
  readonly onWithdrawn: () => void
}) {
  const { hasCapability, sessionIdentity } = useCapabilities()
  const [scope, setScope] = useState({ sessionIdentity, key: 0 })
  if (scope.sessionIdentity !== sessionIdentity)
    setScope({ sessionIdentity, key: scope.key + 1 })
  if (!hasCapability('operations.read') || !hasCapability('operations.create'))
    return null
  return <WithdrawalAction key={scope.key} {...props} />
}

function WithdrawalAction({
  item,
  onWithdrawn,
}: {
  readonly item: LibraryItem
  readonly onWithdrawn: () => void
}) {
  const [state, setState] = useState<State>({ kind: 'idle' })
  const reasonId = useId()
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  async function preview() {
    setState({ kind: 'loading' })
    try {
      const value = await prepareWithdrawal(item)
      setState({
        kind: 'preview',
        value,
        reasons:
          value.kind === 'ready'
            ? (value.deadlines?.extensions.map(() => '') ?? [])
            : [],
      })
    } catch (error) {
      setState(refusal(error))
    }
  }

  async function confirm(submission: WithdrawalSubmission) {
    setState({ kind: 'submitting' })
    try {
      const receipt = await confirmWithdrawal(submission)
      if (mounted.current) {
        setState({ kind: 'done', value: receipt })
        onWithdrawn()
      }
    } catch (error) {
      setState(refusal(error, submission))
    }
  }

  const close = () => {
    if (state.kind !== 'loading' && state.kind !== 'submitting')
      setState({ kind: 'idle' })
  }
  const prepared = state.kind === 'preview' ? state.value : undefined
  const reasons = state.kind === 'preview' ? state.reasons : []
  const deadlines = prepared?.kind === 'ready' ? prepared.deadlines : null
  const missingReason = deadlines?.extensions.some((_, index) => {
    const reason = reasons[index] ?? ''
    return reason.trim() === '' || reasonTooLong(reason)
  })
  const retry = state.kind === 'failure' ? state.retry : undefined
  return (
    <section className="flex min-w-0 flex-col items-start gap-3 border border-border p-4">
      <Button variant="destructive" onClick={() => void preview()}>
        Withdraw from all targets
      </Button>
      <Dialog
        open={state.kind !== 'idle' && state.kind !== 'done'}
        title="Withdraw from all targets"
        onClose={close}
        portal
        actions={
          <>
            <Button
              variant="secondary"
              disabled={state.kind === 'loading' || state.kind === 'submitting'}
              onClick={close}
            >
              Cancel
            </Button>
            {prepared?.kind === 'ready' ? (
              <Button
                variant="destructive"
                disabled={missingReason}
                onClick={() => {
                  if (missingReason) return
                  void confirm({
                    prepared,
                    deadlineAcknowledgements:
                      deadlines === null
                        ? []
                        : deadlines.extensions.map((extension, index) => ({
                            ...extension,
                            mutationFingerprint: deadlines.fingerprint,
                            reason: (reasons[index] ?? '').trim(),
                          })),
                  })
                }}
              >
                Confirm withdrawal
              </Button>
            ) : null}
            {retry === 'preview' ? (
              <Button onClick={() => void preview()}>Preview again</Button>
            ) : retry !== undefined ? (
              <Button variant="destructive" onClick={() => void confirm(retry)}>
                Retry withdrawal
              </Button>
            ) : null}
          </>
        }
      >
        {state.kind === 'loading' ? (
          <p role="status">Reading withdrawal preview…</p>
        ) : null}
        {state.kind === 'submitting' ? (
          <p role="status">Withdrawing assignments…</p>
        ) : null}
        {state.kind === 'failure' ? <p role="alert">{state.message}</p> : null}
        {prepared ? (
          <>
            <p>
              {displayName(item)}:{' '}
              {targetSummary(prepared.targets, prepared.devices)}.
            </p>
            {prepared.kind === 'empty' ? (
              <p>There are no assignments to withdraw.</p>
            ) : (
              <p>
                This withdraws the assignments only. Devices, the configuration
                and its revisions are kept. Removal on devices may still be
                pending.
              </p>
            )}
            {deadlines === null ? null : (
              <>
                <p>
                  Withdrawing would extend the enforced update deadlines below.
                  Only an Owner or Admin can approve these changes. Give a
                  reason for each extension before confirming withdrawal.
                </p>
                <ul>
                  {deadlines.extensions.map((extension, index) => {
                    const {
                      enrolmentId,
                      version,
                      beforeDeadline,
                      afterDeadline,
                    } = extension
                    const reason = reasons[index] ?? ''
                    return (
                      <li key={`${enrolmentId}/${version}`}>
                        <p>
                          Enrolment <code>{enrolmentId}</code>: OS {version}{' '}
                          deadline moves from {deviceLocalTime(beforeDeadline)}{' '}
                          to {deviceLocalTime(afterDeadline)} (device-local).
                        </p>
                        <Field
                          id={`${reasonId}-${index}`}
                          label={`Deadline extension reason ${index + 1}`}
                          hint={`At most ${reasonLimit} UTF-8 bytes, not characters.`}
                          error={
                            reasonTooLong(reason)
                              ? 'This reason is too long.'
                              : undefined
                          }
                        >
                          <textarea
                            rows={2}
                            value={reason}
                            onChange={(event) => {
                              const value = event.target.value
                              setState((current) =>
                                current.kind === 'preview' &&
                                current.value === prepared
                                  ? {
                                      ...current,
                                      reasons: current.reasons.map((old, i) =>
                                        i === index ? value : old,
                                      ),
                                    }
                                  : current,
                              )
                            }}
                          />
                        </Field>
                      </li>
                    )
                  })}
                </ul>
              </>
            )}
          </>
        ) : null}
      </Dialog>
      {state.kind === 'done' ? (
        <WithdrawalOutcome receipt={state.value} />
      ) : null}
    </section>
  )
}

const outcomeLabels = {
  direct: 'Assignment withdrawn',
  layer: 'Layer claim retracted',
  cohort: 'Withdrawal queued for reconciliation',
}

function WithdrawalOutcome({
  receipt,
}: {
  readonly receipt: WithdrawalReceipt
}) {
  return (
    <div className="w-full min-w-0">
      <p role="status">
        Withdrawal accepted for {targetSummary(receipt.counts, receipt.devices)}{' '}
        <Timestamp value={{ kind: 'rfc3339', value: receipt.withdrawnAt }} />.
        This is not proof of removal on a device.
      </p>
      {receipt.targets === null ? (
        <p>The receipt lists counts only.</p>
      ) : (
        <DeviceResultsTable
          caption="Withdrawal outcomes"
          searchText={(row) =>
            [
              row.kind === 'layer' ? 'Layer assignment' : 'Enrolment',
              row.targetId,
              row.workloadId,
              outcomeLabels[row.kind],
            ].join(' ')
          }
          empty="No assignments were withdrawn."
          rows={receipt.targets}
          rowKey={(row) =>
            `${row.kind}/${row.targetId}/${row.workloadId ?? ''}`
          }
          columns={[
            {
              key: 'targetId',
              header: 'Target',
              render: (row) => (
                <>
                  {row.kind === 'layer' ? 'Layer assignment' : 'Enrolment'}{' '}
                  <span className="font-mono">{row.targetId}</span>
                  {row.workloadId ? (
                    <div>
                      Workload{' '}
                      <span className="font-mono">{row.workloadId}</span>
                    </div>
                  ) : null}
                </>
              ),
            },
            {
              key: 'kind',
              header: 'Outcome',
              render: (row) => outcomeLabels[row.kind],
            },
          ]}
        />
      )}
    </div>
  )
}
