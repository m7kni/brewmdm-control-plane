import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useParams } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  DataErrorState,
  DataLoadingState,
  DetailPage,
  Dialog,
  FactList,
  IdentifierCopy,
  Panel,
  Table,
  Timestamp,
} from '../../components'
import { actionClassName } from '../../components/action-class-name'
import {
  consoleAPIErrorIsPermission,
  toConsoleAPIError,
} from '../../lib/console-api-error'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import type { ConsoleReadOptions } from '../../lib/console-poll'
import { useConsolePoll } from '../../lib/use-console-poll'
import { OperationsPermissionDenied } from './operation-view'
import {
  createUbuntuUpdatesApiClient,
  isUbuntuRequestOpen,
  rfc3339Timestamp,
  ubuntuErrorMessage,
  ubuntuPackageOutcomeLabel,
  ubuntuReasonLabel,
  ubuntuRebootLabel,
  ubuntuStatePresentation,
  type UbuntuPlanPackage,
  type UbuntuRequestDetail,
  type UbuntuUpdatesApiClient,
} from './ubuntu-updates-api'
import './operations.css'

function ReviewedPlanTable({
  caption,
  packages,
}: {
  readonly caption: string
  readonly packages: readonly UbuntuPlanPackage[]
}) {
  return (
    <Table
      caption={caption}
      columns={[
        { key: 'name', header: 'Package', render: (row) => row.name },
        {
          key: 'architecture',
          header: 'Architecture',
          render: (row) => row.architecture,
        },
        {
          key: 'installed',
          header: 'Expected installed',
          render: (row) => (
            <span className="ui-machine-value">{row.installed}</span>
          ),
        },
        {
          key: 'candidate',
          header: 'Target candidate',
          render: (row) => (
            <span className="ui-machine-value">{row.candidate}</span>
          ),
        },
        {
          key: 'component',
          header: 'Component',
          render: (row) => row.component,
        },
        {
          key: 'sha256',
          header: 'Archive SHA-256',
          render: (row) => (
            <code className="ui-machine-value" title={row.sha256}>
              {row.sha256.slice(0, 16)}...
            </code>
          ),
        },
      ]}
      rows={packages}
      rowKey={(row) => `${row.name}:${row.architecture}`}
      layout="cards"
      density="dense"
    />
  )
}

export function UbuntuUpdateDetailPage({
  client,
}: {
  readonly client?: UbuntuUpdatesApiClient
}) {
  const { runId = '' } = useParams()
  const api = useMemo(() => client ?? createUbuntuUpdatesApiClient(), [client])
  const session = useCapabilities()
  const mayRead = session.hasCapability('operations.read')
  const mayCancel = session.hasCapability('operations.cancel')
  const canOpenDevices = consoleLinkVisible('fleet-device', session)

  const [detail, setDetail] = useState<UbuntuRequestDetail | null>(null)
  const [errorState, setErrorState] = useState<{
    readonly runId: string
    readonly message: string
  } | null>(null)
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [cancelling, setCancelling] = useState(false)
  const [cancelError, setCancelError] = useState<string | null>(null)
  const listState = useLocation().state?.listState
  const generation = useRef(0)
  const inFlight = useRef(0)

  const load = useCallback(
    (options?: ConsoleReadOptions) => {
      if (!mayRead || runId === '') return Promise.resolve()
      const seq = ++generation.current
      const targetRunId = runId
      inFlight.current++
      return api
        .getRequest(targetRunId, options)
        .then(
          (next) => {
            if (seq !== generation.current) return
            setDetail(next)
            setErrorState(null)
          },
          (err: unknown) => {
            if (seq !== generation.current) return
            const fault = toConsoleAPIError(err)
            if (fault && consoleAPIErrorIsPermission(fault)) {
              setDetail(null)
              setConfirmCancel(false)
            }
            setErrorState({
              runId: targetRunId,
              message: ubuntuErrorMessage(err, 'read'),
            })
          },
        )
        .finally(() => {
          inFlight.current--
        })
    },
    [api, mayRead, runId],
  )

  useEffect(() => {
    void load()
  }, [load])

  const shown = detail?.runId === runId ? detail : null
  const currentError = errorState?.runId === runId ? errorState.message : null
  const isOpen = shown !== null && isUbuntuRequestOpen(shown.state)
  useConsolePoll(
    (options) => (inFlight.current === 0 ? load(options) : undefined),
    mayRead && isOpen,
  )

  const handleCancel = async () => {
    if (!shown || cancelling) return
    setCancelling(true)
    setCancelError(null)
    try {
      const updated = await api.cancelRequest(shown.runId)
      setDetail(updated)
      setConfirmCancel(false)
    } catch (err) {
      setCancelError(ubuntuErrorMessage(err, 'write'))
    } finally {
      setCancelling(false)
    }
  }

  if (!mayRead) {
    return <OperationsPermissionDenied title="Ubuntu security update" />
  }

  const backLink = (
    <Link
      className={actionClassName({ variant: 'link' })}
      data-slot="button"
      to={
        typeof listState === 'string' && listState !== ''
          ? '/activity/ubuntu-security-updates?' +
            new URLSearchParams({ state: listState })
          : '/activity/ubuntu-security-updates'
      }
    >
      Back to Ubuntu security updates
    </Link>
  )

  if (shown === null) {
    return (
      <DetailPage title="Ubuntu security update" actions={backLink}>
        {currentError === null ? (
          <DataLoadingState label="Loading Ubuntu security update" rows={4} />
        ) : (
          <DataErrorState
            subject="Ubuntu security update"
            unchanged={currentError}
            action={
              <Button variant="outline" size="sm" onClick={() => void load()}>
                Try again
              </Button>
            }
          />
        )}
      </DetailPage>
    )
  }

  const statePres = ubuntuStatePresentation(shown.state)
  const refusalLabel = ubuntuReasonLabel(shown.refusalReason)
  const closedLabel = ubuntuReasonLabel(shown.closedReason)
  const requestedPackages = shown.packages.filter(
    (pkg) => pkg.selection === 'requested',
  )
  const linkedPackages = shown.packages.filter(
    (pkg) => pkg.selection === 'linked',
  )

  return (
    <DetailPage
      title="Ubuntu security update"
      description={shown.deviceName}
      actions={
        <div className="ui-panel__actions">
          {backLink}
          <Button variant="outline" size="sm" onClick={() => void load()}>
            Refresh
          </Button>
          {mayCancel && shown.canCancel ? (
            <Button
              variant="destructive"
              size="sm"
              onClick={() => {
                setCancelError(null)
                setConfirmCancel(true)
              }}
            >
              Cancel request
            </Button>
          ) : null}
        </div>
      }
      facts={
        <FactList
          label="Ubuntu security update summary"
          items={[
            {
              label: 'State',
              value: <Badge tone={statePres.tone}>{statePres.label}</Badge>,
            },
            {
              label: 'Device',
              value: canOpenDevices ? (
                <Link
                  to={consoleHref('fleet-device', { deviceId: shown.deviceId })}
                >
                  {shown.deviceName}
                </Link>
              ) : (
                shown.deviceName
              ),
            },
            {
              label: 'Run ID',
              value: <IdentifierCopy value={shown.runId} label="Run ID" />,
            },
            {
              label: 'Requested by',
              value: (
                <>
                  <span>
                    {shown.requestedByDisplayName ?? shown.requestedByUserId}
                  </span>
                  {shown.viaAgentCredential ? ' (Agent credential)' : ''}
                </>
              ),
            },
            {
              label: 'Requested at',
              value: <Timestamp value={rfc3339Timestamp(shown.createdAt)} />,
            },
            {
              label: 'Expires at',
              value: <Timestamp value={rfc3339Timestamp(shown.expiresAt)} />,
            },
            {
              label: 'Delivered at',
              value: shown.deliveredAt ? (
                <Timestamp value={rfc3339Timestamp(shown.deliveredAt)} />
              ) : (
                'Not delivered'
              ),
            },
            ...(shown.signingKeyEpoch !== null
              ? [
                  {
                    label: 'Signing key epoch',
                    value: String(shown.signingKeyEpoch),
                  },
                ]
              : []),
            ...(refusalLabel !== null
              ? [{ label: 'Refusal reason', value: refusalLabel }]
              : []),
            ...(closedLabel !== null
              ? [{ label: 'Closed reason', value: closedLabel }]
              : []),
          ]}
        />
      }
    >
      <div className="fleet-stack">
        {cancelError !== null ? (
          <p role="alert" className="fleet-error">
            {cancelError}
          </p>
        ) : null}

        <section aria-label="Reviewed package plan">
          <Panel as="div">
            <header className="ui-panel__header">
              <h2 className="ui-panel__title">Reviewed package plan</h2>
            </header>
            <h3>Requested ({requestedPackages.length})</h3>
            <ReviewedPlanTable
              caption="Requested Ubuntu security update packages"
              packages={requestedPackages}
            />
            <h3>Linked dependency upgrades ({linkedPackages.length})</h3>
            {linkedPackages.length === 0 ? (
              <p className="fleet-muted">
                No linked dependency upgrades in this plan.
              </p>
            ) : (
              <ReviewedPlanTable
                caption="Linked Ubuntu dependency upgrades in this plan"
                packages={linkedPackages}
              />
            )}
          </Panel>
        </section>

        <section aria-label="APT transaction result">
          <Panel as="div">
            <header className="ui-panel__header">
              <h2 className="ui-panel__title">APT transaction result</h2>
            </header>
            {shown.transactionResult === null ? (
              <p className="fleet-muted">
                No APT transaction result has been reported by the host for this
                run.
              </p>
            ) : (
              <div className="fleet-stack">
                <FactList
                  label="APT transaction outcome"
                  items={[
                    {
                      label: 'Outcome',
                      value: (
                        <Badge
                          tone={
                            ubuntuStatePresentation(
                              shown.transactionResult.outcome,
                            ).tone
                          }
                        >
                          {
                            ubuntuStatePresentation(
                              shown.transactionResult.outcome,
                            ).label
                          }
                        </Badge>
                      ),
                    },
                    ...(shown.transactionResult.refusalReason
                      ? [
                          {
                            label: 'Refusal reason',
                            value:
                              ubuntuReasonLabel(
                                shown.transactionResult.refusalReason,
                              ) ?? shown.transactionResult.refusalReason,
                          },
                        ]
                      : []),
                    {
                      label: 'dpkg exit code',
                      value:
                        shown.transactionResult.dpkgExitCode === null
                          ? 'Not run'
                          : String(shown.transactionResult.dpkgExitCode),
                    },
                    {
                      label: 'Reboot required before',
                      value: ubuntuRebootLabel(
                        shown.transactionResult.rebootRequiredBefore,
                      ),
                    },
                    {
                      label: 'Reboot required after',
                      value: ubuntuRebootLabel(
                        shown.transactionResult.rebootRequiredAfter,
                      ),
                    },
                    {
                      label: 'Finished at',
                      value: (
                        <Timestamp
                          value={rfc3339Timestamp(
                            shown.transactionResult.finishedAt,
                          )}
                        />
                      ),
                    },
                    {
                      label: 'Recorded by control plane',
                      value: (
                        <Timestamp
                          value={rfc3339Timestamp(
                            shown.transactionResult.receivedAt,
                          )}
                        />
                      ),
                    },
                  ]}
                />

                <Table
                  caption="Per-package APT transaction outcomes"
                  columns={[
                    {
                      key: 'name',
                      header: 'Package',
                      render: (row) => row.name,
                    },
                    {
                      key: 'architecture',
                      header: 'Architecture',
                      render: (row) => row.architecture,
                    },
                    {
                      key: 'expectedCandidate',
                      header: 'Planned upgrade',
                      render: (row) => (
                        <span className="ui-machine-value">
                          {row.expectedInstalled} {'->'} {row.expectedCandidate}
                        </span>
                      ),
                    },
                    {
                      key: 'observedBefore',
                      header: 'Observed before',
                      render: (row) => (
                        <span className="ui-machine-value">
                          {row.observedBefore ?? 'Unknown'}
                        </span>
                      ),
                    },
                    {
                      key: 'observedAfter',
                      header: 'Observed after',
                      render: (row) => (
                        <span className="ui-machine-value">
                          {row.observedAfter ?? 'Unknown'}
                        </span>
                      ),
                    },
                    {
                      key: 'status',
                      header: 'Status',
                      render: (row) => ubuntuPackageOutcomeLabel(row.status),
                    },
                  ]}
                  rows={shown.transactionResult.packages}
                  rowKey={(row) => `${row.name}:${row.architecture}`}
                  layout="cards"
                  density="dense"
                />
              </div>
            )}
          </Panel>
        </section>

        <section aria-label="Latest host inventory">
          <Panel as="div">
            <header className="ui-panel__header">
              <h2 className="ui-panel__title">Latest host inventory</h2>
            </header>
            <p className="fleet-muted">
              Latest inventory reported by this host, shown separately from the
              APT transaction record above.
            </p>
            {shown.latestInventory === null ? (
              <p className="fleet-muted">
                No host inventory report is stored for this device yet.
              </p>
            ) : (
              <div className="fleet-stack">
                <FactList
                  label="Latest reported inventory state"
                  items={[
                    {
                      label: 'Assessment state',
                      value:
                        shown.latestInventory.assessmentState ?? 'Not reported',
                    },
                    {
                      label: 'Reboot state',
                      value: ubuntuRebootLabel(
                        shown.latestInventory.rebootRequired,
                      ),
                    },
                    {
                      label: 'Assessment observed',
                      value: shown.latestInventory.observedAt ? (
                        <Timestamp
                          value={rfc3339Timestamp(
                            shown.latestInventory.observedAt,
                          )}
                        />
                      ) : (
                        'Not reported'
                      ),
                    },
                    {
                      label: 'Device facts collected',
                      value: shown.latestInventory.collectedAt ? (
                        <Timestamp
                          value={rfc3339Timestamp(
                            shown.latestInventory.collectedAt,
                          )}
                        />
                      ) : (
                        'Not reported'
                      ),
                    },
                  ]}
                />
                {shown.latestInventory.pendingPlannedPackages.length === 0 ? (
                  <p>
                    None of the planned packages are listed as pending in the
                    host&apos;s latest inventory assessment.
                  </p>
                ) : (
                  <Table
                    caption="Planned packages still pending in latest inventory"
                    columns={[
                      {
                        key: 'name',
                        header: 'Package',
                        render: (row) => row.name,
                      },
                      {
                        key: 'architecture',
                        header: 'Architecture',
                        render: (row) => row.architecture,
                      },
                      {
                        key: 'installed',
                        header: 'Reported installed',
                        render: (row) => (
                          <span className="ui-machine-value">
                            {row.installed}
                          </span>
                        ),
                      },
                      {
                        key: 'candidate',
                        header: 'Reported candidate',
                        render: (row) => (
                          <span className="ui-machine-value">
                            {row.candidate}
                          </span>
                        ),
                      },
                      {
                        key: 'eligibility',
                        header: 'Eligibility',
                        render: (row) => row.eligibility,
                      },
                    ]}
                    rows={shown.latestInventory.pendingPlannedPackages}
                    rowKey={(row) => `${row.name}:${row.architecture}`}
                    layout="cards"
                    density="dense"
                  />
                )}
              </div>
            )}
          </Panel>
        </section>
      </div>

      <Dialog
        open={confirmCancel}
        title="Cancel Ubuntu security update request"
        busy={cancelling}
        onClose={() => {
          if (!cancelling) setConfirmCancel(false)
        }}
        actions={
          <>
            <Button
              variant="outline"
              disabled={cancelling}
              onClick={() => setConfirmCancel(false)}
            >
              Keep waiting
            </Button>
            <Button
              variant="destructive"
              disabled={cancelling}
              onClick={() => void handleCancel()}
            >
              {cancelling ? 'Cancelling...' : 'Cancel request'}
            </Button>
          </>
        }
      >
        <p>
          Cancel this queued Ubuntu security update request before it is
          delivered to {shown.deviceName}. Requests that have already been
          delivered cannot be cancelled.
        </p>
      </Dialog>
    </DetailPage>
  )
}
