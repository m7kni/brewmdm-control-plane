import {
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react'
import { Link } from 'react-router'
import { CapabilityContext } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  Dialog,
  FactList,
  Table,
  Timestamp,
} from '../../components'
import {
  createUbuntuUpdatesApiClient,
  isUbuntuAssessmentStale,
  rfc3339Timestamp,
  ubuntuAssessmentStaleAt,
  ubuntuErrorMessage,
  ubuntuPlanStatusLabel,
  ubuntuReasonLabel,
  ubuntuRebootLabel,
  ubuntuStatePresentation,
  ubuntuSwitchLabel,
  ubuntuTrustLabel,
  type UbuntuDeviceOverview,
  type UbuntuPackageRef,
  type UbuntuPlanPackage,
  type UbuntuPlanPreview,
  type UbuntuUpdateCandidate,
  type UbuntuUpdatesApiClient,
} from '../operations/ubuntu-updates-api'

function pkgKey(ref: UbuntuPackageRef): string {
  return `${ref.name}:${ref.architecture}`
}

function generateIdempotencyKey(): string {
  if (
    typeof crypto !== 'undefined' &&
    typeof crypto.randomUUID === 'function'
  ) {
    return `ubuntu-sec-${crypto.randomUUID()}`
  }
  return `ubuntu-sec-${Date.now()}-${Math.random().toString(16).slice(2)}`
}

function PlanPackagesTable({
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
          header: 'Installed version',
          render: (row) => (
            <span className="ui-machine-value">{row.installed}</span>
          ),
        },
        {
          key: 'candidate',
          header: 'Candidate version',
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
      rowKey={(row) => pkgKey(row)}
      layout="cards"
      density="dense"
    />
  )
}

export function UbuntuSecurityUpdateActions({
  deviceId,
  client,
  fallback,
}: {
  readonly deviceId: string
  readonly client?: UbuntuUpdatesApiClient
  readonly fallback: React.ReactNode
}) {
  return (
    <UbuntuSecurityUpdateActionsBody
      key={deviceId}
      deviceId={deviceId}
      client={client}
      fallback={fallback}
    />
  )
}

function UbuntuSecurityUpdateActionsBody({
  deviceId,
  client,
  fallback,
}: {
  readonly deviceId: string
  readonly client?: UbuntuUpdatesApiClient
  readonly fallback: React.ReactNode
}) {
  const api = useMemo(() => client ?? createUbuntuUpdatesApiClient(), [client])
  const capabilities = useContext(CapabilityContext)
  const mayCreate = capabilities?.hasCapability('operations.create') ?? false
  const mayReadActivity =
    capabilities?.hasCapability('operations.read') ?? false

  const [overview, setOverview] = useState<UbuntuDeviceOverview | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [selectedKeys, setSelectedKeys] = useState<ReadonlySet<string>>(
    () => new Set(),
  )
  const [preview, setPreview] = useState<UbuntuPlanPreview | null>(null)
  const [previewBusy, setPreviewBusy] = useState(false)
  const [confirmBusy, setConfirmBusy] = useState(false)
  const [actionError, setActionError] = useState<string | null>(null)
  const [queuedRunId, setQueuedRunId] = useState<string | null>(null)
  const idempotencyKeyRef = useRef<string | null>(null)
  const generation = useRef(0)

  const loadOverview = useCallback(() => {
    const seq = ++generation.current
    return api
      .getDeviceOverview(deviceId)
      .then(
        (next) => {
          if (seq !== generation.current) return
          setOverview(next)
          setSelectedKeys(new Set())
        },
        () => {
          if (seq !== generation.current) return
          setOverview(null)
        },
      )
      .finally(() => {
        if (seq === generation.current) setLoaded(true)
      })
  }, [api, deviceId])

  useEffect(() => {
    void loadOverview()
  }, [loadOverview])

  const assessment = overview?.assessment ?? null
  const staleAt =
    assessment?.state === 'complete'
      ? ubuntuAssessmentStaleAt(assessment)
      : null
  const subscribeFreshness = useCallback(
    (check: () => void) => {
      if (staleAt === null) return () => {}
      const remaining = staleAt - Date.now()
      if (remaining <= 0) return () => {}
      const timer = window.setTimeout(check, remaining)
      document.addEventListener('visibilitychange', check)
      return () => {
        window.clearTimeout(timer)
        document.removeEventListener('visibilitychange', check)
      }
    },
    [staleAt],
  )
  const checkStale = () => isUbuntuAssessmentStale(assessment)
  const assessmentStale = useSyncExternalStore(
    subscribeFreshness,
    checkStale,
    checkStale,
  )

  if (!loaded || overview === null || !overview.reported) {
    return <>{fallback}</>
  }

  const hostReady =
    overview.switchState === 'enabled' &&
    overview.trustState === 'ready' &&
    overview.keyEligible
  const canQueue =
    mayCreate &&
    hostReady &&
    overview.activeRequest === null &&
    assessment?.state === 'complete' &&
    !assessmentStale

  const updates = assessment?.updates ?? []
  const selectedRefs: UbuntuPackageRef[] = updates
    .filter((row) => selectedKeys.has(pkgKey(row)))
    .map((row) => ({ name: row.name, architecture: row.architecture }))

  const togglePackage = (row: UbuntuUpdateCandidate) => {
    const key = pkgKey(row)
    setSelectedKeys((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })
  }

  const handleReviewPlan = async () => {
    if (!assessment?.observationId || selectedRefs.length === 0) return
    setActionError(null)
    setPreviewBusy(true)
    try {
      const plan = await api.previewPlan(deviceId, {
        observationId: assessment.observationId,
        requestedPackages: selectedRefs,
      })
      idempotencyKeyRef.current = generateIdempotencyKey()
      setPreview(plan)
    } catch (error) {
      setActionError(ubuntuErrorMessage(error, 'read'))
    } finally {
      setPreviewBusy(false)
    }
  }

  const handleConfirmQueue = async () => {
    if (preview === null) return
    const key = idempotencyKeyRef.current ?? generateIdempotencyKey()
    idempotencyKeyRef.current = key
    setActionError(null)
    setConfirmBusy(true)
    try {
      const created = await api.createRequest(deviceId, key, {
        observationId: preview.observationId,
        requestedPackages: preview.requested.map((pkg) => ({
          name: pkg.name,
          architecture: pkg.architecture,
        })),
        reviewedPackages: preview.packages,
      })
      setPreview(null)
      idempotencyKeyRef.current = null
      setQueuedRunId(created.request.runId)
      await loadOverview()
    } catch (error) {
      setActionError(ubuntuErrorMessage(error, 'write'))
    } finally {
      setConfirmBusy(false)
    }
  }

  const activeState = overview.activeRequest
    ? ubuntuStatePresentation(overview.activeRequest.state)
    : null

  return (
    <div className="fleet-stack">
      <FactList
        label="Ubuntu security updater readiness"
        items={[
          {
            label: 'Local switch',
            value: (
              <Badge
                tone={overview.switchState === 'enabled' ? 'success' : 'warn'}
              >
                {ubuntuSwitchLabel(overview.switchState)}
              </Badge>
            ),
          },
          {
            label: 'Signing trust',
            value: (
              <Badge
                tone={
                  overview.trustState === 'ready' && overview.keyEligible
                    ? 'success'
                    : 'warn'
                }
              >
                {ubuntuTrustLabel(overview.trustState)}
                {overview.keyEpoch !== null
                  ? ` (key epoch ${overview.keyEpoch})`
                  : ''}
                {overview.keyHoldReason ? ` - ${overview.keyHoldReason}` : ''}
              </Badge>
            ),
          },
          {
            label: 'Reboot state',
            value: ubuntuRebootLabel(overview.rebootRequired),
          },
          {
            label: 'Updater version',
            value: overview.runnerVersion,
          },
          ...(overview.lastRefusal
            ? [
                {
                  label: 'Last host refusal',
                  value:
                    ubuntuReasonLabel(overview.lastRefusal) ??
                    overview.lastRefusal,
                },
              ]
            : []),
        ]}
      />

      {!hostReady ? (
        <p className="fleet-muted">
          Remote security updates cannot be queued until the host administrator
          enables the local switch and pins a signing-eligible server key.
        </p>
      ) : null}

      {overview.activeRequest !== null && activeState !== null ? (
        <div role="status" className="fleet-notice">
          <Badge tone={activeState.tone}>{activeState.label}</Badge>{' '}
          <span>
            An active Ubuntu security update request (
            {overview.activeRequest.packageCount} package
            {overview.activeRequest.packageCount === 1 ? '' : 's'}) is already
            in progress.
          </span>{' '}
          {mayReadActivity ? (
            <Link
              to={`/activity/ubuntu-security-updates/${overview.activeRequest.runId}`}
            >
              View run in Activity
            </Link>
          ) : null}
        </div>
      ) : null}

      {queuedRunId !== null ? (
        <div role="status" className="fleet-notice">
          <span>Ubuntu security update request queued.</span>{' '}
          {mayReadActivity ? (
            <Link to={`/activity/ubuntu-security-updates/${queuedRunId}`}>
              Open run in Activity
            </Link>
          ) : null}
        </div>
      ) : null}

      {actionError !== null ? (
        <p role="alert" className="fleet-error">
          {actionError}
        </p>
      ) : null}

      {assessment === null ? (
        <p className="fleet-muted">Not reported</p>
      ) : assessment.state !== 'complete' ? (
        <p className="fleet-muted">
          {assessment.state === 'stale' ? 'Stale' : 'Unavailable'}
        </p>
      ) : assessmentStale ? (
        <p className="fleet-muted">
          Stale - the signed noble-security assessment has expired. Wait for the
          host to report a fresh assessment.
        </p>
      ) : updates.length === 0 ? (
        <p>No security updates pending.</p>
      ) : (
        <>
          <div className="ui-panel__actions">
            {assessment.observedAt ? (
              <p className="fleet-muted">
                Observed{' '}
                <Timestamp value={rfc3339Timestamp(assessment.observedAt)} />
              </p>
            ) : null}
            {mayCreate ? (
              <Button
                variant="primary"
                size="sm"
                disabled={!canQueue || selectedRefs.length === 0 || previewBusy}
                onClick={() => void handleReviewPlan()}
              >
                {previewBusy
                  ? 'Calculating plan...'
                  : `Review update plan (${selectedRefs.length})`}
              </Button>
            ) : null}
          </div>

          <Table
            caption="Eligible Ubuntu 24.04 security updates"
            columns={[
              ...(mayCreate
                ? [
                    {
                      key: 'sha256' as const,
                      header: 'Select',
                      label: 'Select',
                      render: (row: UbuntuUpdateCandidate) => {
                        const rowReady = row.planStatus === 'ready'
                        const checked = selectedKeys.has(pkgKey(row))
                        return (
                          <input
                            type="checkbox"
                            aria-label={`Select ${row.name} (${row.architecture})`}
                            checked={checked}
                            disabled={!canQueue || !rowReady}
                            onChange={() => togglePackage(row)}
                          />
                        )
                      },
                    },
                  ]
                : []),
              { key: 'name', header: 'Package', render: (row) => row.name },
              {
                key: 'architecture',
                header: 'Architecture',
                render: (row) => row.architecture,
              },
              {
                key: 'installed',
                header: 'Installed version',
                render: (row) => (
                  <span className="ui-machine-value">{row.installed}</span>
                ),
              },
              {
                key: 'candidate',
                header: 'Candidate version',
                render: (row) => (
                  <span className="ui-machine-value">{row.candidate}</span>
                ),
              },
              {
                key: 'planStatus',
                header: 'Status',
                render: (row) => (
                  <>
                    <Badge
                      tone={row.planStatus === 'ready' ? 'success' : 'warn'}
                    >
                      {ubuntuPlanStatusLabel(row.planStatus)}
                    </Badge>
                    {row.blockReason ? (
                      <div className="fleet-muted">
                        {ubuntuReasonLabel(row.blockReason) ?? row.blockReason}
                      </div>
                    ) : null}
                  </>
                ),
              },
              {
                key: 'requiredUpgrades',
                header: 'Linked upgrades',
                render: (row) =>
                  row.requiredUpgrades.length === 0
                    ? 'None'
                    : `+${row.requiredUpgrades.length} linked (${row.requiredUpgrades.map((u) => u.name).join(', ')})`,
              },
            ]}
            rows={updates}
            rowKey={(row) => pkgKey(row)}
            layout="cards"
            density="dense"
          />
        </>
      )}

      {overview.recentRequests.length > 0 && mayReadActivity ? (
        <div>
          <h3>Recent security update runs</h3>
          <Table
            caption="Recent Ubuntu security update runs for this device"
            columns={[
              {
                key: 'state',
                header: 'State',
                render: (row) => {
                  const pres = ubuntuStatePresentation(row.state)
                  return <Badge tone={pres.tone}>{pres.label}</Badge>
                },
              },
              {
                key: 'packageCount',
                header: 'Packages',
                render: (row) =>
                  row.linkedCount > 0
                    ? `${row.requestedCount} requested, ${row.linkedCount} linked`
                    : `${row.packageCount} requested`,
              },
              {
                key: 'createdAt',
                header: 'Requested',
                render: (row) => (
                  <Timestamp value={rfc3339Timestamp(row.createdAt)} />
                ),
              },
              {
                key: 'runId',
                header: 'Details',
                render: (row) => (
                  <Link to={`/activity/ubuntu-security-updates/${row.runId}`}>
                    View run
                  </Link>
                ),
              },
            ]}
            rows={overview.recentRequests.slice(0, 5)}
            rowKey={(row) => row.runId}
            layout="cards"
            density="dense"
          />
          <p>
            <Link to="/activity/ubuntu-security-updates">
              All Ubuntu security updates in Activity
            </Link>
          </p>
        </div>
      ) : null}

      <Dialog
        open={preview !== null}
        title="Review Ubuntu security update plan"
        busy={confirmBusy}
        onClose={() => {
          if (!confirmBusy) setPreview(null)
        }}
        actions={
          <>
            <Button
              variant="outline"
              disabled={confirmBusy}
              onClick={() => setPreview(null)}
            >
              Cancel
            </Button>
            <Button
              variant="primary"
              disabled={confirmBusy}
              onClick={() => void handleConfirmQueue()}
            >
              {confirmBusy ? 'Queueing...' : 'Confirm and queue update'}
            </Button>
          </>
        }
      >
        {preview !== null ? (
          <div className="fleet-stack">
            <p>
              Confirm the full package list below before BrewMDM signs and
              delivers it to this Ubuntu 24.04 host. Package maintainer scripts
              may restart services. BrewMDM never reboots the host or rolls back
              an installation automatically.
            </p>
            <p className="fleet-muted">
              Request expires{' '}
              <Timestamp value={rfc3339Timestamp(preview.expiresAt)} />. Current
              reboot state: {ubuntuRebootLabel(preview.rebootRequired)}.
            </p>

            <section aria-label="Requested packages">
              <h3>Requested ({preview.requested.length})</h3>
              <PlanPackagesTable
                caption="Requested Ubuntu security updates"
                packages={preview.requested}
              />
            </section>

            <section aria-label="Linked dependency upgrades">
              <h3>Linked dependency upgrades ({preview.linked.length})</h3>
              {preview.linked.length === 0 ? (
                <p className="fleet-muted">
                  No linked dependency upgrades required.
                </p>
              ) : (
                <PlanPackagesTable
                  caption="Linked Ubuntu dependency upgrades"
                  packages={preview.linked}
                />
              )}
            </section>
          </div>
        ) : null}
      </Dialog>
    </div>
  )
}
