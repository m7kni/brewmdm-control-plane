import { useState } from 'react'
import { Link } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import { Button, RefreshButton } from '../../components'
import { ConfirmWithBlastRadius } from '../../components/confirm-with-blast-radius'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  AutomaticUpdatesHelp,
  AutomaticUpdatesSelect,
  ConfirmAutomaticUpdates,
  directUpdateReach,
} from './AutomaticUpdatesSelect'
import type { AssetKey } from './AppsCataloguePage'
import type {
  AppsCatalogueAPI,
  AutomaticUpdates,
  DirectAppRemovalPreview,
} from './apps-catalogue-api'

export function DeviceAssignmentEditor({
  asset,
  enrolmentId,
  eligible,
  api,
  onSaved,
}: {
  readonly asset: AssetKey
  readonly enrolmentId: string
  readonly eligible: boolean
  readonly api: AppsCatalogueAPI
  readonly onSaved: () => void
}) {
  const canRemove = useCapability('device.destructive')
  const assignment = useConsoleQuery({
    key: JSON.stringify([
      asset.unitId,
      asset.adamId,
      asset.pricingParam,
      enrolmentId,
    ]),
    load: () => api.readDirectAssignment(asset, enrolmentId),
  })
  const assignmentState = assignment.state
  const ready =
    assignmentState.status === 'ready' && !assignmentState.refreshing
  const saved = ready ? assignmentState.data.removeOnUnassign : null
  const savedUnenrol = ready ? assignmentState.data.removeOnUnenrol : null
  const savedUpdates = ready ? assignmentState.data.automaticUpdates : null
  const [updates, setUpdates] = useState<AutomaticUpdates | null>(null)
  const [optIn, setOptIn] = useState<boolean | null>(null)
  const [unenrol, setUnenrol] = useState<boolean | null>(null)
  const [confirmingUpdates, setConfirmingUpdates] = useState(false)
  const updateReach = ready
    ? directUpdateReach(
        assignmentState.data.installedApps,
        savedUpdates,
        updates ?? savedUpdates ?? 'always-on',
      )
    : 0
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [preview, setPreview] = useState<DirectAppRemovalPreview | null>(null)
  const [receipt, setReceipt] = useState<string | null>(null)

  async function act(run: () => Promise<void>) {
    if (busy) return
    setBusy(true)
    setError(null)
    setMessage(null)
    try {
      await run()
    } catch (failure) {
      const cause = toConsoleAPIError(failure)?.cause
      setError(
        (cause?.kind === 'http-status' && cause.status === 409
          ? cause.detail
          : null) ??
          'The request could not be completed. Check the saved assignment before trying again.',
      )
    } finally {
      setBusy(false)
    }
  }
  function savedAssignment() {
    setOptIn(null)
    setUnenrol(null)
    setUpdates(null)
    assignment.reload()
    onSaved()
  }
  function save(assigned: boolean) {
    return act(async () => {
      const intent =
        canRemove && ready && optIn !== null && optIn !== (saved ?? false)
          ? optIn
          : undefined
      const unenrolIntent =
        canRemove &&
        ready &&
        unenrol !== null &&
        unenrol !== (savedUnenrol ?? false)
          ? unenrol
          : undefined
      await api.setDeviceAssignment(
        asset,
        enrolmentId,
        assigned,
        intent,
        unenrolIntent,
        ready && updates !== null && updates !== (savedUpdates ?? 'always-on')
          ? updates
          : undefined,
      )
      setReceipt(null)
      savedAssignment()
      setMessage(
        assigned
          ? 'Assignment saved. Check install outcomes after reconciliation.'
          : 'Direct assignment withdrawn.',
      )
    })
  }
  function confirm(reviewed: DirectAppRemovalPreview) {
    return act(async () => {
      setPreview(null)
      const id = await api.confirmDirectRemoval(asset, reviewed)
      savedAssignment()
      setReceipt(id)
      setMessage(
        'Direct assignment withdrawn. The device must confirm the app is managed before uninstall.',
      )
    })
  }
  return (
    <section aria-label="Direct device assignment">
      <h3>Direct device assignment</h3>
      <p>
        Assign this app to the{' '}
        <Link
          to={consoleHref(
            'mdm-enrolment-detail',
            { enrolmentId },
            { tab: 'software' },
          )}
        >
          selected device
        </Link>
        . This requests a licence and a required install. On iPhone and iPad
        with User Enrolment, the licence goes to the Managed Apple Account.
        Withdrawing the direct assignment does not change group assignments. If
        no other assignment covers the app, a declaration-based install can be
        removed. A command-based uninstall requires a separate confirmation
        here.
      </p>
      <AutomaticUpdatesSelect
        label="Automatic updates"
        value={updates ?? savedUpdates ?? 'always-on'}
        disabled={!eligible || !ready || busy}
        onChange={setUpdates}
      />
      <AutomaticUpdatesHelp />
      {canRemove ? (
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={optIn ?? saved ?? false}
            disabled={!eligible || !ready || busy}
            onChange={(event) => setOptIn(event.target.checked)}
          />
          Remove when unassigned
        </label>
      ) : null}
      {canRemove ? (
        <>
          <label className="flex items-center gap-2">
            <input
              type="checkbox"
              checked={unenrol ?? savedUnenrol ?? false}
              disabled={!eligible || !ready || busy}
              onChange={(event) => setUnenrol(event.target.checked)}
            />
            Remove when management is removed
          </label>
          <p>
            For future install commands only. All covering assignments must opt
            in. Apple removes declarative apps when the device loses their
            configuration, including at unenrolment.
          </p>
        </>
      ) : null}
      {saved !== null ? (
        <p>Saved removal on unassignment: {saved ? 'On' : 'Off'}.</p>
      ) : null}
      {savedUnenrol !== null ? (
        <p>Saved removal on unenrolment: {savedUnenrol ? 'On' : 'Off'}.</p>
      ) : null}
      {assignment.state.status === 'error' ||
      assignment.state.status === 'partial' ? (
        <p role="alert">
          The saved assignment options could not be read.{' '}
          <RefreshButton onClick={assignment.reload} />
        </p>
      ) : null}
      <Button
        variant="primary"
        type="button"
        disabled={!eligible || busy || !ready}
        onClick={() => {
          if (updateReach > 0) setConfirmingUpdates(true)
          else void save(true)
        }}
      >
        Assign to this device
      </Button>{' '}
      <Button
        variant="secondary"
        type="button"
        disabled={busy || saved === null}
        onClick={() => void save(false)}
      >
        Withdraw direct assignment
      </Button>{' '}
      {canRemove && saved === true ? (
        <Button
          variant="secondary"
          type="button"
          disabled={busy}
          onClick={() =>
            void act(async () => {
              setPreview(await api.previewDirectRemoval(asset, enrolmentId))
            })
          }
        >
          Review withdrawal and uninstall
        </Button>
      ) : null}
      {!eligible ? (
        <p>
          The catalogue has no usable device licensing evidence for this app.
        </p>
      ) : null}
      {message === null ? null : <p role="status">{message}</p>}
      {receipt === null ? null : (
        <Link
          to={consoleHref('mdm-apps-catalogue', undefined, {
            removal: receipt,
          })}
        >
          View managed app removal results
        </Link>
      )}
      {error === null ? null : <p role="alert">{error}</p>}
      {confirmingUpdates ? (
        <ConfirmAutomaticUpdates
          app={asset.adamId}
          devices={updateReach}
          upTo={false}
          onCancel={() => setConfirmingUpdates(false)}
          onConfirm={() => {
            setConfirmingUpdates(false)
            void save(true)
          }}
        />
      ) : null}
      {preview === null ? null : (
        <ConfirmWithBlastRadius
          open
          title={`Withdraw and uninstall ${preview.bundleIdentifier}?`}
          actionLabel="Withdraw and request uninstall"
          object={{ kind: 'MDM enrolment', name: preview.enrolmentId }}
          blastRadius="One device. Removal requires no remaining assignment and a fresh report that this app is managed."
          impact={{
            kind: 'irreversible',
            description:
              'The app and its data may be removed from this device.',
            notUndone:
              'Reinstalling the app does not restore deleted app data.',
          }}
          busy={busy}
          onCancel={() => setPreview(null)}
          onConfirm={() => void confirm(preview)}
        />
      )}
    </section>
  )
}
