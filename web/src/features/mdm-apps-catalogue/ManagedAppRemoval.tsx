import { NativeSelect } from '@m7kni/ui'
import { useState, type FormEvent } from 'react'
import { Button, Field, QueryBoundary, RefreshButton } from '../../components'
import { ConfirmWithBlastRadius } from '../../components/confirm-with-blast-radius'
import { CreateDrawer } from '../../components/create-drawer'
import { toConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import type { GroupDirectoryState } from '../library-assignments/use-group-directory'
import {
  removalStateLabel,
  type AppsCatalogueAPI,
  type ManagedAppRemovalPreview,
  type ManagedAppRemovalRequest,
} from './apps-catalogue-api'

export function ManagedAppRemoval({
  api,
  directory,
  onQueued,
  onClose,
}: {
  readonly api: AppsCatalogueAPI
  readonly directory: GroupDirectoryState
  readonly onQueued: (id: string, skipped: number) => void
  readonly onClose: () => void
}) {
  const [kind, setKind] =
    useState<ManagedAppRemovalRequest['targetKind']>('enrolment')
  const [target, setTarget] = useState('')
  const [bundle, setBundle] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [reviewed, setReviewed] = useState<{
    input: ManagedAppRemovalRequest
    preview: ManagedAppRemovalPreview
    targetName: string
  } | null>(null)
  const showFailure = (failure: unknown, fallback: string) => {
    const received = toConsoleAPIError(failure)
    const cause = received?.cause
    setError(
      (cause?.kind === 'http-status' && cause.status === 409
        ? cause.detail
        : null) ??
        received?.message ??
        fallback,
    )
  }
  const review = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (busy) return
    setBusy(true)
    setError(null)
    const input = {
      bundleIdentifier: bundle.trim(),
      targetKind: kind,
      targetId: target.trim(),
    }
    const group =
      kind === 'group' && directory.kind === 'loaded'
        ? directory.directory.groups.find((item) => item.id === input.targetId)
        : undefined
    try {
      const preview = await api.previewRemoval(input)
      setReviewed({ input, preview, targetName: group?.name ?? input.targetId })
    } catch (failure) {
      showFailure(
        failure,
        'The devices could not be reviewed. Nothing was queued.',
      )
    } finally {
      setBusy(false)
    }
  }
  const confirm = async () => {
    if (busy || reviewed === null) return
    setBusy(true)
    try {
      const receipt = await api.requestRemoval(
        reviewed.input,
        reviewed.preview.confirmation,
      )
      onQueued(receipt.requestId, receipt.skipped)
    } catch (failure) {
      showFailure(
        failure,
        'The removal request could not be confirmed. Check Audit before trying again.',
      )
    } finally {
      setReviewed(null)
      setBusy(false)
    }
  }
  if (reviewed !== null) {
    const ids = reviewed.preview.enrolmentIds
    const group = reviewed.input.targetKind === 'group'
    return (
      <ConfirmWithBlastRadius
        open
        title={`Uninstall ${reviewed.input.bundleIdentifier}?`}
        actionLabel="Request uninstall"
        object={{
          kind: group ? 'Device group' : 'MDM enrolment',
          name: reviewed.targetName,
        }}
        blastRadius={`${ids.length} ${ids.length === 1 ? 'enrolment' : 'enrolments'} in this review. Only eligible devices that confirm the app is managed can receive the uninstall command.`}
        impact={{
          kind: 'irreversible',
          description:
            'The app and its data may be removed from the reviewed devices.',
          notUndone: 'Reinstalling the app does not restore deleted app data.',
        }}
        busy={busy}
        onCancel={() => setReviewed(null)}
        onConfirm={() => void confirm()}
      >
        {group ? (
          <details>
            <summary>Reviewed enrolments</summary>
            <ul>
              {ids.map((id) => (
                <li key={id}>{id}</li>
              ))}
            </ul>
          </details>
        ) : null}
      </ConfirmWithBlastRadius>
    )
  }
  return (
    <CreateDrawer
      open
      title="Uninstall a managed app"
      busy={busy}
      onClose={onClose}
      dirty={bundle.trim() !== '' || target.trim() !== ''}
      closesByQuery
    >
      <p>
        This requests uninstall of the named app on the selected device or on
        every eligible device in the selected group. Removing the app also
        removes its app data.
      </p>
      <p>
        The device must confirm the app is managed. Required or optional
        assignments can block uninstall. This does not withdraw assignments,
        reclaim licences or uninstall signed packages.
      </p>
      <form onSubmit={(event) => void review(event)}>
        <Field id="removal-bundle" label="App bundle identifier">
          <input
            required
            value={bundle}
            onChange={(event) => setBundle(event.target.value)}
          />
        </Field>
        <Field id="removal-target-kind" label="Target">
          <NativeSelect
            value={kind}
            onChange={(event) => {
              setKind(event.target.value === 'group' ? 'group' : 'enrolment')
              setTarget('')
            }}
          >
            <option value="enrolment">One device</option>
            <option value="group">Device group</option>
          </NativeSelect>
        </Field>
        {kind === 'group' &&
        directory.kind === 'loaded' &&
        directory.directory.complete ? (
          <Field id="removal-group" label="Device group">
            <NativeSelect
              required
              value={target}
              onChange={(event) => setTarget(event.target.value)}
            >
              <option value="">Select a group</option>
              {directory.directory.groups.map((group) => (
                <option key={group.id} value={group.id}>
                  {group.name}
                </option>
              ))}
            </NativeSelect>
          </Field>
        ) : (
          <Field
            id="removal-target"
            label={kind === 'group' ? 'Device group ID' : 'MDM enrolment ID'}
          >
            <input
              required
              value={target}
              onChange={(event) => setTarget(event.target.value)}
            />
          </Field>
        )}
        {error === null ? null : <p role="alert">{error}</p>}
        <Button type="submit" disabled={busy}>
          Review devices
        </Button>
      </form>
    </CreateDrawer>
  )
}

export function ManagedAppRemovalOutcome({
  api,
  id,
  skipped,
  onClose,
}: {
  readonly api: AppsCatalogueAPI
  readonly id: string
  readonly skipped: number | null
  readonly onClose: () => void
}) {
  const query = useConsoleQuery({
    key: `apps-catalogue-removal:${id}`,
    load: () => api.readRemoval(id),
    missing: 'The managed app removal request',
    count: (rows) => rows.length,
  })
  return (
    <CreateDrawer open title="Managed app removal results" onClose={onClose}>
      <p>
        Acknowledged is a device command result, not an inventory observation.
      </p>
      {skipped === null || skipped === 0 ? null : (
        <p>{skipped} ineligible devices were skipped.</p>
      )}
      <RefreshButton onClick={query.reload} />
      <QueryBoundary
        state={query.state}
        subject="Managed app removal results"
        capability="fleet.read"
        onRetry={query.reload}
        empty={{ when: () => false, view: null }}
      >
        {(rows) => (
          <ul>
            {rows.map(({ enrolmentId, state, blocker }) => (
              <li key={enrolmentId}>
                {enrolmentId}: {blocker ?? removalStateLabel[state]}
              </li>
            ))}
          </ul>
        )}
      </QueryBoundary>
    </CreateDrawer>
  )
}
