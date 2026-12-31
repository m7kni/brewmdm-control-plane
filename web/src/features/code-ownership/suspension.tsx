import { Textarea } from '@m7kni/ui'
import { useId, useState } from 'react'
import { useCapabilities } from '../../auth/CapabilityContext'
import { Button, Field } from '../../components'
import {
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { parseOwnership, type CodeOwnership } from './ownership'
import { readCSRFCookie } from '../../lib/csrf-cookie'

type SuspendableClass =
  | 'group'
  | 'brewfile'
  | 'profile_assignment'
  | 'setting'
  | 'platform_default'
  | 'package_assignment'
  | 'app_store_assignment'

export async function suspendCodeOwnership(
  resourceClass: SuspendableClass,
  resourceId: string,
  reason: string,
): Promise<CodeOwnership> {
  const csrf = readCSRFCookie(document.cookie)
  if (csrf === null) throw ConsoleAPIError.fromHTTPStatus(401)
  const response = await fetch(
    `/api/v1/fleet-config/ownership/${resourceClass}/${encodeURIComponent(resourceId)}/suspend`,
    {
      method: 'POST',
      credentials: 'same-origin',
      redirect: 'error',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({ reason }),
    },
  )
  if (!response.ok) throw await ConsoleAPIError.fromHTTPResponse(response)
  if (!response.headers.get('Content-Type')?.startsWith('application/json'))
    throw ConsoleAPIError.invalidResponse()
  const result: unknown = await response.json()
  if (
    result === null ||
    typeof result !== 'object' ||
    Array.isArray(result) ||
    Object.keys(result).length !== 1 ||
    !('ownership' in result)
  )
    throw ConsoleAPIError.invalidResponse()
  const ownership = parseOwnership(result.ownership)
  if (ownership?.state !== 'suspended') throw ConsoleAPIError.invalidResponse()
  return ownership
}

export function OwnershipSuspension({
  resourceClass,
  resourceId,
  ownership,
  onSuspended,
}: {
  readonly resourceClass: SuspendableClass
  readonly resourceId: string
  readonly ownership: CodeOwnership | null
  readonly onSuspended: (ownership: CodeOwnership) => void | Promise<void>
}) {
  const { administrativeAuthority } = useCapabilities()
  const id = useId()
  const [open, setOpen] = useState(false)
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  useBusyOverlay(busy)
  useUnsavedChanges(
    open &&
      reason !== '' &&
      administrativeAuthority &&
      ownership?.state === 'code-owned',
  )
  const [failed, setFailed] = useState(false)
  if (!administrativeAuthority || ownership?.state !== 'code-owned') return null
  return open ? (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        if (busy || reason.trim() === '') return
        setBusy(true)
        setFailed(false)
        void suspendCodeOwnership(resourceClass, resourceId, reason)
          .then(async (metadata) => {
            if (
              metadata.resourceKey !== ownership.resourceKey ||
              metadata.version <= ownership.version
            )
              throw ConsoleAPIError.invalidResponse()
            await onSuspended(metadata)
            setOpen(false)
            setReason('')
          })
          .catch(() => setFailed(true))
          .finally(() => setBusy(false))
      }}
    >
      <p>
        Suspension allows console edits. An Owner or Admin session with a recent
        identity-provider confirmation is required. A fresh successful apply
        restores code ownership.
      </p>
      <Field id={id} label="Reason for suspension">
        <Textarea
          value={reason}
          required
          disabled={busy}
          onChange={(event) => setReason(event.target.value)}
        />
      </Field>
      {failed ? (
        <p role="alert">
          Suspension could not be confirmed. Refresh this view and confirm your
          Owner or Admin session with your identity provider before retrying.
        </p>
      ) : null}
      <Button
        type="submit"
        variant="destructive"
        loading={busy}
        disabled={reason.trim() === ''}
      >
        Suspend code ownership
      </Button>
      <Button
        variant="secondary"
        disabled={busy}
        onClick={() => setOpen(false)}
      >
        Cancel
      </Button>
    </form>
  ) : (
    <Button variant="secondary" onClick={() => setOpen(true)}>
      Suspend code ownership
    </Button>
  )
}
