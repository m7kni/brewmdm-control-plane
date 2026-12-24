import { NativeSelect } from '@m7kni/ui'
import { useState, type FormEvent } from 'react'
import { Button, Field } from '../../components'
import { ConsoleAPIError } from '../../lib/console-api-error'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createDeviceGroupsAPI,
  type DeviceGroup,
} from '../fleet/device-groups-api'
import {
  createVulnerabilitiesApiClient,
  type PackageFinding,
} from './vulnerabilities-api'

async function loadGroups(): Promise<readonly DeviceGroup[]> {
  const api = createDeviceGroupsAPI()
  const groups: DeviceGroup[] = []
  let cursor: string | null = null
  do {
    const page = await api.list(cursor === null ? {} : { cursor })
    groups.push(...page.items)
    cursor = page.nextCursor
  } while (cursor !== null)
  return groups
}

export function RiskAcceptanceForm({
  finding,
  onSaved,
  onCancel,
}: {
  readonly finding: PackageFinding
  readonly onSaved: () => void
  readonly onCancel: () => void
}) {
  const groups = useConsoleQuery({
    key: 'risk-acceptance-groups',
    load: loadGroups,
    missing: 'Device groups',
  })
  const [thisPackage, setThisPackage] = useState(true)
  const [groupId, setGroupId] = useState('')
  const [reason, setReason] = useState('')
  const [expiry, setExpiry] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent) {
    event.preventDefault()
    if (busy) return
    const at = new Date(expiry)
    if (!reason.trim() || !(at.getTime() > Date.now())) {
      setError('Enter a reason and a future expiry.')
      return
    }
    setBusy(true)
    setError('')
    try {
      await createVulnerabilitiesApiClient().acceptRisk({
        advisoryId: finding.advisoryId,
        reason: reason.trim(),
        expiresAt: at.toISOString(),
        ...(thisPackage
          ? { packageKind: finding.kind, packageIdentity: finding.identity }
          : {}),
        ...(groupId === '' ? {} : { groupId }),
      })
      onSaved()
    } catch (err) {
      setError(
        err instanceof ConsoleAPIError &&
          err.cause.kind === 'http-status' &&
          err.cause.status === 404
          ? 'No retained finding matches this scope. Refresh the assessment or choose another scope.'
          : 'Risk acceptance was not saved. Check your access and try again.',
      )
    } finally {
      setBusy(false)
    }
  }

  const state = groups.state
  const items =
    state.status === 'ready' || state.status === 'partial' ? state.data : []
  return (
    <form
      onSubmit={(event) => void submit(event)}
      aria-label={`Accept risk for ${finding.advisoryId}`}
    >
      <p>
        Accept risk for {finding.advisoryId}. This finding stays visible. It
        stops counting towards vulnerability alerts and posture for the selected
        scope until expiry.
      </p>
      <Field id="risk-package-scope" label="Packages">
        <NativeSelect
          disabled={busy}
          value={thisPackage ? 'one' : 'all'}
          onChange={(event) =>
            setThisPackage(event.currentTarget.value === 'one')
          }
        >
          <option value="one">
            Only {finding.identity} ({finding.kind})
          </option>
          <option value="all">All packages for this CVE</option>
        </NativeSelect>
      </Field>
      <Field id="risk-group-scope" label="Devices">
        <NativeSelect
          disabled={busy}
          value={groupId}
          onChange={(event) => setGroupId(event.currentTarget.value)}
        >
          <option value="">Entire fleet</option>
          {items.map((group) => (
            <option key={group.id} value={group.id}>
              {group.name}
            </option>
          ))}
        </NativeSelect>
      </Field>
      {state.status === 'loading' ? (
        <p role="status">Loading device groups.</p>
      ) : null}
      {state.status === 'error' ? (
        <p role="status">
          Device groups could not be loaded.{' '}
          <Button type="button" variant="outline" onClick={groups.reload}>
            Retry
          </Button>
        </p>
      ) : null}
      <Field id="risk-reason" label="Reason">
        <textarea
          required
          disabled={busy}
          value={reason}
          onChange={(event) => setReason(event.currentTarget.value)}
        />
      </Field>
      <Field id="risk-expiry" label="Expiry (your local time)">
        <input
          type="datetime-local"
          required
          disabled={busy}
          value={expiry}
          onChange={(event) => setExpiry(event.currentTarget.value)}
        />
      </Field>
      {error !== '' ? <p role="alert">{error}</p> : null}
      <Button type="submit" disabled={busy}>
        Accept risk
      </Button>
      <Button
        type="button"
        variant="outline"
        disabled={busy}
        onClick={onCancel}
      >
        Cancel
      </Button>
    </form>
  )
}
