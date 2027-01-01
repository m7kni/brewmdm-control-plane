import { Input } from '@m7kni/ui'
import { useState } from 'react'
import { Button, ConfirmWithBlastRadius, Field } from '../../components'
import { BulkExclusions, type BulkExcludedDevice } from './bulk-selection'
import type { AllDevicesRow } from './all-devices-model'
import {
  createDeviceDetailsClient,
  type DeviceDetailsClient,
} from './device-details-api'
import { detailsError } from './device-details-panel'

const defaultClient = createDeviceDetailsClient()

/** Tags live on agent device records: the checked rows that have one. */
export function bulkTagTargets(rows: readonly AllDevicesRow[]) {
  const ids = rows.flatMap((row) => (row.agent === null ? [] : [row.agent.id]))
  return { ids: [...new Set(ids)], skipped: rows.length - ids.length }
}

/** Adds or removes one free-form tag on every checked device, in one request. */
export function BulkTagActions({
  rows,
  hiddenRows = [],
  client = defaultClient,
  onChanged,
  onNotice,
}: {
  readonly rows: readonly AllDevicesRow[]
  readonly hiddenRows?: readonly BulkExcludedDevice[]
  readonly client?: Pick<DeviceDetailsClient, 'changeTags'>
  readonly onChanged: () => Promise<void>
  readonly onNotice: (notice: string) => void
}) {
  const { ids, skipped } = bulkTagTargets(rows)
  const [action, setAction] = useState<'add' | 'remove' | null>(null)
  const [tag, setTag] = useState('')
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const value = tag.trim()
  const label = action === 'remove' ? 'Remove tag' : 'Add tag'

  async function submit() {
    if (action === null || value === '' || busy) return
    setBusy(true)
    setFailure('')
    try {
      const receipt = await client.changeTags(
        ids,
        action === 'add' ? [value] : [],
        action === 'remove' ? [value] : [],
      )
      setAction(null)
      setTag('')
      onNotice(
        `${action === 'add' ? 'Added' : 'Removed'} tag "${value}": ${receipt.changed} changed, ${receipt.unchanged} already ${action === 'add' ? 'had it' : 'without it'}.`,
      )
      await onChanged()
    } catch (error) {
      setFailure(`Tags could not be changed. ${detailsError(error)}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <>
      {(['add', 'remove'] as const).map((choice) => (
        <Button
          key={choice}
          variant="secondary"
          size="sm"
          disabled={ids.length === 0 || busy}
          disabledReason="Check devices with an agent record to tag them."
          onClick={() => {
            setFailure('')
            setAction(choice)
          }}
        >
          {choice === 'add' ? 'Add tag' : 'Remove tag'}
        </Button>
      ))}
      <ConfirmWithBlastRadius
        open={action !== null}
        title={`${label} on ${ids.length} device${ids.length === 1 ? '' : 's'}?`}
        actionLabel={label}
        object={{ kind: 'Selection', name: `${ids.length} checked devices` }}
        blastRadius={`The tag is ${action === 'remove' ? 'removed from' : 'added to'} ${ids.length} checked device${ids.length === 1 ? '' : 's'} in one step; every device is changed or none is.${skipped === 0 ? '' : ` ${skipped} checked device${skipped === 1 ? ' has' : 's have'} no agent record and ${skipped === 1 ? 'is' : 'are'} left out.`}`}
        impact={{
          kind: 'fleet-change',
          description:
            'Tags are free text, compared without regard to case. Group rules that read tags may change membership.',
        }}
        busy={busy}
        confirmDisabled={value === ''}
        onCancel={() => setAction(null)}
        onConfirm={() => void submit()}
      >
        <ul aria-label="Devices to tag" className="fleet-bulk-targets">
          {rows
            .filter(({ agent }) => agent !== null)
            .map(({ key, name }) => (
              <li key={key}>{name}</li>
            ))}
        </ul>
        <BulkExclusions
          devices={[
            ...hiddenRows,
            ...rows.flatMap(({ key, name, agent }) =>
              agent === null ? [{ key, name, reason: 'No agent record.' }] : [],
            ),
          ]}
        />
        <Field id="devices-bulk-tag" label="Tag">
          <Input
            id="devices-bulk-tag"
            type="text"
            value={tag}
            autoComplete="off"
            disabled={busy}
            onChange={(event) => setTag(event.target.value)}
          />
        </Field>
        {failure === '' ? null : (
          <p className="ui-text-danger" role="alert">
            {failure}
          </p>
        )}
      </ConfirmWithBlastRadius>
    </>
  )
}
