import { useState } from 'react'
import { Input, Textarea } from '@m7kni/ui'

import { CreateDialog, Field } from '../../components'
import type { WaveDetails } from './migration-waves-api'
import { localDateTime, waveFailureMessage } from './migration-waves-text'

/** The name, note and planned deadline of a new or existing wave. */
export function WaveDetailsDialog({
  title,
  submitLabel,
  initial,
  onSave,
  onClose,
}: {
  readonly title: string
  readonly submitLabel: string
  readonly initial?: WaveDetails
  readonly onSave: (details: WaveDetails) => Promise<void>
  readonly onClose: () => void
}) {
  const [name, setName] = useState(initial?.name ?? '')
  const [note, setNote] = useState(initial?.note ?? '')
  const [deadline, setDeadline] = useState(
    localDateTime(initial?.plannedDeadline ?? null),
  )
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const save = async () => {
    setBusy(true)
    setFailure('')
    try {
      await onSave({
        name: name.trim(),
        note: note.trim() === '' ? null : note.trim(),
        plannedDeadline:
          deadline === '' ? null : new Date(deadline).toISOString(),
      })
    } catch (error) {
      setFailure(waveFailureMessage(error))
      setBusy(false)
    }
  }
  return (
    <CreateDialog
      open
      title={title}
      description="A wave is a list for planning. Making or changing one moves no device."
      submitLabel={submitLabel}
      busy={busy}
      submitDisabled={name.trim() === ''}
      error={failure || undefined}
      onClose={onClose}
      onSubmit={() => void save()}
    >
      <Field id="migration-wave-name" label="Name">
        <Input
          value={name}
          disabled={busy}
          autoComplete="off"
          onChange={(event) => setName(event.target.value)}
        />
      </Field>
      <Field id="migration-wave-note" label="Note (optional)">
        <Textarea
          rows={3}
          value={note}
          disabled={busy}
          onChange={(event) => setNote(event.target.value)}
        />
      </Field>
      <Field
        id="migration-wave-deadline"
        label="Planned deadline (optional, local time)"
        hint="For planning only. BrewMDM does not send it to Apple."
      >
        <Input
          type="datetime-local"
          value={deadline}
          disabled={busy}
          onChange={(event) => setDeadline(event.target.value)}
        />
      </Field>
    </CreateDialog>
  )
}
