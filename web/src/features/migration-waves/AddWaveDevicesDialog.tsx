import { useState } from 'react'
import { NativeSelect, Textarea } from '@m7kni/ui'

import { Button, CreateDialog, Dialog, Field } from '../../components'
import { AddDevicesReport } from './AddDevicesReport'
import { AppleBusinessPicker } from './AppleBusinessPicker'
import type { AddDevicesResult, MigrationWavesAPI } from './migration-waves-api'
import { waveFailureMessage } from './migration-waves-text'

/** Add devices by pasting serial numbers, from a file or from Apple Business. */
export function AddWaveDevicesDialog({
  waveId,
  api,
  onChanged,
  onClose,
}: {
  readonly waveId: string
  readonly api: MigrationWavesAPI
  readonly onChanged: () => void
  readonly onClose: () => void
}) {
  const [source, setSource] = useState<'list' | 'apple-business'>('list')
  const [lines, setLines] = useState('')
  const [picked, setPicked] = useState<ReadonlySet<string>>(new Set())
  const [skipInvalid, setSkipInvalid] = useState(false)
  const [result, setResult] = useState<AddDevicesResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const text = source === 'list' ? lines : [...picked].join('\n')
  const readFile = async (file: File) => {
    setFailure('')
    setResult(null)
    try {
      setLines(await file.text())
    } catch {
      setFailure('The browser could not read this file.')
    }
  }
  const add = async () => {
    setBusy(true)
    setFailure('')
    setResult(null)
    try {
      const next = await api.addDevices(waveId, text, skipInvalid)
      if (next.applied) onChanged()
      setResult(next)
    } catch (error) {
      setFailure(waveFailureMessage(error))
    }
    setBusy(false)
  }
  if (result?.applied)
    return (
      <Dialog
        open
        title="Devices added"
        onClose={onClose}
        actions={<Button onClick={onClose}>Close</Button>}
      >
        <AddDevicesReport result={result} />
      </Dialog>
    )
  return (
    <CreateDialog
      open
      title="Add devices"
      description="Adding a device here does not move it."
      submitLabel="Add devices"
      busy={busy}
      submitDisabled={text.trim() === ''}
      error={failure || undefined}
      onClose={onClose}
      onSubmit={() => void add()}
    >
      <Field id="migration-wave-source" label="Add from">
        <NativeSelect
          value={source}
          disabled={busy}
          onChange={(event) => {
            setSource(
              event.target.value === 'apple-business'
                ? 'apple-business'
                : 'list',
            )
            setResult(null)
            setFailure('')
          }}
        >
          <option value="list">A pasted list or a file</option>
          <option value="apple-business">The synced Apple Business list</option>
        </NativeSelect>
      </Field>
      {source === 'apple-business' ? (
        <AppleBusinessPicker
          api={api}
          selected={picked}
          disabled={busy}
          onSelected={setPicked}
        />
      ) : (
        <>
          <Field
            id="migration-wave-file"
            label="File"
            hint="A CSV or text file. Its lines replace the list below, where you can check them."
          >
            <input
              type="file"
              accept=".csv,.txt,text/csv,text/plain"
              disabled={busy}
              onChange={(event) => {
                const file = event.target.files?.[0]
                if (file !== undefined) void readFile(file)
              }}
            />
          </Field>
          <Field
            id="migration-wave-serials"
            label="Serial numbers"
            hint="One a line. You can put a comma and a note after a serial number."
          >
            <Textarea
              rows={8}
              value={lines}
              disabled={busy}
              spellCheck={false}
              onChange={(event) => setLines(event.target.value)}
            />
          </Field>
          <label>
            <input
              type="checkbox"
              checked={skipInvalid}
              disabled={busy}
              onChange={(event) => setSkipInvalid(event.currentTarget.checked)}
            />{' '}
            Skip lines that are not valid
          </label>
        </>
      )}
      {result === null ? null : <AddDevicesReport result={result} />}
    </CreateDialog>
  )
}
