import { useState } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { Link } from 'react-router'

import {
  Button,
  CreateDialog,
  Dialog,
  Field,
  QueryBoundary,
} from '../../components'
import { consoleHref } from '../../lib/console-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { AddDevicesReport } from './AddDevicesReport'
import {
  createMigrationWavesApi,
  type AddDevicesResult,
  type MigrationWavesAPI,
} from './migration-waves-api'
import { waveFailureMessage } from './migration-waves-text'

const defaultApi = createMigrationWavesApi()

/** Put devices selected on another list into an open wave. */
export function AddToWaveDialog({
  serialNumbers,
  api = defaultApi,
  onClose,
}: {
  readonly serialNumbers: readonly string[]
  readonly api?: MigrationWavesAPI
  readonly onClose: (added: boolean) => void
}) {
  const { state, reload } = useConsoleQuery({
    key: 'migration-waves:open',
    load: (signal) => api.list(false, signal),
    missing: 'The latest migration waves',
  })
  const [waveId, setWaveId] = useState('')
  const [result, setResult] = useState<AddDevicesResult | null>(null)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const add = async () => {
    setBusy(true)
    setFailure('')
    try {
      setResult(await api.addDevices(waveId, serialNumbers.join('\n'), false))
    } catch (error) {
      setFailure(waveFailureMessage(error))
    }
    setBusy(false)
  }
  if (result !== null) {
    const close = () => onClose(result.applied)
    return (
      <Dialog
        open
        title={result.applied ? 'Devices added' : 'Devices not added'}
        onClose={close}
        actions={<Button onClick={close}>Close</Button>}
      >
        <AddDevicesReport result={result} />
        {result.applied ? (
          <p>
            <Link to={consoleHref('migration-wave-detail', { waveId })}>
              Open the wave
            </Link>
          </p>
        ) : null}
      </Dialog>
    )
  }
  return (
    <CreateDialog
      open
      title="Add to migration wave"
      description={`Devices selected: ${serialNumbers.length}. Adding a device to a wave does not move it.`}
      submitLabel="Add to wave"
      busy={busy}
      submitDisabled={waveId === ''}
      error={failure || undefined}
      onClose={() => onClose(false)}
      onSubmit={() => void add()}
    >
      <QueryBoundary
        state={state}
        subject="migration waves"
        capability="fleet.read"
        onRetry={reload}
        empty={{
          when: (waves) => waves.length === 0,
          view: (
            <p>
              No migration wave is open. Make one under{' '}
              <Link to={consoleHref('migration-waves')}>
                Move from another MDM
              </Link>{' '}
              first.
            </p>
          ),
        }}
      >
        {(waves) => (
          <Field id="add-to-migration-wave" label="Migration wave">
            <NativeSelect
              value={waveId}
              disabled={busy}
              onChange={(event) => setWaveId(event.target.value)}
            >
              <option value="">Choose a wave</option>
              {waves.map((wave) => (
                <option key={wave.id} value={wave.id}>
                  {wave.name}
                </option>
              ))}
            </NativeSelect>
          </Field>
        )}
      </QueryBoundary>
    </CreateDialog>
  )
}
