import { useState } from 'react'
import { Button } from '../../components'
import { BulkExclusions, type BulkExcludedDevice } from './bulk-selection'
import type { AllDevicesRow } from './all-devices-model'
import {
  managedScriptLimits,
  type ManagedScriptsApiClient,
} from '../managed-scripts/managed-scripts-api'
import {
  RunScriptNowDialog,
  type RunScriptTargetDevice,
} from '../managed-scripts/RunScriptNowDialog'

/** Managed scripts run on active Macs that have a BrewMDM agent record. */
export function bulkRunScriptTargets(rows: readonly AllDevicesRow[]): {
  readonly devices: readonly RunScriptTargetDevice[]
  readonly skipped: number
} {
  const seen = new Set<string>()
  const devices: RunScriptTargetDevice[] = []
  let skipped = 0
  for (const row of rows) {
    if (
      row.agent === null ||
      row.agent.authorityStatus !== 'active' ||
      row.platformValue !== 'macos'
    ) {
      skipped += 1
      continue
    }
    if (seen.has(row.agent.id)) continue
    seen.add(row.agent.id)
    devices.push({ id: row.agent.id, name: row.name })
  }
  return { devices, skipped }
}

/** Queues one managed script run across every checked active Mac. */
export function BulkRunScriptAction({
  rows,
  hiddenRows = [],
  client,
  onNotice,
}: {
  readonly rows: readonly AllDevicesRow[]
  readonly hiddenRows?: readonly BulkExcludedDevice[]
  readonly client?: Pick<ManagedScriptsApiClient, 'list' | 'runNow'>
  readonly onNotice: (notice: string) => void
}) {
  const { devices, skipped } = bulkRunScriptTargets(rows)
  const [open, setOpen] = useState(false)
  const overLimit = devices.length > managedScriptLimits.runNowDevices

  return (
    <>
      <Button
        variant="secondary"
        size="sm"
        disabled={devices.length === 0 || overLimit}
        disabledReason={
          overLimit
            ? `Select at most ${managedScriptLimits.runNowDevices} Macs to run a script now.`
            : 'Check active Macs with the BrewMDM agent to run a script.'
        }
        onClick={() => setOpen(true)}
      >
        Run script now
      </Button>
      <RunScriptNowDialog
        open={open}
        devices={devices}
        skippedCount={skipped}
        reviewNotes={
          <BulkExclusions
            devices={[
              ...hiddenRows,
              ...rows.flatMap(({ key, name, agent }) =>
                devices.some(({ id }) => id === agent?.id)
                  ? []
                  : [{ key, name, reason: 'No active Mac agent.' }],
              ),
            ]}
          />
        }
        client={client}
        onClose={() => setOpen(false)}
        onQueued={onNotice}
      />
    </>
  )
}
