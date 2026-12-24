import { visiblePageCSV } from '../fleet/fleet-surface-contracts'
import type { MigrationWaveDevice } from './migration-waves-api'
import {
  deviceStatusNotes,
  waveReasonLabels,
  waveStateLabels,
} from './migration-waves-text'

/** The devices as CSV. No cell can run as a formula in a spreadsheet. */
export function waveDevicesCSV(
  devices: readonly MigrationWaveDevice[],
): string {
  return visiblePageCSV(
    [
      'Serial number',
      'Product family',
      'State',
      'Reason',
      'Details',
      'Deadline',
      'Moved at',
      'Read from Apple',
      'Note',
    ],
    devices.map((device) => [
      device.serialNumber,
      device.productFamily,
      waveStateLabels[device.state],
      waveReasonLabels[device.reason],
      deviceStatusNotes(device).join(' '),
      device.deadline,
      device.movedAt,
      device.appleObservedAt,
      device.note,
    ]),
  )
}
