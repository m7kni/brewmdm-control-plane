import type { MDMDeclarativeFact } from '../../admin-api'
import { Panel, Table, Timestamp } from '../../components'

const systemHealth = 'device.system.health'

// Apple 27.2 device.system.health: every component accepts ok/error, but
// only the listed components can report the additional repair states.
const components: readonly (readonly [string, string, readonly string[]])[] = [
  ['Baseband', 'Baseband', []],
  ['Camera', 'Camera', ['non-genuine', 'pending-repair']],
  ['Display', 'Display', ['non-genuine', 'pending-repair']],
  ['FaceID', 'Face ID', ['pending-repair']],
  ['NFC', 'NFC', []],
  ['TouchID', 'Touch ID', ['pending-repair']],
  ['UWB', 'Ultra-wideband radio', []],
]

function healthState(value: unknown, otherStates: readonly string[]): string {
  if (value === 'ok') return 'Operating normally'
  if (value === 'error') return 'Error detected'
  if (typeof value !== 'string' || !otherStates.includes(value))
    return 'Unrecognised status'
  return value === 'non-genuine'
    ? 'Non-genuine component'
    : 'Restart needed to finish repair'
}

export function DeviceSystemHealth({
  facts,
  supervised,
}: {
  readonly facts: readonly MDMDeclarativeFact[] | undefined
  readonly supervised: boolean | null
}) {
  const report = facts?.find(
    (fact) => fact.path === systemHealth && fact.source === systemHealth,
  )
  const value = report?.value
  const record =
    value !== null && typeof value === 'object' && !Array.isArray(value)
      ? (value as Readonly<Record<string, unknown>>)
      : null
  const rows =
    record === null
      ? []
      : components.flatMap(([key, label, otherStates]) =>
          Object.hasOwn(record, key)
            ? [{ key, label, state: healthState(record[key], otherStates) }]
            : [],
        )
  return (
    <Panel>
      <h2>System health</h2>
      <p>
        Declarative device status. Apple supports this report on the device
        channel of supervised iPhones and iPads running 27.0 or later. A
        component that is not listed has no reported result.
      </p>
      {report === undefined ? (
        <p>
          {supervised === false
            ? 'System health reporting is not supported for unsupervised enrolments.'
            : 'No current system health report.'}
        </p>
      ) : (
        <>
          <p>
            Observed{' '}
            <Timestamp value={{ kind: 'rfc3339', value: report.observedAt }} />
          </p>
          {record === null ? (
            <p>System health report unavailable or unreadable.</p>
          ) : (
            <Table
              caption="Reported component health"
              rows={rows}
              rowKey={(row) => row.key}
              empty="No recognised components were reported."
              columns={[
                {
                  key: 'label',
                  header: 'Component',
                  render: (row) => row.label,
                },
                {
                  key: 'state',
                  header: 'Reported status',
                  render: (row) => row.state,
                },
              ]}
            />
          )}
        </>
      )}
    </Panel>
  )
}
