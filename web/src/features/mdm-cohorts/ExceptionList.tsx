import { deviceReference } from '../fleet-groups/group-model'
import type { Choices, Workload } from './cohort-api'
import { exceptionsLabel } from './cohort-view'

export function ExceptionList({
  devices,
  exceptions,
}: {
  readonly devices: Choices['devices']
  readonly exceptions: Workload['exceptions']
}) {
  const entries = Object.entries(exceptions)
  if (!entries.length) return <>None</>
  const names = new Map(devices.map((device) => [device.id, device.name]))
  return (
    <details>
      <summary>{exceptionsLabel(exceptions)}</summary>
      <ul className="m-0 pl-4">
        {entries.map(([id, included]) => (
          <li key={id}>
            {deviceReference(names, id).label} ·{' '}
            {included ? 'Always include' : 'Always exclude'}
          </li>
        ))}
      </ul>
    </details>
  )
}
