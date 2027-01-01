export interface BulkExcludedDevice {
  readonly key: string
  readonly name: string
  readonly reason: string
}

export function BulkExclusions({
  devices,
}: {
  readonly devices: readonly BulkExcludedDevice[]
}) {
  if (devices.length === 0) return null
  return (
    <ul
      aria-label={`${devices.length} skipped ${devices.length === 1 ? 'device' : 'devices'}`}
      className="fleet-bulk-targets"
    >
      {devices.map(({ key, name, reason }) => (
        <li key={key}>
          {name}: Skipped: {reason}
        </li>
      ))}
    </ul>
  )
}
