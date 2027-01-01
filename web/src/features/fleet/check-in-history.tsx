import { useState } from 'react'
import {
  fleetCheckInHours,
  type DeviceSummary,
  type FleetCheckInWindow,
  type FleetPostureChange,
} from '../../admin-api'
import { Timestamp } from '../../components'
import { ruleStateLabels } from '../mdm-posture/presentation'

const hourMs = 3_600_000
const unknownHoursPath = Array.from(
  { length: fleetCheckInHours },
  (_, i) => `M${i + 0.5} 12v${i % 24 === 0 ? 4 : 1}`,
).join(' ')
const checkLabels: Record<FleetPostureChange['check'], string> = {
  verdict: 'Overall verdict',
  'storage-encryption': 'FileVault',
  'os-current': 'macOS',
  'agent-reporting': 'Agent',
  'homebrew-policy-conformance': 'Homebrew policy',
  'homebrew-current': 'Homebrew version',
}

export function FleetCheckInLegend({
  window,
}: {
  readonly window: FleetCheckInWindow
}) {
  const publications = window.policyPublications ?? []
  return (
    <div className="fleet-muted">
      Seven days of recorded agent activity, by hour from{' '}
      <Timestamp value={{ kind: 'rfc3339', value: window.startsAt }} />. Tall
      ticks show observed agent activity. Short ticks are unknown, not evidence
      of missed polls or offline time. MDM contact is separate. Agent contact
      does not confirm compliance or fresh inventory.
      {publications.length === 0 ? null : (
        <details>
          <summary>Global policy publication markers</summary>
          <p>
            Marks above the strip show baseline publications, not whether the
            device received them. Scoped marks also appear in a device’s
            details.
          </p>
          <ul>
            {publications.map((at) => (
              <li key={at}>
                <Timestamp value={{ kind: 'rfc3339', value: at }} />
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

export function FleetCheckInStrip({
  device,
  window,
}: {
  readonly device: DeviceSummary
  readonly window: FleetCheckInWindow
}) {
  const [open, setOpen] = useState(false)
  const hours = device.checkInHours
  if (hours === undefined)
    return (
      <div className="fleet-muted" title="Agent check-in history unavailable">
        <span className="sr-only">Agent check-in </span>history unavailable
      </div>
    )

  const observed = [...hours].flatMap((value, index) =>
    value === '+' ? [index] : [],
  )
  const start = Date.parse(window.startsAt)
  const scoped = device.scopedPolicyPublications ?? []
  const markers = [
    ...new Set(
      [...(window.policyPublications ?? []), ...scoped].map((at) =>
        Math.floor((Date.parse(at) - start) / hourMs),
      ),
    ),
  ]
  const changes = device.postureChanges ?? []
  const disk = device.disk
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>
        <svg
          width={fleetCheckInHours}
          height={16}
          viewBox={`0 0 ${fleetCheckInHours} 16`}
          role="img"
          aria-label={`${observed.length} of ${fleetCheckInHours} hours with observed agent activity; other hours unknown`}
        >
          <path d={unknownHoursPath} stroke="currentColor" opacity="0.35" />
          <path
            d={observed.map((i) => `M${i + 0.5} 6v7`).join(' ')}
            stroke="currentColor"
          />
          <path
            d={markers.map((i) => `M${i + 0.5} 0v4`).join(' ')}
            stroke="currentColor"
          />
        </svg>
      </summary>
      {!open ? null : observed.length === 0 ? (
        <p>No recorded agent check-ins in this window.</p>
      ) : (
        <ul aria-label="Hours with observed agent activity">
          {observed.map((i) => (
            <li key={i}>
              <Timestamp
                value={{
                  kind: 'rfc3339',
                  value: new Date(start + i * hourMs).toISOString(),
                }}
              />
            </li>
          ))}
        </ul>
      )}
      {!open ? null : changes.length === 0 ? (
        <p>No recorded verdict or rule start in this window.</p>
      ) : (
        <ul aria-label="Recorded posture state starts">
          {changes.map((change) => (
            <li key={change.check}>
              {checkLabels[change.check]}: {ruleStateLabels[change.state]} since{' '}
              <Timestamp value={{ kind: 'rfc3339', value: change.changedAt }} />
            </li>
          ))}
        </ul>
      )}
      {!open || disk === undefined ? null : (
        <p>
          Disk free: {disk.freeBytes.toLocaleString()} bytes measured{' '}
          <Timestamp value={{ kind: 'rfc3339', value: disk.collectedAt }} />.
        </p>
      )}
      {!open || scoped.length === 0 ? null : (
        <>
          <p>Published for this device or its group. Delivery is not shown.</p>
          <ul aria-label="Scoped baseline publications">
            {scoped.map((at) => (
              <li key={at}>
                <Timestamp value={{ kind: 'rfc3339', value: at }} />
              </li>
            ))}
          </ul>
        </>
      )}
    </details>
  )
}
