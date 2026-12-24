import type { MDMEnrolmentAPNS } from '../../admin-api'
import { Timestamp } from '../../components'

export const apnsOutcomeLabel = 'APNs provider outcome'
export const apnsContactLabel = 'Device contact after acceptance'

const outcomeLabels = {
  accepted: 'Accepted',
  rejected: 'Rejected',
  certificate_alarm: 'Certificate alarm',
} as const

export function EnrolmentAPNSOutcome({
  apns,
}: {
  readonly apns: MDMEnrolmentAPNS
}) {
  if (apns.lastOutcome === null) return <span>Not observed</span>
  return (
    <>
      <span>{outcomeLabels[apns.lastOutcome]}</span>
      {' · '}
      <Timestamp value={{ kind: 'rfc3339', value: apns.lastOutcomeAt }} />
    </>
  )
}

export function apnsContactText(apns: MDMEnrolmentAPNS): string {
  if (apns.contactAfterAcceptance === null) return 'Not applicable'
  return apns.contactAfterAcceptance ? 'Yes' : 'No'
}
