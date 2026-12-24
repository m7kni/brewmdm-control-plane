import { Badge } from '../../components'

// User Enrollment limits app inventory to managed apps. It can still report
// supported device information and managed certificates.
export const personallyOwnedExplanation =
  'This device is enrolled with User Enrollment. App inventory is limited to managed apps.'

export function PersonalOwnershipNotice() {
  return (
    <section aria-label="Device ownership">
      <Badge tone="info">Personally owned</Badge>
      <p>{personallyOwnedExplanation}</p>
    </section>
  )
}
