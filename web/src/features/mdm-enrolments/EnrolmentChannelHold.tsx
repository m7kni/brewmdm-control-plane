import type { MDMFleetChannelHold } from '../../admin-api'
import { Timestamp } from '../../components'

// Shared wording for the current hold enforced by the check-in guard.
export function ChannelHoldDescription({
  hold,
}: {
  hold: MDMFleetChannelHold
}) {
  if (hold.state === 'awaiting-token-update')
    return (
      <>
        Held until{' '}
        <Timestamp value={{ kind: 'rfc3339', value: hold.heldUntil }} />. A
        reinstalled profile has not finished enrolling, so a different profile
        is refused until then; retries do not extend this. After that time,
        install a freshly issued profile.
      </>
    )
  if (hold.state === 'held')
    return (
      <>
        Held. A different enrolment profile is refused until the device checks
        out, an Owner releases the enrolment, or it is retired.
      </>
    )
  return <>None. A newly installed enrolment profile can enrol this device.</>
}
