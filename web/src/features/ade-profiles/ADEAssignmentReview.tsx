import { FactList } from '../../components'
import {
  assignmentIntro,
  selectionText,
  type AssignmentTarget,
} from './ade-profiles-presentation'

/** Review the Apple assignment and the evidence still needed after it. */
export function ADEAssignmentReview({
  profile,
  count,
  maximum,
  replaced,
}: {
  readonly profile: AssignmentTarget | null
  readonly count: number
  readonly maximum: number
  readonly replaced: number
}) {
  return (
    <section className="grid gap-2" aria-label="Assignment review">
      <h3>Assignment review</h3>
      <FactList
        items={[{ label: 'Target profile', value: profile?.profileName }]}
      />
      <p role="status">{selectionText(count, maximum, replaced)}</p>
      {profile === null ? null : <p>{assignmentIntro(profile)}</p>}
      <p>
        Apple records which profile Setup Assistant should use. Check the device
        record after it enrols to verify check-in.
      </p>
    </section>
  )
}
