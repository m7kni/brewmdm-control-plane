import type { MDMFleetEnrolment } from '../../admin-api'

// Join only the enrolments in scope. Never report the schema's eligible
// platforms as the platforms that the preview actually reached.
export function targetPlatforms(
  enrolments: readonly Pick<
    MDMFleetEnrolment,
    'enrolmentId' | 'platform' | 'modelFamily'
  >[],
  targetIds: readonly string[],
): { readonly known: readonly string[]; readonly unknown: number } {
  const byId = new Map(enrolments.map((row) => [row.enrolmentId, row]))
  const known = new Set<string>()
  let unknown = 0
  for (const id of new Set(targetIds)) {
    const enrolment = byId.get(id)
    if (enrolment === undefined || enrolment.platform === null) {
      unknown += 1
    } else {
      known.add(
        {
          macos: 'macOS',
          ios: enrolment.modelFamily === 'iPad' ? 'iPadOS' : 'iOS',
          tvos: 'tvOS',
          watchos: 'watchOS',
          visionos: 'visionOS',
        }[enrolment.platform],
      )
    }
  }
  return { known: [...known].sort(), unknown }
}
