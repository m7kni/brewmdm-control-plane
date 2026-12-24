import { StatusWord } from '../../components'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createPolicyAssignmentStateAPI,
  policyAssignmentStateLabel,
  type PolicyAssignmentState,
} from './policy-assignment-state-api'

export function PolicyAssignmentStateBadge({
  state,
}: {
  readonly state: PolicyAssignmentState
}) {
  return (
    <StatusWord
      status={
        state === 'no-policy-assigned'
          ? 'fail'
          : state === 'policy-assigned-not-applied'
            ? 'warn'
            : 'ok'
      }
      label={policyAssignmentStateLabel(state)}
    />
  )
}

export function PolicyAssignmentStateDetail({
  endpointId,
}: {
  readonly endpointId: string
}) {
  const { state } = useConsoleQuery<PolicyAssignmentState | null>({
    key: endpointId,
    missing: 'The policy assignment state',
    load: async () =>
      (await createPolicyAssignmentStateAPI().read([endpointId])).items[0]
        ?.state ?? null,
  })
  // A read that has not finished is not "Unavailable": only a failed or empty
  // read says so, and neither ever reads as an assigned or unassigned state.
  if (state.status === 'loading')
    return (
      <span role="status" aria-busy="true">
        Checking
      </span>
    )
  const assignment =
    state.status === 'ready' || state.status === 'partial' ? state.data : null
  return assignment === null ? (
    'Unavailable'
  ) : (
    <PolicyAssignmentStateBadge state={assignment} />
  )
}
