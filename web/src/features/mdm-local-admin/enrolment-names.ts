import type {
  DeviceSummary,
  MDMFleetEnrolment,
  OwnerApiClient,
} from '../../admin-api'
import { loadAgentEndpoints } from '../compliance/compliance-api'
import { loadMDMOnlyEnrolments } from '../fleet/all-devices-sources'

export const unnamedDevice = 'Unnamed device'

export type EnrolmentNames = ReadonlyMap<string, string>

/**
 * Names an MDM enrolment the way an operator knows the Mac: the agent device's
 * own name when one is bound to the enrolment, otherwise its model and serial.
 * The enrolment id is never a name.
 */
export function buildEnrolmentNames(
  agents: ReadonlyArray<Pick<DeviceSummary, 'name' | 'ddmFacts'>>,
  enrolments: ReadonlyArray<
    Pick<MDMFleetEnrolment, 'enrolmentId' | 'modelFamily' | 'serialNumber'>
  >,
): EnrolmentNames {
  const names = new Map<string, string>()
  for (const enrolment of enrolments) {
    const parts = [enrolment.modelFamily, enrolment.serialNumber].filter(
      (part): part is string => part !== null && part !== '',
    )
    if (parts.length > 0) names.set(enrolment.enrolmentId, parts.join(' '))
  }
  for (const agent of agents)
    if (agent.ddmFacts !== null && agent.name !== '')
      names.set(agent.ddmFacts.enrolmentId, agent.name)
  return names
}

export function enrolmentLabel(names: EnrolmentNames, id: string): string {
  return names.get(id) ?? unnamedDevice
}

/** A failed or partial read only leaves a row unnamed; it never hides the row. */
export async function loadEnrolmentNames(
  api: Pick<OwnerApiClient, 'listDevices' | 'getMDMEnrolments'>,
): Promise<EnrolmentNames> {
  const [agents, enrolments] = await Promise.allSettled([
    loadAgentEndpoints(api),
    loadMDMOnlyEnrolments(api, 'active'),
  ])
  return buildEnrolmentNames(
    agents.status === 'fulfilled' ? agents.value.items : [],
    enrolments.status === 'fulfilled' ? enrolments.value.items : [],
  )
}
