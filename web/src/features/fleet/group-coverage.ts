import type { AllDevicesRow } from './all-devices-model'
import type { DeviceGroupDetail } from './device-groups-api'

/** Explain a projection onto inventory. This never adds rows or chooses command targets. */
export function groupCoverage(
  detail: DeviceGroupDetail,
  candidates: readonly AllDevicesRow[],
  displayed: readonly AllDevicesRow[],
  filtered: boolean,
  complete: boolean,
) {
  const { group, revision } = detail
  const matches = new Set(displayed.map((row) => row.key))
  const scoped = new Set(candidates.map((row) => row.key))
  const linked = new Map<string, { id: string; name: string } | null>()
  for (const row of displayed) {
    const agent = row.agent
    if (agent?.mdmEnrolment?.status !== 'enrolled') continue
    const id = agent.ddmFacts?.enrolmentId
    if (id)
      linked.set(id, linked.has(id) ? null : { id: agent.id, name: row.name })
  }
  const notes: string[] = []
  let paired = 0
  const excluded = (label: string, key: string, mdm: boolean) => {
    const reason =
      scoped.has(key) && !mdm
        ? 'Hidden by the inactivity setting.'
        : scoped.has(key)
          ? 'Not shown separately after matching enrolments and applying inactivity settings.'
          : !complete
            ? 'Inventory incomplete.'
            : filtered
              ? 'Outside the filtered inventory.'
              : mdm
                ? 'No separate MDM row. A link to a matching agent could not be confirmed.'
                : 'Missing from the active inventory. Check the member record.'
    notes.push(`${label} · ${reason}`)
  }
  for (const id of revision.endpointIds) {
    const key = 'agent:' + id
    if (!matches.has(key)) excluded('Agent ' + id.slice(-8), key, false)
  }
  for (const { enrolmentId } of revision.mdmMembers) {
    const key = 'mdm:' + enrolmentId
    if (matches.has(key)) continue
    const label = 'Enrolment ' + enrolmentId.slice(-8)
    const agent = linked.get(enrolmentId)
    if (agent) {
      paired++
      notes.push(
        `${label} · Linked to ${agent.name} (agent ${agent.id.slice(-8)}). Counted once.`,
      )
    } else excluded(label, key, true)
  }
  const count = displayed.length
  const omitted = notes.length - paired
  const summary = [
    `Revision ${revision.revision}`,
    `${group.memberCount} membership record${group.memberCount === 1 ? '' : 's'}`,
    `${count} matching device${count === 1 ? '' : 's'}`,
    ...(paired ? [`${paired} linked`] : []),
    ...(complete
      ? omitted
        ? [`${omitted} excluded`]
        : []
      : ['Inventory incomplete']),
  ].join(' · ')
  return { summary, notes }
}
