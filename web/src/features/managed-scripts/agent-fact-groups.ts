import { useEffect, useState } from 'react'
import { ConsoleAPIError } from '../../lib/console-api-error'
import {
  createDeviceGroupsAPI,
  type DeviceGroupsAPI,
  type DynamicRule,
} from '../fleet/device-groups-api'

type RuleReader = Pick<DeviceGroupsAPI, 'readRule'>

// Facts that the agent reports from the Homebrew service account, which can
// falsify them. Another group's roster is followed to that group's own rule.
const agentFacts: ReadonlySet<string> = new Set([
  'installed_package',
  'installed_cask',
  'open_vulnerability',
])
const customAttributePrefix = 'custom_attribute.'
const groupFact = 'device_group'

function* predicates(
  rule: DynamicRule,
): Generator<{ readonly fact: string; readonly value: string }> {
  if ('predicate' in rule) yield rule.predicate
  else if ('not' in rule) yield* predicates(rule.not)
  else
    for (const term of 'all' in rule ? rule.all : rule.any)
      yield* predicates(term)
}

/** Whether a Mac can put itself in the group by what its agent reports. */
export async function groupReadsAgentFacts(
  groupId: string,
  api: RuleReader = createDeviceGroupsAPI(),
): Promise<boolean> {
  const seen = new Set<string>()
  const waiting = [groupId]
  for (let id = waiting.pop(); id !== undefined; id = waiting.pop()) {
    if (seen.has(id)) continue
    seen.add(id)
    let rule: DynamicRule
    try {
      rule = await api.readRule(id)
    } catch (error: unknown) {
      // A group whose members were chosen by hand has no rule.
      if (
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'http-status' &&
        error.cause.status === 404
      )
        continue
      throw error
    }
    for (const { fact, value } of predicates(rule)) {
      if (agentFacts.has(fact) || fact.startsWith(customAttributePrefix))
        return true
      if (fact === groupFact) waiting.push(value)
    }
  }
  return false
}

export type AgentFactGroups = {
  readonly reading: readonly string[]
  readonly unchecked: readonly string[]
}

/** The chosen groups whose rules read agent facts, or could not be read. */
export function useAgentFactGroups(
  groupIds: readonly string[],
): AgentFactGroups {
  const key = [...new Set(groupIds)]
    .filter((id) => id !== '')
    .sort()
    .join(',')
  const [found, setFound] = useState<AgentFactGroups>({
    reading: [],
    unchecked: [],
  })
  useEffect(() => {
    let live = true
    const ids = key === '' ? [] : key.split(',')
    void Promise.allSettled(ids.map((id) => groupReadsAgentFacts(id))).then(
      (results) => {
        if (!live) return
        setFound({
          reading: ids.filter((_, index) => {
            const result = results[index]
            return result?.status === 'fulfilled' && result.value
          }),
          unchecked: ids.filter(
            (_, index) => results[index]?.status === 'rejected',
          ),
        })
      },
    )
    return () => {
      live = false
    }
  }, [key])
  return found
}
