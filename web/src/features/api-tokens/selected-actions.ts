import type { AssignmentScope, ConsoleCapability } from '../../auth-client'
import type { TokenAction } from './api-tokens-api'

const requirements: Record<
  TokenAction,
  {
    capability: ConsoleCapability
    reads: readonly TokenAction[]
  }
> = {
  'fleet:read': { capability: 'fleet.read', reads: [] },
  'policy:read': { capability: 'policy.read', reads: [] },
  'vulnerabilities:read': { capability: 'vulnerabilities.read', reads: [] },
  'scripts:read': { capability: 'scripts.run', reads: ['fleet:read'] },
  'scripts:run': {
    capability: 'scripts.run',
    reads: ['fleet:read', 'scripts:read'],
  },
  'packages:read': { capability: 'fleet.read', reads: ['fleet:read'] },
  'packages:install': {
    capability: 'operations.create',
    reads: ['fleet:read', 'packages:read'],
  },
}

export const tokenActions = Object.keys(requirements) as TokenAction[]

/** Validate the exact selection. Never add reads or widen a group limit. */
export function actionProblem(
  actions: readonly TokenAction[],
  scope: AssignmentScope,
  permits: (key: ConsoleCapability, ...rest: ConsoleCapability[]) => boolean,
): string | null {
  if (!actions.length) return 'Select at least one action.'
  if (scope.kind === 'groups' && actions.includes('policy:read'))
    return 'Policy reads require fleet-wide access. Remove policy:read or choose all devices.'
  const capabilities: ConsoleCapability[] = []
  for (const action of actions) {
    const rule = requirements[action]
    if (!rule) return 'Unknown action.'
    const missing = rule.reads.filter((read) => !actions.includes(read))
    if (missing.length)
      return `For ${action}, also select ${missing.join(' and ')}.`
    capabilities.push(rule.capability)
  }
  if (!permits('access.mutate', ...capabilities))
    return 'Your role does not allow this combination of actions.'
  return null
}
