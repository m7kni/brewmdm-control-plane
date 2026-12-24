import { useAgentFactGroups } from './agent-fact-groups'
import type { ManagedScriptExecutionContext } from './managed-scripts-api'

const homebrewPath = '/opt/homebrew'

/** Root code from a folder that a non-root account owns is root for that account. */
export function HomebrewPathWarning({
  runAs,
  texts,
}: {
  readonly runAs: ManagedScriptExecutionContext | undefined
  readonly texts: readonly string[]
}) {
  if (
    runAs === 'signed-in-user' ||
    !texts.some((text) => text.includes(homebrewPath))
  )
    return null
  return (
    <p role="note">
      <strong>This script names {homebrewPath}.</strong> The Homebrew service
      account can change the files there. A program that this script runs from
      that folder gives that account root on the Mac.
    </p>
  )
}

/** Names the groups that a Mac can join by what it reports about itself. */
export function AgentFactGroupsWarning({
  runAs,
  groupIds,
  nameOf,
}: {
  readonly runAs: ManagedScriptExecutionContext
  readonly groupIds: readonly string[]
  readonly nameOf: (groupId: string) => string
}) {
  const { reading, unchecked } = useAgentFactGroups(groupIds)
  return (
    <>
      {reading.length === 0 ? null : (
        <p role="note">
          <strong>
            {reading.map(nameOf).join(', ')}: the group rule reads facts that a
            Mac reports about itself.
          </strong>{' '}
          The Homebrew service account on a Mac can change its software lists
          and custom attributes. The signed-in user can change an attribute
          whose script runs as them. Either can so put the Mac in the group.
          This script then runs there as{' '}
          {runAs === 'signed-in-user' ? 'the signed-in user' : 'root'}.
        </p>
      )}
      {unchecked.length === 0 ? null : (
        <p role="note">
          The rule of {unchecked.map(nameOf).join(', ')} could not be checked
          for facts that a Mac reports about itself.
        </p>
      )}
    </>
  )
}
