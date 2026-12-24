import type { ScriptReadiness } from '../../admin-api'
import { Badge, FactList, Panel, Timestamp } from '../../components'

type Reason =
  ScriptReadiness['state'] | NonNullable<ScriptReadiness['signingHold']>

// One reason, whoever gives it. The server signs nothing for a key that it
// cannot use, so that outranks what a runner says of itself. A runner that has no
// server address or identity must put that right first.
function readinessReason({ state, signingHold }: ScriptReadiness): Reason {
  return signingHold !== null &&
    (state === 'ready' || state === 'server-not-trusted')
    ? signingHold
    : state
}

function readinessLabel(reason: Reason) {
  switch (reason) {
    case 'agent-update-needed':
      return { label: 'Update the agent to run scripts', tone: 'warn' } as const
    case 'ready':
      return { label: 'Ready to run scripts', tone: 'success' } as const
    case 'server-address-missing':
      return {
        label: 'Scripts on hold: the Mac has no server address',
        tone: 'warn',
      } as const
    case 'server-not-trusted':
    case 'key-retired':
      return {
        label: 'Scripts on hold: the Mac still trusts the old server key',
        tone: 'warn',
      } as const
    case 'key-unknown':
      return {
        label:
          'Scripts on hold: the Mac trusts a key that this server does not have',
        tone: 'warn',
      } as const
    case 'key-lost':
      return {
        label: 'Scripts on hold: the Mac trusts a key that this server lost',
        tone: 'warn',
      } as const
    case 'identity-unavailable':
      return {
        label: 'Scripts on hold: the Mac cannot read its device identity',
        tone: 'danger',
      } as const
  }
}

const refusalText: Readonly<
  Record<NonNullable<ScriptReadiness['lastRefusal']>, string>
> = {
  malformed: 'The work could not be read.',
  'signature-invalid': 'The signature did not match this server.',
  'wrong-server': 'The work came from another server.',
  'wrong-device': 'The work was for another Mac.',
  'issued-in-future': 'The work was dated in the future. Check the clocks.',
  expired: 'The work had expired.',
  'older-than-accepted': 'The Mac already has newer work.',
  'file-unsafe': 'The work file on the Mac could have been changed by others.',
  'state-version-unknown': 'The Mac’s record is from a newer agent.',
}

export function DeviceScriptReadiness({
  readiness,
}: {
  readonly readiness: ScriptReadiness
}) {
  const reason = readinessReason(readiness)
  const { label, tone } = readinessLabel(reason)
  const wrongKey =
    reason === 'server-not-trusted' ||
    reason === 'key-retired' ||
    reason === 'key-unknown' ||
    reason === 'key-lost'
  const counts = [
    [
      'Left out for now: no room, or a value could not be read',
      readiness.waitingForRoom,
    ],
    ['Waiting for someone to sign in', readiness.waitingForUser],
    ['Results dropped by the Mac', readiness.droppedResults],
  ] as const
  const facts = [
    ...(readiness.runnerVersion === null
      ? []
      : [{ label: 'Runner version', value: readiness.runnerVersion }]),
    ...counts
      .filter(([, count]) => count > 0)
      .map(([name, count]) => ({ label: name, value: count })),
  ]
  return (
    <Panel>
      <h2>Script readiness</h2>
      <Badge tone={tone}>{label}</Badge>
      {readiness.reportedAt === null ? (
        <p className="ui-text-secondary">
          This Mac’s agent has not reported that it can run scripts. It gets no
          scripts until it does.
        </p>
      ) : (
        <p className="ui-text-secondary">
          Reported{' '}
          <Timestamp value={{ kind: 'rfc3339', value: readiness.reportedAt }} />
        </p>
      )}
      {wrongKey ? (
        <p>
          A Mac that this server manages gets the current key by itself. On any
          other Mac, replace the trust profile or pin file, or run{' '}
          <code>brewmdm-script-runner reset-trust</code> as root.
        </p>
      ) : null}
      {readiness.clockBehind ? (
        <p>The Mac’s clock is behind, so its scripts are waiting.</p>
      ) : null}
      {wrongKey || readiness.lastRefusal === null ? null : (
        <p>
          The Mac last refused its work. {refusalText[readiness.lastRefusal]}
        </p>
      )}
      {facts.length === 0 ? null : (
        <FactList label="Script runner" items={facts} />
      )}
    </Panel>
  )
}
