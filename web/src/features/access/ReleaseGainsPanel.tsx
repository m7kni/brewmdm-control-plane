import { useEffect, useState } from 'react'
import { Timestamp } from '../../components'
import { Button } from '@m7kni/ui'
import type { AccessApiClient, AccessUser, ReleaseGains } from './access-api'
import {
  AccessSection,
  accessCopyClassName,
  AccessMessage,
} from './access-presentation'
import { deviceGroupScopeLabel } from './DeviceGroupScopeDialog'

export function ReleaseGainsPanel({
  api,
  people,
}: {
  readonly api: Pick<AccessApiClient, 'getReleaseGains'>
  readonly people: readonly AccessUser[]
}) {
  const [result, setResult] = useState<ReleaseGains | null>()
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let current = true
    void api.getReleaseGains().then(
      (view) => {
        if (current) setResult(view)
      },
      () => {
        if (current) setResult(null)
      },
    )
    return () => {
      current = false
    }
  }, [api, attempt])
  return (
    <AccessSection
      title="Access gains by release"
      actions={
        <Button
          variant="outline"
          size="sm"
          disabled={result === undefined}
          onClick={() => {
            setResult(undefined)
            setAttempt((value) => value + 1)
          }}
        >
          {result === null ? 'Try again' : 'Refresh'}
        </Button>
      }
    >
      <p className={accessCopyClassName}>
        The recorded roles took effect at upgrade. Projected Admin permissions
        are not active yet. Agent credentials follow their issuer’s access.
        Viewing this page does not change access.
      </p>
      {result === undefined ? (
        <p role="status">Loading projected access…</p>
      ) : result === null ? (
        <AccessMessage failed>
          Projected access could not be loaded.
        </AccessMessage>
      ) : (
        result.releases.map(({ release, gains, recordedAt }) => (
          <div key={release} className="flex flex-col gap-2">
            <h3 className="m-0 font-semibold text-ink">
              Release {release}: {recordedAt ? 'recorded' : 'projected'}
            </h3>
            {recordedAt && (
              <Timestamp value={{ kind: 'rfc3339', value: recordedAt }} />
            )}
            {gains.length === 0 ? (
              <p className={accessCopyClassName}>
                No additional access {recordedAt ? 'recorded' : 'projected'}.
              </p>
            ) : (
              gains.map(
                ({
                  userId,
                  assignments,
                  addedCapabilities,
                  agentCredentialCount,
                }) => (
                  <div key={userId} className="ui-long-value">
                    <strong>
                      {people.find((person) => person.id === userId)
                        ?.displayName ?? 'Person'}
                    </strong>{' '}
                    {userId}
                    {agentCredentialCount !== undefined && (
                      <p>
                        Full-access agent credentials affected:{' '}
                        {agentCredentialCount}
                      </p>
                    )}
                    <ul>
                      {addedCapabilities?.map((capability) => (
                        <li key={capability}>{capability}</li>
                      ))}
                      {assignments.map((assignment) => (
                        <li key={assignment.id}>
                          {assignment.role ?? assignment.customRoleId}:{' '}
                          {deviceGroupScopeLabel(assignment.scope)}
                        </li>
                      ))}
                    </ul>
                  </div>
                ),
              )
            )}
          </div>
        ))
      )}
    </AccessSection>
  )
}
