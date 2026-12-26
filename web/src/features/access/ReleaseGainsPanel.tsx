import { useEffect, useState } from 'react'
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
      title="Projected access gains"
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
        These additional directory roles would take effect when you upgrade to
        multiple roles. Viewing this projection does not change access.
      </p>
      {result === undefined ? (
        <p role="status">Loading projected access…</p>
      ) : result === null ? (
        <AccessMessage failed>
          Projected access could not be loaded.
        </AccessMessage>
      ) : (
        result.releases.map(({ release, gains }) => (
          <div key={release} className="flex flex-col gap-2">
            <h3 className="m-0 font-semibold text-ink">Release {release}</h3>
            {gains.length === 0 ? (
              <p className={accessCopyClassName}>
                No additional access projected.
              </p>
            ) : (
              gains.map(({ userId, assignments }) => (
                <div key={userId} className="ui-long-value">
                  <strong>
                    {people.find((person) => person.id === userId)
                      ?.displayName ?? 'Person'}
                  </strong>{' '}
                  {userId}
                  <ul>
                    {assignments.map((assignment) => (
                      <li key={assignment.id}>
                        {assignment.role ?? assignment.customRoleId}:{' '}
                        {deviceGroupScopeLabel(assignment.scope)}
                      </li>
                    ))}
                  </ul>
                </div>
              ))
            )}
          </div>
        ))
      )}
    </AccessSection>
  )
}
