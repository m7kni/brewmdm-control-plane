import { useCallback, useEffect, useState } from 'react'
import { Button, ErrorState, Skeleton } from '../../components'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import type { Cohort, Scope } from './update-latest-api'

const groups = createDeviceGroupsAPI()
type GroupPage = Awaited<ReturnType<typeof groups.list>>

export function DeviceGroupPolicyPicker({
  used,
  onChoose,
}: {
  readonly used: ReadonlySet<string>
  readonly onChoose: (cohort: Cohort) => void
}) {
  const [items, setItems] = useState<GroupPage['items']>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [failed, setFailed] = useState(false)
  const list = useCallback(async (after?: string) => {
    setLoading(true)
    setFailed(false)
    try {
      const page = await groups.list(
        after === undefined ? {} : { cursor: after },
      )
      setItems((previous) =>
        after === undefined ? page.items : [...previous, ...page.items],
      )
      setCursor(page.nextCursor)
    } catch {
      setFailed(true)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    const frame = window.requestAnimationFrame(() => void list())
    return () => window.cancelAnimationFrame(frame)
  }, [list])

  const available = items.filter((group) => !used.has(group.id))
  return (
    <>
      {loading ? <Skeleton label="Loading device groups" /> : null}
      {failed ? (
        <ErrorState
          message="Device groups could not be loaded."
          action={
            <Button
              variant="secondary"
              onClick={() => void list(cursor ?? undefined)}
            >
              Try again
            </Button>
          }
        />
      ) : null}
      {!failed && !loading && cursor === null && available.length === 0 ? (
        <p>No device groups without an intent.</p>
      ) : null}
      {available.length > 0 ? (
        <>
          <p>
            Saving an intent sets policy for matching Macs. The resolver
            determines which devices receive a target.
          </p>
          <ul>
            {available.map((group) => (
              <li key={group.id}>
                <Button
                  variant="secondary"
                  onClick={() =>
                    onChoose({
                      role: group.id as Scope,
                      groupName: group.name,
                      groupPriority: 1,
                      intent: null,
                      intentRevision: 0,
                      intentSetAt: null,
                      resolutionRevision: 0,
                      accepted: null,
                      preview: null,
                      groups: [],
                      heldDevices: [],
                      storedGroups: [],
                      error: '',
                    })
                  }
                >
                  {group.name}
                </Button>{' '}
                <span className="text-ink-soft">
                  {group.memberCount} saved{' '}
                  {group.memberCount === 1 ? 'member' : 'members'} · revision{' '}
                  {group.currentRevision}
                </span>
              </li>
            ))}
          </ul>
        </>
      ) : null}
      {cursor !== null && !failed ? (
        <Button
          variant="secondary"
          disabled={loading}
          onClick={() => void list(cursor)}
        >
          More groups
        </Button>
      ) : null}
    </>
  )
}
