import { useEffect, useState } from 'react'
import { Alert } from '@m7kni/ui'
import { Button } from '../../components'
import {
  createElevationClient,
  elevationEvents,
  formatRemaining,
  type ElevationClient,
} from '../../lib/session-elevation'

const defaultClient = createElevationClient()

/**
 * Elevated mode ("sudo mode", issue 1550) in the sidebar: while the session's
 * step-up window is open, sensitive actions run without asking again. This
 * shows the time left and ends the window on request; it is hidden otherwise.
 */
export function ElevatedModeIndicator({
  client = defaultClient,
  now = Date.now,
}: {
  readonly client?: ElevationClient
  readonly now?: () => number
}) {
  const [until, setUntil] = useState<number | null>(null)
  const [tick, setTick] = useState(() => now())
  const [ending, setEnding] = useState(false)
  const [failure, setFailure] = useState('')

  useEffect(() => {
    let latest = 0
    const refresh = () => {
      const read = ++latest
      const apply = (expiry: number | null) => {
        // An older status response must not restore elevation after End now.
        if (read !== latest) return
        setTick(now())
        setUntil(expiry)
      }
      client.read().then(
        (elevation) => apply(elevation.elevatedUntil?.getTime() ?? null),
        () => apply(null),
      )
    }
    const unsubscribe = elevationEvents.subscribe(refresh)
    refresh()
    return () => {
      ++latest
      unsubscribe()
    }
  }, [client, now])

  useEffect(() => {
    if (until === null) return
    const timer = setInterval(() => setTick(now()), 1000)
    return () => clearInterval(timer)
  }, [until, now])

  const remaining = until === null ? 0 : until - tick
  if (until === null || remaining <= 0) return null

  const end = async () => {
    setEnding(true)
    setFailure('')
    try {
      const elevation = await client.end()
      setUntil(elevation.elevatedUntil?.getTime() ?? null)
      elevationEvents.notify()
    } catch {
      setFailure('Elevated access could not be ended. Try again.')
    } finally {
      setEnding(false)
    }
  }

  return (
    <section
      className="elevated-mode"
      aria-label="Elevated access"
      data-testid="elevated-mode"
    >
      <p className="elevated-mode__title">Elevated access</p>
      <p className="elevated-mode__remaining" role="timer">
        {formatRemaining(remaining)} left: sensitive actions will not ask again
        until then.
      </p>
      <Button
        variant="secondary"
        size="sm"
        loading={ending}
        onClick={() => void end()}
      >
        End now
      </Button>
      {failure !== '' ? <Alert variant="destructive">{failure}</Alert> : null}
    </section>
  )
}
