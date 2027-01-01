import { localTimestamp } from './timestamps'
import { useCallback, useLayoutEffect, useRef, useState } from 'react'
import {
  consoleAPIErrorIsPermission,
  toConsoleAPIError,
} from './console-api-error'
import type { ConsoleReadOptions } from './console-poll'
import { useConsolePoll } from './use-console-poll'

export function accessLost(error: unknown) {
  const failure = toConsoleAPIError(error)
  return (
    failure !== null &&
    (consoleAPIErrorIsPermission(failure) ||
      (failure.cause.kind === 'http-status' && failure.cause.status === 404))
  )
}

// Keep an extended list in place. Replaying an arbitrary chain of cursors
// would make the cost depend on how far the operator has scrolled.
export function useLivePage<T>(
  enabled: boolean,
  read: (options: ConsoleReadOptions) => Promise<T>,
  publish: (value: T) => void,
  clear: (error: unknown) => void,
  scope?: unknown,
) {
  const generation = useRef(0)
  const [lastRead, setLastRead] = useState<Date | null>(null)
  const [failed, setFailed] = useState(false)
  const [extended, setExtended] = useState(false)
  const invalidate = useCallback(() => {
    generation.current++
  }, [])
  useLayoutEffect(() => invalidate, [invalidate, enabled, scope])
  const received = useCallback((more = false) => {
    generation.current++
    setLastRead(new Date())
    setExtended(more)
    setFailed(false)
  }, [])
  useConsolePoll(async (options) => {
    const mine = generation.current
    try {
      const value = await read(options)
      if (mine !== generation.current || document.hidden) return
      publish(value)
      received()
    } catch (error) {
      if (mine !== generation.current) return
      if (accessLost(error)) clear(error)
      setFailed(true)
    }
  }, enabled && !extended)
  return {
    received,
    invalidate,
    failed,
    status: [
      lastRead && 'Last read ' + localTimestamp(lastRead) + '.',
      extended
        ? 'Updates paused while showing more rows.'
        : failed
          ? enabled
            ? 'Updates stopped. Retrying automatically.'
            : 'Updates stopped. Refresh to try again.'
          : null,
    ]
      .filter(Boolean)
      .join(' '),
  }
}
