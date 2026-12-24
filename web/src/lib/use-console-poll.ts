import { useEffect, useLayoutEffect, useRef } from 'react'
import type { ConsoleReadOptions } from './console-poll'

// Two reads per minute per source leaves room for a whole fleet page to
// finish even when all the consoles wake together.
const interval = 30_000

export function scheduleConsolePoll(
  read: (options: ConsoleReadOptions, returning: boolean) => void,
) {
  const refresh = (returning: boolean) => {
    if (!document.hidden) read({ background: true }, returning)
  }
  const resume = () => refresh(true)
  const timer = window.setInterval(() => refresh(false), interval)
  document.addEventListener('visibilitychange', resume)
  return () => {
    window.clearInterval(timer)
    document.removeEventListener('visibilitychange', resume)
  }
}

// Changing filters or editing a draft must not restart the clock.
export function useConsolePoll(
  read: (
    options: ConsoleReadOptions,
    returning: boolean,
  ) => Promise<unknown> | void,
  enabled = true,
) {
  const latest = useRef(read)
  useLayoutEffect(() => {
    latest.current = read
  }, [read])
  useEffect(() => {
    if (!enabled) return
    let pending = false
    return scheduleConsolePoll(async (options, returning) => {
      if (pending) return
      pending = true
      try {
        await latest.current(options, returning)
      } finally {
        pending = false
      }
    })
  }, [enabled])
}
