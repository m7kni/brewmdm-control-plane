import { useLayoutEffect, useRef } from 'react'
import { useLocation } from 'react-router'

const scrollKeys = new Set([
  'ArrowUp',
  'ArrowDown',
  'PageUp',
  'PageDown',
  'Home',
  'End',
  ' ',
])

/** Follow the page's fragment once its initial layout is ready, unless the user takes over. */
export function useFragmentScroll({
  enabled = true,
  pending,
}: {
  readonly enabled?: boolean
  readonly pending: boolean
}) {
  const { hash, key, pathname } = useLocation()
  const follow = useRef<(() => void) | null>(null)

  // Keep the same pending scroll (or cancellation) until the next visit. The
  // destination page supplies readiness, so even a slow read needs no observer.
  useLayoutEffect(() => {
    if (!enabled || hash.length <= 1) return
    let id: string
    try {
      id = decodeURIComponent(hash.slice(1))
    } catch {
      return
    }
    const content = document.getElementById('console-content')
    const main = content?.closest('main')
    if (!main || !content || id === content.id) return

    const listeners = new AbortController()
    const cancel = () => {
      listeners.abort()
      follow.current = null
    }
    follow.current = () => {
      cancel()
      const anchor = document.getElementById(id)
      if (anchor !== null && content.contains(anchor))
        anchor.scrollIntoView({ behavior: 'instant' })
    }
    const options = { capture: true, passive: true, signal: listeners.signal }
    main.addEventListener('wheel', cancel, options)
    main.addEventListener('touchmove', cancel, options)
    main.addEventListener('pointerdown', cancel, options)
    main.addEventListener(
      'keydown',
      (event) => {
        if (scrollKeys.has(event.key)) cancel()
      },
      options,
    )
    // The shell puts the outlet inside its own scroll pane within main.
    const pane = content.parentElement ?? main
    const top = pane.scrollTop
    pane.addEventListener(
      'scroll',
      () => {
        // Ignore a scroll event queued before this page took the initial position.
        if (pane.scrollTop !== top) cancel()
      },
      options,
    )
    return cancel
  }, [enabled, hash, key, pathname])

  useLayoutEffect(() => {
    if (!pending) follow.current?.()
  }, [enabled, hash, key, pathname, pending])
}
