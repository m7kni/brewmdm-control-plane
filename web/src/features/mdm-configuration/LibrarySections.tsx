import { useEffect } from 'react'
import { Link, useLocation } from 'react-router'

// A record can finish loading after the browser has tried to follow a
// fragment. Only move focus to a section this record actually offers.
export function LibrarySections({
  label,
  items,
}: {
  readonly label: string
  readonly items: Readonly<Record<string, string>>
}) {
  const { hash, search, state } = useLocation()
  const active = hash.slice(1)
  const target = Object.hasOwn(items, active) ? active : null
  useEffect(() => {
    if (!target) return
    const section = document.getElementById(target)
    section?.scrollIntoView({ block: 'start' })
    section?.focus({ preventScroll: true })
  }, [target])
  return (
    <nav
      aria-label={label}
      className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border pb-3 text-sm"
    >
      {Object.entries(items).map(([id, name]) => (
        <Link
          className="ui-inline-link"
          key={id}
          to={{ search, hash: '#' + id }}
          state={state}
          aria-current={target === id ? 'location' : undefined}
          preventScrollReset
        >
          {name}
        </Link>
      ))}
    </nav>
  )
}
