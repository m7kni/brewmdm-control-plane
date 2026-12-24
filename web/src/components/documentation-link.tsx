import type { ReactNode } from 'react'

/** Open the Access-protected guide without losing console work in progress. */
export function DocumentationLink({
  href,
  children,
}: {
  readonly href: string
  readonly children: ReactNode
}) {
  return (
    <a
      className="ui-inline-link"
      href={href}
      target="_blank"
      rel="noopener noreferrer"
    >
      {children}
    </a>
  )
}
