import {
  Children,
  isValidElement,
  type MouseEvent,
  type ReactNode,
} from 'react'

export interface RecordTabGroupProps {
  readonly id: string
  readonly title: string
  readonly children: ReactNode
}

const anchor = (id: string) => `record-group-${id}`

/** One named run of related panels inside a record tab. */
export function RecordTabGroup({ id, title, children }: RecordTabGroupProps) {
  return (
    <div className="device-record__group" id={anchor(id)}>
      <p className="device-record__group-title">{title}</p>
      {children}
    </div>
  )
}

// Scrolling without a history entry keeps the tab address and its way back.
function jump(event: MouseEvent<HTMLAnchorElement>, id: string) {
  event.preventDefault()
  document.getElementById(anchor(id))?.scrollIntoView({ block: 'start' })
}

/**
 * A record tab's groups, with links to each when there is more than one. A
 * panel that belongs to no group stays where it is written.
 */
export function RecordTabGroups({
  children,
}: {
  readonly children: ReactNode
}) {
  const groups = Children.toArray(children).flatMap((child) =>
    isValidElement<RecordTabGroupProps>(child) && child.type === RecordTabGroup
      ? [child.props]
      : [],
  )
  return (
    <>
      {groups.length < 2 ? null : (
        <nav className="device-record__jumps" aria-label="On this tab">
          {groups.map(({ id, title }) => (
            <a
              key={id}
              href={`#${anchor(id)}`}
              onClick={(event) => jump(event, id)}
            >
              {title}
            </a>
          ))}
        </nav>
      )}
      {children}
    </>
  )
}
