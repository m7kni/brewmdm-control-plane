import {
  Children,
  isValidElement,
  useEffect,
  type ReactElement,
  type MouseEvent,
  type ReactNode,
} from 'react'
import { Link, useLocation } from 'react-router'
import { recordSectionAt } from './device-record-tabs'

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

/** Large groups have their own address and only the selected group mounts. */
export function RecordSections({
  children,
  title,
}: {
  readonly children: ReactNode
  readonly title: string
}) {
  const location = useLocation()
  const groups = Children.toArray(children).filter(
    (child): child is ReactElement<RecordTabGroupProps> =>
      isValidElement<RecordTabGroupProps>(child) &&
      child.type === RecordTabGroup,
  )
  const section = recordSectionAt(location.search, location.hash)
  const active = groups.find(({ props }) => props.id === section) ?? groups[0]
  const activeId = active?.props.id
  useEffect(() => {
    if (!location.hash || activeId === undefined) return
    const target =
      document.getElementById(location.hash.slice(1)) ??
      document.getElementById(anchor(activeId))
    target?.scrollIntoView({ block: 'nearest' })
  }, [activeId, location.hash])
  if (active === undefined) return null
  return (
    <div className="device-record__sections">
      {groups.length > 1 ? (
        <nav className="device-record__sections-nav" aria-label={title}>
          {groups.map(({ props: { id, title: label } }) => {
            const parameters = new URLSearchParams(location.search)
            parameters.set('section', id)
            return (
              <Link
                key={id}
                to={{ search: `?${parameters}` }}
                state={location.state}
                aria-current={id === active.props.id ? 'page' : undefined}
              >
                {label}
              </Link>
            )
          })}
        </nav>
      ) : null}
      {active}
    </div>
  )
}
