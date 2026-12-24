import { Link, useLocation } from 'react-router'
import { consoleHref } from '../../lib/console-links'
import type { ConnectorId } from './connector-status'

/** The address of a connector within Setup, not the connector's editor. */
export function setupConnectorAnchor(connector: ConnectorId): string {
  return `connector-${connector}`
}

/** A contextual return for destinations opened from the Setup table. */
export function SetupReturnLink() {
  const state: unknown = useLocation().state
  if (state === null || typeof state !== 'object' || !('setupReturn' in state))
    return null
  const origin = state.setupReturn
  if (
    origin === null ||
    typeof origin !== 'object' ||
    !('query' in origin) ||
    typeof origin.query !== 'string' ||
    !('anchor' in origin) ||
    typeof origin.anchor !== 'string' ||
    !/^connector-[a-z-]+$/u.test(origin.anchor)
  )
    return null

  const href = consoleHref('settings-setup', undefined, {
    q: origin.query || undefined,
  })
  return (
    <Link className="ui-inline-link" to={`${href}#${origin.anchor}`}>
      Back to Setup
    </Link>
  )
}
