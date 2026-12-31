import { Link, useSearchParams } from 'react-router'

import { consoleHref } from '../../lib/console-links'
import { FleetPage } from './FleetPage'

/** The inventory offers full and triage scopes over the same controls. */
export function FleetRoute() {
  const [search] = useSearchParams()
  const triage = search.get('view') === 'triage'
  const fullList = new URLSearchParams(search)
  for (const key of ['view', 'filter', 'devicePage', 'agentPages', 'adePages'])
    fullList.delete(key)
  // Switching views keeps the MDM pager unless search moves between
  // the server index and local triage. Keep the same depth for row returns.
  if (search.has('search')) fullList.delete('mdmPages')
  const triageList = new URLSearchParams(fullList)
  triageList.set('view', 'triage')
  const views = (
    <nav className="fleet-views" aria-label="Device views">
      <Link
        to={consoleHref('fleet', undefined, triage ? fullList : search)}
        aria-current={!triage ? 'page' : undefined}
      >
        Full list
      </Link>
      <Link
        to={consoleHref('fleet', undefined, triage ? search : triageList)}
        aria-current={triage ? 'page' : undefined}
      >
        Triage
      </Link>
    </nav>
  )
  return <FleetPage views={views} />
}
