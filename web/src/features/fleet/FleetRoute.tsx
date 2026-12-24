import { Link, useSearchParams } from 'react-router'

import { consoleHref } from '../../lib/console-links'
import { FleetPage } from './FleetPage'
import { FleetTriageView } from './FleetTriageView'

/** The Devices route: the full list, or the dense triage view at ?view=triage. */
export function FleetRoute() {
  const [search] = useSearchParams()
  const triage = search.get('view') === 'triage'
  const views = (
    <nav className="fleet-views" aria-label="Device views">
      <Link
        to={consoleHref('fleet')}
        aria-current={!triage ? 'page' : undefined}
      >
        Full list
      </Link>
      <Link
        to={consoleHref(
          'fleet',
          undefined,
          new URLSearchParams({ view: 'triage' }),
        )}
        aria-current={triage ? 'page' : undefined}
      >
        Triage
      </Link>
    </nav>
  )
  return triage ? (
    <FleetTriageView views={views} />
  ) : (
    <FleetPage views={views} />
  )
}
