import { useState, type ComponentType } from 'react'
import { Link, useLocation } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { PageHeader, PermissionState } from '../../components'
import { consoleLinkVisible } from '../../lib/console-links'
import { ExportComparison } from './ExportComparison'
import { GitComparison } from './GitComparison'
import { GitPlan } from './GitPlan'
import {
  changeReviewTool,
  changeReviewTools,
  type ChangeReviewTool,
} from './change-review'

const tools = {
  'compare-exports': ExportComparison,
  'compare-groups': GitComparison,
  'git-plan': GitPlan,
} satisfies Record<ChangeReviewTool, ComponentType>

export function ChangeReviewPage() {
  const session = useCapabilities()
  const location = useLocation()
  const active = changeReviewTool(location.hash)
  const allowed = consoleLinkVisible('library-change-review', session)
  const [visited, setVisited] = useState<readonly ChangeReviewTool[]>([])

  // Remember visits from both links and browser history so hidden tools keep
  // the user's in-memory inputs and results.
  if (active && allowed && !visited.includes(active))
    setVisited([...visited, active])

  return (
    <div className="grid min-w-0 gap-4">
      <PageHeader
        eyebrow="Library"
        title="Change review"
        description="Compare fleet configuration and review proposed changes."
      />
      {allowed ? (
        <>
          <nav
            aria-label="Change review tools"
            className={active ? 'flex flex-wrap gap-x-4 gap-y-2' : 'grid gap-3'}
          >
            {changeReviewTools.map(({ id, label, description }) => (
              <div key={id} className={active ? undefined : 'grid gap-1'}>
                <Link
                  className={active === id ? 'font-semibold' : 'ui-inline-link'}
                  aria-current={active === id ? 'location' : undefined}
                  to={{
                    pathname: location.pathname,
                    search: location.search,
                    hash: '#' + id,
                  }}
                >
                  {label}
                </Link>
                {active === undefined && <p>{description}</p>}
              </div>
            ))}
          </nav>
          {changeReviewTools.map(({ id }) => {
            if (!visited.includes(id)) return null
            const Tool = tools[id]
            return (
              <div id={id} key={id} className="min-w-0" hidden={active !== id}>
                <Tool />
              </div>
            )
          })}
        </>
      ) : (
        <PermissionState capability="fleet-config:plan" />
      )}
    </div>
  )
}
