import { Link } from 'react-router'
import { consoleHref } from '../../lib/console-links'
import type { PackageKind } from '../../admin-api'

export function SoftwareWorkflows({
  kind,
  search,
  outdatedOnly,
}: {
  readonly kind: PackageKind
  readonly search: string | undefined
  readonly outdatedOnly: boolean
}) {
  return (
    <nav className="software-workflows" aria-label="Software workflows">
      <Link
        to={consoleHref('packages', undefined, {
          kind: kind === 'cask' ? 'cask' : undefined,
          search,
          outdated: outdatedOnly ? undefined : 'true',
        })}
      >
        {outdatedOnly ? 'All installed packages' : 'Updates'}
      </Link>
    </nav>
  )
}
