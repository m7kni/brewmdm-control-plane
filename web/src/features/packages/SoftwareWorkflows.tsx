import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import type { PackageKind } from '../../admin-api'

const related = [
  {
    label: 'Managed software',
    routes: [
      ['mdm-apps-catalogue', 'Managed apps'],
      ['mdm-package-catalogue', 'Signed Mac packages'],
      ['brewfiles', 'Brewfiles'],
      ['apps-books-setup', 'Apps and Books locations'],
    ],
  },
  {
    label: 'Updates and evidence',
    routes: [
      ['vulnerabilities', 'Vulnerability findings'],
      ['lifecycle-deadlines', 'Homebrew lifecycle'],
      ['version-locks', 'Advisory version locks'],
      ['upgrade-safety', 'Upgrade safety reports'],
      ['third-party-patcher', 'App patching'],
      ['patch-report', 'Patch reports'],
    ],
  },
  {
    label: 'Homebrew policy',
    routes: [
      ['policy', 'Admission and policy revisions'],
      ['policy-terms', 'Policy terms and default scope'],
      ['taps', 'Observed taps'],
      ['licences', 'Observed licences'],
      ['brew-configuration', 'Homebrew configuration'],
    ],
  },
] as const

export function SoftwareWorkflows({
  kind,
  search,
  outdatedOnly,
}: {
  readonly kind: PackageKind
  readonly search: string | undefined
  readonly outdatedOnly: boolean
}) {
  const session = useCapabilities()
  const visibleManaged = related[0].routes.find(([route]) =>
    consoleLinkVisible(route, session),
  )
  const visiblePolicy = consoleLinkVisible('policy', session)
  const query = { kind: kind === 'cask' ? 'cask' : undefined, search }
  return (
    <nav className="software-workflows" aria-label="Software workflows">
      <div className="software-workflows__primary">
        <Link
          to={consoleHref('packages', undefined, query)}
          aria-current={!outdatedOnly ? 'page' : undefined}
        >
          Installed
        </Link>
        {visibleManaged ? (
          <Link to={consoleHref(visibleManaged[0], undefined, { search })}>
            Managed software
          </Link>
        ) : null}
        <Link
          to={consoleHref('packages', undefined, {
            ...query,
            outdated: 'true',
          })}
          aria-current={outdatedOnly ? 'page' : undefined}
        >
          Updates
        </Link>
        {consoleLinkVisible('requests', session) ? (
          <Link to={consoleHref('requests')}>Software requests</Link>
        ) : null}
        {visiblePolicy ? (
          <Link to={consoleHref('policy')}>Homebrew policy</Link>
        ) : null}
      </div>
      <details>
        <summary>More software destinations</summary>
        <div className="software-workflows__groups">
          {related.map(({ label, routes }) => {
            const visible = routes.filter(([route]) =>
              consoleLinkVisible(route, session),
            )
            return visible.length === 0 ? null : (
              <section key={label} aria-label={label}>
                <h2>{label}</h2>
                <ul>
                  {visible.map(([route, name]) => (
                    <li key={route}>
                      <Link to={consoleHref(route)}>{name}</Link>
                    </li>
                  ))}
                </ul>
              </section>
            )
          })}
        </div>
      </details>
    </nav>
  )
}
