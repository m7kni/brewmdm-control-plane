import { Link } from 'react-router'
import { consoleHref } from '../../lib/console-links'

type Source = 'packages' | 'mdm-apps-catalogue' | 'mdm-package-catalogue'

/** These links repeat a search, not an identity match or a read of another source. */
export function SoftwareSourceLinks({
  source,
  search,
  packageKind,
}: {
  readonly source: Source
  readonly search?: string
  readonly packageKind?: 'formula' | 'cask'
}) {
  const query = search?.trim() || undefined
  const prefix = query === undefined ? 'Browse' : 'Search'
  return (
    <p>
      Other software sources:{' '}
      {source !== 'packages' || packageKind === 'cask' ? (
        <>
          <Link to={consoleHref('packages', undefined, { search: query })}>
            {prefix} installed formulae
          </Link>
          {' · '}
        </>
      ) : null}
      {source !== 'packages' || packageKind === 'formula' ? (
        <>
          <Link
            to={consoleHref('packages', undefined, {
              search: query,
              kind: 'cask',
            })}
          >
            {prefix} installed casks
          </Link>
          {' · '}
        </>
      ) : null}
      {source !== 'mdm-apps-catalogue' ? (
        <>
          <Link
            to={consoleHref('mdm-apps-catalogue', undefined, { search: query })}
          >
            {prefix} managed apps and licences
          </Link>
          {' · '}
        </>
      ) : null}
      {source !== 'mdm-package-catalogue' ? (
        <>
          <Link
            to={consoleHref('mdm-package-catalogue', undefined, {
              search: query,
            })}
          >
            {prefix} signed Mac packages
          </Link>
          {' · '}
        </>
      ) : null}
      <Link to={consoleHref('fleet')}>
        Find installed applications by device
      </Link>{' '}
      on the device's Software tab.
    </p>
  )
}
