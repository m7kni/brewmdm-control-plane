import { Fragment, type ReactElement } from 'react'
import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'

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
  const session = useCapabilities()
  const query = search?.trim() || undefined
  const prefix = query === undefined ? 'Browse' : 'Search'
  const links: ReactElement[] = []
  if (consoleLinkVisible('packages', session)) {
    if (
      query !== undefined &&
      (source !== 'packages' || packageKind === 'cask')
    )
      links.push(
        <Link
          key="formula"
          to={consoleHref('packages', undefined, { search: query })}
        >
          {prefix} installed formulae
        </Link>,
      )
    if (source !== 'packages' || packageKind === 'formula')
      links.push(
        <Link
          key="cask"
          to={consoleHref('packages', undefined, {
            search: query,
            kind: 'cask',
          })}
        >
          {prefix} installed casks
        </Link>,
      )
  }
  if (
    query !== undefined &&
    source !== 'mdm-apps-catalogue' &&
    consoleLinkVisible('mdm-apps-catalogue', session)
  )
    links.push(
      <Link
        key="apps"
        to={consoleHref('mdm-apps-catalogue', undefined, { search: query })}
      >
        {prefix} managed apps and licences
      </Link>,
    )
  if (
    query !== undefined &&
    source !== 'mdm-package-catalogue' &&
    consoleLinkVisible('mdm-package-catalogue', session)
  )
    links.push(
      <Link
        key="signed"
        to={consoleHref('mdm-package-catalogue', undefined, { search: query })}
      >
        {prefix} signed Mac packages
      </Link>,
    )
  if (consoleLinkVisible('fleet', session))
    links.push(
      <Fragment key="fleet">
        <Link to={consoleHref('fleet')}>
          Find installed applications by device
        </Link>{' '}
        on the device's Software tab.
      </Fragment>,
    )
  if (links.length === 0) return null
  return (
    <p>
      Other software sources:{' '}
      {links.map((link, index) => (
        <Fragment key={link.key}>
          {index === 0 ? null : ' · '}
          {link}
        </Fragment>
      ))}
    </p>
  )
}
