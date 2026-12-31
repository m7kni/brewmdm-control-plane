import { Link } from 'react-router'
import { useCapabilities } from '../../auth/CapabilityContext'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'

export function GitPlanLink() {
  const session = useCapabilities()
  if (!consoleLinkVisible('library-change-review', session)) return null
  return (
    <Link
      className="ui-inline-link"
      to={consoleHref('library-change-review') + '#git-plan'}
    >
      Plan changes from Git
    </Link>
  )
}
