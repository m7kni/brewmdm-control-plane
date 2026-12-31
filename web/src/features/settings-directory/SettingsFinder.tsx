import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'
import { Input } from '@m7kni/ui'
import { Button, Field } from '../../components'
import { consoleHref } from '../../lib/console-links'
import './settings-directory.css'

export const settingsDirectoryPath = consoleHref('settings-directory')

/** Preserve the directory's search, grouping and sort when opening an editor. */
export function useSettingsReturn() {
  const { state } = useLocation()
  const search = state?.settingsReturn
  return typeof search === 'string' && search.startsWith('?')
    ? `${settingsDirectoryPath}${search}`
    : settingsDirectoryPath
}

/** The way from the Settings rail to every setting, by task. */
export function SettingsFinder({
  showDirectory = true,
}: {
  readonly showDirectory?: boolean
}) {
  const navigate = useNavigate()
  const [parameters] = useSearchParams()
  const query = parameters.get('q') ?? ''
  return (
    <form
      key={query}
      role="search"
      aria-label="Settings"
      className="flex flex-wrap items-end gap-3"
      onSubmit={(event) => {
        event.preventDefault()
        const value = new FormData(event.currentTarget).get('q')
        const wanted = typeof value === 'string' ? value.trim() : ''
        void navigate(
          consoleHref('settings-directory', undefined, {
            q: wanted || undefined,
          }),
        )
      }}
    >
      <Field id="settings-finder" label="Find a setting">
        <Input name="q" type="search" defaultValue={query} />
      </Field>
      <Button type="submit" variant="secondary">
        Find
      </Button>
      {showDirectory ? (
        <Link to={settingsDirectoryPath}>All settings</Link>
      ) : null}
    </form>
  )
}
