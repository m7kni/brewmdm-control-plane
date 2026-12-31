import { useCapabilities } from '../../auth/CapabilityContext'
import { Table } from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { firefoxHomepageSchema } from '../mdm-profiles/app-preference'
import { appManifestCatalogue as catalogue } from './app-manifest-catalogue'

type AppManifest = (typeof catalogue.types)[number]

export function matchingAppManifests(needle: string): AppManifest[] {
  return catalogue.types.filter((item) =>
    [item.title, item.domain].some((value) =>
      value.toLowerCase().includes(needle),
    ),
  )
}

export function AppManifestCatalogue({
  apps,
}: {
  readonly apps: readonly AppManifest[]
}) {
  const canOpenProfiles = consoleLinkVisible('mdm-profiles', useCapabilities())
  const profilesHref = consoleHref('mdm-profiles')
  return (
    <>
      <p className="m-0 text-sm text-ink-muted">
        Browse community preference domains.{' '}
        {canOpenProfiles ? (
          <>
            To use a supported macOS form,{' '}
            <a className="underline" href={profilesHref}>
              open Import a configuration profile
            </a>
            , choose a Mac and select New policy, then New custom preference
            domain. Choose the app under Preference source. The Firefox homepage
            form requires enterprise policies to be enabled already. Manual JSON
            remains available.
          </>
        ) : null}{' '}
        Only an Owner or Admin can add a custom preference domain.
      </p>
      <Table<AppManifest>
        caption="App settings"
        rows={apps}
        rowKey={(item) => item.schema}
        empty="No app title or preference domain matches."
        columns={[
          {
            key: 'title',
            header: 'App or preference',
            render: (item) =>
              canOpenProfiles && item.schema === firefoxHomepageSchema ? (
                <>
                  <span className="block">{item.title}</span>
                  <a className="underline" href={profilesHref}>
                    Open Firefox settings in Configuration profiles
                  </a>
                </>
              ) : (
                item.title
              ),
          },
          {
            key: 'domain',
            header: 'Preference domain',
            render: (item) => <code>{item.domain}</code>,
          },
          {
            key: 'platforms',
            header: 'Manifest platforms',
            render: (item) => item.platforms.join(', '),
          },
        ]}
      />
      <details>
        <summary>Catalogue credits</summary>
        <p className="m-0 text-sm text-ink-muted">
          App settings metadata comes from{' '}
          <a
            className="underline"
            href="https://github.com/ProfileManifests/ProfileManifests"
          >
            ProfileManifests and its contributors
          </a>{' '}
          (revision <code>{catalogue.revision.slice(0, 12)}</code>). Apple
          payloads and declarations come from Apple&apos;s device management
          schema.
        </p>
      </details>
    </>
  )
}
