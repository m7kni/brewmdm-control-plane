import { useState } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import { Input } from '@m7kni/ui'
import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  EmptyState,
  Field,
  ListPage,
  Panel,
  Table,
  type TableSort,
} from '../../components'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createRuntimeSettingsApi,
  type RuntimeSetting,
  type RuntimeSettingsApi,
  type RuntimeSettingsView,
} from '../runtime-settings/runtime-settings-api'
import {
  displayValue,
  followsDefault,
  provenance,
} from '../runtime-settings/runtime-settings-model'
import {
  changeable,
  editorEntries,
  entriesByDomain,
  matchingEntries,
  readableEntries,
  runtimeEntries,
  settingArea,
  settingAreas,
  type SettingDomain,
  type SettingEntry,
} from './settings-directory'
import { ExportComparison } from './ExportComparison'
import { GitComparison } from './GitComparison'
import { GitPlan } from './GitPlan'
import './settings-directory.css'

const defaultApi = createRuntimeSettingsApi()

const gitTools = [
  {
    id: 'compare-exports',
    label: 'Compare Git exports',
    description: 'Compare exported fleet configuration across environments.',
    keywords:
      'git exports preprod prod comparison group ade profile assignment',
    View: ExportComparison,
  },
  {
    id: 'compare-groups',
    label: 'Compare groups from GitHub',
    description:
      'Compare the dynamic groups declared for different environments.',
    keywords:
      'git github repository preprod prod configuration comparison plan',
    View: GitComparison,
  },
  {
    id: 'git-plan',
    label: 'Plan changes from Git',
    description:
      'Preview or apply changes from the saved configuration repository.',
    keywords:
      'git github repository apply preprod prod synchronise adopt group',
    View: GitPlan,
  },
] as const

const gitEntries = gitTools.map(
  ({ id, label, description, keywords }): SettingEntry => ({
    id,
    domain: 'other',
    label,
    description,
    keywords,
    scope: 'Selected environments',
    href: `#${id}`,
    capability: null,
    writeCapability: null,
    settingKey: null,
  }),
)

/**
 * Settings > All settings: every setting this session can read, by the task an
 * administrator is doing, each linked to the one page that edits it. The values
 * shown are the server's read; nothing is edited here.
 */
export function SettingsDirectoryPage({
  api = defaultApi,
}: {
  readonly api?: RuntimeSettingsApi
}) {
  const session = useCapabilities()
  return consoleLinkVisible('runtime-settings', session) ? (
    <DirectoryWithValues api={api} />
  ) : (
    <Directory settings={[]} writeAvailable={false} read="denied" />
  )
}

function DirectoryWithValues({ api }: { readonly api: RuntimeSettingsApi }) {
  const { state, reload } = useConsoleQuery<RuntimeSettingsView>({
    key: 'settings-directory',
    load: (signal) => api.read(signal),
    missing: 'Runtime settings',
  })
  const view =
    state.status === 'ready' || state.status === 'partial' ? state.data : null
  return (
    <Directory
      settings={view?.settings ?? []}
      writeAvailable={view?.writeAvailable ?? false}
      read={
        state.status === 'ready' ||
        state.status === 'partial' ||
        state.status === 'loading'
          ? state.status
          : 'failed'
      }
      onRetry={reload}
    />
  )
}

type ValuesRead = 'ready' | 'partial' | 'loading' | 'failed' | 'denied'

export function Directory({
  settings,
  writeAvailable,
  read,
  onRetry,
}: {
  readonly settings: readonly RuntimeSetting[]
  readonly writeAvailable: boolean
  readonly read: ValuesRead
  readonly onRetry?: () => void
}) {
  const { hasCapability } = useCapabilities()
  const [parameters, setParameters] = useSearchParams()
  const location = useLocation()
  const query = parameters.get('q') ?? ''
  const [queryDraft, writeQuery] = useAddressDraft(query)
  function setQuery(next: string) {
    const search = new URLSearchParams(parameters)
    if (next === '') search.delete('q')
    else search.set('q', next)
    setParameters(search, { replace: true, ...writeQuery(next) })
  }
  const modified = parameters.get('modified') === 'only'
  const [modifiedDraft, writeModified] = useAddressDraft(modified)
  const modifiedKeys = modified
    ? new Set(
        settings
          .filter((setting) => !followsDefault(setting))
          .map(({ key }) => key),
      )
    : null
  const canPlan = hasCapability('fleet-config:plan', 'fleet')
  const entries = readableEntries(
    [
      ...runtimeEntries(settings),
      ...editorEntries,
      ...(canPlan ? gitEntries : []),
    ],
    hasCapability,
  )
  const area = settingAreas.find(({ id }) => id === parameters.get('area'))
  const searching = query.trim() !== ''
  const candidates =
    modifiedKeys === null
      ? entries
      : entries.filter(
          ({ settingKey }) =>
            settingKey !== null && modifiedKeys.has(settingKey),
        )
  const shown = searching
    ? matchingEntries(query, candidates)
    : modified && area === undefined
      ? candidates
      : candidates.filter((entry) => settingArea(entry) === area?.id)

  const activeTool = canPlan
    ? gitTools.find(({ id }) => location.hash === `#${id}`)
    : undefined
  // A search can hide an open comparison without dropping its form or files.
  const [openedTools, setOpenedTools] = useState<readonly string[]>([])
  if (activeTool !== undefined && !openedTools.includes(activeTool.id))
    setOpenedTools([...openedTools, activeTool.id])
  useFragmentScroll({ enabled: activeTool !== undefined, pending: false })

  const count = shown.length
  const noun = count === 1 ? 'setting' : 'settings'
  const incomplete = read === 'failed' || read === 'partial'
  return (
    <ListPage
      eyebrow="Settings"
      title="All settings"
      description="Search all settings or open a category to find the setting you need."
      toolbarActions={
        activeTool !== undefined ? (
          <Link to={`${location.pathname}${location.search}`}>
            Back to all settings
          </Link>
        ) : (
          <Link
            to={consoleHref('settings-setup', undefined, {
              q: query || undefined,
            })}
          >
            Back to Setup
          </Link>
        )
      }
      filters={
        <div className="settings-directory-controls">
          <Field id="settings-directory-search" label="Find a setting">
            <Input
              type="search"
              value={queryDraft}
              placeholder="For example Lost Mode, quiet hours or sign-in"
              onChange={(event) => setQuery(event.currentTarget.value)}
            />
          </Field>
          {read === 'denied' ? null : (
            <label>
              <input
                type="checkbox"
                checked={modifiedDraft}
                onChange={(event) => {
                  const next = new URLSearchParams(parameters)
                  if (event.currentTarget.checked) next.set('modified', 'only')
                  else next.delete('modified')
                  setParameters(next, {
                    replace: true,
                    ...writeModified(event.currentTarget.checked),
                  })
                }}
              />{' '}
              Show only explicitly set values
            </label>
          )}
        </div>
      }
    >
      {incomplete ? (
        <div role="alert" data-testid={`settings-directory-${read}`}>
          <p>
            {read === 'partial'
              ? 'The latest runtime settings could not be read. Showing the last values read, which may be out of date.'
              : 'Runtime settings could not be read, so the list is incomplete. Their values are unknown, not off.'}
          </p>
          <Button variant="secondary" onClick={onRetry}>
            Try again
          </Button>
        </div>
      ) : null}
      {read === 'denied' ? (
        <p data-testid="settings-directory-denied">
          This account cannot read runtime settings (governance.read), so they
          are not listed.
        </p>
      ) : null}
      {activeTool === undefined &&
      (searching || modified || area !== undefined) &&
      (!incomplete || count > 0) ? (
        <p role="status" data-testid="settings-directory-count">
          {read === 'loading'
            ? 'Reading settings.'
            : `${count}${incomplete ? ' available' : ''} ${noun}`}
        </p>
      ) : null}
      {activeTool === undefined ? (
        !searching && !modified && area === undefined ? (
          <>
            <nav
              className="settings-area-grid"
              aria-label="Settings categories"
            >
              {settingAreas
                .filter(({ id }) =>
                  entries.some((entry) => settingArea(entry) === id),
                )
                .map(({ id, label, description }) => (
                  <Link
                    key={id}
                    className="settings-area-link"
                    to={consoleHref('settings-directory', undefined, {
                      area: id,
                    })}
                  >
                    <strong>{label}</strong>
                    <span>{description}</span>
                  </Link>
                ))}
            </nav>
            {canPlan ? (
              <nav
                className="settings-setup-related"
                aria-label="Configuration from Git"
              >
                {gitTools.map(({ id, label }) => (
                  <Link key={id} to={`#${id}`}>
                    {label}
                  </Link>
                ))}
              </nav>
            ) : null}
          </>
        ) : (
          <>
            {!searching && area !== undefined ? (
              <div className="settings-area-heading">
                <h2>{area.label}</h2>
                <Link
                  className="ui-inline-link"
                  to={consoleHref('settings-directory')}
                >
                  All categories
                </Link>
              </div>
            ) : null}
            {shown.length > 0 ? (
              <div className="settings-directory">
                {entriesByDomain(shown).map((domain) => (
                  <Panel key={domain.id}>
                    <section aria-label={domain.label}>
                      <h2 className="ui-panel__title">{domain.label}</h2>
                      <DomainTable
                        domain={domain.id}
                        label={domain.label}
                        entries={domain.entries}
                        settings={settings}
                        writeAvailable={writeAvailable}
                      />
                    </section>
                  </Panel>
                ))}
              </div>
            ) : read === 'ready' || read === 'denied' ? (
              <EmptyState
                title={
                  searching
                    ? 'No matching setting'
                    : modified
                      ? 'No explicitly set values'
                      : 'No available settings in this category'
                }
                description={
                  searching ? 'Try a different search term.' : undefined
                }
                action={
                  searching ? (
                    <Button variant="secondary" onClick={() => setQuery('')}>
                      Clear search
                    </Button>
                  ) : null
                }
              />
            ) : null}
          </>
        )
      ) : null}
      {canPlan
        ? gitTools
            .filter(({ id }) => openedTools.includes(id))
            .map(({ id, View }) => (
              <div key={id} id={id} hidden={activeTool?.id !== id}>
                <View />
              </div>
            ))
        : null}
    </ListPage>
  )
}

type SortKey = 'label' | 'scope' | 'access'

const settingCollator = new Intl.Collator(undefined, {
  numeric: true,
  sensitivity: 'base',
})

function readSort(value: string | null): TableSort<SortKey> | null {
  const [key, direction, extra] = value?.split(':') ?? []
  return (key === 'label' || key === 'scope' || key === 'access') &&
    (direction === 'asc' || direction === 'desc') &&
    extra === undefined
    ? { key, direction: direction === 'asc' ? 'ascending' : 'descending' }
    : null
}

function DomainTable({
  domain,
  label,
  entries,
  settings,
  writeAvailable,
}: {
  readonly domain: SettingDomain
  readonly label: string
  readonly entries: readonly SettingEntry[]
  readonly settings: readonly RuntimeSetting[]
  readonly writeAvailable: boolean
}) {
  const { hasCapability } = useCapabilities()
  const { pathname, search } = useLocation()
  const [parameters, setParameters] = useSearchParams()
  const parameter = `sort.${domain}`
  const sort = readSort(parameters.get(parameter))
  const access = (row: SettingEntry) => {
    const may =
      row.settingKey !== null && !writeAvailable
        ? false
        : changeable(row, hasCapability)
    return may === false
      ? 'View only'
      : may === true
        ? 'Can change'
        : 'See its page'
  }
  const rows =
    sort === null
      ? entries
      : [...entries].sort((left, right) => {
          const value = (row: SettingEntry) =>
            sort.key === 'access' ? access(row) : row[sort.key]
          const order = settingCollator.compare(value(left), value(right))
          return sort.direction === 'ascending' ? order : -order
        })
  return (
    <Table<SettingEntry, SortKey>
      caption={`${label} settings`}
      rowKey={(row) => row.id}
      rows={rows}
      sort={sort}
      onSortChange={({ key, direction }) => {
        const next = new URLSearchParams(parameters)
        next.set(
          parameter,
          `${key}:${direction === 'ascending' ? 'asc' : 'desc'}`,
        )
        setParameters(next, { replace: true })
      }}
      layout="cards"
      columns={[
        {
          key: 'label',
          header: 'Setting',
          sortKey: 'label',
          primary: true,
          render: (row) => (
            <div className="flex min-w-0 flex-col gap-1">
              <Link
                to={
                  row.href.startsWith('#')
                    ? `${pathname}${search}${row.href}`
                    : row.href
                }
                state={{ settingsReturn: search }}
              >
                {row.label}
              </Link>
              <span className="text-ink-soft">{row.description}</span>
            </div>
          ),
        },
        {
          key: 'scope',
          header: 'Covers',
          sortKey: 'scope',
          render: (row) => row.scope,
        },
        {
          key: 'settingKey',
          header: 'In force',
          render: (row) => {
            const setting = settings.find(({ key }) => key === row.settingKey)
            if (setting === undefined)
              return <span className="text-ink-muted">On its page</span>
            return (
              <div className="flex min-w-0 flex-col gap-1">
                <span data-setting-value={setting.key}>
                  {displayValue(setting, setting.value)}
                </span>
                <span className="text-ink-muted">
                  {setting.isDefault
                    ? 'Default'
                    : `Default: ${displayValue(setting, setting.default)}`}
                </span>
                {followsDefault(setting) ? null : (
                  <span className="text-ink-muted">{provenance(setting)}</span>
                )}
              </div>
            )
          },
        },
        {
          key: 'writeCapability',
          header: 'Access',
          sortKey: 'access',
          render: (row) => {
            const label = access(row)
            return label === 'View only' ? (
              <Badge tone="neutral">{label}</Badge>
            ) : (
              <span className="text-ink-muted">{label}</span>
            )
          },
        },
      ]}
    />
  )
}
