import { useEffect } from 'react'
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
import { consoleHref } from '../../lib/console-links'
import { useAppliedDraft } from '../../lib/use-applied-draft'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createRuntimeSettingsApi,
  type RuntimeSetting,
  type RuntimeSettingsApi,
  type RuntimeSettingsView,
} from '../runtime-settings/runtime-settings-api'
import { displayValue } from '../runtime-settings/runtime-settings-model'
import {
  changeable,
  editorEntries,
  entriesByDomain,
  matchingEntries,
  readableEntries,
  runtimeEntries,
  type SettingDomain,
  type SettingEntry,
} from './settings-directory'
import { ExportComparison } from './ExportComparison'
import { GitComparison } from './GitComparison'
import { GitPlan } from './GitPlan'
import './settings-directory.css'

const defaultApi = createRuntimeSettingsApi()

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
  const { hasCapability } = useCapabilities()
  return hasCapability('governance.read') ? (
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
  const query = parameters.get('q') ?? ''
  const [queryDraft, setQueryDraft] = useAppliedDraft(query)
  function setQuery(next: string) {
    // Keep the input current while the router applies the search.
    setQueryDraft(next)
    const search = new URLSearchParams(parameters)
    if (next === '') search.delete('q')
    else search.set('q', next)
    setParameters(search, { replace: true })
  }
  const entries = readableEntries(
    [...runtimeEntries(settings), ...editorEntries],
    hasCapability,
  )
  const shown = query.trim() === '' ? entries : matchingEntries(query, entries)
  const canPlan = hasCapability('fleet-config:plan')
  const showGit =
    canPlan &&
    'compare groups from github repository preprod prod environment fleet configuration plan'.includes(
      query.trim().toLowerCase(),
    )
  const showExports =
    canPlan &&
    query
      .trim()
      .toLowerCase()
      .split(/\s+/u)
      .every((word) =>
        'compare git exports fleet configuration ade profiles groups assignments preprod prod'.includes(
          word,
        ),
      )
  const showGitPlan =
    canPlan &&
    query
      .trim()
      .toLowerCase()
      .split(/\s+/u)
      .every((word) =>
        'plan changes apply adopt existing groups from git github repository environment preprod prod sync'.includes(
          word,
        ),
      )
  // Following a link here from another page does not scroll by itself. The
  // settings above the section grow when they are first read, and Safari
  // before 27 does not keep the section in place then.
  const { hash, key: visit } = useLocation()
  const settled = read !== 'loading'
  useEffect(() => {
    if (showGitPlan && hash === '#git-plan')
      document.getElementById('git-plan')?.scrollIntoView()
  }, [showGitPlan, hash, visit, settled])
  const count =
    shown.length + Number(showGit) + Number(showExports) + Number(showGitPlan)
  const noun = count === 1 ? 'setting' : 'settings'
  const incomplete = read === 'failed' || read === 'partial'
  return (
    <ListPage
      eyebrow="Settings"
      title="All settings"
      description="Find a setting by what you want to do. Each one opens the page that edits it."
      toolbarActions={
        <>
          {showExports ? (
            <a href="#compare-exports">Compare Git exports</a>
          ) : null}
          {showGit ? (
            <a href="#compare-groups">Compare groups from GitHub</a>
          ) : null}
          {showGitPlan ? <a href="#git-plan">Plan changes from Git</a> : null}
          <Link
            to={consoleHref('settings-setup', undefined, {
              q: query || undefined,
            })}
          >
            Back to Setup
          </Link>
        </>
      }
      filters={
        <Field id="settings-directory-search" label="Find a setting">
          <Input
            type="search"
            value={queryDraft}
            placeholder="For example Lost Mode, quiet hours or sign-in"
            onChange={(event) => setQuery(event.currentTarget.value)}
          />
        </Field>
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
      {!incomplete || count > 0 ? (
        <p role="status" data-testid="settings-directory-count">
          {read === 'loading'
            ? 'Reading settings.'
            : `${count}${incomplete ? ' available' : ''} ${noun}`}
        </p>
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
      ) : !showGit &&
        !showExports &&
        !showGitPlan &&
        (read === 'ready' || read === 'denied') ? (
        <EmptyState
          title="No matching setting"
          description="Try another word for the task, or clear the search."
          action={
            <Button variant="secondary" onClick={() => setQuery('')}>
              Clear search
            </Button>
          }
        />
      ) : null}
      {canPlan ? (
        <>
          <div id="compare-exports" hidden={!showExports}>
            <ExportComparison />
          </div>
          <div id="compare-groups" hidden={!showGit}>
            <GitComparison />
          </div>
          <div id="git-plan" hidden={!showGitPlan}>
            <GitPlan />
          </div>
        </>
      ) : null}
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
              <Link to={row.href}>{row.label}</Link>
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
