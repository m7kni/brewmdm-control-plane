import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { NativeSelect, Input, Textarea } from '@m7kni/ui'
import { useEffect, useReducer, useState, type Dispatch } from 'react'
import { Link, useLocation, useSearchParams } from 'react-router'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  EmptyState,
  Field,
  FilterBar,
  ListPage,
  Panel,
  PermissionState,
  QueryBoundary,
  Table,
  Timestamp,
} from '../../components'
import {
  OwnershipSummary,
  type CodeOwnership,
} from '../code-ownership/ownership'
import { OwnershipSuspension } from '../code-ownership/suspension'
import { durationUnits, exactSeconds } from '../../components/duration-picker'
import { useCapabilities } from '../../auth/CapabilityContext'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { useConsoleQuery } from '../../lib/use-console-query'
import { useFragmentScroll } from '../../lib/use-fragment-scroll'
import { enrolPagePath } from '../../lib/user-enrolment'
import { timeZoneNames } from '../../lib/time-zones'
import { operatorPreferenceKey } from '../fleet/all-devices-model'
import {
  groupEditor,
  settingEditorHref,
} from '../settings-directory/settings-directory'
import {
  SettingsFinder,
  settingsDirectoryPath,
  useSettingsReturn,
} from '../settings-directory/SettingsFinder'
import { useConnectorStatus } from '../settings-setup/connector-status'
import {
  featurePresentation,
  featureRowId,
  filterFeatureRows,
} from './feature-presentation'
import { GitCredentialPanel } from './GitCredentialPanel'
import { GitWebhookPanel } from './GitWebhookPanel'
import { IntuneConnection } from './IntuneConnection'
import { OutboundMailPanel } from './OutboundMailPanel'
import { PackageStoragePanel } from './PackageStoragePanel'
import {
  createRuntimeSettingsApi,
  formatSettingNumber,
  runtimeSettingSaveMessage,
  type FeatureStatus,
  type RuntimeSetting,
  type RuntimeSettingHistory,
  type RuntimeSettingValue,
  type RuntimeSettingsApi,
  type RuntimeSettingsView,
} from './runtime-settings-api'
import {
  emptyDraftState,
  laterEdit,
  mergeLoaded,
  reduceDrafts,
  unsavedCount,
  type Conflict,
  type Draft,
  type DraftAction,
  type DraftState,
} from './runtime-settings-drafts'
import {
  displayValue,
  draftFromValue,
  featureStateLabels,
  followsDefault,
  historyChange,
  intuneConnectionSectionId,
  localHomebrewWritesKey,
  needsConfirmation,
  provenance,
  orderError,
  reconcileFeatures,
  replaceSetting,
  runtimeSettingWriteCapability,
  sameValue,
  settingFromHash,
  valueFromDraft,
  type SettingDraft,
} from './runtime-settings-model'
import {
  UnsavedQuery,
  useBusyOverlay,
  useUnsavedChanges,
} from '../../components/unsaved-changes'
import './runtime-settings.css'

const defaultApi = createRuntimeSettingsApi()

interface RuntimeRead extends RuntimeSettingsView {
  readonly checkedAt: string
}

const connectionTitles = {
  [intuneConnectionSectionId]: 'Intune connection',
  'outbound-email': 'Outbound email',
  'package-storage': 'Package storage',
  'git-credential': 'Git repository credential',
  'git-proposal-token': 'Configuration proposal token',
  'git-webhook': 'Git webhook',
} as const

type Connection = keyof typeof connectionTitles

function isConnection(value: string): value is Connection {
  return Object.hasOwn(connectionTitles, value)
}

const focusOf = (parameters: URLSearchParams, hash = '') =>
  parameters.get('focus') || hash.slice(1)

function focusHref(anchor: string) {
  const focus = new URLSearchParams({ focus: anchor })
  return `/settings/features?${focus}#${anchor}`
}

/** The status catalogue and the editor for one setting or connection. */
export function RuntimeSettingsPage({
  api = defaultApi,
}: {
  readonly api?: RuntimeSettingsApi
}) {
  const { sessionIdentity } = useCapabilities()
  const location = useLocation()
  const focus = focusOf(new URLSearchParams(location.search), location.hash)
  // A different user starts a new page: no edit, and no save still in flight,
  // carries over. The same user's session refresh keeps the page as it is.
  const [owner, setOwner] = useState({
    identity: sessionIdentity,
    generation: 0,
  })
  let current = owner
  if (owner.identity !== sessionIdentity) {
    const user = operatorPreferenceKey(sessionIdentity)
    current = {
      identity: sessionIdentity,
      generation:
        user !== null && user === operatorPreferenceKey(owner.identity)
          ? owner.generation
          : owner.generation + 1,
    }
    setOwner(current)
  }
  return (
    <UnsavedQuery.Provider value={focusOf}>
      <UserRuntimeSettings
        key={`${current.generation}:${focus}`}
        api={api}
        focus={focus}
      />
    </UnsavedQuery.Provider>
  )
}

/**
 * One operator's current settings view. Reads and saves update the stored
 * values independently of the unsaved input.
 */
function UserRuntimeSettings({
  api,
  focus,
}: {
  readonly api: RuntimeSettingsApi
  readonly focus: string
}) {
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('governance.read')
  const mayWrite = hasCapability('governance.mutate')
  const [work, dispatch] = useReducer(reduceDrafts, emptyDraftState)
  const [settings, setSettings] = useState<readonly RuntimeSetting[]>([])
  const [adopted, setAdopted] = useState<RuntimeRead | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [parameters, setParameters] = useSearchParams()
  const featureSearch = parameters.get('q') ?? ''
  const featureStatus = parameters.get('status') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(featureSearch)
  function updateFilter(name: string, value: string) {
    const next = new URLSearchParams(parameters)
    if (value === '') next.delete(name)
    else next.set(name, value)
    setParameters(next, {
      replace: true,
      ...(name === 'q' ? writeSearch(value) : {}),
    })
  }
  const settingsReturn = useSettingsReturn()
  const location = useLocation()
  const connection = isConnection(focus) ? focus : null
  const linked = settingFromHash(`#${focus}`)
  const requestedFeature = focus.startsWith('feature-') ? focus.slice(8) : null
  const index = focus === 'runtime-setting-editors'
  const usesRuntime = connection === null || connection === 'git-proposal-token'
  const query = useConsoleQuery<RuntimeRead>({
    key: 'runtime-settings',
    load: async (signal) => {
      const data =
        mayRead && usesRuntime
          ? await api.read(signal)
          : { settings: [], features: [], writeAvailable: false }
      return { ...data, checkedAt: new Date().toISOString() }
    },
    missing: 'Runtime settings',
  })
  const view =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data
      : null
  if (view !== null && view !== adopted) {
    // Each load is taken once, before the body shows it.
    const merged = mergeLoaded(settings, view.settings)
    setAdopted(view)
    setSettings(merged)
    dispatch({
      type: 'loaded',
      before: settings,
      settings: merged,
      writable: view.writeAvailable,
    })
  }
  const target =
    linked === null
      ? undefined
      : settings.find(({ key }) => `setting-${key}` === linked)
  const relatedFeatures =
    view === null ? [] : reconcileFeatures(view.features, settings)
  const selectedFeature =
    requestedFeature === null
      ? undefined
      : relatedFeatures.find(({ id }) => id === requestedFeature)
  const browseFeatures =
    !index &&
    connection === null &&
    linked === null &&
    requestedFeature === null
  useFragmentScroll({
    enabled: mayRead,
    pending:
      usesRuntime && adopted === null && query.state.status === 'loading',
  })
  useEffect(() => {
    // Losing authority drops the drafts, like a read-only load does.
    if (!mayRead || !mayWrite) dispatch({ type: 'discard-all' })
  }, [mayRead, mayWrite])
  const draftCount = unsavedCount(work, settings)
  useUnsavedChanges(mayRead && draftCount > 0)
  useBusyOverlay(mayRead && Object.keys(work.pending).length > 0)
  const reload = query.reload

  async function save(
    setting: RuntimeSetting,
    value: RuntimeSettingValue,
    reset = false,
  ) {
    const { key } = setting
    dispatch({ type: 'submit', key, value, reset })
    let saved: RuntimeSetting
    try {
      saved = reset
        ? await api.reset(key, setting.revision)
        : await api.update(key, value, setting.revision)
    } catch (error) {
      const outcome = runtimeSettingSaveMessage(error, setting)
      if (outcome.conflict) dispatch({ type: 'refused', key })
      else
        dispatch({
          type: 'failed',
          key,
          message: outcome.reload ? null : outcome.message,
        })
      if (outcome.reload) {
        setNotice(outcome.message)
        reload()
      }
      return
    }
    setSettings((current) => replaceSetting(current, saved))
    dispatch({ type: 'saved', key })
    setNotice(
      reset
        ? `${saved.label} now follows the shipped default.`
        : `${saved.label} saved.`,
    )
  }

  return (
    <ListPage
      eyebrow="Settings"
      title={
        connection === null
          ? (target?.label ??
            selectedFeature?.name ??
            (index || linked !== null ? 'Runtime settings' : 'Feature status'))
          : connectionTitles[connection]
      }
      description={
        browseFeatures
          ? 'Review what this server runs and follow findings to their settings.'
          : undefined
      }
      filters={
        mayRead && browseFeatures ? (
          <FilterBar label="Feature list controls">
            <Field id="runtime-feature-search" label="Search features">
              <input
                type="search"
                value={searchDraft}
                onChange={(event) =>
                  updateFilter('q', event.currentTarget.value)
                }
              />
            </Field>
            <Field id="runtime-feature-status" label="Feature status">
              <NativeSelect
                value={featureStatus}
                onChange={(event) =>
                  updateFilter('status', event.currentTarget.value)
                }
              >
                <option value="">All statuses</option>
                {Object.entries({
                  ...featureStateLabels,
                  attention: 'Needs attention',
                }).map(([value, label]) => (
                  <option key={value} value={value}>
                    {label}
                  </option>
                ))}
              </NativeSelect>
            </Field>
          </FilterBar>
        ) : undefined
      }
      toolbarActions={
        <>
          <Link className="ui-inline-link" to={settingsReturn}>
            {settingsReturn === settingsDirectoryPath
              ? 'All settings'
              : 'Back to settings results'}
          </Link>
          {mayRead && browseFeatures && view !== null && settings.length > 0 ? (
            <Link
              className="ui-inline-link"
              to={focusHref('runtime-setting-editors')}
              state={location.state}
            >
              {view.writeAvailable && mayWrite
                ? 'Edit runtime settings'
                : 'View runtime settings'}
            </Link>
          ) : null}
          {mayRead && usesRuntime ? (
            <Button
              variant="secondary"
              icon="refresh"
              onClick={() => {
                setNotice(
                  draftCount === 0
                    ? null
                    : `Refreshed. Your ${draftCount} unsaved ${draftCount === 1 ? 'edit was' : 'edits were'} kept; nothing is saved until you press Save.`,
                )
                dispatch({ type: 'clear-failures' })
                reload()
              }}
            >
              Refresh
            </Button>
          ) : null}
        </>
      }
    >
      <div className="grid min-w-0 gap-4">
        {!mayRead ? <PermissionState capability="governance.read" /> : null}
        {mayRead && browseFeatures ? (
          <SettingsFinder showDirectory={false} />
        ) : null}
        {notice === null ? null : (
          <p
            role="status"
            className="runtime-settings-notice"
            data-testid="runtime-settings-notice"
          >
            {notice}
          </p>
        )}
        {mayRead && draftCount > 0 ? (
          <div
            role="status"
            className="runtime-settings-notice runtime-settings-drafts"
            data-testid="runtime-settings-drafts"
          >
            <span>
              {draftCount} unsaved {draftCount === 1 ? 'edit' : 'edits'}. They
              are kept when you use Refresh on this page, not when you leave it
              or reload the browser, and are never saved on their own.
            </span>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => dispatch({ type: 'discard-all' })}
            >
              Discard unsaved edits
            </Button>
          </div>
        ) : null}
        {mayRead && usesRuntime ? (
          <div id="runtime-controls">
            <QueryBoundary
              state={query.state}
              subject="runtime settings"
              capability="governance.read"
              empty={{
                when: (data) =>
                  data.settings.length === 0 && data.features.length === 0,
                view: (
                  <EmptyState
                    title="No runtime settings"
                    description="This server publishes no runtime settings or features."
                  />
                ),
              }}
              onRetry={reload}
            >
              {(view) => {
                const writable = view.writeAvailable && mayWrite
                if (index)
                  return (
                    <div id="runtime-setting-editors">
                      <Panel>
                        <h2 className="ui-panel__title">
                          Find a runtime setting
                        </h2>
                        <SettingsFinder />
                      </Panel>
                    </div>
                  )
                if (connection !== null) return null
                if (linked !== null && target === undefined)
                  return (
                    <EmptyState
                      title="Setting unavailable"
                      description="This server did not return this setting."
                    />
                  )
                if (requestedFeature !== null && selectedFeature === undefined)
                  return (
                    <EmptyState
                      title="Feature unavailable"
                      description="This server did not return this feature."
                    />
                  )

                const visibleFeatures =
                  target !== undefined
                    ? relatedFeatures.filter(
                        ({ settingKey }) => settingKey === target.key,
                      )
                    : selectedFeature === undefined
                      ? relatedFeatures
                      : [selectedFeature]
                const peers =
                  target === undefined
                    ? []
                    : settings.filter(
                        (setting) =>
                          setting.group === target.group &&
                          setting.key !== target.key,
                      )
                return (
                  <div className="grid min-w-0 gap-4">
                    {visibleFeatures.length > 0 || browseFeatures ? (
                      <FeaturesPanel
                        key={`${featureSearch}:${featureStatus}`}
                        features={visibleFeatures}
                        allFeatures={relatedFeatures}
                        settings={settings}
                        writable={writable}
                        search={featureSearch}
                        checkedAt={view.checkedAt}
                        editing={target !== undefined}
                        status={featureStatus}
                      />
                    ) : null}
                    {target === undefined ? null : (
                      <div id="runtime-setting-editors">
                        <SettingsPanel
                          setting={target}
                          settings={settings}
                          notices={view.notices ?? {}}
                          writable={writable}
                          work={work}
                          dispatch={dispatch}
                          onSave={(setting, value) => void save(setting, value)}
                          onReset={(setting) =>
                            void save(setting, setting.default, true)
                          }
                          api={api}
                        />
                      </div>
                    )}
                    {target?.key === 'enrolmentPage.enabled' ? (
                      <a className="ui-inline-link" href={enrolPagePath}>
                        Open the Mac enrolment page
                      </a>
                    ) : null}
                    {peers.length === 0 ||
                    groupEditor(target?.group ?? '') !== null ? null : (
                      <nav
                        aria-label="Related settings"
                        className="runtime-settings-peers"
                      >
                        <h2>Related settings</h2>
                        <ul>
                          {peers.map((setting) => (
                            <li key={setting.key}>
                              <Link
                                to={focusHref(`setting-${setting.key}`)}
                                state={location.state}
                              >
                                {setting.label}
                              </Link>
                            </li>
                          ))}
                        </ul>
                      </nav>
                    )}
                    {selectedFeature === undefined ? null : (
                      <Link
                        className="ui-inline-link"
                        to="/settings/features"
                        state={location.state}
                      >
                        View all feature statuses
                      </Link>
                    )}
                  </div>
                )
              }}
            </QueryBoundary>
          </div>
        ) : null}
        {mayRead ? (
          <>
            {connection === intuneConnectionSectionId ? (
              <IntuneConnection mayWrite={mayWrite} />
            ) : null}
            {connection === 'outbound-email' ? (
              <OutboundMailPanel writable={mayWrite} />
            ) : null}
            {connection === 'package-storage' ? (
              <PackageStoragePanel writable={mayWrite} />
            ) : null}
            {connection === 'git-credential' ? (
              <GitCredentialPanel writable={mayWrite} />
            ) : null}
            {connection === 'git-proposal-token' ||
            target?.key === 'fleet.git.repository' ? (
              <GitCredentialPanel
                key={
                  settings.find(({ key }) => key === 'fleet.git.repository')
                    ?.revision
                }
                writable={mayWrite}
                proposal
              />
            ) : null}
            {connection === 'git-webhook' ? (
              <GitWebhookPanel writable={mayWrite} />
            ) : null}
          </>
        ) : null}
      </div>
    </ListPage>
  )
}

interface RowsProps {
  readonly setting: RuntimeSetting
  readonly settings: readonly RuntimeSetting[]
  /** By setting key, what stops a setting from working. */
  readonly notices: Readonly<Record<string, string>>
  readonly writable: boolean
  readonly work: DraftState
  readonly dispatch: Dispatch<DraftAction>
  readonly onSave: (setting: RuntimeSetting, value: RuntimeSettingValue) => void
  /** Return a setting to following the shipped default. */
  readonly onReset: (setting: RuntimeSetting) => void
  readonly api: RuntimeSettingsApi
}

function SettingsPanel({
  setting,
  settings,
  notices,
  writable,
  work,
  dispatch,
  onSave,
  onReset,
  api,
}: RowsProps) {
  const { hasCapability } = useCapabilities()
  const { key, group, groupLabel } = setting
  const editor = groupEditor(group)
  return (
    <Panel>
      <section aria-label={groupLabel}>
        <h2 className="runtime-settings-heading">{groupLabel}</h2>
        {group === 'account-driven-enrolment' ? (
          <p>
            <DocumentationLink href={connectorGuideHrefs.accountDriven}>
              Check account-driven enrolment setup
            </DocumentationLink>{' '}
            for your account domain and directory. On a Mac, open System
            Settings › General › Device Management. On an iPhone or iPad, open
            Settings › General › VPN &amp; Device Management. Choose Sign In to
            Work or School Account.
          </p>
        ) : null}
        {editor !== null ? (
          <p id={`setting-${key}`} data-testid="runtime-settings-group-editor">
            <Link to={editor}>Open {groupLabel.toLowerCase()}</Link> to see and
            change this setting.
          </p>
        ) : (
          <>
            {writable ? null : (
              <p
                className="runtime-settings-readonly"
                data-testid="runtime-settings-readonly"
              >
                This account can read this setting.{' '}
                {hasCapability('governance.mutate')
                  ? 'Changing it needs a signed-in console session.'
                  : 'Changing it needs the governance.mutate permission.'}
              </p>
            )}
            <SettingRow
              setting={setting}
              settings={settings}
              notice={notices[key]}
              writable={
                writable &&
                !(key === 'mdm.ade.deviceNameTemplate' && notices[key]) &&
                hasCapability(runtimeSettingWriteCapability(key))
              }
              heldDraft={work.drafts[key]}
              conflict={work.conflicts[key]}
              failure={work.failures[key] ?? null}
              saving={work.pending[key] !== undefined}
              linked
              onEdit={(text) => dispatch({ type: 'edit', key, text })}
              onUseStored={() => dispatch({ type: 'use-stored', key })}
              onKeepEdit={() => dispatch({ type: 'keep-edit', key })}
              onSave={(value) => onSave(setting, value)}
              onReset={() => onReset(setting)}
              api={api}
            />
          </>
        )}
      </section>
    </Panel>
  )
}

function SettingRow({
  setting,
  settings,
  notice,
  writable,
  heldDraft,
  conflict,
  failure,
  saving,
  linked,
  onEdit,
  onUseStored,
  onKeepEdit,
  onSave,
  onReset,
  api,
}: {
  readonly setting: RuntimeSetting
  readonly settings: readonly RuntimeSetting[]
  readonly notice: string | undefined
  readonly writable: boolean
  readonly heldDraft: Draft | undefined
  readonly conflict: Conflict | undefined
  readonly failure: string | null
  readonly saving: boolean
  readonly linked: boolean
  readonly onEdit: (text: SettingDraft) => void
  readonly onUseStored: () => void
  readonly onKeepEdit: () => void
  readonly onSave: (value: RuntimeSettingValue) => void
  readonly onReset: () => void
  readonly api: RuntimeSettingsApi
}) {
  const { hasCapability } = useCapabilities()
  const [resetting, setResetting] = useState(false)
  const [historyOpen, setHistoryOpen] = useState(false)
  const draft = heldDraft?.text ?? draftFromValue(setting, setting.value)
  const [confirming, setConfirming] = useState<RuntimeSettingValue | null>(null)
  const parsed = valueFromDraft(setting, draft)
  const changed = parsed.ok && !sameValue(parsed.value, setting.value)
  const later = laterEdit(setting, heldDraft, conflict)
  // Judged against the stored values, as the server does: an unsaved edit of
  // the other setting, or a save of it still in flight, is not stored yet.
  const order = parsed.ok ? orderError(setting, parsed.value, settings) : null
  // Suspension answers with the new state before the page reads it again.
  const [suspended, setSuspended] = useState<CodeOwnership | null>(null)
  const ownership =
    suspended !== null &&
    suspended.version > (setting.ownership?.version ?? suspended.version)
      ? suspended
      : (setting.ownership ?? null)
  const editable = writable && ownership?.state !== 'code-owned'
  const attemptedOrder =
    conflict === undefined
      ? null
      : orderError(setting, conflict.attempted, settings)
  const id = `runtime-setting-${setting.key.replaceAll('.', '-')}`

  /** Every save a row sends. Out of order, the row shows why instead. */
  function request(value: RuntimeSettingValue) {
    if (orderError(setting, value, settings) !== null) return
    if (needsConfirmation(setting, value)) setConfirming(value)
    else onSave(value)
  }

  /** Reset follows the default, so it saves nothing the default would not. */
  function requestReset() {
    if (orderError(setting, setting.default, settings) !== null) return
    if (needsConfirmation(setting, setting.default)) {
      setResetting(true)
      setConfirming(setting.default)
    } else onReset()
  }

  return (
    <div
      className={
        linked ? 'runtime-setting runtime-setting--linked' : 'runtime-setting'
      }
      data-setting-key={setting.key}
      id={`setting-${setting.key}`}
    >
      <div className="runtime-setting__text">
        <label htmlFor={id} className="runtime-setting__label">
          {setting.label}
        </label>
        <p className="runtime-setting__description">{setting.description}</p>
        {setting.effect === null ? null : (
          <p className="runtime-setting__effect">{setting.effect}</p>
        )}
        {ownership === null ? null : (
          <div data-testid="runtime-setting-ownership">
            <OwnershipSummary ownership={ownership} />
            {ownership.state === 'code-owned' ? (
              <p>
                Read-only here.{' '}
                <Link to={settingsDirectoryPath}>
                  The configuration repository sets it
                </Link>{' '}
                under the key {ownership.resourceKey}.
              </p>
            ) : null}
            {setting.ownershipResourceId === undefined ? null : (
              <OwnershipSuspension
                resourceClass="setting"
                resourceId={setting.ownershipResourceId}
                ownership={ownership}
                onSuspended={setSuspended}
              />
            )}
          </div>
        )}
        {notice === undefined ? null : (
          <p
            className="runtime-setting__notice"
            data-testid="runtime-setting-notice"
          >
            <Badge tone="warn">Conflict</Badge> {notice}
          </p>
        )}
        {setting.scope || setting.applies ? (
          <p
            className="runtime-setting__meta"
            data-testid="runtime-setting-scope"
          >
            {setting.scope ? `Covers: ${setting.scope}` : null}
            {setting.scope && setting.applies ? ' · ' : null}
            {setting.applies ? `Takes effect: ${setting.applies}` : null}
          </p>
        ) : null}
        <p className="runtime-setting__meta">
          {setting.key === localHomebrewWritesKey
            ? `Fleet setting: ${setting.savedValueIgnored ? 'Unavailable' : displayValue(setting, setting.value)}`
            : `In force: ${displayValue(setting, setting.value)}`}
          {' · '}
          Default: {displayValue(setting, setting.default)}
          {setting.kind === 'integer' &&
          setting.minimum !== null &&
          setting.maximum !== null
            ? ` · Allowed: ${formatSettingNumber(setting.minimum, setting.unit)} to ${formatSettingNumber(setting.maximum, setting.unit)}`
            : null}
          {' · '}
          <span data-testid="runtime-setting-provenance">
            {provenance(setting)}
          </span>
          {setting.revision === 0 || setting.updatedAt === null ? null : (
            <>
              {' · '}
              {followsDefault(setting) ? 'Reset' : 'Changed'}{' '}
              <Timestamp
                value={{ kind: 'rfc3339', value: setting.updatedAt }}
              />
            </>
          )}
        </p>
        {hasCapability('audit.read') ? (
          <>
            <Button
              size="sm"
              variant="ghost"
              aria-expanded={historyOpen}
              onClick={() => setHistoryOpen((open) => !open)}
            >
              {historyOpen ? 'Hide history' : 'History'}
            </Button>
            {historyOpen ? (
              <SettingHistory
                setting={setting}
                api={api}
                revision={setting.revision}
              />
            ) : null}
          </>
        ) : null}
      </div>
      <div className="runtime-setting__control">
        <SettingControl
          id={id}
          setting={setting}
          draft={draft}
          disabled={!editable || conflict !== undefined}
          onChange={onEdit}
        />
        {setting.kind === 'integer' &&
        setting.unit === 'seconds' &&
        parsed.ok &&
        typeof parsed.value === 'number' ? (
          <span className="runtime-setting__duration">
            {formatSettingNumber(parsed.value, 'seconds')}
          </span>
        ) : null}
        {!parsed.ok ? (
          <p className="runtime-setting__error">{parsed.error}</p>
        ) : order !== null && changed && conflict === undefined ? (
          <p className="runtime-setting__error">{order}</p>
        ) : null}
        {failure === null ? null : (
          <p className="runtime-setting__error" role="alert">
            {failure}
          </p>
        )}
        {writable && conflict !== undefined ? (
          <div
            className="runtime-setting__conflict"
            role="group"
            aria-label={`Conflict on ${setting.label}`}
            data-testid="runtime-setting-conflict"
          >
            <p>
              Someone else changed this setting. Nothing of yours was saved.
            </p>
            <dl>
              <dt>Latest stored value (revision {setting.revision})</dt>
              <dd data-testid="runtime-setting-conflict-server">
                {displayValue(setting, setting.value)}
              </dd>
              <dt>Your attempted value</dt>
              <dd data-testid="runtime-setting-conflict-attempted">
                {conflict.reset
                  ? `Reset to the shipped default (${displayValue(setting, conflict.attempted)})`
                  : displayValue(setting, conflict.attempted)}
                {attemptedOrder === null ? null : (
                  <p className="runtime-setting__error">{attemptedOrder}</p>
                )}
              </dd>
              {later === null ? null : (
                <>
                  <dt>Your later edit, not saved</dt>
                  <dd data-testid="runtime-setting-conflict-later">
                    {parsed.ok
                      ? displayValue(setting, parsed.value)
                      : String(draft)}
                    {order === null ? null : (
                      <p className="runtime-setting__error">{order}</p>
                    )}
                  </dd>
                </>
              )}
            </dl>
            <div className="runtime-setting__actions">
              <Button
                size="sm"
                variant="secondary"
                disabled={saving}
                onClick={onUseStored}
              >
                Use server value
              </Button>
              {later === null ? null : (
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={saving}
                  onClick={onKeepEdit}
                >
                  Keep my later edit
                </Button>
              )}
              <Button
                size="sm"
                loading={saving}
                disabled={attemptedOrder !== null || saving}
                onClick={() =>
                  conflict.reset ? requestReset() : request(conflict.attempted)
                }
              >
                Reapply my value
              </Button>
            </div>
          </div>
        ) : editable ? (
          <div className="runtime-setting__actions">
            <Button
              size="sm"
              loading={saving}
              disabled={!changed || order !== null || saving}
              onClick={() => {
                if (parsed.ok) request(parsed.value)
              }}
            >
              Save
            </Button>
            {changed || !parsed.ok ? (
              <Button
                size="sm"
                variant="secondary"
                disabled={saving}
                onClick={onUseStored}
              >
                Cancel edit
              </Button>
            ) : null}
            <Button
              size="sm"
              variant="ghost"
              disabled={followsDefault(setting) || saving}
              onClick={() => {
                onEdit(draftFromValue(setting, setting.default))
                requestReset()
              }}
            >
              Reset to default
            </Button>
          </div>
        ) : null}
      </div>
      <ConfirmWithBlastRadius
        open={confirming !== null}
        title={
          confirming === true
            ? 'Turn on this setting?'
            : `Turn off ${setting.label.toLowerCase()}?`
        }
        actionLabel={confirming === true ? 'Turn on' : 'Turn off'}
        object={{ kind: 'Setting', name: setting.label }}
        blastRadius={
          (confirming === true ? setting.scope : setting.effect) ?? ''
        }
        impact={{ kind: 'fleet-change', description: setting.effect ?? '' }}
        busy={saving}
        onCancel={() => {
          setConfirming(null)
          setResetting(false)
          // Cancelling a reapply leaves the conflict and its drafts alone.
          if (conflict === undefined)
            onEdit(draftFromValue(setting, setting.value))
        }}
        onConfirm={() => {
          const value = confirming
          setConfirming(null)
          if (resetting) {
            setResetting(false)
            onReset()
          } else if (value !== null) onSave(value)
        }}
      />
    </div>
  )
}

/**
 * The audited changes of one setting: who, when and what. It is read on open
 * and again when the setting's revision moves, and needs audit.read, which the
 * general settings read does not carry.
 */
function SettingHistory({
  setting,
  api,
  revision,
}: {
  readonly setting: RuntimeSetting
  readonly api: RuntimeSettingsApi
  readonly revision: number
}) {
  const [state, setState] = useState<
    | { readonly status: 'loading' }
    | { readonly status: 'failed' }
    | ({ readonly status: 'ready' } & RuntimeSettingHistory)
  >({ status: 'loading' })
  useEffect(() => {
    const controller = new AbortController()
    api
      .history(setting.key, setting.kind, controller.signal)
      .then((history) => setState({ status: 'ready', ...history }))
      .catch(() => {
        if (!controller.signal.aborted) setState({ status: 'failed' })
      })
    return () => controller.abort()
  }, [api, setting.key, setting.kind, revision])
  return (
    <div
      className="runtime-setting__history"
      data-testid="runtime-setting-history"
    >
      {state.status === 'loading' ? <p>Loading history.</p> : null}
      {state.status === 'failed' ? (
        <p role="alert">The history could not be read.</p>
      ) : null}
      {state.status === 'ready' && state.entries.length === 0 ? (
        <p>No changes recorded.</p>
      ) : null}
      {state.status === 'ready' && state.entries.length > 0 ? (
        <ul>
          {state.entries.map((entry) => (
            <li key={entry.revision}>
              <Timestamp value={{ kind: 'rfc3339', value: entry.at }} />
              {' · '}
              {entry.actorUserId === '' ? 'Unknown user' : entry.actorUserId}
              {' · '}
              {historyChange(setting, entry)}
            </li>
          ))}
        </ul>
      ) : null}
      {state.status === 'ready' && state.truncated ? (
        <p data-testid="runtime-setting-history-cut">
          Only the latest {state.entries.length} changes are listed. Older ones
          are not shown here.
        </p>
      ) : null}
    </div>
  )
}

/** The one text setting whose values are a known list. */
const defaultTimeZoneKey = 'mdm.ade.defaultTimeZone'

function SettingControl({
  id,
  setting,
  draft,
  disabled,
  onChange,
}: {
  readonly id: string
  readonly setting: RuntimeSetting
  readonly draft: SettingDraft
  readonly disabled: boolean
  readonly onChange: (draft: SettingDraft) => void
}) {
  switch (setting.kind) {
    case 'boolean':
      return (
        <input
          id={id}
          type="checkbox"
          role="switch"
          checked={draft === true}
          disabled={disabled}
          onChange={(event) => onChange(event.currentTarget.checked)}
        />
      )
    case 'integer':
      return setting.unit === 'seconds' ? (
        <DurationControl
          id={id}
          setting={setting}
          draft={typeof draft === 'string' ? draft : ''}
          disabled={disabled}
          onChange={onChange}
        />
      ) : (
        <Input
          id={id}
          type="number"
          inputMode="numeric"
          step={1}
          min={setting.minimum ?? undefined}
          max={setting.maximum ?? undefined}
          value={typeof draft === 'string' ? draft : ''}
          disabled={disabled}
          onChange={(event) => onChange(event.currentTarget.value)}
        />
      )
    case 'text':
      if (setting.group === 'account-driven-enrolment') {
        return (
          <NativeSelect
            id={id}
            value={typeof draft === 'string' ? draft : ''}
            disabled={disabled}
            onChange={(event) => onChange(event.currentTarget.value)}
          >
            <option value="BYOD">User Enrolment</option>
            <option value="ADDE">Device Enrolment</option>
            <option value="off">Off</option>
          </NativeSelect>
        )
      }
      return (
        <>
          <Input
            id={id}
            type="text"
            maxLength={setting.maxLength ?? undefined}
            value={typeof draft === 'string' ? draft : ''}
            disabled={disabled}
            {...(setting.key === defaultTimeZoneKey
              ? { list: `${id}-zones`, spellCheck: false }
              : {})}
            onChange={(event) => onChange(event.currentTarget.value)}
          />
          {setting.key === defaultTimeZoneKey ? (
            <datalist id={`${id}-zones`}>
              {timeZoneNames().map((zone) => (
                <option key={zone} value={zone} />
              ))}
            </datalist>
          ) : null}
        </>
      )
    case 'text-list':
      return (
        <Textarea
          id={id}
          rows={Math.min(
            Math.max(
              3,
              (typeof draft === 'string' ? draft.split('\n').length : 1) + 1,
            ),
            12,
          )}
          value={typeof draft === 'string' ? draft : ''}
          disabled={disabled}
          onChange={(event) => onChange(event.currentTarget.value)}
        />
      )
  }
}

/**
 * A number of seconds entered in the unit the reader thinks in. The draft stays
 * in seconds, which is what is compared, checked and saved.
 */
function DurationControl({
  id,
  setting,
  draft,
  disabled,
  onChange,
}: {
  readonly id: string
  readonly setting: RuntimeSetting
  readonly draft: string
  readonly disabled: boolean
  readonly onChange: (draft: SettingDraft) => void
}) {
  const [unit, setUnit] = useState<keyof typeof durationUnits>('seconds')
  const factor = durationUnits[unit]
  const seconds = Number(draft)
  const inUnit = (value: number | null) =>
    value === null ? undefined : value / factor
  return (
    <div className="runtime-setting__entry">
      <Input
        id={id}
        type="number"
        inputMode={factor === 1 ? 'numeric' : 'decimal'}
        step={factor === 1 ? 1 : 'any'}
        min={inUnit(setting.minimum)}
        max={inUnit(setting.maximum)}
        value={
          factor === 1 || draft === '' || !Number.isFinite(seconds)
            ? draft
            : seconds / factor
        }
        disabled={disabled}
        onChange={(event) => {
          const amount = event.currentTarget.value
          // Not a whole number of seconds: kept, and refused before it is sent.
          onChange(
            factor === 1 || amount === ''
              ? amount
              : (exactSeconds(amount, factor) ??
                  String(Number(amount) * factor)),
          )
        }}
      />
      <NativeSelect
        aria-label="Duration unit"
        value={unit}
        disabled={disabled}
        onChange={(event) =>
          setUnit(event.currentTarget.value as keyof typeof durationUnits)
        }
      >
        {Object.keys(durationUnits).map((name) => (
          <option key={name} value={name}>
            {name}
          </option>
        ))}
      </NativeSelect>
    </div>
  )
}

function FeaturesPanel({
  features,
  allFeatures,
  settings,
  writable,
  search,
  checkedAt,
  editing,
  status,
}: {
  readonly features: readonly FeatureStatus[]
  readonly allFeatures: readonly FeatureStatus[]
  readonly settings: readonly RuntimeSetting[]
  readonly writable: boolean
  readonly search: string
  readonly checkedAt: string
  readonly editing: boolean
  readonly status: string
}) {
  const location = useLocation()
  const linkFor = (anchor: string) =>
    editing ? focusHref(anchor.slice(1)) : `/settings/features${anchor}`
  const [page, setPage] = useState(0)
  const pageSize = 8
  // The same reads as Settings > Setup, so a connector has one status.
  const { rows: connectors } = useConnectorStatus('setup')
  const shown = filterFeatureRows(
    features.map((feature) => {
      const setting = settings.find(({ key }) => key === feature.settingKey)
      return {
        ...feature,
        setting,
        view: featurePresentation(feature, allFeatures, connectors, writable),
      }
    }),
    search,
    status,
  )
  const current = Math.min(
    page,
    Math.max(0, Math.ceil(shown.length / pageSize) - 1),
  )
  const first = current * pageSize
  return (
    <div className="runtime-settings-features">
      <p className="text-ink-muted">
        Server status read{' '}
        <Timestamp value={{ kind: 'rfc3339', value: checkedAt }} />
      </p>
      <Table
        caption="Features on this server"
        rowKey={(row) => row.id}
        rows={shown.slice(first, first + pageSize)}
        empty={
          features.length === 0
            ? 'No features reported.'
            : 'No features match these filters.'
        }
        layout="cards"
        columns={[
          {
            key: 'name',
            header: 'Feature',
            primary: true,
            render: ({ view, ...feature }) => (
              <div
                className="flex min-w-0 flex-col gap-1"
                id={featureRowId(feature.id)}
              >
                <strong>{feature.name}</strong>
                <span className="text-ink-soft">{view.detail}</span>
                {view.reason === null ? null : (
                  <span data-feature-reason={feature.id}>{view.reason}</span>
                )}
              </div>
            ),
          },
          {
            key: 'state',
            header: 'Status',
            render: ({ view, ...feature }) => (
              <div className="flex min-w-0 flex-col items-start gap-1">
                <span data-feature-state={view.state}>
                  <Badge tone={view.tone}>{view.label}</Badge>
                </span>
                {view.connector === null ? null : (
                  <span data-feature-connector={feature.id}>
                    {view.connector.name}:{' '}
                    <Badge tone={view.connector.tone}>
                      {view.connector.label}
                    </Badge>
                    {view.connector.evidence === undefined ? null : (
                      <span className="block text-ink-muted">
                        {view.connector.evidence.source}{' '}
                        <Timestamp
                          value={{
                            kind: 'rfc3339',
                            value: view.connector.evidence.at,
                          }}
                        />
                      </span>
                    )}
                  </span>
                )}
              </div>
            ),
          },
          {
            key: 'settingKey',
            header: 'Action or tracking',
            render: ({ view, ...feature }) =>
              view.actions.length === 0 && feature.issue === null ? (
                <span className="text-ink-muted">Nothing to change</span>
              ) : (
                <div className="flex flex-wrap gap-3">
                  {view.actions.map((action) =>
                    action.external ? (
                      <a
                        key={action.href}
                        href={action.href}
                        target="_blank"
                        rel="noreferrer"
                      >
                        {action.label}
                      </a>
                    ) : action.href === location.hash ? null : (
                      <Link
                        key={action.href}
                        to={
                          action.href.startsWith('#')
                            ? feature.setting !== undefined &&
                              action.href.startsWith('#setting-') &&
                              groupEditor(feature.setting.group) !== null
                              ? settingEditorHref(feature.setting)
                              : linkFor(action.href)
                            : action.href
                        }
                        state={location.state}
                      >
                        {action.label}
                      </Link>
                    ),
                  )}
                  {feature.setting?.ownership === undefined ? null : (
                    <OwnershipSummary ownership={feature.setting.ownership} />
                  )}
                  {feature.issue === null ? null : (
                    <span>Tracked in #{feature.issue}</span>
                  )}
                </div>
              ),
          },
        ]}
      />
      {shown.length <= pageSize ? null : (
        <nav className="runtime-settings-pages" aria-label="Feature pages">
          <Button
            variant="secondary"
            disabled={current === 0}
            onClick={() => setPage(current - 1)}
          >
            Previous
          </Button>
          <p role="status">
            {first + 1}–{Math.min(first + pageSize, shown.length)} of{' '}
            {shown.length} features
          </p>
          <Button
            variant="secondary"
            disabled={first + pageSize >= shown.length}
            onClick={() => setPage(current + 1)}
          >
            Next
          </Button>
        </nav>
      )}
    </div>
  )
}
