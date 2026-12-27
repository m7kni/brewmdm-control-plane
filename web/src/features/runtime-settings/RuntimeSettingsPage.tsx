import { DocumentationLink } from '../../components/documentation-link'
import { connectorGuideHrefs } from '../../lib/runbook-links'
import { NativeSelect, Input, Textarea } from '@m7kni/ui'
import { useEffect, useReducer, useState, type Dispatch } from 'react'
import { Link, useLocation } from 'react-router'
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
import { useConsoleQuery } from '../../lib/use-console-query'
import { enrolPagePath } from '../../lib/user-enrolment'
import { timeZoneNames } from '../../lib/time-zones'
import { operatorPreferenceKey } from '../fleet/all-devices-model'
import { groupEditor } from '../settings-directory/settings-directory'
import { settingsDirectoryPath } from '../settings-directory/SettingsFinder'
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
  groupSettings,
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
import { useUnsavedChanges } from '../../components/unsaved-changes'
import './runtime-settings.css'

const defaultApi = createRuntimeSettingsApi()

/**
 * Settings > Features: every runtime setting the server does not need to
 * start, with its shipped default and last change, and every capability this
 * server runs with what still needs setup. The server is the authority for
 * every value and refuses a stale save.
 */
export function RuntimeSettingsPage({
  api = defaultApi,
}: {
  readonly api?: RuntimeSettingsApi
}) {
  const { sessionIdentity } = useCapabilities()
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
  return <UserRuntimeSettings key={current.generation} api={api} />
}

/**
 * One user's page. The settings as last read or saved and the unsaved edits
 * live here, above the body a refresh remounts, so a save still lands when the
 * row that sent it is gone.
 */
function UserRuntimeSettings({ api }: { readonly api: RuntimeSettingsApi }) {
  const { hasCapability } = useCapabilities()
  const mayRead = hasCapability('governance.read')
  const mayWrite = hasCapability('governance.mutate')
  const [work, dispatch] = useReducer(reduceDrafts, emptyDraftState)
  const [settings, setSettings] = useState<readonly RuntimeSetting[]>([])
  const [adopted, setAdopted] = useState<RuntimeSettingsView | null>(null)
  const [refresh, setRefresh] = useState(0)
  const [notice, setNotice] = useState<string | null>(null)
  const [modified, setModified] = useState(false)
  const [featureSearch, setFeatureSearch] = useState('')
  const [featureStatus, setFeatureStatus] = useState('')
  const clearFeatureFilters = () => {
    setFeatureSearch('')
    setFeatureStatus('')
  }
  const query = useConsoleQuery<RuntimeSettingsView>({
    key: `runtime-settings-${refresh}`,
    load: (signal) => api.read(signal),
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
  // The settings arrive after the page, so a link to one of them has nothing
  // to scroll to until they first do. A later refresh leaves the scroll alone.
  // A link followed on the page, from search or the feature list, scrolls again.
  const { hash, key: visit } = useLocation()
  const target = !mayRead
    ? null
    : hash === '#runtime-controls' ||
        hash === '#runtime-setting-editors' ||
        hash === '#outbound-email' ||
        hash === `#${intuneConnectionSectionId}`
      ? hash.slice(1)
      : adopted === null
        ? null
        : hash.startsWith('#feature-')
          ? hash.slice(1)
          : settingFromHash(hash)
  // Connection editors are available even if the runtime read fails. Re-align
  // a followed link when the initial controls above the editors settle.
  const initialLayout = adopted === null ? query.state.status : 'loaded'
  useEffect(() => {
    if (target !== null) document.getElementById(target)?.scrollIntoView()
  }, [target, visit, initialLayout])
  useEffect(() => {
    // Losing authority drops the drafts, like a read-only load does.
    if (!mayRead || !mayWrite) dispatch({ type: 'discard-all' })
  }, [mayRead, mayWrite])
  const draftCount = unsavedCount(work, settings)
  useUnsavedChanges(mayRead && draftCount > 0)
  const reload = () => setRefresh((value) => value + 1)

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
      title="Features"
      description="Review feature status and change runtime settings without a restart."
      about={
        <p>
          Connection settings show when a restart is needed. Changes are
          recorded in the audit log.
        </p>
      }
      filters={
        mayRead ? (
          <FilterBar label="Feature list controls">
            <Field id="runtime-feature-search" label="Search features">
              <input
                type="search"
                value={featureSearch}
                onChange={(event) =>
                  setFeatureSearch(event.currentTarget.value)
                }
              />
            </Field>
            <Field id="runtime-feature-status" label="Feature status">
              <NativeSelect
                value={featureStatus}
                onChange={(event) =>
                  setFeatureStatus(event.currentTarget.value)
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
          {mayRead && view !== null && settings.length > 0 && (
            <Button href="#runtime-setting-editors" variant="secondary">
              {view.writeAvailable && mayWrite
                ? 'Edit runtime settings'
                : 'View runtime settings'}
            </Button>
          )}
        </>
      }
    >
      <div className="grid min-w-0 gap-4">
        <div id="runtime-controls">
          {!mayRead ? (
            <PermissionState capability="governance.read" />
          ) : (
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
              {(view) => (
                <FeaturesPanel
                  features={reconcileFeatures(view.features, settings)}
                  writable={view.writeAvailable && mayWrite}
                  search={featureSearch}
                  status={featureStatus}
                  onFollowHiddenFeature={clearFeatureFilters}
                />
              )}
            </QueryBoundary>
          )}
        </div>
        <nav
          aria-label="Find runtime work"
          className="flex flex-wrap gap-x-4 gap-y-2"
        >
          <Link className="ui-inline-link" to={settingsDirectoryPath}>
            Find a setting
          </Link>
          <Link className="ui-inline-link" to="/settings">
            Commissioning and connector status
          </Link>
          {mayRead ? (
            <>
              <Link className="ui-inline-link" to="#outbound-email">
                Outbound email
              </Link>
              <Link
                className="ui-inline-link"
                to={`#${intuneConnectionSectionId}`}
              >
                Intune connection
              </Link>
            </>
          ) : null}
        </nav>
        {mayRead &&
        settings.some((setting) => setting.key === 'enrolmentPage.enabled') ? (
          <p>
            <a href={enrolPagePath}>Open the Mac enrolment page</a>
          </p>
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
        {mayRead &&
        view !== null &&
        (view.settings.length > 0 || view.features.length > 0) ? (
          <div id="runtime-setting-editors">
            <SettingsPanel
              key={refresh}
              settings={settings}
              notices={view.notices ?? {}}
              writable={view.writeAvailable && mayWrite}
              work={work}
              dispatch={dispatch}
              onSave={(setting, value) => void save(setting, value)}
              onReset={(setting) => void save(setting, setting.default, true)}
              api={api}
              modified={modified}
              onModified={setModified}
              linked={settingFromHash(hash)}
            />
          </div>
        ) : null}
        {mayRead ? (
          <>
            <IntuneConnection refresh={refresh} mayWrite={mayWrite} />
            <OutboundMailPanel writable={mayWrite} />
            <PackageStoragePanel writable={mayWrite} />
            <GitCredentialPanel writable={mayWrite} />
            <GitCredentialPanel
              key={
                settings.find(
                  (setting) => setting.key === 'fleet.git.repository',
                )?.revision
              }
              writable={mayWrite}
              proposal
            />
            <GitWebhookPanel writable={mayWrite} />
          </>
        ) : null}
      </div>
    </ListPage>
  )
}

interface RowsProps {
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
  /** Show only the settings explicitly set. */
  readonly modified: boolean
  readonly onModified: (modified: boolean) => void
  /** The row id the address names, marked so a followed link is seen to land. */
  readonly linked: string | null
}

function SettingsPanel({
  settings,
  notices,
  writable,
  work,
  dispatch,
  onSave,
  onReset,
  api,
  modified,
  onModified,
  linked,
}: RowsProps) {
  const { hasCapability } = useCapabilities()
  const shown = modified
    ? settings.filter(
        (setting) =>
          `setting-${setting.key}` === linked || !followsDefault(setting),
      )
    : settings
  return (
    <Panel>
      <h2 className="runtime-settings-heading">Settings</h2>
      <label className="runtime-settings-modified">
        <input
          type="checkbox"
          checked={modified}
          onChange={(event) => onModified(event.target.checked)}
        />{' '}
        Show only settings I have changed
      </label>
      {modified && shown.length === 0 ? (
        <p data-testid="runtime-settings-none-modified">
          Every setting follows the shipped default.
        </p>
      ) : null}
      {writable ? null : (
        <p
          className="runtime-settings-readonly"
          data-testid="runtime-settings-readonly"
        >
          This account can read these settings but not change them.{' '}
          {hasCapability('governance.mutate')
            ? 'Changing them needs a signed-in console session.'
            : 'Changing them needs the governance.mutate permission.'}
        </p>
      )}
      {groupSettings(shown).map((group) => (
        <section
          key={group.group}
          className="runtime-settings-group"
          aria-label={group.label}
        >
          <h3>{group.label}</h3>
          {group.group === 'account-driven-enrolment' ? (
            <p>
              <DocumentationLink href={connectorGuideHrefs.accountDriven}>
                Check account-driven enrolment setup
              </DocumentationLink>{' '}
              for your account domain and directory. On a Mac, open System
              Settings › General › Device Management. On an iPhone or iPad, open
              Settings › General › VPN &amp; Device Management. Choose Sign In
              to Work or School Account.
            </p>
          ) : null}
          {groupEditor(group.group) !== null ? (
            <p data-testid="runtime-settings-group-editor">
              <Link to={groupEditor(group.group) ?? ''}>
                Open {group.label.toLowerCase()}
              </Link>{' '}
              to see and change these.
            </p>
          ) : null}
          {(groupEditor(group.group) === null ? group.settings : []).map(
            (setting) => {
              const { key } = setting
              return (
                // Keyed without the revision: a save that answers while the next
                // edit is being typed must not remount the control under it.
                <SettingRow
                  key={key}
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
                  linked={linked === `setting-${key}`}
                  onEdit={(text) => dispatch({ type: 'edit', key, text })}
                  onUseStored={() => dispatch({ type: 'use-stored', key })}
                  onKeepEdit={() => dispatch({ type: 'keep-edit', key })}
                  onSave={(value) => onSave(setting, value)}
                  onReset={() => onReset(setting)}
                  api={api}
                />
              )
            },
          )}
        </section>
      ))}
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
  writable,
  search,
  status,
  onFollowHiddenFeature,
}: {
  readonly features: readonly FeatureStatus[]
  readonly writable: boolean
  readonly search: string
  readonly status: string
  readonly onFollowHiddenFeature: () => void
}) {
  // The same reads as Settings > Setup, so a connector has one status.
  const { rows: connectors } = useConnectorStatus('setup')
  const shown = filterFeatureRows(
    features.map((feature) => ({
      ...feature,
      view: featurePresentation(feature, features, connectors, writable),
    })),
    search,
    status,
  )
  return (
    <div className="runtime-settings-features">
      <Table
        caption="Features on this server"
        rowKey={(row) => row.id}
        rows={shown}
        empty={
          features.length === 0
            ? 'No features reported.'
            : 'No features match these filters.'
        }
        density="dense"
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
                    ) : action.href.startsWith('#') ? (
                      <Link
                        key={action.href}
                        to={action.href}
                        preventScrollReset
                        onClick={(event) => {
                          if (
                            !event.altKey &&
                            !event.ctrlKey &&
                            !event.metaKey &&
                            !event.shiftKey &&
                            action.href.startsWith('#feature-') &&
                            !shown.some(
                              (row) =>
                                action.href === `#${featureRowId(row.id)}`,
                            )
                          )
                            onFollowHiddenFeature()
                        }}
                      >
                        {action.label}
                      </Link>
                    ) : (
                      <Link key={action.href} to={action.href}>
                        {action.label}
                      </Link>
                    ),
                  )}
                  {feature.issue === null ? null : (
                    <span>Tracked in #{feature.issue}</span>
                  )}
                </div>
              ),
          },
        ]}
      />
    </div>
  )
}
