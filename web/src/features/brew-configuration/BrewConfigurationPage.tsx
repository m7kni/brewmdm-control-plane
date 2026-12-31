import { FleetScope, type Scope } from '../library-assignments/FleetScope'
import { NativeSelect } from '@m7kni/ui'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { useSearchParams, type NavigateOptions } from 'react-router'
import { useCapability } from '../../auth/CapabilityContext'
import { invalidProxy, ProxySettings, proxySummary } from './ProxySettings'
import { tablePage, TablePageControls } from '../../components/local-table-page'
import { TargetPicker } from '../../components/target-picker'
import {
  Badge,
  Button,
  CreateDialog,
  EmptyState,
  Field,
  FilterBar,
  ListPage,
  QueryBoundary,
  Table,
  IdentifierCopy,
  Timestamp,
  type TableColumn,
} from '../../components'
import {
  ConsoleAPIError,
  consoleAPIErrorMessage,
} from '../../lib/console-api-error'
import { useAddressDraft } from '../../lib/use-applied-draft'
import { useConsoleQuery } from '../../lib/use-console-query'
import { deviceRecordHref } from '../device-record/device-record-addressing'
import {
  createBrewConfiguration,
  listBrewConfiguration,
  listBrewConfigurationEndpointStates,
  type BrewProxy,
  type BrewConfigurationEndpointState,
  type BrewConfigurationSet,
  type BrewConfigurationSetting,
} from './brew-configuration-api'
import { useEndpointNames, useGroupNames } from './brew-configuration-names'
import { downloadVisibleCSV, visibleCSV } from '../packages/software-surface'
import './brew-configuration.css'

const booleanSettings = [
  'HOMEBREW_NO_ANALYTICS',
  'HOMEBREW_NO_AUTO_UPDATE',
  'HOMEBREW_NO_INSTALL_CLEANUP',
  'HOMEBREW_NO_INSTALL_UPGRADE',
  'HOMEBREW_NO_ENV_HINTS',
  'HOMEBREW_DISPLAY_INSTALL_TIMES',
  'HOMEBREW_VERBOSE',
  'HOMEBREW_BAT',
  'HOMEBREW_NO_COLOR',
  'HOMEBREW_NO_EMOJI',
  'HOMEBREW_VERIFY_ATTESTATIONS',
] as const
export const brewBooleanSettings = booleanSettings

// The console only knows what was configured, never that a bottle was
// verified, so the posture is always worded as configuration.
export function attestationPostureLabel(posture: string | undefined): string {
  return posture === 'configured'
    ? 'Attestations: configured'
    : posture === 'not configured'
      ? 'Attestations: not configured'
      : 'Attestations: unknown'
}
const integerSettings = [
  { name: 'HOMEBREW_AUTO_UPDATE_SECS', minimum: 60, maximum: 604800 },
  { name: 'HOMEBREW_CLEANUP_MAX_AGE_DAYS', minimum: 0, maximum: 365 },
  { name: 'HOMEBREW_DOWNLOAD_CONCURRENCY', minimum: 1, maximum: 16 },
] as const

export function brewConfigurationStatus(
  state: Pick<
    BrewConfigurationEndpointState,
    'intended' | 'acknowledgedRevision' | 'effective' | 'drifted'
  >,
): 'drifted' | 'current' | 'unknown' | 'none' {
  if (state.drifted) return 'drifted'
  // Nothing is assigned and no earlier answer is left on record.
  if (
    state.intended === null &&
    state.acknowledgedRevision === null &&
    state.effective === null
  )
    return 'none'
  if (
    state.intended === null ||
    state.acknowledgedRevision === null ||
    state.effective === null
  )
    return 'unknown'
  return 'current'
}

type BrewConfigurationRead = {
  readonly sets: readonly BrewConfigurationSet[]
  readonly states: readonly BrewConfigurationEndpointState[]
}

type RevisionRow = BrewConfigurationSet & { readonly proxy: string }
type EndpointRow = BrewConfigurationEndpointState & {
  readonly effectiveProxy: string
  readonly displayName: string
}

function endpointHref(endpointId: string): string | null {
  try {
    return deviceRecordHref('agent', endpointId)
  } catch {
    return null
  }
}

export function publishRefreshFailed(
  published: boolean,
  status: string,
): boolean {
  // A failed reload without retained data is an error, not partial; both leave
  // the new revision unseen and must warn against publishing again.
  return published && (status === 'partial' || status === 'error')
}

export function BrewConfigurationPage() {
  const canManage = useCapability('brew-configuration.manage')
  const [source, setSource] = useState<BrewConfigurationSet | null>(null)
  const [proxy, setProxy] = useState<BrewProxy>({})
  const [parameters, setParameters] = useSearchParams()
  const query = useConsoleQuery<BrewConfigurationRead>({
    key: 'brew-configuration',
    load: async () => {
      const [sets, states] = await Promise.all([
        listBrewConfiguration(),
        listBrewConfigurationEndpointStates(),
      ])
      return { sets, states }
    },
    missing: 'The latest Homebrew settings',
    count: (read) => read.sets.length + read.states.length,
  })
  const endpointNames = useEndpointNames()
  const [publishError, setPublishError] = useState<string | null>(null)
  const [published, setPublished] = useState(false)
  const [publishing, setPublishing] = useState(false)
  const [scope, setScope] = useState<Scope>('fleet')
  const [groupID, setGroupID] = useState('')
  const [groupRevision, setGroupRevision] = useState('')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [integers, setIntegers] = useState<Record<string, string>>({})
  useEffect(() => {
    if (query.state.status === 'ready' && !query.state.refreshing)
      setPublished(false)
  }, [query.state])

  const target =
    groupID !== '' &&
    Number.isSafeInteger(Number(groupRevision)) &&
    Number(groupRevision) > 0
      ? { groupId: groupID, revision: Number(groupRevision) }
      : null
  const targetIncomplete =
    scope === 'group'
      ? target === null
      : scope !== 'fleet' || groupID !== '' || groupRevision !== ''
  const numericInvalid = integerSettings.some(
    ({ name, minimum, maximum }) =>
      integers[name] !== undefined &&
      (!Number.isSafeInteger(Number(integers[name])) ||
        Number(integers[name]) < minimum ||
        Number(integers[name]) > maximum),
  )
  const revise = (item: BrewConfigurationSet) => {
    setSource(item)
    setScope(item.targetGroup ? 'group' : 'fleet')
    setGroupID(item.targetGroup?.groupId ?? '')
    setGroupRevision(String(item.targetGroup?.revision ?? ''))
    setSelected(
      new Set(
        item.document.settings
          .filter(({ value }) => value === true)
          .map(({ name }) => name),
      ),
    )
    setIntegers(
      Object.fromEntries(
        item.document.settings
          .filter(({ value }) => typeof value === 'number')
          .map(({ name, value }) => [name, String(value)]),
      ),
    )
    setProxy(item.document.proxy ?? {})
    setPublishError(null)
  }
  const resetDraft = () => {
    setSource(null)
    setProxy({})
    setScope('fleet')
    setGroupID('')
    setGroupRevision('')
    setSelected(new Set())
    setIntegers({})
    setPublishError(null)
  }
  const submit = async (close: () => void) => {
    if (targetIncomplete || publishing) return
    const settings: BrewConfigurationSetting[] = booleanSettings
      .filter((name) => selected.has(name))
      .map((name) => ({ name, value: true }))
    // Preserve explicit false values from revisions created through the API.
    for (const setting of source?.document.settings ?? [])
      if (setting.value === false && !selected.has(setting.name))
        settings.push(setting)
    for (const { name } of integerSettings)
      if (integers[name] !== undefined)
        settings.push({ name, value: Number(integers[name]) })
    setPublishing(true)
    setPublishError(null)
    try {
      await createBrewConfiguration(
        target,
        settings,
        Object.keys(proxy).length ? proxy : undefined,
      )
    } catch (caught) {
      setPublishError(
        caught instanceof ConsoleAPIError
          ? caught.cause.kind === 'http-status' &&
            caught.cause.status === 400 &&
            Object.keys(proxy).length
            ? 'Check the configuration. Proxies require public IP addresses and valid ports. Private and special-purpose addresses are not supported.'
            : consoleAPIErrorMessage(caught, 'write')
          : 'Configuration could not be published. Try again.',
      )
      setPublishing(false)
      return
    }
    // Only an acknowledged publication consumes the draft. A failed refresh
    // keeps its warning on the page after the dialog closes.
    setPublished(true)
    query.reload()
    resetDraft()
    setPublishing(false)
    close()
  }

  const search = parameters.get('search') ?? ''
  const [searchDraft, writeSearch] = useAddressDraft(search)
  const needle = search.trim().toLocaleLowerCase()
  const matches = useCallback(
    (...fields: readonly string[]) =>
      needle === '' || fields.join(' ').toLocaleLowerCase().includes(needle),
    [needle],
  )
  const requestedState = parameters.get('endpointState')
  const stateFilter =
    requestedState === 'drifted' ||
    requestedState === 'current' ||
    requestedState === 'unknown' ||
    requestedState === 'none'
      ? requestedState
      : ''
  const endpointSort =
    parameters.get('endpointSort') === 'state' ? 'state' : 'endpointId'
  const endpointDirection =
    parameters.get('endpointDirection') === 'desc' ? 'descending' : 'ascending'
  const revisionSort =
    parameters.get('revisionSort') === 'createdAt' ||
    parameters.get('revisionSort') === 'target'
      ? (parameters.get('revisionSort') as 'createdAt' | 'target')
      : 'revision'
  const revisionDirection =
    parameters.get('revisionDirection') === 'asc' ? 'ascending' : 'descending'
  const update = (
    next: Record<string, string | null>,
    options?: NavigateOptions,
  ) => {
    // The browser URL can already reflect a previous filter change while
    // React is still rendering the old parameters. Merge into the live URL.
    const values = new URLSearchParams(window.location.search)
    if ('search' in next || 'endpointState' in next || 'endpointSort' in next)
      values.delete('endpointPage')
    for (const [key, value] of Object.entries(next))
      if (value === null || value === '') values.delete(key)
      else values.set(key, value)
    setParameters(values, options)
  }
  const read =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data
      : null
  const groupNames = useGroupNames(
    read?.sets.some((item) => item.targetGroup !== null) ?? false,
  )
  const groupLabel = (groupId: string) => groupNames.get(groupId) ?? groupId
  const targetLabel = (item: BrewConfigurationSet) =>
    item.targetGroup === null
      ? 'Fleet'
      : `${groupLabel(item.targetGroup.groupId)} · revision ${item.targetGroup.revision}`
  const displayedStates = useMemo(
    () =>
      (read?.states ?? [])
        .map<EndpointRow>((state) => ({
          ...state,
          effectiveProxy: state.effective
            ? proxySummary(state.effective.proxy) || 'None'
            : brewConfigurationStatus(state) === 'none'
              ? 'None'
              : 'Not reported',
          attestations:
            brewConfigurationStatus(state) === 'none'
              ? 'not configured'
              : state.attestations,
          displayName: endpointNames.get(state.endpointId) ?? state.endpointId,
        }))
        .filter(
          (state) =>
            matches(state.displayName, state.endpointId) &&
            (stateFilter === '' ||
              brewConfigurationStatus(state) === stateFilter),
        )
        .sort((left, right) => {
          const leftValue =
            endpointSort === 'state'
              ? brewConfigurationStatus(left)
              : left.displayName
          const rightValue =
            endpointSort === 'state'
              ? brewConfigurationStatus(right)
              : right.displayName
          const comparison = leftValue.localeCompare(rightValue)
          return endpointDirection === 'ascending' ? comparison : -comparison
        }),
    [
      read?.states,
      endpointNames,
      matches,
      stateFilter,
      endpointSort,
      endpointDirection,
    ],
  )
  const devicePage = tablePage(
    displayedStates.length,
    parameters.get('endpointPage'),
  )
  const displayedRevisions: readonly RevisionRow[] = (read?.sets ?? [])
    .map((item) => ({
      ...item,
      proxy: proxySummary(item.document.proxy) || 'None',
    }))
    .filter((item) =>
      matches(
        String(item.revision),
        targetLabel(item),
        item.id,
        ...item.document.settings.map((setting) => setting.name),
        item.proxy,
      ),
    )
    .sort((left, right) => {
      const value = (item: BrewConfigurationSet) =>
        revisionSort === 'revision'
          ? String(item.revision)
          : revisionSort === 'createdAt'
            ? item.createdAt
            : item.targetGroup === null
              ? 'Fleet'
              : groupLabel(item.targetGroup.groupId)
      const comparison = value(left).localeCompare(value(right), undefined, {
        numeric: true,
      })
      return revisionDirection === 'ascending' ? comparison : -comparison
    })
  const revisionColumns: readonly TableColumn<
    RevisionRow,
    'revision' | 'target' | 'createdAt'
  >[] = [
    {
      key: 'revision',
      header: 'Revision',
      sortKey: 'revision',
      primary: true,
      render: (item) => (
        <>
          {item.revision}{' '}
          {canManage ? (
            <Button variant="secondary" onClick={() => revise(item)}>
              Revise
            </Button>
          ) : null}
        </>
      ),
    },
    {
      key: 'targetGroup',
      header: 'Target',
      sortKey: 'target',
      render: (item) => targetLabel(item),
    },
    {
      key: 'document',
      header: 'Settings',
      render: (item) =>
        item.document.settings.map((setting) => setting.name).join(', ') ||
        'No Homebrew variables',
    },
    {
      key: 'proxy',
      header: 'Proxies',
      render: (item) => item.proxy,
    },
    {
      key: 'createdAt',
      header: 'Created',
      sortKey: 'createdAt',
      render: (item) => (
        <Timestamp value={{ kind: 'rfc3339', value: item.createdAt }} />
      ),
    },
    {
      key: 'id',
      header: 'Configuration ID',
      visibleFrom: 'desktop',
      render: (item) => (
        <IdentifierCopy value={item.id} label="configuration ID" />
      ),
    },
  ]
  const endpointColumns: readonly TableColumn<
    EndpointRow,
    'endpointId' | 'state'
  >[] = [
    {
      key: 'displayName',
      header: 'Device',
      sortKey: 'endpointId',
      primary: true,
      render: (state) => (
        <span className="ui-machine-value">{state.displayName}</span>
      ),
    },
    {
      key: 'endpointId',
      header: 'Device ID',
      visibleFrom: 'desktop',
      render: (state) => (
        <IdentifierCopy value={state.endpointId} label="device ID" />
      ),
    },
    {
      key: 'intended',
      header: 'Intended',
      render: (state) =>
        state.intended
          ? `Revision ${state.intended.revision} · ${proxySummary(state.intended.proxy) || 'No proxies'}`
          : 'Not assigned',
    },
    {
      key: 'acknowledgedRevision',
      header: 'Acknowledged',
      render: (state) =>
        state.acknowledgedRevision ??
        (brewConfigurationStatus(state) === 'none'
          ? 'None'
          : 'Not acknowledged'),
    },
    {
      key: 'effective',
      header: 'Effective',
      render: (state) =>
        state.effective?.revision ??
        (brewConfigurationStatus(state) === 'none' ? 'None' : 'Not reported'),
    },
    {
      key: 'effectiveProxy',
      header: 'Effective proxies',
      render: (state) => state.effectiveProxy,
    },
    {
      key: 'attestations',
      header: 'Attestations',
      render: (state) => attestationPostureLabel(state.attestations),
    },
    {
      key: 'drifted',
      header: 'State',
      sortKey: 'state',
      render: (state) =>
        brewConfigurationStatus(state) === 'drifted' ? (
          <Badge tone="warn" dot>
            Configuration: drift detected
          </Badge>
        ) : brewConfigurationStatus(state) === 'unknown' ? (
          <Badge tone="neutral" dot>
            Configuration: Unknown
          </Badge>
        ) : brewConfigurationStatus(state) === 'none' ? (
          <Badge tone="neutral">No configuration</Badge>
        ) : (
          <Badge tone="success" dot>
            Configuration: current
          </Badge>
        ),
    },
  ]

  return (
    <ListPage
      eyebrow="Software"
      title="Homebrew settings"
      description="Homebrew variables and proxies assigned fleet-wide or to a saved group."
      about={
        <p>
          Effective state by device shows what each device acknowledged and last
          reported, and where that effective state has drifted. A Mac can
          acknowledge a proxy configuration without reporting it as effective.
          Attestations report what was configured, never that a bottle was
          verified.
        </p>
      }
      filters={
        <FilterBar
          label="Homebrew settings list controls"
          activeFilters={[
            ...(search === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search}`,
                    onRemove: () => update({ search: null }),
                  },
                ]),
            ...(stateFilter === ''
              ? []
              : [
                  {
                    key: 'endpointState',
                    label: `Device state: ${stateFilter}`,
                    onRemove: () => update({ endpointState: null }),
                  },
                ]),
          ]}
          onClear={() => update({ search: null, endpointState: null })}
        >
          <Field
            id="homebrew-settings-search"
            label="Search revisions and devices"
          >
            <input
              type="search"
              value={searchDraft}
              onChange={(event) => {
                const next = event.currentTarget.value
                update({ search: next }, writeSearch(next))
              }}
            />
          </Field>
          <Field id="homebrew-settings-state" label="Device state">
            <NativeSelect
              value={stateFilter}
              onChange={(event) =>
                update({ endpointState: event.target.value })
              }
            >
              <option value="">All states</option>
              <option value="drifted">Drift detected</option>
              <option value="current">Current</option>
              <option value="unknown">Unknown</option>
              <option value="none">No configuration</option>
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      create={
        canManage
          ? {
              label: 'New configuration',
              dialog: ({ open, close }) => (
                <CreateDialog
                  open={open || source !== null}
                  targetsChanged={
                    groupID !== (source?.targetGroup?.groupId ?? '')
                  }
                  title={
                    source
                      ? `Revise configuration ${source.revision}`
                      : 'New configuration'
                  }
                  description="Publishing replaces all settings for the selected target."
                  submitLabel="Publish configuration"
                  busy={publishing}
                  submitDisabled={
                    targetIncomplete || numericInvalid || invalidProxy(proxy)
                  }
                  error={publishError ?? undefined}
                  onClose={() => {
                    resetDraft()
                    close()
                  }}
                  onSubmit={() => void submit(close)}
                >
                  <FleetScope
                    scope={scope}
                    disabled={publishing}
                    onChange={(next) => {
                      setScope(next)
                      setGroupID('')
                      setGroupRevision('')
                    }}
                  />
                  {scope === 'group' ? (
                    <>
                      <TargetPicker
                        label="Saved group"
                        kind="group"
                        single
                        selected={groupID === '' ? [] : [groupID]}
                        onChange={(ids) => setGroupID(ids[0] ?? '')}
                        onRevision={(revision) =>
                          setGroupRevision(
                            revision === null ? '' : String(revision),
                          )
                        }
                      />
                      <label className="brew-configuration__target">
                        Exact saved-group revision
                        <input
                          inputMode="numeric"
                          value={groupRevision}
                          onChange={(event) =>
                            setGroupRevision(event.target.value)
                          }
                        />
                      </label>
                    </>
                  ) : null}
                  <ProxySettings proxy={proxy} onChange={setProxy} />
                  <fieldset className="brew-configuration__settings">
                    <legend>Boolean settings</legend>
                    {booleanSettings.map((name) => (
                      <label key={name}>
                        <input
                          type="checkbox"
                          checked={selected.has(name)}
                          onChange={(event) =>
                            setSelected((previous) => {
                              const next = new Set(previous)
                              if (event.target.checked) next.add(name)
                              else next.delete(name)
                              return next
                            })
                          }
                        />
                        {name}{' '}
                      </label>
                    ))}
                  </fieldset>
                  <fieldset className="brew-configuration__settings">
                    <legend>Integer settings</legend>
                    {integerSettings.map(({ name, minimum, maximum }) => (
                      <label key={name}>
                        {name}
                        <input
                          type="number"
                          min={minimum}
                          max={maximum}
                          value={integers[name] ?? ''}
                          placeholder="Use Homebrew default"
                          onChange={(event) =>
                            setIntegers((previous) => {
                              const next = { ...previous }
                              if (event.target.value === '') delete next[name]
                              else next[name] = event.target.value
                              return next
                            })
                          }
                        />{' '}
                      </label>
                    ))}
                  </fieldset>
                </CreateDialog>
              ),
            }
          : undefined
      }
    >
      {publishRefreshFailed(published, query.state.status) ? (
        <p role="alert">
          Configuration was published, but the list could not be refreshed. Do
          not publish again; reload the page to see the new revision.
        </p>
      ) : null}
      <QueryBoundary
        state={query.state}
        subject="Homebrew settings"
        capability="brew-configuration.read"
        onRetry={query.reload}
        empty={{ when: () => false, view: null }}
      >
        {() => (
          <>
            <section aria-labelledby="brew-revisions-heading">
              <h2 id="brew-revisions-heading">Published revisions</h2>
              <Table
                caption="Published Brew configuration revisions"
                columns={revisionColumns}
                rows={displayedRevisions}
                rowKey={(item) => item.id}
                stickyHeader
                layout="cards"
                sort={{ key: revisionSort, direction: revisionDirection }}
                onSortChange={(sort) =>
                  update({
                    revisionSort: sort.key,
                    revisionDirection:
                      sort.direction === 'ascending' ? 'asc' : 'desc',
                  })
                }
                empty={
                  (read?.sets.length ?? 0) > 0 ? (
                    <EmptyState title="No revision matches this search." />
                  ) : (
                    <EmptyState title="No published configuration revisions." />
                  )
                }
              />
              <Button
                variant="secondary"
                disabled={displayedRevisions.length === 0}
                onClick={() =>
                  downloadVisibleCSV(
                    'brew-configuration-revisions-visible.csv',
                    visibleCSV(
                      [
                        'Revision',
                        'Target',
                        'Settings',
                        'Proxies',
                        'Created',
                        'Configuration ID',
                      ],
                      displayedRevisions.map((item) => [
                        item.revision,
                        targetLabel(item),
                        item.document.settings
                          .map((setting) => setting.name)
                          .join(', '),
                        item.proxy,
                        item.createdAt,
                        item.id,
                      ]),
                    ),
                  )
                }
              >
                Download visible CSV
              </Button>
            </section>
            <section aria-labelledby="brew-endpoints-heading">
              <h2 id="brew-endpoints-heading">Effective state by device</h2>
              <TablePageControls
                page={devicePage}
                label="Device state pages"
                onChange={(page) => update({ endpointPage: String(page) })}
              />
              <Table
                caption="Effective Brew configuration state by device"
                columns={endpointColumns}
                rows={displayedStates.slice(devicePage.start, devicePage.end)}
                rowKey={(state) => state.endpointId}
                rowHref={(state) => endpointHref(state.endpointId)}
                stickyHeader
                layout="cards"
                sort={{ key: endpointSort, direction: endpointDirection }}
                onSortChange={(sort) =>
                  update({
                    endpointSort: sort.key,
                    endpointDirection:
                      sort.direction === 'ascending' ? 'asc' : 'desc',
                  })
                }
                empty={
                  (read?.states.length ?? 0) > 0 ? (
                    <EmptyState title="No device matches these filters." />
                  ) : (
                    <EmptyState title="No device configuration state found." />
                  )
                }
              />
              <Button
                variant="secondary"
                disabled={displayedStates.length === 0}
                onClick={() =>
                  downloadVisibleCSV(
                    'brew-configuration-endpoints-visible.csv',
                    visibleCSV(
                      [
                        'Endpoint',
                        'Endpoint ID',
                        'Intended',
                        'Acknowledged',
                        'Effective',
                        'Effective proxies',
                        'Attestations',
                        'State',
                      ],
                      displayedStates.map((state) => [
                        state.displayName,
                        state.endpointId,
                        state.intended
                          ? `Revision ${state.intended.revision} · ${proxySummary(state.intended.proxy) || 'No proxies'}`
                          : 'Not assigned',
                        state.acknowledgedRevision,
                        state.effective?.revision,
                        state.effectiveProxy,
                        attestationPostureLabel(state.attestations),
                        brewConfigurationStatus(state) === 'drifted'
                          ? 'Configuration: drift detected'
                          : brewConfigurationStatus(state) === 'unknown'
                            ? 'Configuration: Unknown'
                            : brewConfigurationStatus(state) === 'none'
                              ? 'No configuration'
                              : 'Configuration: current',
                      ]),
                    ),
                  )
                }
              >
                {devicePage.last > 1
                  ? 'Download all matching devices CSV'
                  : 'Download visible CSV'}
              </Button>
            </section>
          </>
        )}
      </QueryBoundary>
    </ListPage>
  )
}
