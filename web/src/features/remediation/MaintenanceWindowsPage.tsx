import { useEffect, useState } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { Link } from 'react-router'
import {
  Button,
  CreateDialog,
  Dialog,
  EmptyState,
  Field,
  FilterBar,
  ListPage,
  QueryBoundary,
  Table,
  IdentifierCopy,
  type TableColumn,
  type TableSort,
} from '../../components'
import { TargetPicker } from '../../components/target-picker'
import { createDeviceGroupsAPI } from '../fleet/device-groups-api'
import { useConsoleQuery } from '../../lib/use-console-query'
import { useGroupNames } from '../brew-configuration/brew-configuration-names'
import {
  createMaintenanceWindow,
  deleteMaintenanceWindow,
  getMaintenanceWindows,
  setMaintenanceWindowEnabled,
  type MaintenanceWindow,
  type MaintenanceWindowInput,
  type MaintenanceWindowKind,
  type MaintenanceWindowTimeBasis,
} from './remediation-api'

const weekdays = [
  ['Sunday', 0],
  ['Monday', 1],
  ['Tuesday', 2],
  ['Wednesday', 3],
  ['Thursday', 4],
  ['Friday', 5],
  ['Saturday', 6],
] as const

function minuteValue(value: string): number {
  const [hours, minutes] = value.split(':').map(Number)
  return hours * 60 + minutes
}

function minutePresentation(value: number): string {
  const hours = Math.floor(value / 60)
    .toString()
    .padStart(2, '0')
  const minutes = (value % 60).toString().padStart(2, '0')
  return `${hours}:${minutes}`
}

function displayWindow(window: MaintenanceWindow): string {
  if (window.kind === 'one-off') {
    const start =
      window.timeBasis === 'fixed' ? window.fixedStart : window.localStart
    const end = window.timeBasis === 'fixed' ? window.fixedEnd : window.localEnd
    return `${start} to ${end}${window.timeBasis === 'fixed' ? ' UTC' : ' device local'}`
  }
  const days = weekdays
    .filter(([, day]) => (window.weekdays & (1 << day)) !== 0)
    .map(([name]) => name)
    .join(', ')
  const timezone =
    window.timeBasis === 'fixed'
      ? ` (${window.fixedTimezone})`
      : ' (device local)'
  return `${days}, ${minutePresentation(window.startMinute)} to ${minutePresentation(window.endMinute)}${timezone}`
}

function localDateTimeValue(value: string, fixed: boolean): string {
  if (!fixed) return `${value}:00`
  return new Date(value).toISOString()
}

const groupsAPI = createDeviceGroupsAPI()

async function readImpact(groupIds: readonly string[]) {
  const details = await Promise.all(groupIds.map((id) => groupsAPI.read(id)))
  // The server checks current endpoint memberships. MDM-only enrolments do
  // not match a group-scoped quiet hours window, and a device in two groups
  // must only be counted once.
  return {
    revisions: details.map(({ revision }) => revision.revision),
    groups: details.map(({ group, revision }) => ({
      id: group.id,
      name: group.name,
      revision: revision.revision,
    })),
    endpoints: new Set(details.flatMap(({ revision }) => revision.endpointIds))
      .size,
    mdmOnly: new Set(
      details.flatMap(({ revision }) =>
        revision.mdmMembers.map((item) => item.enrolmentId),
      ),
    ).size,
  }
}

type WindowImpact = Awaited<ReturnType<typeof readImpact>>

function useQuietHoursImpact(groupIds: readonly string[]) {
  const key = groupIds.join(',')
  const [refresh, setRefresh] = useState(0)
  const [result, setResult] = useState<{
    key: string
    refresh: number
    impact: WindowImpact | null
  } | null>(null)
  useEffect(() => {
    if (key === '') return
    let current = true
    void readImpact(key.split(',')).then(
      (impact) => {
        if (current) setResult({ key, refresh, impact })
      },
      () => {
        if (current) setResult({ key, refresh, impact: null })
      },
    )
    return () => {
      current = false
    }
  }, [key, refresh])
  const loaded = result?.key === key && result.refresh === refresh
  return {
    impact: loaded ? result.impact : undefined,
    refresh: () => setRefresh((value) => value + 1),
    replace: (impact: WindowImpact | null) =>
      setResult({ key, refresh, impact }),
  }
}

function Population({
  fleetWide,
  groupIds,
  impact,
}: {
  readonly fleetWide: boolean
  readonly groupIds: readonly string[]
  readonly impact: WindowImpact | null | undefined
}) {
  if (fleetWide)
    return (
      <p>
        All current and future devices whose scheduled operations or remediation
        use quiet hours.
      </p>
    )
  if (groupIds.length === 0)
    return <p>Choose one or more device groups to review coverage.</p>
  if (impact === undefined)
    return <p role="status">Reading current group membership…</p>
  if (impact === null)
    return (
      <p role="status">
        Group membership is unavailable. Device coverage is unknown.
      </p>
    )
  return (
    <div>
      <p role="status">
        {impact.endpoints} distinct{' '}
        {impact.endpoints === 1
          ? 'agent-managed device'
          : 'agent-managed devices'}{' '}
        in the selected groups now.
        {impact.mdmOnly > 0
          ? ` ${impact.mdmOnly} MDM-only group ${impact.mdmOnly === 1 ? 'member is' : 'members are'} outside this scope.`
          : ''}
      </p>
      <ul aria-label="Reviewed group membership">
        {impact.groups.map((group) => (
          <li key={group.id}>
            {group.name} (revision {group.revision})
          </li>
        ))}
      </ul>
      <p>
        Future members are covered as membership changes. The schedule is
        checked when work runs.
      </p>
    </div>
  )
}

type EnabledFilter = '' | 'on' | 'off'

export function MaintenanceWindowsPage() {
  const query = useConsoleQuery<readonly MaintenanceWindow[]>({
    key: 'maintenance-windows',
    load: () => getMaintenanceWindows(),
    missing: 'The latest quiet hours',
  })
  const windows =
    query.state.status === 'ready' || query.state.status === 'partial'
      ? query.state.data
      : []
  const refreshing =
    (query.state.status === 'ready' || query.state.status === 'partial') &&
    query.state.refreshing
  // Names are read only when a window names a group; until then, and when the
  // read fails, the identifier shows instead.
  const groupNames = useGroupNames(
    windows.some((item) => item.scope.groupIds.length > 0),
  )
  const [search, setSearch] = useState('')
  const [enabledFilter, setEnabledFilter] = useState<EnabledFilter>('')
  const [name, setName] = useState('')
  const [kind, setKind] = useState<MaintenanceWindowKind>('weekly')
  const [timeBasis, setTimeBasis] =
    useState<MaintenanceWindowTimeBasis>('device-local')
  const [fixedTimezone, setFixedTimezone] = useState('')
  const [oneOffStart, setOneOffStart] = useState('')
  const [oneOffEnd, setOneOffEnd] = useState('')
  const [weeklyStart, setWeeklyStart] = useState('09:00')
  const [weeklyEnd, setWeeklyEnd] = useState('17:00')
  const [weekdayMask, setWeekdayMask] = useState(0b0111110)
  const [scopeGroupIds, setScopeGroupIds] = useState<readonly string[]>([])
  const [fleetWide, setFleetWide] = useState(true)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [createError, setCreateError] = useState<string | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [rowError, setRowError] = useState<string | null>(null)
  const selected = windows.find((item) => item.id === selectedId)
  const draftImpact = useQuietHoursImpact(fleetWide ? [] : scopeGroupIds)
  const existingImpact = useQuietHoursImpact(selected?.scope.groupIds ?? [])
  const oneOffClock =
    timeBasis === 'fixed'
      ? 'operator local time, saved as a UTC instant'
      : 'each device’s local time'
  const weeklyClock =
    timeBasis === 'fixed'
      ? fixedTimezone.trim() || 'the selected timezone'
      : 'each device’s local time'
  const timing =
    kind === 'one-off'
      ? oneOffStart === '' || oneOffEnd === ''
        ? 'Choose a start and end to review timing.'
        : `${oneOffStart.replace('T', ' ')} to ${oneOffEnd.replace('T', ' ')} in ${oneOffClock}.`
      : `${
          weekdays
            .filter(([, day]) => (weekdayMask & (1 << day)) !== 0)
            .map(([day]) => day)
            .join(', ') || 'No days selected'
        }, ${weeklyStart} to ${weeklyEnd} in ${weeklyClock}.`

  const [sort, setSort] = useState<TableSort<'name' | 'schedule'>>({
    key: 'name',
    direction: 'ascending',
  })

  const submit = async (close: () => void) => {
    const preview = draftImpact.impact
    if (!fleetWide && (scopeGroupIds.length === 0 || !preview)) return
    setBusy(true)
    setNotice(null)
    setCreateError(null)
    const input: MaintenanceWindowInput = {
      name: name.trim(),
      kind,
      timeBasis,
      scope: {
        fleetWide,
        groupIds: fleetWide ? [] : scopeGroupIds,
      },
      ...(kind === 'one-off'
        ? timeBasis === 'fixed'
          ? {
              fixedStart: localDateTimeValue(oneOffStart, true),
              fixedEnd: localDateTimeValue(oneOffEnd, true),
            }
          : {
              localStart: localDateTimeValue(oneOffStart, false),
              localEnd: localDateTimeValue(oneOffEnd, false),
            }
        : {
            weekdays: weekdayMask,
            startMinute: minuteValue(weeklyStart),
            endMinute: minuteValue(weeklyEnd),
            ...(timeBasis === 'fixed'
              ? { fixedTimezone: fixedTimezone.trim() }
              : {}),
          }),
    }
    try {
      if (!fleetWide && preview) {
        const current = await readImpact(scopeGroupIds).catch(() => null)
        if (current === null) {
          draftImpact.replace(null)
          setCreateError(
            'Could not recheck current membership. Refresh group coverage before creating the window.',
          )
          return
        }
        if (
          current.revisions.some(
            (revision, index) => revision !== preview.revisions[index],
          )
        ) {
          draftImpact.replace(current)
          setCreateError(
            'Group membership changed. Review the updated coverage before creating the window.',
          )
          return
        }
      }
      await createMaintenanceWindow(input)
      setNotice('Quiet hours created.')
      closeCreate(close)()
      query.reload()
    } catch {
      setCreateError('Quiet hours could not be saved.')
    } finally {
      setBusy(false)
    }
  }

  const remove = async (item: MaintenanceWindow) => {
    if (!globalThis.confirm(`Delete quiet hours "${item.name}"?`)) return
    setBusy(true)
    setNotice(null)
    setRowError(null)
    try {
      await deleteMaintenanceWindow(item.id)
      setSelectedId(null)
      query.reload()
    } catch {
      setRowError('Quiet hours could not be deleted.')
    } finally {
      setBusy(false)
    }
  }

  const setEnabled = async (window: MaintenanceWindow) => {
    setBusy(true)
    setNotice(null)
    setRowError(null)
    try {
      await setMaintenanceWindowEnabled(window.id, !window.enabled)
      setSelectedId(null)
      query.reload()
    } catch {
      setRowError('Quiet hours state could not be saved.')
    } finally {
      setBusy(false)
    }
  }

  // A row's control acts on the state it shows, so it waits for the re-read.
  const locked = busy || refreshing
  const scopeGroups = (item: MaintenanceWindow) =>
    item.scope.groupIds.map((id) => ({ id, name: groupNames.get(id) ?? id }))
  const needle = search.trim().toLowerCase()
  const shown = windows.filter(
    (item) =>
      (enabledFilter === '' || item.enabled === (enabledFilter === 'on')) &&
      (needle === '' ||
        [
          item.name,
          displayWindow(item),
          item.scope.fleetWide ? 'fleet-wide' : '',
          ...scopeGroups(item).flatMap((group) => [group.name, group.id]),
        ]
          .join(' ')
          .toLowerCase()
          .includes(needle)),
  )
  const clearFilters = () => {
    setSearch('')
    setEnabledFilter('')
  }
  const rows = [...shown].sort((left, right) => {
    const compared =
      sort.key === 'name'
        ? left.name.localeCompare(right.name)
        : displayWindow(left).localeCompare(displayWindow(right))
    return sort.direction === 'ascending' ? compared : -compared
  })
  const columns: readonly TableColumn<
    MaintenanceWindow,
    'name' | 'schedule'
  >[] = [
    {
      key: 'name',
      header: 'Name',
      sortKey: 'name',
      primary: true,
      render: (item) => (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => {
            setRowError(null)
            existingImpact.refresh()
            setSelectedId(item.id)
          }}
        >
          {item.name}
        </Button>
      ),
    },
    {
      key: 'kind',
      header: 'Schedule',
      sortKey: 'schedule',
      render: (item) => displayWindow(item),
    },
    {
      key: 'scope',
      header: 'Scope',
      render: (item) => {
        if (item.scope.fleetWide) return 'Fleet-wide'
        const ids = item.scope.groupIds
        const firstName = ids.map((id) => groupNames.get(id)).find(Boolean)
        if (!firstName)
          return `${ids.length} ${ids.length === 1 ? 'group' : 'groups'}`
        return ids.length === 1 ? firstName : `${firstName} +${ids.length - 1}`
      },
    },
    {
      key: 'enabled',
      header: 'State',
      hideable: false,
      render: (item) => (item.enabled ? 'Enabled' : 'Disabled'),
    },
  ]

  const closeCreate = (close: () => void) => () => {
    setCreateError(null)
    setName('')
    setKind('weekly')
    setTimeBasis('device-local')
    setFixedTimezone('')
    setOneOffStart('')
    setOneOffEnd('')
    setWeeklyStart('09:00')
    setWeeklyEnd('17:00')
    setWeekdayMask(0b0111110)
    setScopeGroupIds([])
    setFleetWide(true)
    close()
  }

  return (
    <ListPage
      title="Quiet hours"
      description="Scheduled operations and automatic remediation defer during matching quiet hours and show the next available time."
      filters={
        <FilterBar
          label="Quiet hours list controls"
          activeFilters={[
            ...(needle === ''
              ? []
              : [
                  {
                    key: 'search',
                    label: `Search: ${search.trim()}`,
                    onRemove: () => setSearch(''),
                  },
                ]),
            ...(enabledFilter === ''
              ? []
              : [
                  {
                    key: 'enabled',
                    label:
                      enabledFilter === 'on' ? 'Switched on' : 'Switched off',
                    onRemove: () => setEnabledFilter(''),
                  },
                ]),
          ]}
          onClear={clearFilters}
        >
          <Field id="quiet-hours-search" label="Search quiet hours">
            <input
              type="search"
              value={search}
              onChange={(event) => setSearch(event.currentTarget.value)}
            />
          </Field>
          <Field id="quiet-hours-enabled" label="Show">
            <NativeSelect
              value={enabledFilter}
              onChange={(event) =>
                setEnabledFilter(event.currentTarget.value as EnabledFilter)
              }
            >
              <option value="">All quiet hours</option>
              <option value="on">Switched on</option>
              <option value="off">Switched off</option>
            </NativeSelect>
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <Link className="ui-inline-link" to="/compliance/remediation">
          Back to remediation controls
        </Link>
      }
      create={{
        label: 'Create quiet hours',
        dialog: ({ open, close }) => (
          <CreateDialog
            open={open}
            title="Create quiet hours"
            targetsChanged={!fleetWide}
            submitDisabled={!fleetWide && !draftImpact.impact}
            description="Create named quiet hours."
            submitLabel="Create quiet hours"
            busy={busy}
            error={createError ?? undefined}
            onClose={closeCreate(close)}
            onSubmit={() => void submit(close)}
          >
            <fieldset className="grid gap-3" disabled={busy}>
              <Field id="maintenance-window-name" label="Name">
                <input
                  required
                  maxLength={120}
                  value={name}
                  onChange={(event) => setName(event.currentTarget.value)}
                />
              </Field>
              <Field id="maintenance-window-schedule" label="Schedule">
                <NativeSelect
                  value={kind}
                  onChange={(event) =>
                    setKind(event.currentTarget.value as MaintenanceWindowKind)
                  }
                >
                  <option value="weekly">Recurring weekly</option>
                  <option value="one-off">One-off</option>
                </NativeSelect>
              </Field>
              <Field id="maintenance-window-time-basis" label="Time basis">
                <NativeSelect
                  value={timeBasis}
                  onChange={(event) =>
                    setTimeBasis(
                      event.currentTarget.value as MaintenanceWindowTimeBasis,
                    )
                  }
                >
                  <option value="device-local">Device local time</option>
                  <option value="fixed">Fixed timezone/instant</option>
                </NativeSelect>
              </Field>
              {kind === 'one-off' ? (
                <>
                  <Field id="maintenance-window-one-off-start" label="Start">
                    <input
                      required
                      type="datetime-local"
                      value={oneOffStart}
                      onChange={(event) =>
                        setOneOffStart(event.currentTarget.value)
                      }
                    />
                  </Field>
                  <Field id="maintenance-window-one-off-end" label="End">
                    <input
                      required
                      type="datetime-local"
                      value={oneOffEnd}
                      onChange={(event) =>
                        setOneOffEnd(event.currentTarget.value)
                      }
                    />
                  </Field>
                </>
              ) : (
                <>
                  <fieldset>
                    <legend>Days</legend>
                    {weekdays.map(([label, day]) => (
                      <label key={label}>
                        <input
                          type="checkbox"
                          checked={(weekdayMask & (1 << day)) !== 0}
                          onChange={() =>
                            setWeekdayMask((mask) => mask ^ (1 << day))
                          }
                        />{' '}
                        {label}
                      </label>
                    ))}
                  </fieldset>
                  <Field id="maintenance-window-weekly-start" label="Start">
                    <input
                      required
                      type="time"
                      value={weeklyStart}
                      onChange={(event) =>
                        setWeeklyStart(event.currentTarget.value)
                      }
                    />
                  </Field>
                  <Field id="maintenance-window-weekly-end" label="End">
                    <input
                      required
                      type="time"
                      value={weeklyEnd}
                      onChange={(event) =>
                        setWeeklyEnd(event.currentTarget.value)
                      }
                    />
                  </Field>
                </>
              )}
              {timeBasis === 'fixed' && kind === 'weekly' ? (
                <Field id="maintenance-window-timezone" label="Timezone">
                  <input
                    required
                    placeholder="Europe/London"
                    value={fixedTimezone}
                    onChange={(event) =>
                      setFixedTimezone(event.currentTarget.value)
                    }
                  />
                </Field>
              ) : null}
              <fieldset>
                <legend>Scope</legend>
                <label>
                  <input
                    type="radio"
                    name="maintenance-window-scope"
                    checked={fleetWide}
                    onChange={() => {
                      draftImpact.refresh()
                      setFleetWide(true)
                    }}
                  />{' '}
                  Whole fleet
                </label>
                <label>
                  <input
                    type="radio"
                    name="maintenance-window-scope"
                    checked={!fleetWide}
                    onChange={() => setFleetWide(false)}
                  />{' '}
                  Selected device groups
                </label>
                {!fleetWide ? (
                  <TargetPicker
                    label="Quiet hours groups"
                    kind="group"
                    active={open}
                    selected={scopeGroupIds}
                    onChange={(ids) => {
                      setCreateError(null)
                      draftImpact.refresh()
                      setScopeGroupIds(ids)
                    }}
                    allowPaste={false}
                    disabled={busy}
                  />
                ) : null}
              </fieldset>
              <section aria-label="Quiet hours impact">
                <h3>Review impact</h3>
                <p>{timing}</p>
                <Population
                  fleetWide={fleetWide}
                  groupIds={scopeGroupIds}
                  impact={draftImpact.impact}
                />
                {!fleetWide && scopeGroupIds.length > 0 ? (
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={draftImpact.impact === undefined}
                    onClick={() => {
                      setCreateError(null)
                      draftImpact.refresh()
                    }}
                  >
                    Refresh group coverage
                  </Button>
                ) : null}
              </section>
            </fieldset>
          </CreateDialog>
        ),
      }}
    >
      {notice !== null ? <p role="status">{notice}</p> : null}
      <QueryBoundary
        state={query.state}
        subject="quiet hours"
        capability="operations.read"
        onRetry={query.reload}
        empty={{
          when: (items) => items.length === 0,
          view: (
            <EmptyState
              title="No quiet hours configured."
              description="Create quiet hours to defer scheduled operations and remediation."
            />
          ),
        }}
      >
        {() => (
          <Table
            caption="Configured quiet hours"
            columns={columns}
            rows={rows}
            rowKey={(item) => item.id}
            density="dense"
            sort={sort}
            onSortChange={setSort}
            empty={
              <EmptyState
                title="No quiet hours match these filters."
                description="Clear the filters to see every configured window."
              />
            }
          />
        )}
      </QueryBoundary>
      {selected ? (
        <Dialog
          open
          portal
          title={selected.name}
          onClose={() => {
            if (!busy) setSelectedId(null)
          }}
          actions={
            <>
              <Button
                variant="secondary"
                disabled={locked}
                onClick={() => void setEnabled(selected)}
              >
                {selected.enabled ? 'Disable' : 'Enable'}
              </Button>
              <Button
                variant="destructive"
                disabled={locked}
                onClick={() => void remove(selected)}
              >
                Delete
              </Button>
            </>
          }
        >
          <dl>
            <dt>Schedule</dt>
            <dd>{displayWindow(selected)}</dd>
            <dt>State</dt>
            <dd>{selected.enabled ? 'Enabled' : 'Disabled'}</dd>
            <dt>Scope</dt>
            <dd>
              {selected.scope.fleetWide ? (
                'Fleet-wide'
              ) : (
                <ul>
                  {scopeGroups(selected).map((group) => (
                    <li key={group.id}>
                      <IdentifierCopy
                        variant="ghost"
                        label="group ID"
                        value={group.id}
                      >
                        {group.name}
                      </IdentifierCopy>
                    </li>
                  ))}
                </ul>
              )}
            </dd>
            <dt>Identifier</dt>
            <dd>
              <IdentifierCopy
                variant="ghost"
                label="quiet hours ID"
                value={selected.id}
              />
            </dd>
          </dl>
          <section aria-label="Quiet hours impact">
            <h3>Coverage</h3>
            <Population
              fleetWide={selected.scope.fleetWide}
              groupIds={selected.scope.groupIds}
              impact={existingImpact.impact}
            />
            <p>
              {selected.enabled
                ? 'Disabling or deleting these quiet hours removes this deferral. Other matching windows still apply.'
                : 'Enabling these quiet hours defers matching scheduled work during this window.'}
            </p>
          </section>
          {rowError !== null ? <p role="alert">{rowError}</p> : null}
        </Dialog>
      ) : null}
    </ListPage>
  )
}
