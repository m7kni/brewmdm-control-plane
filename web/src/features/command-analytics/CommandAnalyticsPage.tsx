import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { createOwnerApiClient } from '../../admin-api'
import {
  Button,
  ConfirmWithBlastRadius,
  DevicePicker,
  DataErrorState,
  DataLoadingState,
  Dialog,
  Field,
  FilterBar,
  ListPage,
  Table,
  Timestamp,
  agentDeviceSource,
  useDeviceNames,
  type TableColumn,
  type TableSort,
  IdentifierCopy,
  validateUUIDIdentifier,
} from '../../components'
import { CreateDrawer } from '../../components/create-drawer'
import { useCapabilities } from '../../auth/CapabilityContext'
import { listFailure } from '../operations/list-query-state'
import type { ConsoleAPIError } from '../../lib/console-api-error'
import { downloadBlob } from '../../lib/download'
import {
  createCommandAnalyticsClient,
  type CommandAnalyticsCounter,
  type CommandAnalyticsDevice,
  type CommandAnalyticsFleet,
  type CommandAnalyticsUserOriginStatus,
} from '../../admin-api-command-analytics'
import { downloadVisibleCSV } from '../operations/operations-surface-utils'

export function CommandAnalyticsPage() {
  const client = useMemo(() => createCommandAnalyticsClient(), [])
  const pickerClient = useMemo(() => createOwnerApiClient(), [])
  const deviceSource = useMemo(
    () => agentDeviceSource(pickerClient, { status: 'active' }),
    [pickerClient],
  )
  const { administrativeAuthority, sessionIdentity, hasCapability } =
    useCapabilities()
  const canExport = hasCapability('commands.read')
  const [deviceID, setDeviceID] = useState('')
  const [pickerOpen, setPickerOpen] = useState(false)
  const [rollupSearch, setRollupSearch] = useState('')
  const [fleet, setFleet] = useState<CommandAnalyticsFleet | null>(null)
  const [device, setDevice] = useState<CommandAnalyticsDevice | null>(null)
  const [failure, setFailure] = useState<ConsoleAPIError | null>(null)
  const [exportError, setExportError] = useState('')
  const [exporting, setExporting] = useState(false)
  const [controlOpen, setControlOpen] = useState(false)
  const [controlBusy, setControlBusy] = useState(false)
  const [controlError, setControlError] = useState('')
  const [controlStatus, setControlStatus] = useState('')
  const [controlEnabled, setControlEnabled] = useState<boolean | null>(null)
  const [controlAuthority, setControlAuthority] = useState<object | null>(null)
  const [confirmDisable, setConfirmDisable] = useState(false)
  const controlGeneration = useRef<{
    active: boolean
    readID: number
    sessionIdentity: object
  } | null>(null)
  const analyticsGeneration = useRef<{ active: boolean } | null>(null)
  const [analyticsEpoch, setAnalyticsEpoch] = useState(0)

  useEffect(() => {
    const generation = { active: true }
    analyticsGeneration.current = generation
    void (async () => {
      try {
        const nextFleet = await client.fleet(deviceID || undefined)
        const nextDevice = deviceID ? await client.device(deviceID) : null
        if (!generation.active) return
        setFleet(nextFleet)
        setDevice(nextDevice)
        setFailure(null)
      } catch (caught) {
        if (!generation.active) return
        setFleet(null)
        setDevice(null)
        setFailure(listFailure(caught))
      }
    })()
    return () => {
      generation.active = false
    }
  }, [client, deviceID, analyticsEpoch])

  const readControl = useCallback(
    (generation: {
      active: boolean
      readID: number
      sessionIdentity: object
    }) => {
      const readID = ++generation.readID
      void client.userOriginEnabled().then(
        (enabled) => {
          if (
            generation.active &&
            controlGeneration.current === generation &&
            generation.readID === readID
          ) {
            setControlAuthority(generation.sessionIdentity)
            setControlEnabled(enabled)
            setControlError('')
            setControlStatus('')
            setConfirmDisable(false)
            setControlBusy(false)
          }
        },
        () => {
          if (
            generation.active &&
            controlGeneration.current === generation &&
            generation.readID === readID
          ) {
            setControlAuthority(generation.sessionIdentity)
            setControlEnabled(null)
            setControlError('The user-origin analytics setting is unavailable.')
            setControlStatus('')
            setConfirmDisable(false)
            setControlBusy(false)
          }
        },
      )
    },
    [client],
  )

  useEffect(() => {
    const generation = { active: true, readID: 0, sessionIdentity }
    controlGeneration.current = generation
    if (!administrativeAuthority || !controlOpen)
      return () => {
        generation.active = false
      }
    readControl(generation)
    return () => {
      generation.active = false
    }
  }, [readControl, administrativeAuthority, sessionIdentity, controlOpen])

  function retryControl() {
    const generation = controlGeneration.current
    if (!generation?.active || controlBusy) return
    setControlBusy(true)
    setControlError('')
    readControl(generation)
  }

  async function exportDevice() {
    if (deviceID === '') return
    setExporting(true)
    setExportError('')
    try {
      const blob = await client.exportDevice(deviceID)
      downloadBlob(blob, `command-analytics-${deviceID}.json`)
    } catch {
      setExportError('The command analytics export could not be created.')
    } finally {
      setExporting(false)
    }
  }

  async function setUserOriginEnabled(enabled: boolean) {
    const generation = controlGeneration.current
    if (
      !administrativeAuthority ||
      !generation?.active ||
      generation.sessionIdentity !== sessionIdentity
    )
      return
    generation.readID += 1
    setControlBusy(true)
    setControlError('')
    setControlStatus('')
    let updated = false
    try {
      await client.setUserOriginEnabled(enabled)
      updated = true
      if (!generation?.active || controlGeneration.current !== generation)
        return
      const persisted = await client.userOriginEnabled()
      if (!generation?.active || controlGeneration.current !== generation)
        return
      setControlEnabled(persisted)
      setControlStatus(
        persisted
          ? 'User-origin command analytics are enabled.'
          : 'User-origin command analytics are disabled.',
      )
    } catch {
      if (!generation?.active || controlGeneration.current !== generation)
        return
      setControlEnabled(null)
      setControlError(
        updated
          ? 'The server accepted the change. Read the setting again to check its current state.'
          : 'The setting change could not be confirmed. Read the current state before deciding whether to try again.',
      )
    } finally {
      if (generation.active && controlGeneration.current === generation) {
        if (analyticsGeneration.current)
          analyticsGeneration.current.active = false
        setFleet(null)
        setDevice(null)
        setAnalyticsEpoch((epoch) => epoch + 1)
        setControlBusy(false)
      }
    }
  }

  const controlCurrent =
    controlAuthority !== null && controlAuthority === sessionIdentity
  const visibleControlEnabled = controlCurrent ? controlEnabled : null
  const deviceNames = useDeviceNames(pickerClient, [
    ...(deviceID === '' ? [] : [deviceID]),
    ...(fleet?.devices.map((entry) => entry.deviceId) ?? []),
  ])
  const searchTerm = rollupSearch.trim().toLowerCase()
  const activeFilters = []
  if (searchTerm)
    activeFilters.push({
      key: 'search',
      label: `Search: ${rollupSearch.trim()}`,
      onRemove: () => setRollupSearch(''),
    })
  if (deviceID)
    activeFilters.push({
      key: 'device',
      label: `Device: ${deviceNames.get(deviceID) || deviceID}`,
      onRemove: () => setDeviceID(''),
    })

  return (
    <ListPage
      eyebrow="Activity"
      title="Command analytics"
      description="Observed local commands grouped by device and time window."
      about="Read-only: BrewMDM never blocks or alters a local invocation. Exports are bounded. Any truncation is disclosed in the artifact."
      filters={
        <FilterBar
          label="Command analytics controls"
          activeFilters={activeFilters}
          onClear={() => {
            setRollupSearch('')
            setDeviceID('')
          }}
        >
          <Field id="command-analytics-search" label="Search fleet rollup">
            <input
              type="search"
              value={rollupSearch}
              onChange={(event) => setRollupSearch(event.currentTarget.value)}
            />
          </Field>
        </FilterBar>
      }
      toolbarActions={
        <>
          {administrativeAuthority ? (
            <Button
              type="button"
              variant="secondary"
              onClick={() => {
                setControlAuthority(null)
                setControlOpen(true)
              }}
            >
              Capture settings
            </Button>
          ) : null}
          <Button
            type="button"
            variant="secondary"
            onClick={() => setPickerOpen(true)}
          >
            Filter to device
          </Button>
          {canExport && deviceID !== '' ? (
            <Button
              type="button"
              variant="secondary"
              disabled={exporting}
              onClick={() => void exportDevice()}
            >
              {exporting ? 'Creating export…' : 'Export command analytics'}
            </Button>
          ) : null}
        </>
      }
    >
      {failure !== null ? (
        <DataErrorState
          subject="command analytics"
          failure={failure}
          capability="commands.read"
          unchanged="Nothing on the server was changed."
          action={
            <Button
              type="button"
              variant="outline"
              size="sm"
              onClick={() => {
                setFailure(null)
                setAnalyticsEpoch((epoch) => epoch + 1)
              }}
            >
              Try again
            </Button>
          }
        />
      ) : fleet === null ? (
        <DataLoadingState label="Loading command analytics" rows={3} />
      ) : (
        <FleetRollup fleet={fleet} names={deviceNames} search={searchTerm} />
      )}
      {administrativeAuthority ? (
        <CreateDrawer
          open={controlOpen}
          title="Capture settings"
          busy={controlBusy}
          onClose={() => setControlOpen(false)}
        >
          <h3>User-origin command collection</h3>
          <p>
            This fleet-level setting controls the command observer on managed
            devices. Disabling it also removes retained user-origin windows.
          </p>
          {controlCurrent && controlError ? (
            <p role="alert">{controlError}</p>
          ) : null}
          {controlCurrent && controlStatus ? (
            <p role="status">{controlStatus}</p>
          ) : null}
          <p role="status">
            {!controlCurrent
              ? 'Reading collection setting…'
              : visibleControlEnabled === null
                ? 'Collection state unavailable.'
                : visibleControlEnabled
                  ? 'Collection enabled.'
                  : 'Collection disabled.'}
          </p>
          {visibleControlEnabled === false ? (
            <Button
              type="button"
              disabled={controlBusy || !controlCurrent}
              onClick={() => void setUserOriginEnabled(true)}
            >
              Enable user-origin analytics
            </Button>
          ) : visibleControlEnabled === true ? (
            <Button
              variant="destructive"
              type="button"
              disabled={controlBusy || !controlCurrent}
              onClick={() => setConfirmDisable(true)}
            >
              Disable user-origin analytics
            </Button>
          ) : controlCurrent ? (
            <Button type="button" disabled={controlBusy} onClick={retryControl}>
              Retry loading setting
            </Button>
          ) : null}
        </CreateDrawer>
      ) : null}
      <Dialog
        dirty={false}
        open={pickerOpen}
        title="Filter to device"
        onClose={() => setPickerOpen(false)}
        actions={
          <Button type="button" onClick={() => setPickerOpen(false)}>
            Done
          </Button>
        }
      >
        <DevicePicker
          id="command-analytics-device"
          label="Filter to device"
          source={deviceSource}
          selectedIdentifiers={deviceID === '' ? [] : [deviceID]}
          onChange={(identifiers) => setDeviceID(identifiers.at(-1) ?? '')}
          validateIdentifier={validateUUIDIdentifier}
          emptyMessage="No devices are available. Paste an identifier if the device list is unavailable."
        />
      </Dialog>
      {device ? <DeviceAnalytics device={device} /> : null}
      {canExport && deviceID !== '' && exportError ? (
        <p role="alert">{exportError}</p>
      ) : null}
      <ConfirmWithBlastRadius
        portal
        open={
          controlOpen &&
          confirmDisable &&
          controlCurrent &&
          administrativeAuthority
        }
        title="Disable user-origin analytics"
        actionLabel="Disable and remove windows"
        object={{ kind: 'Fleet setting', name: 'User-origin analytics' }}
        blastRadius="Every managed device and every retained user-origin analytics window."
        impact={{
          kind: 'irreversible',
          description:
            'Collection stops fleet-wide and retained user-origin windows are removed.',
          notUndone:
            'Re-enabling collection does not restore the analytics windows that were removed.',
        }}
        busy={controlBusy}
        onCancel={() => setConfirmDisable(false)}
        onConfirm={() => {
          setConfirmDisable(false)
          void setUserOriginEnabled(false)
        }}
      />
    </ListPage>
  )
}

function FleetRollup({
  fleet,
  names,
  search,
}: {
  readonly fleet: CommandAnalyticsFleet
  readonly names: ReadonlyMap<string, string>
  readonly search: string
}) {
  const [sort, setSort] = useState<TableSort<'name' | 'counters'>>({
    key: 'name',
    direction: 'ascending',
  })
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const rows = fleet.devices
    .map((entry) => ({
      ...entry,
      name: names.get(entry.deviceId) || entry.deviceId,
    }))
    .filter(
      ({ name, deviceId }) =>
        name.toLowerCase().includes(search) ||
        deviceId.toLowerCase().includes(search),
    )
    .sort((left, right) => {
      const compared =
        sort.key === 'name'
          ? left.name.localeCompare(right.name)
          : left.counters.length - right.counters.length
      return (
        (sort.direction === 'ascending' ? compared : -compared) ||
        left.name.localeCompare(right.name) ||
        left.deviceId.localeCompare(right.deviceId)
      )
    })
  const selected = rows.find((row) => row.deviceId === selectedId)

  return (
    <>
      <Table
        caption="Fleet command analytics"
        rows={rows}
        rowKey={(row) => row.deviceId}
        sort={sort}
        onSortChange={setSort}
        density="dense"
        empty={
          fleet.devices.length === 0
            ? 'No command analytics are available for this selection.'
            : 'No devices match this search.'
        }
        columns={[
          {
            key: 'name',
            header: 'Device',
            primary: true,
            sortKey: 'name',
            render: ({ name, deviceId }) => (
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setSelectedId(deviceId)}
              >
                {name}
              </Button>
            ),
          },
          {
            key: 'counters',
            header: 'Counters',
            sortKey: 'counters',
            initialDirection: 'descending',
            render: ({ counters }) => counters.length,
          },
          {
            key: 'truncated',
            header: 'Results',
            render: ({ truncated }) =>
              truncated ? 'Truncated' : 'Not truncated',
          },
        ]}
      />
      {selected ? (
        <Dialog open title={selected.name} onClose={() => setSelectedId(null)}>
          <p>
            <IdentifierCopy
              variant="ghost"
              label="device ID"
              value={selected.deviceId}
            />
          </p>
          {selected.truncated ? (
            <p role="status">Results are truncated.</p>
          ) : null}
          <Counters
            key={selected.deviceId}
            counters={selected.counters}
            exportName={`command-analytics-${selected.deviceId}-visible.csv`}
          />
        </Dialog>
      ) : null}
    </>
  )
}

function DeviceAnalytics({
  device,
}: {
  readonly device: CommandAnalyticsDevice
}) {
  return (
    <section aria-labelledby="command-analytics-device-heading">
      <h2 id="command-analytics-device-heading">Device analytics</h2>
      <section aria-labelledby="user-origin-command-analytics-heading">
        <h3 id="user-origin-command-analytics-heading">
          User-origin command analytics
        </h3>
        {device.userOrigin.status !== 'available' ||
        device.userOrigin.window === null ? (
          <p role="status">
            User-origin analytics unavailable:{' '}
            {userOriginStatusLabel(device.userOrigin.status)}.
          </p>
        ) : (
          <Counters counters={device.userOrigin.window.counters} />
        )}
      </section>
      {device.windows.length === 0 ? (
        <p>No observed commands for this device.</p>
      ) : (
        device.windows.map((window) => (
          <section key={`${window.startedAt}-${window.endedAt}`}>
            <h3>
              <Timestamp value={{ kind: 'rfc3339', value: window.startedAt }} />{' '}
              to{' '}
              <Timestamp value={{ kind: 'rfc3339', value: window.endedAt }} />
            </h3>
            {window.truncated ? (
              <p role="status">Results are truncated.</p>
            ) : null}
            <Counters counters={window.counters} />
          </section>
        ))
      )}
    </section>
  )
}

function userOriginStatusLabel(status: CommandAnalyticsUserOriginStatus) {
  switch (status) {
    case 'owner-disabled':
      return 'disabled by the fleet Owner'
    case 'external-manager-present':
      return 'another package manager controls command interception'
    case 'collision-check-unavailable':
      return 'the command-interception collision check could not complete'
    case 'shim-absent':
      return 'the command observer is absent'
    case 'shim-invalid':
      return 'the command observer is invalid'
    case 'handoff-unavailable':
      return 'the device handoff is unavailable or stale'
    case 'no-current-user-window':
      return 'no current accepted user-origin window exists'
    case 'available':
      return 'available'
  }
}

function Counters({
  counters,
  exportName = 'command-analytics-visible.csv',
}: {
  readonly counters: readonly CommandAnalyticsCounter[]
  readonly exportName?: string
}) {
  const [sort, setSort] = useState<
    TableSort<'subcommand' | 'invocationCount' | 'lastRunAt'>
  >({ key: 'invocationCount', direction: 'descending' })
  if (counters.length === 0) return <p>No observed commands in this window.</p>
  const rows = [...counters].sort((left, right) => {
    const compared =
      sort.key === 'invocationCount'
        ? left.invocationCount - right.invocationCount
        : left[sort.key].localeCompare(right[sort.key])
    return sort.direction === 'ascending' ? compared : -compared
  })
  const columns: readonly TableColumn<
    CommandAnalyticsCounter,
    'subcommand' | 'invocationCount' | 'lastRunAt'
  >[] = [
    {
      key: 'subcommand',
      header: 'Subcommand',
      primary: true,
      sortKey: 'subcommand',
      render: (counter) => counter.subcommand,
    },
    {
      key: 'argumentShape',
      header: 'Argument shape',
      render: (counter) => counter.argumentShape,
    },
    {
      key: 'invocationCount',
      header: 'Invocations',
      sortKey: 'invocationCount',
      initialDirection: 'descending',
      render: (counter) => counter.invocationCount,
    },
    {
      key: 'lastRunAt',
      header: 'Last run',
      sortKey: 'lastRunAt',
      initialDirection: 'descending',
      render: (counter) => (
        <Timestamp value={{ kind: 'rfc3339', value: counter.lastRunAt }} />
      ),
    },
  ]
  return (
    <section>
      <Button
        variant="secondary"
        onClick={() =>
          downloadVisibleCSV(
            exportName,
            ['Subcommand', 'Argument shape', 'Invocations', 'Last run'],
            rows.map((counter) => [
              counter.subcommand,
              counter.argumentShape,
              counter.invocationCount,
              counter.lastRunAt,
            ]),
          )
        }
      >
        Download visible CSV
      </Button>
      <Table
        caption="Command analytics counters"
        columns={columns}
        rows={rows}
        rowKey={(counter) => `${counter.subcommand}-${counter.argumentShape}`}
        sort={sort}
        onSortChange={setSort}
        stickyHeader
        layout="cards"
      />
    </section>
  )
}
