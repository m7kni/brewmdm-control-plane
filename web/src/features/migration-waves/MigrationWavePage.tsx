import { useState, type ReactNode } from 'react'
import { Input, NativeSelect } from '@m7kni/ui'
import { Link, useParams, useSearchParams } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import {
  Badge,
  Button,
  ConfirmWithBlastRadius,
  DetailPage,
  EmptyState,
  FactList,
  FilterBar,
  Panel,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type ConfirmWithBlastRadiusProps,
  type TableColumn,
} from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { consoleHref } from '../../lib/console-links'
import { downloadCSV } from '../../lib/download'
import { movingFromAnotherMDMHref } from '../../lib/runbook-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import { BulkBar } from '../enrolment-hub/BulkBar'
import { toggledSelection } from '../enrolment-hub/enrolment-hub'
import { AddWaveDevicesDialog } from './AddWaveDevicesDialog'
import {
  createMigrationWavesApi,
  waveStates,
  type DeviceFilter,
  type MigrationWaveDetail,
  type MigrationWaveDevice,
  type MigrationWavesAPI,
  type WaveReason,
} from './migration-waves-api'
import { waveDevicesCSV } from './migration-waves-csv'
import {
  deviceStatusNotes,
  obstacleLabels,
  readinessLabel,
  readinessText,
  waveFailureMessage,
  waveReasonHref,
  waveReasonLabels,
  waveStateLabels,
} from './migration-waves-text'
import { WaveActivities } from './WaveActivities'
import { WaveDetailsDialog } from './WaveDetailsDialog'

const defaultApi = createMigrationWavesApi()
const stateTones = {
  waiting: 'neutral',
  moved: 'success',
  failed: 'danger',
} as const
const readinessTones = {
  ok: 'success',
  warning: 'warn',
  blocker: 'danger',
} as const
const readinessWords = {
  ok: 'OK',
  warning: 'Warning',
  blocker: 'Blocker',
} as const

function Time({ value }: { readonly value: string }) {
  return <Timestamp value={{ kind: 'rfc3339', value }} />
}

/** One wave: what stands in its way, its counts, and each device's status. */
export function MigrationWavePage({
  api = defaultApi,
}: {
  readonly api?: MigrationWavesAPI
}) {
  const { waveId = '' } = useParams()
  const [parameters] = useSearchParams()
  const list = parameters.get('show') === 'closed' ? 'closed' : undefined
  const { state, reload } = useConsoleQuery({
    key: `migration-wave:${waveId}`,
    load: (signal) => api.read(waveId, signal),
    missing: 'The latest migration wave',
  })
  const back = (
    <Link to={consoleHref('migration-waves', undefined, { show: list })}>
      Move from another MDM
    </Link>
  )
  const body = (
    <QueryBoundary
      state={state}
      subject="migration wave"
      capability="fleet.read"
      onRetry={reload}
      empty={{ when: () => false, view: null }}
    >
      {(wave) => (
        <MigrationWaveView
          wave={wave}
          api={api}
          eyebrow={back}
          onChanged={reload}
        />
      )}
    </QueryBoundary>
  )
  // The loaded view carries the wave's own title.
  if (state.status === 'ready' || state.status === 'partial') return body
  return (
    <DetailPage eyebrow={back} title="Migration wave">
      {body}
    </DetailPage>
  )
}

export function MigrationWaveView({
  wave,
  api,
  eyebrow,
  onChanged,
}: {
  readonly wave: MigrationWaveDetail
  readonly api: MigrationWavesAPI
  readonly eyebrow?: ReactNode
  readonly onChanged: () => void
}) {
  const { hasCapability } = useCapabilities()
  const canManage = hasCapability('device-groups.manage')
  const open = wave.closedAt === null
  const { serverId } = wave.readiness
  const canAskApple =
    hasCapability('mdm.ade.manage') && hasCapability('device-groups.read')
  // A request to Apple changes device rows but not the wave's revision.
  const [requests, setRequests] = useState(0)
  const [dialog, setDialog] = useState<'edit' | 'add' | 'close' | null>(null)
  const dismiss = () => setDialog(null)
  return (
    <DetailPage
      eyebrow={eyebrow}
      title={wave.name}
      description={wave.note ?? undefined}
      actions={
        <>
          <DocumentationLink href={movingFromAnotherMDMHref}>
            Guide to moving from another MDM
          </DocumentationLink>
          {canManage && open ? (
            <>
              <Button variant="secondary" onClick={() => setDialog('edit')}>
                Edit wave
              </Button>
              <Button variant="secondary" onClick={() => setDialog('close')}>
                Close wave
              </Button>
              <Button icon="plus" onClick={() => setDialog('add')}>
                Add devices
              </Button>
            </>
          ) : null}
        </>
      }
      facts={
        <FactList
          label="Migration wave"
          items={[
            { label: 'Status', value: open ? 'Open' : 'Closed' },
            ...waveStates.map((state) => ({
              label: waveStateLabels[state],
              value: wave.counts[state],
            })),
            {
              label: 'Planned deadline',
              value:
                wave.plannedDeadline === null ? (
                  'None'
                ) : (
                  <Time value={wave.plannedDeadline} />
                ),
            },
          ]}
        />
      }
    >
      <WaveReadiness wave={wave} />
      <p className="text-ink-soft">
        Check-in is confirmed from device enrolment evidence. A device row opens
        its enrolment when a matching record is available.
      </p>
      {open && canAskApple && serverId !== null ? (
        <WaveActivities
          wave={wave}
          serverId={serverId}
          api={api}
          onChanged={() => {
            setRequests((made) => made + 1)
            onChanged()
          }}
        />
      ) : null}
      <WaveDevices
        wave={wave}
        requests={requests}
        api={api}
        canManage={canManage}
        onChanged={onChanged}
      />
      {dialog === 'edit' ? (
        <WaveDetailsDialog
          title="Edit wave"
          submitLabel="Save"
          initial={wave}
          onClose={dismiss}
          onSave={async (details) => {
            await api.update(wave.id, wave.revision, details)
            dismiss()
            onChanged()
          }}
        />
      ) : null}
      {dialog === 'add' ? (
        <AddWaveDevicesDialog
          waveId={wave.id}
          api={api}
          onChanged={onChanged}
          onClose={dismiss}
        />
      ) : null}
      {dialog === 'close' ? (
        <WaveConfirmation
          title="Close this wave?"
          actionLabel="Close wave"
          object={{ kind: 'Migration wave', name: wave.name }}
          blastRadius={`${wave.deviceCount} listed devices. No device is changed.`}
          impact={{
            kind: 'irreversible',
            description:
              'The wave stays readable, and its serial numbers can join another wave.',
            notUndone: 'A closed wave cannot be opened or added to again.',
          }}
          onCancel={dismiss}
          run={() => api.close(wave.id)}
          onDone={() => {
            dismiss()
            onChanged()
          }}
        />
      ) : null}
    </DetailPage>
  )
}

function WaveReadiness({ wave }: { readonly wave: MigrationWaveDetail }) {
  const { items, schedulable } = wave.readiness
  return (
    <Panel>
      <h2>Readiness</h2>
      <FactList
        label="Readiness"
        items={items.map((item) => ({
          key: `${item.item}:${item.platform ?? ''}`,
          label: readinessLabel(item),
          value: (
            <>
              <Badge tone={readinessTones[item.status]}>
                {readinessWords[item.status]}
              </Badge>{' '}
              {readinessText(item)}
              {item.observedAt === null ? null : (
                <>
                  {' '}
                  Last read <Time value={item.observedAt} />
                </>
              )}
            </>
          ),
        }))}
      />
      <p>
        {schedulable.available} of{' '}
        {schedulable.available + schedulable.unavailable} devices that have not
        moved can be scheduled in Apple Business now.
      </p>
      {schedulable.obstacles.length === 0 ? null : (
        <ul aria-label="Devices that cannot be scheduled">
          {schedulable.obstacles.map(({ obstacle, count }) => (
            <li key={obstacle}>
              {obstacleLabels[obstacle]}: {count}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  )
}

function WhatToDo({ reason }: { readonly reason: WaveReason }) {
  const href = waveReasonHref(reason)
  return href === null ? null : (
    <>
      {'. '}
      <DocumentationLink href={href}>What to do</DocumentationLink>
    </>
  )
}

/** Which rows are ticked, and what to do when a box changes. */
export interface WaveDeviceSelection {
  readonly selected: ReadonlySet<string>
  readonly onSelected: (selected: ReadonlySet<string>) => void
}

type WaveDeviceRow = MigrationWaveDevice & { readonly select?: boolean }

function deviceColumns(
  onRemove: ((serialNumber: string) => void) | null,
  selection: WaveDeviceSelection | undefined,
): readonly TableColumn<WaveDeviceRow>[] {
  return [
    ...(selection === undefined
      ? []
      : [
          {
            key: 'select',
            header: 'Select',
            hideable: false,
            render: ({ serialNumber, select }: WaveDeviceRow) => (
              <input
                type="checkbox"
                aria-label={`Select ${serialNumber}`}
                checked={select === true}
                onChange={(event) =>
                  selection.onSelected(
                    toggledSelection(
                      selection.selected,
                      serialNumber,
                      event.currentTarget.checked,
                    ),
                  )
                }
              />
            ),
          } as const,
        ]),
    {
      key: 'serialNumber',
      header: 'Serial number',
      primary: true,
      render: (device) => device.serialNumber,
    },
    {
      key: 'productFamily',
      header: 'Product family',
      render: ({ productFamily }) => productFamily ?? 'Not reported',
    },
    {
      key: 'state',
      header: 'State',
      render: (device) => (
        <Badge tone={stateTones[device.state]}>
          {waveStateLabels[device.state]}
        </Badge>
      ),
    },
    {
      key: 'reason',
      header: 'Reason',
      render: (device) => (
        <>
          {waveReasonLabels[device.reason]}
          <WhatToDo reason={device.reason} />
          {device.flags.includes('expected-automated') ? (
            <div>
              <Badge tone="warn">Expected to enrol automatically</Badge>
            </div>
          ) : null}
          {deviceStatusNotes(device).map((note) => (
            <div key={note}>{note}</div>
          ))}
        </>
      ),
    },
    {
      key: 'deadline',
      header: 'Deadline',
      render: ({ deadline }) =>
        deadline === null ? 'None' : <Time value={deadline} />,
    },
    {
      key: 'movedAt',
      header: 'Moved at',
      render: ({ movedAt }) =>
        movedAt === null ? 'Not moved' : <Time value={movedAt} />,
    },
    {
      key: 'appleObservedAt',
      header: 'Read from Apple',
      render: ({ appleObservedAt }) =>
        appleObservedAt === null ? (
          'Not read'
        ) : (
          <Time value={appleObservedAt} />
        ),
    },
    { key: 'note', header: 'Note', render: ({ note }) => note ?? '' },
    ...(onRemove === null
      ? []
      : [
          {
            // A column needs a row key; this one holds the row's action.
            key: 'addedAt',
            header: 'Actions',
            hideable: false,
            render: ({ serialNumber }: WaveDeviceRow) => (
              <Button
                variant="outline"
                size="sm"
                onClick={() => onRemove(serialNumber)}
              >
                Remove
              </Button>
            ),
          } as const,
        ]),
  ]
}

/** A wave's devices. Moved rows open the device's enrolment record. */
export function WaveDeviceTable({
  devices,
  onRemove,
  selection,
}: {
  readonly devices: readonly MigrationWaveDevice[]
  readonly onRemove: ((serialNumber: string) => void) | null
  readonly selection?: WaveDeviceSelection
}) {
  return (
    <Table
      caption="Devices in this wave"
      columns={deviceColumns(onRemove, selection)}
      rows={devices.map((device) => ({
        ...device,
        select: selection?.selected.has(device.serialNumber) ?? false,
      }))}
      rowKey={(device) => device.serialNumber}
      rowHref={({ enrolmentId }) =>
        enrolmentId === null
          ? null
          : consoleHref('mdm-enrolment-detail', { enrolmentId })
      }
    />
  )
}

/** The rows whose serial number or note holds the searched text. */
export function searchWaveDevices(
  devices: readonly MigrationWaveDevice[],
  search: string,
): readonly MigrationWaveDevice[] {
  const needle = search.trim().toLowerCase()
  if (needle === '') return devices
  return devices.filter(
    ({ serialNumber, note }) =>
      serialNumber.toLowerCase().includes(needle) ||
      (note?.toLowerCase().includes(needle) ?? false),
  )
}

// A confirmation names this many serial numbers and counts the rest.
const namedSerials = 5

function removalName(serialNumbers: readonly string[]): string {
  const rest = serialNumbers.length - namedSerials
  return `${serialNumbers.slice(0, namedSerials).join(', ')}${
    rest > 0 ? ` and ${rest} more` : ''
  }`
}

function WaveDevices({
  wave,
  requests,
  api,
  canManage,
  onChanged,
}: {
  readonly wave: MigrationWaveDetail
  readonly requests: number
  readonly api: MigrationWavesAPI
  readonly canManage: boolean
  readonly onChanged: () => void
}) {
  const [filter, setFilter] = useState<DeviceFilter>({})
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [removing, setRemoving] = useState<readonly string[] | null>(null)
  // Ticks do not outlive the server filter that showed their rows.
  const refilter = (next: DeviceFilter) => {
    setSelected(new Set())
    setFilter(next)
  }
  // The revision moves with every change to the wave's rows.
  const { state, reload } = useConsoleQuery({
    key: [
      'migration-wave-devices',
      wave.id,
      wave.revision,
      requests,
      filter.state,
      filter.reason,
    ].join(':'),
    load: (signal) => api.devices(wave.id, filter, signal),
    missing: 'The latest devices in this wave',
  })
  const reasons = wave.reasons.filter(
    (entry) => filter.state === undefined || entry.state === filter.state,
  )
  const filtered = filter.state !== undefined || filter.reason !== undefined
  return (
    <Panel>
      <h2>Devices</h2>
      <FilterBar label="Wave device filters">
        <label>
          State{' '}
          <NativeSelect
            value={filter.state ?? ''}
            onChange={(event) =>
              refilter({
                state: waveStates.find((item) => item === event.target.value),
              })
            }
          >
            <option value="">All states</option>
            {waveStates.map((item) => (
              <option key={item} value={item}>
                {waveStateLabels[item]} ({wave.counts[item]})
              </option>
            ))}
          </NativeSelect>
        </label>
        <label>
          Reason{' '}
          <NativeSelect
            value={filter.reason ?? ''}
            onChange={(event) =>
              refilter({
                state: filter.state,
                reason: reasons.find(
                  (entry) => entry.reason === event.target.value,
                )?.reason,
              })
            }
          >
            <option value="">All reasons</option>
            {reasons.map(({ reason, count }) => (
              <option key={reason} value={reason}>
                {waveReasonLabels[reason]} ({count})
              </option>
            ))}
          </NativeSelect>
        </label>
        <label>
          Serial number or note{' '}
          <Input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
          />
        </label>
        <RefreshButton
          onClick={() => {
            onChanged()
            reload()
          }}
        />
      </FilterBar>
      <QueryBoundary
        state={state}
        subject="devices in this wave"
        capability="fleet.read"
        onRetry={reload}
        empty={{
          when: (devices) => devices.length === 0,
          view: (
            <EmptyState
              title={filtered ? 'No matching devices' : 'No devices yet'}
              description={
                filtered
                  ? 'No device in this wave matches these filters.'
                  : 'Add the serial numbers of the devices to move.'
              }
            />
          ),
        }}
      >
        {(devices) => {
          const listed = searchWaveDevices(devices, search)
          // Ticks outlast a search, so several searches can build one removal.
          const chosen = devices
            .map(({ serialNumber }) => serialNumber)
            .filter((serialNumber) => selected.has(serialNumber))
          return (
            <>
              <div className="flex flex-wrap gap-3">
                <Button
                  variant="secondary"
                  onClick={() =>
                    downloadCSV(
                      'migration-wave-devices.csv',
                      waveDevicesCSV(listed),
                    )
                  }
                >
                  Export CSV
                </Button>
              </div>
              {canManage ? (
                <BulkBar
                  label="Selected wave devices"
                  selected={chosen.length}
                  noun={{ one: 'device', many: 'devices' }}
                  onClear={() => setSelected(new Set())}
                >
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={listed.length === 0}
                    onClick={() =>
                      setSelected(
                        new Set([
                          ...chosen,
                          ...listed.map(({ serialNumber }) => serialNumber),
                        ]),
                      )
                    }
                  >
                    Select all listed
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    disabled={chosen.length === 0}
                    onClick={() => setRemoving(chosen)}
                  >
                    Remove selected
                  </Button>
                </BulkBar>
              ) : null}
              {listed.length === 0 ? (
                <EmptyState
                  title="No matching devices"
                  description="No serial number or note holds this text."
                />
              ) : (
                <WaveDeviceTable
                  devices={listed}
                  onRemove={
                    canManage
                      ? (serialNumber) => setRemoving([serialNumber])
                      : null
                  }
                  selection={
                    canManage
                      ? { selected, onSelected: setSelected }
                      : undefined
                  }
                />
              )}
            </>
          )
        }}
      </QueryBoundary>
      {removing === null ? null : (
        <WaveConfirmation
          title={
            removing.length === 1
              ? 'Remove this device from the wave?'
              : `Remove ${removing.length} devices from the wave?`
          }
          actionLabel="Remove"
          object={{
            kind: removing.length === 1 ? 'Serial number' : 'Serial numbers',
            name: removalName(removing),
          }}
          blastRadius={
            removing.length === 1
              ? 'One row of this wave, with its note.'
              : `${removing.length} rows of this wave, with their notes.`
          }
          impact={{
            kind: 'fleet-change',
            description:
              removing.length === 1
                ? 'The device itself is not changed, and a migration already scheduled in Apple Business goes ahead.'
                : 'The devices themselves are not changed, and migrations already scheduled in Apple Business go ahead.',
          }}
          onCancel={() => setRemoving(null)}
          run={() => api.removeDevices(wave.id, removing)}
          onDone={() => {
            setSelected(
              new Set([...selected].filter((one) => !removing.includes(one))),
            )
            setRemoving(null)
            onChanged()
          }}
        />
      )}
    </Panel>
  )
}

function WaveConfirmation({
  run,
  onDone,
  ...confirmation
}: Omit<
  ConfirmWithBlastRadiusProps,
  'open' | 'busy' | 'onConfirm' | 'children'
> & {
  readonly run: () => Promise<unknown>
  readonly onDone: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const confirm = async () => {
    setBusy(true)
    setFailure('')
    try {
      await run()
    } catch (error) {
      setFailure(waveFailureMessage(error))
      setBusy(false)
      return
    }
    onDone()
  }
  return (
    <ConfirmWithBlastRadius
      {...confirmation}
      open
      busy={busy}
      onConfirm={() => void confirm()}
    >
      {failure === '' ? null : <p role="alert">{failure}</p>}
    </ConfirmWithBlastRadius>
  )
}
