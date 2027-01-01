import type { ReactNode } from 'react'
import { NativeSelect } from '@m7kni/ui'
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import {
  EmptyState,
  FilterBar,
  ListPage,
  Panel,
  QueryBoundary,
  RefreshButton,
  Table,
  Timestamp,
  type TableColumn,
} from '../../components'
import { DocumentationLink } from '../../components/documentation-link'
import { consoleHref, consoleLinkVisible } from '../../lib/console-links'
import { movingFromAnotherMDMHref } from '../../lib/runbook-links'
import { useConsoleQuery } from '../../lib/use-console-query'
import {
  createMigrationWavesApi,
  type MigrationWavesAPI,
  type MigrationWaveSummary,
} from './migration-waves-api'
import { WaveDetailsDialog } from './WaveDetailsDialog'

const defaultApi = createMigrationWavesApi()

const columns: readonly TableColumn<MigrationWaveSummary>[] = [
  { key: 'name', header: 'Wave', primary: true, render: (wave) => wave.name },
  {
    key: 'plannedDeadline',
    header: 'Planned deadline',
    render: (wave) =>
      wave.plannedDeadline === null ? (
        'None'
      ) : (
        <Timestamp value={{ kind: 'rfc3339', value: wave.plannedDeadline }} />
      ),
  },
  {
    key: 'deviceCount',
    header: 'Devices',
    render: (wave) => wave.deviceCount,
  },
  {
    key: 'counts',
    header: 'Waiting, moved, failed',
    render: ({ counts }) =>
      `${counts.waiting} waiting, ${counts.moved} moved, ${counts.failed} failed`,
  },
]

/** The two ways a device moves, for someone who has no wave yet. */
export function MovingPaths({ canManage }: { readonly canManage: boolean }) {
  const canAddDevice = consoleLinkVisible('fleet-enrollment', useCapabilities())
  return (
    <Panel>
      <h2>Move devices from another MDM</h2>
      <p>
        <strong>Managed migration, without an erase.</strong> Apple Business
        reassigns a supported device to BrewMDM with a deadline, and the person
        using it accepts the move.
      </p>
      <p>
        <strong>Enrol by hand.</strong> For any other device,{' '}
        {canAddDevice ? (
          <>
            remove the old management, then choose a method in{' '}
            <Link to={consoleHref('fleet-enrollment')}>Add a device</Link>.
          </>
        ) : (
          'ask an administrator who can approve devices to arrange enrolment.'
        )}
      </p>
      <p>
        {canManage
          ? 'Make a wave to list the devices you plan to move together and see which are waiting, moved or failed.'
          : 'A wave lists devices to move together. Your role can view waves but not make one.'}
      </p>
      <p>
        <a href={movingFromAnotherMDMHref} target="_blank" rel="noreferrer">
          Read the guide to moving from another MDM
        </a>
      </p>
    </Panel>
  )
}

/** Enrolment > Move from another MDM: the waves and how far each has got. */
export function MigrationWavesBody({
  api = defaultApi,
  eyebrow,
}: {
  readonly api?: MigrationWavesAPI
  readonly eyebrow?: ReactNode
}) {
  const { hasCapability } = useCapabilities()
  const navigate = useNavigate()
  const canManage = hasCapability('device-groups.manage')
  const [parameters, setParameters] = useSearchParams()
  const { state: navigationState } = useLocation()
  const closed = parameters.get('show') === 'closed'
  function setClosed(next: boolean) {
    const query = new URLSearchParams(parameters)
    if (next) query.set('show', 'closed')
    else query.delete('show')
    setParameters(query, { replace: true, state: navigationState })
  }
  const { state, reload } = useConsoleQuery({
    key: `migration-waves:${closed ? 'closed' : 'open'}`,
    load: (signal) => api.list(closed, signal),
    missing: 'The latest migration waves',
  })
  return (
    <ListPage
      eyebrow={eyebrow}
      title="Move from another MDM"
      description="Plan device moves in waves and follow each device."
      about={
        <p>
          A wave is a list of serial numbers. It moves nothing by itself: Apple
          Business reassigns a device, or a person enrols it by hand. Status
          comes from what BrewMDM and Apple report, so it can lag behind Apple.
        </p>
      }
      filters={
        <FilterBar label="Migration wave filters">
          <label>
            Show{' '}
            <NativeSelect
              value={closed ? 'closed' : 'open'}
              onChange={(event) => setClosed(event.target.value === 'closed')}
            >
              <option value="open">Open waves</option>
              <option value="closed">Closed waves</option>
            </NativeSelect>
          </label>
        </FilterBar>
      }
      actions={
        <DocumentationLink href={movingFromAnotherMDMHref}>
          Guide to moving from another MDM
        </DocumentationLink>
      }
      toolbarActions={<RefreshButton onClick={reload} />}
      create={
        canManage
          ? {
              label: 'New wave',
              dialog: ({ open, close }) =>
                open ? (
                  <WaveDetailsDialog
                    title="New wave"
                    submitLabel="Create wave"
                    onClose={close}
                    onSave={async (details) => {
                      const wave = await api.create(details)
                      void navigate(
                        consoleHref('migration-wave-detail', {
                          waveId: wave.id,
                        }),
                      )
                    }}
                  />
                ) : null,
            }
          : undefined
      }
    >
      <QueryBoundary
        state={state}
        subject="migration waves"
        capability="fleet.read"
        onRetry={reload}
        empty={{
          when: (waves) => waves.length === 0,
          view: closed ? (
            <EmptyState title="No closed waves" />
          ) : (
            <MovingPaths canManage={canManage} />
          ),
        }}
      >
        {(waves) => (
          <Table
            caption={closed ? 'Closed migration waves' : 'Open migration waves'}
            columns={columns}
            rows={waves}
            rowKey={(wave) => wave.id}
            rowHref={(wave) =>
              consoleHref(
                'migration-wave-detail',
                { waveId: wave.id },
                { show: closed ? 'closed' : undefined },
              )
            }
          />
        )}
      </QueryBoundary>
    </ListPage>
  )
}
