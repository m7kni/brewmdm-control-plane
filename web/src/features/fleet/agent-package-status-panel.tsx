import { Panel, Table, Timestamp } from '../../components'
import type { AgentPackageStatus } from './agent-package-status'

export function AgentPackageStatusPanel({
  packages,
  truncated,
}: {
  readonly packages: readonly AgentPackageStatus[]
  readonly truncated?: boolean
}) {
  return (
    <Panel>
      <h3>Agent package status</h3>
      <p>
        Declared versions are operator intent. Installed versions come from
        current device package reports linked to the exact declaration.
      </p>
      {truncated && <p>Only the most recent package history is shown.</p>}
      <Table
        caption="Declared and installed agent packages"
        rows={packages}
        rowKey={(item) => item.deliveryId}
        empty="No declarative agent delivery recorded."
        columns={[
          {
            key: 'requestedBundleIdentifier',
            header: 'Requested identifier',
            render: (item) => item.requestedBundleIdentifier,
          },
          {
            key: 'declaredVersion',
            header: 'Declared version',
            render: (item) => item.declaredVersion,
          },
          {
            key: 'intentState',
            header: 'Assignment',
            render: (item) =>
              ({
                current: 'Current',
                replaced: 'Replaced',
                historical: 'Historical',
              })[item.intentState],
          },
          {
            key: 'packageIdentifier',
            header: 'Reported package identifier',
            render: (item) => item.packageIdentifier ?? 'Unknown',
          },
          {
            key: 'installedVersion',
            header: 'Installed version',
            render: (item) => item.installedVersion ?? 'Unknown',
          },
          {
            key: 'packageState',
            header: 'Reported package state',
            render: (item) =>
              item.packageState ??
              (item.observation === 'unavailable' ? 'Unavailable' : 'Unknown'),
          },
          {
            key: 'observedAt',
            header: 'Server observation',
            render: (item) =>
              item.observedAt === null ? (
                'Unknown'
              ) : (
                <Timestamp
                  value={{ kind: 'rfc3339', value: item.observedAt }}
                />
              ),
          },
        ]}
      />
    </Panel>
  )
}
