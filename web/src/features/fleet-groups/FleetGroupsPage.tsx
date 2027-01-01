import { useEffect, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'

import { useCapabilities } from '../../auth/CapabilityContext'
import { DataErrorState, PageHeader, RefreshButton } from '../../components'
import {
  DeviceGroupsPanel,
  type GroupListView,
} from '../fleet/device-groups-panel'
import '../fleet/fleet.css'
import { loadGroupAssignments, type GroupAssignments } from './group-data'
import { keyedValue, type Keyed } from './group-model'

// Keep only the controls for this history entry. Always read current rows
// through the current session when returning from a group.
function groupListView(state: unknown): GroupListView {
  if (state && typeof state === 'object' && 'groupList' in state) {
    const view = state.groupList
    if (
      view &&
      typeof view === 'object' &&
      'search' in view &&
      typeof view.search === 'string' &&
      'sort' in view
    ) {
      const sort = view.sort
      if (
        sort &&
        typeof sort === 'object' &&
        'key' in sort &&
        (sort.key === 'name' || sort.key === 'updatedAt') &&
        'direction' in sort &&
        (sort.direction === 'ascending' || sort.direction === 'descending')
      )
        return {
          search: view.search,
          sort: { key: sort.key, direction: sort.direction },
        }
    }
  }
  return { search: '', sort: { key: 'name', direction: 'ascending' } }
}

/**
 * Devices > Groups: the one group object, static or rule-based, that every
 * assignment surface targets. Group editing and all loading/error states stay
 * in DeviceGroupsPanel so this route does not introduce another API
 * interpretation; this page adds what is assigned to each group.
 */
export function FleetGroupsPage() {
  const { hasCapability, appleMDMDisabled } = useCapabilities()
  const location = useLocation()
  const navigate = useNavigate()
  const [refreshKey, setRefreshKey] = useState(0)
  const canReadWorkloads = hasCapability('operations.read')
  const canReadBrewfiles = hasCapability('brewfiles.manage')
  const canReadProfileLayers = hasCapability('fleet.read')
  // What was read belongs to the capabilities it was read with: after a
  // capability is revoked, the earlier result is not shown.
  const capabilityKey = `${canReadWorkloads}:${canReadBrewfiles}:${canReadProfileLayers}:${appleMDMDisabled}`
  const [loaded, setLoaded] = useState<Keyed<GroupAssignments> | null>(null)
  const assignments = keyedValue(loaded, capabilityKey)

  useEffect(() => {
    let active = true
    void loadGroupAssignments({
      canReadWorkloads,
      canReadBrewfiles,
      canReadProfileLayers,
      appleMDMDisabled,
    }).then((value) => {
      if (active)
        setLoaded({
          key: capabilityKey,
          value,
        })
    })
    return () => {
      active = false
    }
  }, [
    canReadWorkloads,
    canReadBrewfiles,
    canReadProfileLayers,
    appleMDMDisabled,
    capabilityKey,
    refreshKey,
  ])

  if (!hasCapability('device-groups.read')) {
    return (
      <DataErrorState
        subject="Groups"
        unchanged="Your current role does not include permission to view device groups."
      />
    )
  }

  return (
    <section className="console-page" aria-labelledby="fleet-groups-heading">
      <PageHeader
        title={<span id="fleet-groups-heading">Groups</span>}
        titleAside={
          <span className="ui-text-secondary">
            Static rosters and rules that every assignment targets.
          </span>
        }
        about={
          <>
            <p>Immutable membership revisions.</p>
            {canReadWorkloads || hasCapability('endpoint.update.read') ? (
              <p>
                Group diagnostics and MDM assignments do not apply to Linux
                devices.
              </p>
            ) : null}
            <p>
              One group object, a static roster or a rule, targets every
              assignment: profiles, declarations, apps, update policies,
              Brewfiles, operations and compliance exceptions.
            </p>
            <p>
              The dynamic-rule editor loads the facts and operators that this
              control plane currently supports.
            </p>
          </>
        }
      />

      <DeviceGroupsPanel
        appleMDMDisabled={appleMDMDisabled}
        view={groupListView(location.state)}
        onViewChange={(groupList) => {
          void navigate(location, {
            replace: true,
            preventScrollReset: true,
            state: { groupList },
          })
        }}
        assignmentNotes={assignments?.notes}
        toolbarActions={
          <>
            {canReadWorkloads && !appleMDMDisabled ? (
              <Link to="/devices/groups/assignments">
                Assign items<span className="sr-only"> to groups</span>
              </Link>
            ) : null}
            <RefreshButton
              onClick={() => setRefreshKey((current) => current + 1)}
            />
          </>
        }
        canReadDiagnostics={
          hasCapability('endpoint.update.read') ||
          hasCapability('diagnostics.manage')
        }
        canOpenFleet={hasCapability('fleet.read')}
        canManage={hasCapability('device-groups.manage')}
        refreshToken={refreshKey}
        assignments={
          assignments !== null && assignments.sourcesRead > 0
            ? assignments.items
            : null
        }
      />
    </section>
  )
}
