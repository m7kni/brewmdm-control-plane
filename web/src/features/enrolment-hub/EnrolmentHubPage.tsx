import { Link, Navigate, useLocation, useSearchParams } from 'react-router'

import type { ADEAPI } from '../fleet/ade-api'
import type { ADEProfilesAPI } from '../ade-profiles/ade-profiles-api'
import { useCapabilities } from '../../auth/CapabilityContext'
import { createAuthClient } from '../../auth-client'
import { DataErrorState, PageHeader } from '../../components'
import { consoleHref } from '../../lib/console-links'
import { AddDevicePage } from '../add-device/AddDevicePage'
import { EnrolmentLinks } from '../add-device/EnrolmentLinks'
import { PreauthorisationsPanel } from '../access/PreauthorisationsPanel'
import { ADEDevicesBody } from '../fleet/ade-surface'
import { MDMEnrolmentsBody } from '../mdm-enrolments/MDMEnrolmentsPage'
import { MigrationWavesBody } from '../migration-waves/MigrationWavesPage'
import {
  enrolmentHubFallback,
  enrolmentHubTabs,
  visibleEnrolmentHubTabs,
  type EnrolmentHubTab,
} from './enrolment-hub'
import '../fleet/fleet.css'

const authClient = createAuthClient()

/**
 * The Add a device flow and the enrolment work lists each have their
 * own address. If the operator came from the flow, returning to it preserves
 * their selection. The pages a session sees come from its capability list.
 */
export function EnrolmentHubPage({
  tab,
  ade,
  adeProfiles,
}: {
  readonly tab: EnrolmentHubTab
  readonly ade: ADEAPI
  readonly adeProfiles?: ADEProfilesAPI
}) {
  const { hasCapability, hasFleetCapability } = useCapabilities()
  const [query] = useSearchParams()
  const state: unknown = useLocation().state
  const fallback = enrolmentHubFallback(tab, hasCapability)
  if (fallback !== undefined) return <Navigate replace to={fallback} />
  if (visibleEnrolmentHubTabs(hasCapability).length === 0)
    return (
      <div className="console-page">
        <PageHeader eyebrow="Devices" title="Add a device" />
        <DataErrorState
          subject="Device enrolment"
          unchanged="Your current role does not include permission to view device enrolment."
        />
      </div>
    )
  if (tab === 'claims') return <AddDevicePage client={authClient} />
  if (
    tab === 'profiles' &&
    query.get('view') === 'links' &&
    hasFleetCapability('mdm.enrolment-links.manage')
  )
    return <EnrolmentLinks />

  // Only the picker return needs a page link. The unfiltered starting point
  // is available alongside these work lists in the Devices menu.
  const search =
    state !== null &&
    typeof state === 'object' &&
    'addDeviceSearch' in state &&
    typeof state.addDeviceSearch === 'string' &&
    state.addDeviceSearch.startsWith('?')
      ? state.addDeviceSearch
      : ''
  const eyebrow =
    search !== '' && hasFleetCapability('device.approve') ? (
      <Link to={{ pathname: consoleHref('fleet-enrollment'), search }}>
        Back to Add a device
      </Link>
    ) : undefined
  // The lists below are list pages that carry their own header and toolbar.
  if (tab === 'profiles') return <MDMEnrolmentsBody eyebrow={eyebrow} />
  if (tab === 'migration') return <MigrationWavesBody eyebrow={eyebrow} />
  if (tab === 'automated')
    return (
      <ADEDevicesBody
        api={ade}
        profiles={adeProfiles}
        eyebrow={eyebrow}
        canManageAppleBusiness={hasFleetCapability('mdm.ade.manage')}
      />
    )
  const title = enrolmentHubTabs.find((item) => item.id === tab)?.label

  return (
    <div className="console-page">
      <PageHeader
        eyebrow={eyebrow}
        title={title}
        description="Single-use enrolment authorisations, by target group."
        about={
          <p>
            Each authorisation admits one device into its target group and can
            be used once. Filter by state or target group, and select active
            rows to revoke them. A new capability is shown once when it is
            issued and cannot be retrieved again.
          </p>
        }
      />
      <PreauthorisationsPanel active />
    </div>
  )
}
