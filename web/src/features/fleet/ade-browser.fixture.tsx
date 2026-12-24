// Synthetic isolated browser fixture, not production routing or owner authentication.
import { lazy, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter, Link, MemoryRouter, Route, Routes } from 'react-router'
import ownerDeviceContract from '../../../e2e/fixtures/owner-device-fixture.json' with { type: 'json' }
import { createOwnerApiClient } from '../../admin-api'
import type { SessionRole } from '../../auth-client'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { EnrolmentHubPage } from '../enrolment-hub/EnrolmentHubPage'
import { consoleHref } from '../../lib/console-links'
import { ADEDeviceDetailPage, ADEPanel } from './ade-surface'
import { DeviceBetaPolicy } from './device-beta-policy'

const { ade: api, adeProfiles: profiles } = createOwnerApiClient({
  cookies: () => '__Host-brewmdm-csrf=synthetic-browser-csrf',
})
const EnrolmentDetail = lazy(async () => ({
  default: (await import('../mdm-enrolments/MDMEnrolmentDetailPage'))
    .MDMEnrolmentDetailPage,
}))
const automated = consoleHref('ade-devices')
const params = new URLSearchParams(window.location.search)
const reader = params.has('reader')
const planner = params.has('planner')
const entry = params.get('entry')
const Router = entry === null ? MemoryRouter : BrowserRouter
if (entry !== null) window.history.replaceState(null, '', entry)
const tree = (
  <Router>
    <CapabilityProvider
      role={ownerDeviceContract.authResponses.getSession.role as SessionRole}
      ownerAuthority={
        ownerDeviceContract.authResponses.getSession.ownerAuthority
      }
      sessionIdentity={{}}
      capabilities={
        reader
          ? ['fleet.read']
          : planner
            ? ['fleet.read', 'device-groups.manage']
            : ['fleet.read', 'mdm.ade.manage', 'device.approve']
      }
    >
      <nav aria-label="Isolated fixture navigation">
        <Link to={automated} state={{ addDeviceSearch: '?fixture=origin' }}>
          ADE devices
        </Link>
        <Link to="/linked">Linked ADE panel</Link>
      </nav>
      <Routes>
        <Route
          path={automated}
          element={
            <EnrolmentHubPage
              tab="automated"
              ade={api}
              adeProfiles={profiles}
            />
          }
        />
        <Route
          path="/devices/automated/:recordId"
          element={<ADEDeviceDetailPage api={api} />}
        />
        <Route
          path="/devices/enrolments/:enrolmentId"
          element={
            <Suspense fallback={null}>
              <EnrolmentDetail />
            </Suspense>
          }
        />
        <Route
          path="/compliance/device-posture"
          element={<h1 id="results">Device posture results</h1>}
        />
        <Route
          path="/beta-policy"
          element={
            <DeviceBetaPolicy
              serialNumber="SYNTHETICBETA02"
              os="macOS"
              api={api}
            />
          }
        />
        <Route
          path="/linked"
          element={
            <ADEPanel
              api={api}
              enrolmentId="11111111-1111-4111-8111-111111111111"
            />
          }
        />
      </Routes>
    </CapabilityProvider>
  </Router>
)
const container = document.getElementById('root')!
let root = createRoot(container)
root.render(tree)

// Each software case needs a fresh router and component state. Reuse the
// loaded modules so the page need not fetch the Vite graph for every case.
if (entry !== null)
  Object.assign(window, {
    remountADERecord(next: string) {
      root.unmount()
      window.history.replaceState(null, '', next)
      root = createRoot(container)
      root.render(tree)
    },
  })
