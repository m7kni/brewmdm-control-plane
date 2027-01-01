import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Link, MemoryRouter, Route, Routes, useParams } from 'react-router'
import presetCapabilities from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import { capabilityKeys, isHumanRole } from '../../auth-client'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { DevicePostureSection } from './MDMPostureDevicePage'
import { MDMPosturePage } from './MDMPosturePage'

const firstDevice = '22222222-2222-4222-8222-222222222222'
const otherDevice = '33333333-3333-4333-8333-333333333333'
const entry = (id: string) =>
  `/devices/enrolments/${id}?tab=compliance&compliance=posture.storage-encryption:failing#posture-result-storage-encryption`

// The shared fixture is checked against the server's preset grants.
const sessions = Object.fromEntries(
  Object.entries(presetCapabilities).map(([role, grants]) => {
    if (!isHumanRole(role)) throw new Error(`Invalid fixture role: ${role}`)
    const capabilities = capabilityKeys.filter((key) => grants.includes(key))
    return [role, { role, capabilities }] as const
  }),
)

function Fixture() {
  const [session, setSession] = useState({
    ...sessions.owner,
    ownerAuthority: true,
  })
  return (
    <CapabilityProvider
      role={session.role}
      ownerAuthority={session.ownerAuthority}
      sessionIdentity={session}
      capabilities={session.capabilities}
    >
      <button type="button" onClick={() => setSession({ ...session })}>
        Replace fixture session
      </button>
      <button
        type="button"
        onClick={() =>
          setSession({ ...sessions.auditor, ownerAuthority: false })
        }
      >
        Use Auditor fixture session
      </button>
      <Link to="/compliance/device-posture">Open fixture device posture</Link>
      <Routes>
        <Route path="/devices/enrolments/:id" element={<FixtureDevice />} />
        <Route path="/compliance/device-posture" element={<MDMPosturePage />} />
      </Routes>
    </CapabilityProvider>
  )
}

function FixtureDevice() {
  const { id = '' } = useParams()
  return (
    <>
      <Link to={entry(firstDevice)}>First fixture device</Link>
      <Link to={entry(otherDevice)}>Other fixture device</Link>
      <DevicePostureSection lookupId={id} />
    </>
  )
}

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={[entry(firstDevice)]}>
    <Fixture />
  </MemoryRouter>,
)
