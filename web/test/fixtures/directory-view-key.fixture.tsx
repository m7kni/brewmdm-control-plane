import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router'
import {
  CapabilityContext,
  type CapabilityContextValue,
} from '../../src/auth/CapabilityContext'
import { DirectoryUserPage } from '../../src/features/directory-users/DirectoryUserPage'
import { DirectoryUsersPage } from '../../src/features/directory-users/DirectoryUsersPage'
import type { DirectoryUsersClient } from '../../src/features/directory-users/directory-users-api'

function mockGrant(sessionIdentity: object, canRead: boolean) {
  const capabilities = Object.freeze(
    canRead ? (['fleet.metadata.read'] as const) : [],
  )
  const has = (...keys: readonly string[]) =>
    keys.every((key) => capabilities.some((granted) => granted === key))
  return Object.freeze<CapabilityContextValue>({
    role: 'operator',
    ownerAuthority: false,
    administrativeAuthority: false,
    hasAdministrativeCapability: () => false,
    deviceDataErasureAuthority: false,
    deviceGroupScoped: false,
    appleMDMDisabled: false,
    linuxEnrolmentDisabled: false,
    sessionIdentity,
    capabilities,
    hasCapability: (capability) => has(capability),
    hasOperation: (capability, ...prerequisites) =>
      has(capability, ...prerequisites),
    hasFleetCapability: (capability, ...prerequisites) =>
      has(capability, ...prerequisites),
  })
}

const first = mockGrant(Object.freeze({}), true)
const second = mockGrant(Object.freeze({}), true)
const withdrawn = mockGrant(second.sessionIdentity, false)
const grants = Object.freeze([first, first, second, withdrawn, second])

// The old list boundary registers a read effect itself. Give it an inert
// client so even the control cannot fetch or produce any data.
const noData = new Promise<never>(() => undefined)
const client: DirectoryUsersClient = Object.freeze({
  search: () => noData,
  devices: () => noData,
})

// Read the page's returned key without rendering the returned element.
function ListProbe({ step }: { readonly step: number }) {
  const { key } = DirectoryUsersPage({ client })
  return (
    <output id="view-key" data-step={step} data-view-key={key ?? undefined} />
  )
}

function DetailProbe({ step }: { readonly step: number }) {
  const { key } = DirectoryUserPage({ client })
  return (
    <output id="view-key" data-step={step} data-view-key={key ?? undefined} />
  )
}

const detail =
  new URLSearchParams(window.location.search).get('view') === 'detail'
const route = detail ? '/fixture/:directoryUserId' : '/fixture'
const entry = detail ? '/fixture/mock-user' : '/fixture'

function Fixture() {
  const [step, setStep] = useState(0)
  return (
    <MemoryRouter initialEntries={[entry]}>
      <CapabilityContext value={grants[step]}>
        <Routes>
          <Route
            path={route}
            element={
              detail ? <DetailProbe step={step} /> : <ListProbe step={step} />
            }
          />
        </Routes>
      </CapabilityContext>
      <button
        type="button"
        disabled={step === grants.length - 1}
        onClick={() => setStep((current) => current + 1)}
      >
        Advance grant
      </button>
    </MemoryRouter>
  )
}

createRoot(document.getElementById('root')!).render(<Fixture />)
