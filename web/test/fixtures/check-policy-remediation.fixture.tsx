import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router'
import presetCapabilities from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import type { ConsoleCapability } from '../../src/auth-client'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { CheckPoliciesPage } from '../../src/features/compliance-check-policies/CheckPoliciesPage'

const parameters = new URLSearchParams(window.location.search)
const role = (parameters.get('role') ??
  'admin') as keyof typeof presetCapabilities

createRoot(document.getElementById('root')!).render(
  <CapabilityProvider
    role={role}
    ownerAuthority={role === 'owner'}
    sessionIdentity={{}}
    capabilities={presetCapabilities[role] as readonly ConsoleCapability[]}
  >
    <MemoryRouter initialEntries={['/compliance/check-policies']}>
      <Routes>
        <Route
          path="/compliance/check-policies"
          element={<CheckPoliciesPage />}
        />
      </Routes>
    </MemoryRouter>
  </CapabilityProvider>,
)
