import { createRoot } from 'react-dom/client'
import { MemoryRouter, Route, Routes } from 'react-router'
import presetCapabilities from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import type { ConsoleCapability } from '../../src/auth-client'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { ManagedScriptDetailPage } from '../../src/features/managed-scripts/ManagedScriptDetailPage'
import { ManagedScriptsPage } from '../../src/features/managed-scripts/ManagedScriptsPage'
import { createManagedScriptsApiClient } from '../../src/features/managed-scripts/managed-scripts-api'

const parameters = new URLSearchParams(window.location.search)
const entry = parameters.get('entry') ?? '/library/scripts'
const role = (parameters.get('role') ??
  'owner') as keyof typeof presetCapabilities
const client = createManagedScriptsApiClient({
  cookies: () => '__Host-brewmdm-csrf=fixture-csrf',
})

createRoot(document.getElementById('root')!).render(
  <CapabilityProvider
    role={role}
    ownerAuthority={role === 'owner'}
    sessionIdentity={{}}
    capabilities={presetCapabilities[role] as readonly ConsoleCapability[]}
  >
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route
          path="/library/scripts"
          element={<ManagedScriptsPage client={client} />}
        />
        <Route
          path="/library/scripts/:scriptId"
          element={<ManagedScriptDetailPage client={client} />}
        />
      </Routes>
    </MemoryRouter>
  </CapabilityProvider>,
)
