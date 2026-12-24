import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import presetCapabilities from '../../e2e/fixtures/role-capabilities.json' with { type: 'json' }
import type { ConsoleCapability } from '../../src/auth-client'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { DeviceScriptRunsSection } from '../../src/features/managed-scripts/DeviceScriptRunsSection'
import { ScriptRunsPanel } from '../../src/features/managed-scripts/ScriptRunsPanel'
import { createManagedScriptsApiClient } from '../../src/features/managed-scripts/managed-scripts-api'

const deviceId = '22222222-2222-4222-8222-222222222222'
const scriptId = '11111111-1111-4111-8111-111111111111'
const parameters = new URLSearchParams(window.location.search)
const kind = parameters.get('kind')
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
    <MemoryRouter>
      {kind === 'device' ? (
        <DeviceScriptRunsSection
          deviceId={deviceId}
          deviceName="Fixture Mac"
          client={client}
        />
      ) : (
        <ScriptRunsPanel scope={{ kind: 'script', scriptId }} client={client} />
      )}
    </MemoryRouter>
  </CapabilityProvider>,
)
