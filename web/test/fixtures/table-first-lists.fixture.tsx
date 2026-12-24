import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { createOwnerApiClient } from '../../src/admin-api'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { AppsBooksSetupPage } from '../../src/features/mdm-apps-locations/AppsBooksSetupPage'
import { UpgradeSafetyPage } from '../../src/features/upgrade-safety/UpgradeSafetyPage'

const options = new URLSearchParams(window.location.search)
const upgrade = options.get('view') === 'upgrade'
const owner = options.get('role') !== 'reader'
const api = createOwnerApiClient()

createRoot(document.getElementById('root')!).render(
  <MemoryRouter
    initialEntries={[
      upgrade ? '/software/upgrade-safety' : '/settings/apps-and-books',
    ]}
  >
    <CapabilityProvider
      role={owner ? 'owner' : 'operator'}
      ownerAuthority={owner}
      sessionIdentity={{}}
      capabilities={
        upgrade ? ['policy.activate'] : owner ? ['device.approve'] : []
      }
    >
      {upgrade ? (
        <UpgradeSafetyPage />
      ) : (
        <AppsBooksSetupPage api={api.appsLocations} />
      )}
    </CapabilityProvider>
  </MemoryRouter>,
)
