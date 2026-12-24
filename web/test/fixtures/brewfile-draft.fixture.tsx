import { createRoot } from 'react-dom/client'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'
import { UnsavedChangesGuard } from '../../src/components/unsaved-changes-guard'
import { BrewfilesPage } from '../../src/features/brewfiles/BrewfilesPage'
import '../../src/style.css'

// The API client refuses to call without the console's CSRF cookie, which this
// plain HTTP fixture cannot set.
Object.defineProperty(document, 'cookie', {
  get: () => '__Host-brewmdm-csrf=fixture',
})

const router = createMemoryRouter([
  {
    path: '/',
    element: (
      <>
        <UnsavedChangesGuard />
        <BrewfilesPage />
      </>
    ),
  },
])

createRoot(document.getElementById('root')!).render(
  <CapabilityProvider
    role="owner"
    ownerAuthority
    sessionIdentity={{}}
    capabilities={['brewfiles.manage']}
  >
    <RouterProvider router={router} />
  </CapabilityProvider>,
)
