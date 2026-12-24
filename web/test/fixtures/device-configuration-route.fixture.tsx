import { createRoot } from 'react-dom/client'
import { RouterProvider } from 'react-router'
import { CapabilityProvider } from '../../src/auth/CapabilityContext'

const entry = new URLSearchParams(window.location.search).get('entry')
if (entry === null) throw new Error('Missing route fixture entry')
window.history.replaceState(null, '', entry)

// Read the entry into the real browser router, not a copy of its route definitions.
const { consoleRouter } = await import('../../src/app/router')
createRoot(document.getElementById('root')!).render(
  <CapabilityProvider
    role="owner"
    ownerAuthority={true}
    sessionIdentity={{}}
    capabilities={['fleet.read', 'policy.read']}
  >
    <RouterProvider router={consoleRouter} />
  </CapabilityProvider>,
)
