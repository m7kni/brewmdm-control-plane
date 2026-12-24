import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import '../../style.css'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { CustomAttributesPage } from './CustomAttributesPage'

// ?manage grants custom-attributes.manage. ?scripts grants scripts.manage,
// which changing a script also needs.
const query = new URLSearchParams(window.location.search)

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={['/devices/attributes']}>
    <CapabilityProvider
      role="custom"
      ownerAuthority={false}
      sessionIdentity={{}}
      capabilities={[
        'custom-attributes.read',
        ...(query.has('manage') ? (['custom-attributes.manage'] as const) : []),
        ...(query.has('scripts') ? (['scripts.manage'] as const) : []),
      ]}
    >
      <CustomAttributesPage />
    </CapabilityProvider>
  </MemoryRouter>,
)
