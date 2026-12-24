import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { CapabilityProvider } from '../../auth/CapabilityContext'
import { BenchmarksPage } from './BenchmarksPage'

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={['/compliance/benchmarks']}>
    <CapabilityProvider
      role="custom"
      ownerAuthority={false}
      sessionIdentity={{}}
      capabilities={['fleet.read', 'operations.create']}
    >
      <BenchmarksPage />
    </CapabilityProvider>
  </MemoryRouter>,
)
