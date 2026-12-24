import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import { RemediationPage } from './RemediationPage'

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={['/compliance/remediation']}>
    <RemediationPage />
  </MemoryRouter>,
)
