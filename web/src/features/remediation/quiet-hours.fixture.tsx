import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import '../../style.css'

import { MaintenanceWindowsPage } from './MaintenanceWindowsPage'

createRoot(document.getElementById('root')!).render(
  <MemoryRouter initialEntries={['/compliance/maintenance-windows']}>
    <MaintenanceWindowsPage />
  </MemoryRouter>,
)
