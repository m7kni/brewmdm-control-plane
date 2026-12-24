import { createRoot } from 'react-dom/client'
import { MemoryRouter } from 'react-router'
import '../../style.css'
import { LifecycleDeadlinesPage } from './LifecycleDeadlinesPage'

createRoot(document.getElementById('root')!).render(
  <MemoryRouter>
    <LifecycleDeadlinesPage />
  </MemoryRouter>,
)
