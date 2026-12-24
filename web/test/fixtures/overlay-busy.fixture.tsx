import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { RequestId } from '../../src/components/error-state'
import type { AppsCatalogueAPI } from '../../src/features/mdm-apps-catalogue/apps-catalogue-api'
import { ManagedAppRemoval } from '../../src/features/mdm-apps-catalogue/ManagedAppRemoval'
import '../../src/style.css'

// A review that never answers keeps the drawer busy.
const api = {
  previewRemoval: () => new Promise<never>(() => {}),
} as unknown as AppsCatalogueAPI

function Fixture() {
  const [open, setOpen] = useState(true)
  if (new URLSearchParams(location.search).get('view') === 'request-id') {
    return (
      <div data-testid="alert">
        <RequestId requestId="req-synthetic-0001" />
      </div>
    )
  }
  return open ? (
    <ManagedAppRemoval
      api={api}
      directory={{ kind: 'loading' } as never}
      onQueued={() => {}}
      onClose={() => setOpen(false)}
    />
  ) : (
    <p>Drawer closed</p>
  )
}

createRoot(document.getElementById('root')!).render(<Fixture />)
