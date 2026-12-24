import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import { CreateDialog } from '../../src/components/create-dialog'
import { CreateDrawer } from '../../src/components/create-drawer'
import '../../src/style.css'

function OverlayFixture() {
  const [open, setOpen] = useState<'drawer' | 'dialog' | null>(null)
  const close = () => setOpen(null)
  return (
    <main>
      <h1>Fixture collection</h1>
      <button type="button" onClick={() => setOpen('drawer')}>
        Open drawer
      </button>
      <button type="button" onClick={() => setOpen('dialog')}>
        Open dialog
      </button>
      <ul>
        <li>Fixture record</li>
      </ul>
      <CreateDrawer
        open={open === 'drawer'}
        title="Drawer form"
        onClose={close}
      >
        <label>
          Name <input />
        </label>
      </CreateDrawer>
      <CreateDialog
        open={open === 'dialog'}
        title="Centred form"
        submitLabel="Create"
        onClose={close}
        onSubmit={() => {}}
      >
        <label>
          Name <input />
        </label>
      </CreateDialog>
    </main>
  )
}

document.documentElement.dataset.theme =
  new URLSearchParams(location.search).get('theme') === 'dark'
    ? 'dark'
    : 'light'
createRoot(document.getElementById('root')!).render(<OverlayFixture />)
