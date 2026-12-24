import { useState } from 'react'
import { createRoot } from 'react-dom/client'
import {
  createMemoryRouter,
  Link,
  Outlet,
  RouterProvider,
  useLocation,
} from 'react-router'
import { CreateDrawer } from '../../src/components/create-drawer'
import {
  UnsavedQuery,
  useBusyOverlay,
  useUnsavedChanges,
} from '../../src/components/unsaved-changes'
import { UnsavedChangesGuard } from '../../src/components/unsaved-changes-guard'
import '../../src/style.css'

const row = (query: URLSearchParams) => query.get('row') ?? ''

function Shell() {
  const { search } = useLocation()
  return (
    <main>
      <UnsavedChangesGuard />
      <Link to="/">Editor page</Link> <Link to="/other">Other page</Link>
      <p data-testid="query">{search}</p>
      <Outlet />
    </main>
  )
}

function DrawerField() {
  const [value, setValue] = useState('')
  const [saving, setSaving] = useState(false)
  useUnsavedChanges(value !== '')
  useBusyOverlay(saving)
  // The test answers the request with an event.
  function save() {
    setSaving(true)
    window.addEventListener(
      'save-answer',
      (event) => {
        setSaving(false)
        if ((event as CustomEvent<boolean>).detail) setValue('')
      },
      { once: true },
    )
  }
  return (
    <>
      <label>
        Drawer name{' '}
        <input
          value={value}
          onChange={(event) => setValue(event.target.value)}
        />
      </label>
      <button type="button" onClick={save}>
        Save
      </button>
      <Link to="/other">Leave from drawer</Link>{' '}
      <Link to="/?row=2">Next row from drawer</Link>
    </>
  )
}

function Editor() {
  const [name, setName] = useState('')
  const [open, setOpen] = useState(false)
  useUnsavedChanges(name !== '')
  return (
    <>
      <label>
        Page name{' '}
        <input value={name} onChange={(event) => setName(event.target.value)} />
      </label>
      <button type="button" onClick={() => setOpen(true)}>
        Open drawer
      </button>
      {open ? (
        <UnsavedQuery value={row}>
          <CreateDrawer
            open
            title="Drawer form"
            discardsOnClose
            onClose={() => setOpen(false)}
          >
            <DrawerField />
          </CreateDrawer>
        </UnsavedQuery>
      ) : null}
    </>
  )
}

const router = createMemoryRouter([
  {
    element: <Shell />,
    children: [
      { path: '/', element: <Editor /> },
      { path: '/other', element: <h1>Somewhere else</h1> },
    ],
  },
])

createRoot(document.getElementById('root')!).render(
  <RouterProvider router={router} />,
)
