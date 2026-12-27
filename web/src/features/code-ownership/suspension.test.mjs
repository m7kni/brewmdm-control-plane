import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { OwnershipSuspension } = await server.ssrLoadModule(
  '/src/features/code-ownership/suspension.tsx',
)
test.after(async () => server.close())

const render = (role, ownerAuthority) =>
  renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      { role, ownerAuthority, sessionIdentity: {}, capabilities: [] },
      createElement(OwnershipSuspension, {
        resourceClass: 'group',
        resourceId: 'synthetic-group',
        ownership: { state: 'code-owned' },
        onSuspended: () => undefined,
      }),
    ),
  )

test('the suspension action follows the server ownerAuthority, not the role name', () => {
  assert.equal(render('owner', false), '')
  assert.match(render('owner', true), /Suspend code ownership/)
  assert.match(render('admin', false), /Suspend code ownership/)
})
