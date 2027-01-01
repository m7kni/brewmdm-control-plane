import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
test.after(async () => server.close())

test('diagnostics page exposes fleet, group and device override controls', async () => {
  const { DiagnosticsLevelPage } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['endpoint.update.read', 'diagnostics.manage'],
      },
      createElement(MemoryRouter, null, createElement(DiagnosticsLevelPage)),
    ),
  )
  assert.match(markup, /Fleet default/)
  assert.match(markup, /Group overrides/)
  assert.match(markup, /Device overrides/)
  assert.match(markup, /Set diagnostics levels/)
  assert.match(markup, /type="search"/)
  const loading = markup.indexOf('Loading diagnostics overrides')
  assert.ok(loading >= 0)
  assert.ok(
    loading < markup.indexOf('<h2>Fleet default</h2>') &&
      loading < markup.indexOf('<h2>Check group or device diagnostics</h2>'),
    'the override collection precedes the default and the exact lookup',
  )
  // The only form rendered initially is the existing scoped lookup. The
  // toolbar action opens the set-levels form in a dialog.
  assert.doesNotMatch(markup, /<legend>Expiry<\/legend>/)
  assert.equal((markup.match(/<form/g) ?? []).length, 1)
  assert.match(markup, /Check group or device diagnostics/)
  assert.doesNotMatch(markup, /id="diagnostics-page-expiry"/)
  assert.doesNotMatch(markup, /type="radio"/)
})

// #359 AC3: the edit is offered exactly to the presets that hold
// diagnostics.manage on the server (the fixture is pinned to authz by
// TestConsoleRoleCapabilityFixtureMatchesSessionProjection): Admin edits,
// Auditor reads the same page without an edit control.
test('diagnostics page offers the edit to Admin and only the read to Auditor', async () => {
  const presets = JSON.parse(
    await readFile(
      new URL('../../../e2e/fixtures/role-capabilities.json', import.meta.url),
      'utf8',
    ),
  )
  const { DiagnosticsLevelPage } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const render = (role, ownerAuthority = false) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          sessionIdentity: {},
          capabilities: presets[role],
        },
        createElement(MemoryRouter, null, createElement(DiagnosticsLevelPage)),
      ),
    )
  const admin = render('admin', false)
  assert.match(admin, /Fleet default/)
  assert.match(admin, /Set diagnostics levels/)
  const auditor = render('auditor', false)
  assert.match(auditor, /Fleet default/)
  assert.match(auditor, /Group overrides/)
  assert.match(auditor, /Device overrides/)
  assert.doesNotMatch(auditor, /Set diagnostics levels/)
})

test('the active diagnostics table searches and sorts loaded overrides across scopes', async () => {
  const { DiagnosticsOverridesTable } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const levels = { daemon: 'debug', containment: 'info', rootHelper: 'error' }
  const group = {
    name: 'Workshop group',
    id: '11111111-1111-4111-8111-111111111111',
    levels,
    issuedAt: 1_800_000_000,
    expiresAt: 1_800_000_200,
  }
  const device = {
    ...group,
    name: 'Workshop laptop',
    id: '22222222-2222-4222-8222-222222222222',
    expiresAt: 1_800_000_100,
  }
  const overrides = {
    groups: [group],
    devices: [device],
    nextGroupCursor: null,
    nextDeviceCursor: null,
  }
  const render = (props = {}) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['endpoint.update.read', 'fleet.read'],
          },
          createElement(DiagnosticsOverridesTable, {
            overrides,
            ready: true,
            loading: false,
            editable: true,
            search: '',
            scopeFilter: '',
            sort: { key: 'expiresAt', direction: 'ascending' },
            onSortChange: () => {},
            onEdit: () => {},
            ...props,
          }),
        ),
      ),
    )
  const all = render()
  assert.match(all, /<table/)
  assert.ok(all.includes(device.name))
  assert.ok(all.indexOf(device.name) < all.indexOf(group.name))
  assert.ok(all.includes(`href="/devices/${device.id}"`))
  assert.match(all, /Daemon debug, containment info, root helper error/)
  assert.match(all, /Copy group ID/)
  assert.match(all, /Copy device ID/)

  const scoped = render({ search: ' WORKSHOP ', scopeFilter: 'group' })
  assert.ok(scoped.includes(group.name))
  assert.ok(!scoped.includes(device.name))
  const byID = render({ search: device.id, editable: false })
  assert.ok(byID.includes(device.name))
  assert.ok(!byID.includes(group.name))
  assert.doesNotMatch(byID, />Edit<\/button>/)
  assert.match(
    render({ search: 'no such target' }),
    /No loaded diagnostics overrides match/,
  )
  assert.match(
    render({ overrides: { ...overrides, groups: [], devices: [] } }),
    /No active diagnostics overrides/,
  )
})

test('every diagnostics save is a fleet-change confirmation naming its scope', async () => {
  const { diagnosticsSaveBlastRadius } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const fleet = diagnosticsSaveBlastRadius('fleet', '')
  assert.deepEqual(fleet.object, { kind: 'Scope', name: 'Fleet default' })
  assert.match(fleet.blastRadius, /Every device/)
  const group = diagnosticsSaveBlastRadius('group', 'g-1')
  assert.deepEqual(group.object, { kind: 'Group', name: 'g-1' })
  assert.match(group.blastRadius, /in this group/)
  const device = diagnosticsSaveBlastRadius('device', 'd-1')
  assert.deepEqual(device.object, { kind: 'Device', name: 'd-1' })
  assert.match(device.blastRadius, /one device/)
})

test('a scoped diagnostics reader gets lookup guidance without a promise to edit', async () => {
  const { DiagnosticsLevelPage } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        deviceGroupScoped: true,
        sessionIdentity: {},
        capabilities: ['fleet.read', 'endpoint.update.read'],
      },
      createElement(MemoryRouter, null, createElement(DiagnosticsLevelPage)),
    ),
  )
  assert.match(
    markup,
    /You can inspect overrides for your assigned groups and devices below/,
  )
  assert.doesNotMatch(markup, /inspect and set|Set diagnostics levels/)
})

test('group-limited diagnostics manager keeps enabled group/device editing without fleet default controls', async () => {
  const { DiagnosticsLevelPage } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        sessionIdentity: {},
        capabilities: [
          'fleet.read',
          'endpoint.update.read',
          'diagnostics.manage',
        ],
      },
      createElement(MemoryRouter, null, createElement(DiagnosticsLevelPage)),
    ),
  )
  assert.match(
    markup,
    /<button(?![^>]*\sdisabled=)[^>]*>(?:<svg[\s\S]*?<\/svg>)?Set diagnostics levels<\/button>/u,
    'group-limited diagnostics manager keeps Set diagnostics levels enabled without a fleet read',
  )
  assert.match(
    markup,
    /Fleet default diagnostics levels require fleet-wide access/,
  )
  assert.match(markup, /Check group or device diagnostics/)
  assert.doesNotMatch(markup, /Loading diagnostics overrides/)
})

test('minimal diagnostics.manage role without endpoint.update.read reaches and uses diagnostics editing', async () => {
  const { DiagnosticsLevelPage } = await server.ssrLoadModule(
    '/src/features/diagnostics-level/DiagnosticsLevelPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const { consoleRouteForPath, consoleRouteVisible } =
    await server.ssrLoadModule('/src/app/route-manifest.ts')
  const { editorEntries, readableEntries } = await server.ssrLoadModule(
    '/src/features/settings-directory/settings-directory.ts',
  )

  const minimal = new Set(['fleet.read', 'diagnostics.manage'])
  const has = (capability) => minimal.has(capability)
  const route = consoleRouteForPath('/settings/diagnostics')
  assert.ok(route !== undefined)
  assert.equal(consoleRouteVisible(route, has, false), true)
  assert.ok(
    readableEntries(editorEntries, has).some(
      (entry) => entry.id === 'diagnostics',
    ),
    'settings directory exposes Diagnostics level to minimal diagnostics.manage holders',
  )

  for (const deviceGroupScoped of [false, true]) {
    const markup = renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'custom',
          ownerAuthority: false,
          deviceGroupScoped,
          sessionIdentity: {},
          capabilities: ['fleet.read', 'diagnostics.manage'],
        },
        createElement(MemoryRouter, null, createElement(DiagnosticsLevelPage)),
      ),
    )
    assert.match(
      markup,
      /<button(?![^>]*\sdisabled=)[^>]*>(?:<svg[\s\S]*?<\/svg>)?Set diagnostics levels<\/button>/u,
      `Set diagnostics levels stays enabled (scoped=${deviceGroupScoped})`,
    )
    assert.doesNotMatch(markup, /Required permission/u)
    assert.match(markup, /Current diagnostics levels/)
  }
})
