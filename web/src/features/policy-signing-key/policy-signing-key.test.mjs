import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/policy-signing-key/policy-signing-key-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/policy-signing-key/PolicySigningKeyPage.tsx',
)
const { consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const directory = await server.ssrLoadModule(
  '/src/features/settings-directory/settings-directory.ts',
)
test.after(async () => {
  await server.close()
})

const active = {
  epoch: 2,
  fingerprint: 'c'.repeat(64),
  state: 'active',
  createdAt: '2026-12-22T09:00:00Z',
  opens: true,
  macs: 1,
}
const retiring = {
  ...active,
  epoch: 1,
  fingerprint: 'a'.repeat(64),
  state: 'retiring',
  macs: 12,
}
const status = (keys, macsAbleToMove = 0) => ({
  format: 'brewmdm.policy-signing-key.v1',
  keys,
  macsAbleToMove,
})
const render = (value, more = {}) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(page.PolicySigningKeyView, {
        status: api.parseSigningKeys(value),
        canChange: true,
        busy: false,
        notice: null,
        failure: null,
        onAction: () => undefined,
        onDownload: () => undefined,
        ...more,
      }),
    ),
  )

test('the key page is a mounted Settings page an Owner can search for', () => {
  const path = '/settings/policy-signing-key'
  assert.equal(consoleRouteForPath(path)?.id, 'policy-signing-key')
  for (const query of ['signing key', 'rotate', 'wrapping key'])
    assert.ok(
      directory
        .matchingEntries(query, directory.editorEntries)
        .some(({ href }) => href === path),
      query,
    )
})

test('a reply that disagrees with itself or grows key material is refused', () => {
  assert.equal(api.parseSigningKeys(status([active, retiring])).keys.length, 2)
  for (const value of [
    { ...status([active]), format: 'other' },
    status([{ ...active, privateKey: 'x' }]),
    status([{ ...active, state: 'retired' }]),
    status([{ ...active, macs: -1 }]),
    status([active, { ...retiring, state: 'active' }]),
  ])
    assert.throws(() => api.parseSigningKeys(value))
})

test('until a device can follow, the page does not call a change a recovery', () => {
  const markup = render(status([active, { ...retiring, macs: 0 }]))
  assert.match(markup, /No enrolled device can move to a new key yet/u)
  assert.match(markup, /not yet a way to recover from a stolen key/u)
  assert.match(markup, />Change key<\/button>/u)
  assert.match(
    markup,
    /A Mac takes the new key only when its agent is uninstalled/u,
  )
  assert.match(markup, /Removing the Linux package preserves the old identity/u)
  assert.doesNotMatch(
    render(status([active], 4)),
    /No enrolled device can move|not yet a way/u,
  )
})

test('a key is stopped only when no enrolled device holds it', () => {
  const held = render(status([active, retiring]))
  assert.match(held, /View 12 devices/u)
  const readOnly = render(status([active, retiring]), { canChange: false })
  assert.match(readOnly, /12 devices still hold it/u)
  assert.doesNotMatch(readOnly, /View 12 devices/u)
  assert.match(held, /would freeze those devices on their last policy/u)
  assert.match(held, /To move a Mac agent to the new key, uninstall it/u)
  assert.match(held, /On Linux, retire the old record/u)
  assert.match(
    held,
    /To move only a script runner, give the Mac the current trust profile or pin file, or run <code>brewmdm-script-runner reset-trust<\/code>/u,
  )
  assert.match(held, /choose\s+Revoke device authority/u)
  assert.doesNotMatch(held, />Stop using this key<\/button>/u)
  const free = { ...retiring, macs: 0 }
  assert.match(
    render(status([active, free])),
    />Stop using this key<\/button>/u,
  )
  const retire = page.confirmation({ kind: 'retire', key: free }, 0)
  assert.equal(retire.impact.kind, 'irreversible')
  assert.equal(retire.typedConfirmation, undefined)
})

test('a reader without policy activation cannot change or retire a key', () => {
  const markup = render(status([active, { ...retiring, macs: 0 }]), {
    canChange: false,
  })
  assert.doesNotMatch(markup, />Change key<|>Stop using this key</u)
  assert.match(markup, />Download trust profile<\/button>/u)
  assert.doesNotMatch(render(status([])), /<button/u)
})

test('a key that does not open sends the Owner to the wrapping key first', () => {
  const markup = render(
    status([
      { ...active, opens: false },
      { ...retiring, opens: false },
    ]),
  )
  assert.match(markup, /Restore the right BREWMDM_POLICY_WRAPPING_KEY/u)
  assert.match(markup, />Replace lost key<\/button>/u)
  assert.doesNotMatch(markup, />Change key<|>Stop using this key</u)
  assert.match(markup, /Devices on every key that does not open/u)
  // Once no device holds it, a key can end whether or not it opens.
  assert.match(
    render(status([active, { ...retiring, opens: false, macs: 0 }])),
    />Stop using this key<\/button>/u,
  )
})

test('replacing a lost key says what stops and needs the number of devices typed', () => {
  // Every shut key counts: 1 device on the active key and 12 on the older one. A
  // key that opens and a stopped key do not.
  const leftBehind = page.macsLeftBehind([
    { ...active, epoch: 4, opens: false },
    { ...retiring, epoch: 3, opens: false },
    { ...retiring, epoch: 2, macs: 5 },
    { ...retiring, state: 'retired', opens: false, macs: 7 },
  ])
  const replace = page.confirmation(
    { kind: 'replace', key: active, leftBehind },
    0,
  )
  assert.equal(replace.typedConfirmation, '13')
  assert.match(replace.blastRadius, /13 devices left behind/u)
  assert.match(replace.impact.description, /On Linux, retire the old record/u)
  assert.match(
    replace.impact.description,
    /installs, removals, scripts and remote operations stop.*uninstall its agent, then enrol it again/u,
  )
  assert.match(
    page.confirmation({ kind: 'change', key: active }, 0).impact.description,
    /Take a backup now/u,
  )
})

test('each action sends only what the page showed', async () => {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  const calls = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic-csrf' }
  globalThis.fetch = async (path, init) => {
    calls.push([init.method, path, JSON.parse(init.body)])
    return Response.json({})
  }
  try {
    await api.policySigningKeyApi.change(2)
    await api.policySigningKeyApi.change(2, 1)
    await api.policySigningKeyApi.retire(1)
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
  const root = '/api/v1/policy/signing-key'
  assert.deepEqual(calls, [
    ['POST', `${root}/change`, { epoch: 2 }],
    ['POST', `${root}/change`, { epoch: 2, macsLeftBehind: 1 }],
    ['POST', `${root}/1/retire`, {}],
  ])
})

test('device pages must match the selected epoch and contain only public device fields', () => {
  const item = {
    id: '11111111-1111-4111-8111-111111111111',
    name: 'Lab',
    platform: 'macos',
    heldBy: 'script-runner',
  }
  const page = { epoch: 1, items: [item], nextCursor: null }
  assert.deepEqual(api.parseSigningKeyDevices(page, 1).items, [item])
  for (const bad of [
    { ...page, epoch: 2 },
    { ...page, items: [{ ...item, id: '../' }] },
    { ...page, items: [{ ...item, privateKey: 'unexpected' }] },
    { ...page, items: [{ ...item, heldBy: 'unrecognised' }] },
  ])
    assert.throws(() => api.parseSigningKeyDevices(bad, 1))
})
