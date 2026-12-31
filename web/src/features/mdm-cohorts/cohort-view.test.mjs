import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const view = await server.ssrLoadModule(
  '/src/features/mdm-cohorts/cohort-view.ts',
)
const { MDMCohortsPage } = await server.ssrLoadModule(
  '/src/features/mdm-cohorts/MDMCohortsPage.tsx',
)
const { CapabilityContext } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const json = async (path) =>
  JSON.parse(await readFile(new URL(path, import.meta.url), 'utf8'))
const choicesFixture = await json('./choices.fixture.json')
const previewFixture = await json('./preview.fixture.json')
const pageFixture = await json('./page.fixture.json')
test.after(() => server.close())

test('a workload is named by its source and role, never by an identifier', () => {
  const sources = [{ id: 'aaaa', name: 'Login window text' }]
  assert.deepEqual(view.sourceName(sources, 'aaaa'), {
    name: 'Login window text',
    listed: true,
  })
  assert.deepEqual(view.sourceName(sources, 'bbbb'), {
    name: 'Unlisted source',
    listed: false,
  })
  assert.equal(view.rolesLabel([]), 'All classified profiles')
  assert.equal(view.rolesLabel(['server']), 'Unattended server')
  assert.equal(view.kindLabel('update-policy'), 'Update policy')
})

test('group lists name known groups and count unlisted ones without showing identifiers', () => {
  const groups = [
    { id: 'g1', name: 'Engineering' },
    { id: 'g2', name: 'Sales' },
  ]
  assert.equal(view.groupNamesLabel(groups, []), 'None')
  assert.equal(
    view.groupNamesLabel(groups, ['g2', 'g1', 'g9']),
    'Sales, Engineering, 1 unlisted',
  )
})

test('exceptions read as counts of always-included and always-excluded devices', () => {
  assert.equal(view.exceptionsLabel({}), 'None')
  assert.equal(
    view.exceptionsLabel({ a: true, b: false, c: true }),
    '2 always included, 1 always excluded',
  )
})

test('count keys read as sentences', () => {
  assert.equal(view.countLabel('observationUnknown'), 'Observation unknown')
  assert.equal(view.countLabel('included'), 'Included')
  assert.equal(view.countLabel('deliveryFailed'), 'Delivery failed')
})

function findElement(node, predicate) {
  if (node === null || typeof node !== 'object') return null
  if (predicate(node)) return node
  if (Array.isArray(node)) {
    for (const child of node) {
      const found = findElement(child, predicate)
      if (found) return found
    }
    return null
  }
  return findElement(node.props?.children ?? null, predicate)
}

function mountCohortsPage(
  t,
  {
    role,
    ownerAuthority,
    capabilities = ['operations.read', 'operations.create', 'fleet.read'],
  },
) {
  const slots = []
  const effects = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const authority = {
    role,
    ownerAuthority,
    administrativeAuthority: ownerAuthority || role === 'admin',
    capabilities,
    hasCapability: (capability) => capabilities.includes(capability),
    sessionIdentity: {},
  }
  const sameDeps = (a, b) =>
    a !== undefined &&
    b !== undefined &&
    a.length === b.length &&
    a.every((value, index) => Object.is(value, b[index]))
  const render = () => {
    let hookIndex = 0
    const pendingEffects = []
    const previous = internals.H
    internals.H = {
      useState(initial) {
        const index = hookIndex++
        if (!(index in slots))
          slots[index] = typeof initial === 'function' ? initial() : initial
        return [
          slots[index],
          (next) => {
            slots[index] =
              typeof next === 'function' ? next(slots[index]) : next
          },
        ]
      },
      useRef(initial) {
        const index = hookIndex++
        if (!(index in slots)) slots[index] = { current: initial }
        return slots[index]
      },
      useMemo(factory, dependencies) {
        const index = hookIndex++
        const prev = slots[index]
        if (prev && sameDeps(prev.dependencies, dependencies)) return prev.value
        const value = factory()
        slots[index] = { value, dependencies }
        return value
      },
      useCallback(callback, dependencies) {
        const index = hookIndex++
        const prev = slots[index]
        if (prev && sameDeps(prev.dependencies, dependencies))
          return prev.callback
        slots[index] = { callback, dependencies }
        return callback
      },
      useContext(context) {
        return context === CapabilityContext ? authority : context._currentValue
      },
      useId() {
        return 'test-cohorts'
      },
      useLayoutEffect(effect, dependencies) {
        this.useEffect(effect, dependencies)
      },
      useEffect(effect, dependencies) {
        const index = hookIndex++
        const prev = effects[index]
        effects[index] = { dependencies, cleanup: prev?.cleanup }
        if (!prev || !sameDeps(prev.dependencies, dependencies))
          pendingEffects.push({ effect, index, prev })
      },
    }
    let output
    try {
      output = MDMCohortsPage()
    } finally {
      internals.H = previous
    }
    for (const pending of pendingEffects) {
      pending.prev?.cleanup?.()
      const cleanup = pending.effect()
      effects[pending.index].cleanup =
        typeof cleanup === 'function' ? cleanup : undefined
    }
    return output
  }
  t.after(() => {
    for (const entry of effects) entry?.cleanup?.()
  })
  return render
}

test('cohort profile-role table and audited override follow server ownerAuthority rather than role name', async (t) => {
  const unpublishablePreview = {
    ...previewFixture,
    counts: {
      ...previewFixture.counts,
      included: 0,
      unknown: 1,
    },
    publishable: false,
  }
  const previousDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })
  t.mock.method(globalThis, 'fetch', async (path) => {
    if (path === '/api/v1/mdm/cohorts/sources')
      return Response.json(choicesFixture)
    if (path === '/api/v1/mdm/cohorts/previews')
      return Response.json(unpublishablePreview)
    if (path === `/api/v1/mdm/cohorts/previews/${unpublishablePreview.id}`)
      return Response.json(pageFixture)
    return new Response(null, { status: 404 })
  })

  const renderFor = async (authority) => {
    const render = mountCohortsPage(t, authority)
    render()
    await setImmediate()
    const loadedTree = render()
    const listPage = findElement(
      loadedTree,
      (node) => typeof node.props?.create?.dialog === 'function',
    )
    assert.ok(listPage)
    const dialog = listPage.props.create.dialog({
      open: true,
      close: () => {},
    })
    dialog.props.onExisting(choicesFixture.workloads[0].id)
    const withWorkload = render()
    const withWorkloadListPage = findElement(
      withWorkload,
      (node) => typeof node.props?.create?.dialog === 'function',
    )
    assert.ok(withWorkloadListPage)
    const previewButton = findElement(
      withWorkloadListPage.props.toolbarActions,
      (node) => node.props?.children === 'Preview targets',
    )
    assert.ok(previewButton)
    previewButton.props.onClick()
    await setImmediate()
    await setImmediate()
    await setImmediate()
    await setImmediate()
    return renderToStaticMarkup(createElement(MemoryRouter, null, render()))
  }

  const nonAuthorityOwner = await renderFor({
    role: 'owner',
    ownerAuthority: false,
  })
  assert.doesNotMatch(nonAuthorityOwner, /Enrolment profile roles/)
  assert.doesNotMatch(nonAuthorityOwner, /Audited override reason/)
  assert.match(
    nonAuthorityOwner,
    /<button[^>]*disabled[^>]*>Publish desired revisions<\/button>/,
  )

  const customAuthority = await renderFor({
    role: 'custom',
    ownerAuthority: true,
  })
  assert.match(customAuthority, /Enrolment profile roles/)
  assert.match(customAuthority, /Audited override reason/)
})

test('assignment readers see published targets without being offered a proposal they cannot preview', async (t) => {
  const previousDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })
  let choices = choicesFixture
  t.mock.method(globalThis, 'fetch', async (path) => {
    assert.equal(path, '/api/v1/mdm/cohorts/sources')
    return Response.json(choices)
  })
  const read = async () => {
    const render = mountCohortsPage(t, {
      role: 'auditor',
      ownerAuthority: false,
      capabilities: ['operations.read', 'device-groups.read'],
    })
    render()
    await setImmediate()
    return renderToStaticMarkup(createElement(MemoryRouter, null, render()))
  }
  const populated = await read()
  assert.doesNotMatch(
    populated,
    /Add workload|Preview targets|Edit workload|Publish desired revisions/u,
  )
  assert.match(populated, /Published assignments/u)
  assert.match(populated, /com\.example\.cohort-http/u)
  assert.match(populated, /Unattended server/u)
  assert.match(populated, /href="\/devices\/groups"/u)
  choices = structuredClone(choicesFixture)
  choices.devices[0].name = 'Fixture desktop'
  choices.workloads[0].exceptions = { [choices.devices[0].id]: false }
  const exceptions = await read()
  assert.match(exceptions, /Fixture desktop · Always exclude/u)
  assert.doesNotMatch(exceptions, /Publish desired revisions/u)
  choices = { ...choicesFixture, workloads: [] }
  const empty = await read()
  assert.match(empty, /No published assignments/u)
  assert.doesNotMatch(empty, /Add a workload|Preview targets/u)
})

test('accepted publication survives an unavailable status read and consumes its preview', async (t) => {
  const accepted = await json('./accepted.fixture.json')
  const previousDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })
  let publications = 0
  t.mock.method(globalThis, 'fetch', async (path) => {
    if (path === '/api/v1/mdm/cohorts/sources')
      return Response.json(choicesFixture)
    if (path === '/api/v1/mdm/cohorts/previews')
      return Response.json(previewFixture)
    if (path === '/api/v1/mdm/cohorts/previews/' + previewFixture.id)
      return Response.json(pageFixture)
    if (
      path ===
      '/api/v1/mdm/cohorts/previews/' + previewFixture.id + '/publish'
    ) {
      publications++
      return Response.json(accepted)
    }
    return new Response(null, { status: 503 })
  })
  const render = mountCohortsPage(t, { role: 'custom', ownerAuthority: false })
  const list = () =>
    findElement(
      render(),
      (node) => typeof node.props?.create?.dialog === 'function',
    )
  render()
  await setImmediate()
  list()
    .props.create.dialog({ open: true, close: () => {} })
    .props.onExisting(choicesFixture.workloads[0].id)
  findElement(
    list().props.toolbarActions,
    (node) => node.props?.children === 'Preview targets',
  ).props.onClick()
  await setImmediate()
  findElement(
    render(),
    (node) => node.props?.children === 'Publish desired revisions',
  ).props.onClick()
  await setImmediate()
  const result = renderToStaticMarkup(
    createElement(MemoryRouter, null, render()),
  )
  assert.equal(publications, 1)
  assert.match(result, /Publication was accepted/u)
  assert.match(result, /Refresh reconciliation/u)
  assert.match(result, /Accepted rollout/u)
  assert.doesNotMatch(result, /Publish desired revisions/u)
})
