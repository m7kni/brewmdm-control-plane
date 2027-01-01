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
test.after(() => server.close())

const {
  enrolmentHubFallback,
  enrolmentHubTabs,
  preauthorisationsRedirect,
  toggledSelection,
  visibleEnrolmentHubTabs,
} = await server.ssrLoadModule('/src/features/enrolment-hub/enrolment-hub.ts')
const { EnrolmentHubPage } = await server.ssrLoadModule(
  '/src/features/enrolment-hub/EnrolmentHubPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  consoleRedirectForPath,
  consoleRouteForPath,
  consoleTitleForPath,
  settingsAccessRedirect,
} = await server.ssrLoadModule('/src/app/route-manifest.ts')

const ownerCapabilities = [
  'fleet.read',
  'device.approve',
  'identity.manage',
  'operations.read',
]
const readerCapabilities = ['fleet.read', 'operations.read']
const has = (capabilities) => (capability) => capabilities.includes(capability)
const ade = {
  list: () => new Promise(() => {}),
  detail: () => new Promise(() => {}),
  forDevice: () => new Promise(() => {}),
  forEnrolment: () => new Promise(() => {}),
}

function render(path, tab, capabilities, state) {
  const { pathname, search } = new URL(path, 'https://console.example.test')
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [{ pathname, search, state }] },
      createElement(
        CapabilityProvider,
        {
          capabilities,
          role: 'member',
          ownerAuthority: false,
          sessionIdentity: {},
        },
        createElement(EnrolmentHubPage, { tab, ade }),
      ),
    ),
  )
}

test('the enrolment hub has the Add a device flow and four lists, each gated by its session capability', () => {
  assert.deepEqual(
    enrolmentHubTabs.map(({ label, path }) => [label, path]),
    [
      ['Add a device', '/devices/enrolment'],
      ['MDM-only enrolments', '/devices/enrolment/mdm'],
      ['Automated', '/devices/enrolment/automated'],
      ['Move from another MDM', '/devices/enrolment/migration'],
      ['Pre-authorisations', '/devices/enrolment/pre-authorisations'],
    ],
  )
  assert.deepEqual(
    visibleEnrolmentHubTabs(has(ownerCapabilities)).map(({ id }) => id),
    ['claims', 'profiles', 'automated', 'migration', 'preauthorisations'],
  )
  assert.deepEqual(
    visibleEnrolmentHubTabs(has(readerCapabilities)).map(({ id }) => id),
    ['profiles', 'automated', 'migration'],
  )
  assert.equal(
    enrolmentHubFallback('claims', has(ownerCapabilities)),
    undefined,
  )
  assert.equal(
    enrolmentHubFallback('claims', has(readerCapabilities)),
    '/devices/enrolment/mdm',
  )
  assert.equal(
    enrolmentHubFallback('preauthorisations', has(readerCapabilities)),
    '/devices/enrolment/mdm',
  )
  assert.equal(enrolmentHubFallback('profiles', has([])), undefined)
})

test('old enrolment paths redirect to the matching page of Devices > Add a device', () => {
  for (const [from, to, label] of [
    ['/fleet/enrollment', '/devices/enrolment', 'Add a device'],
    ['/fleet/mdm-enrolments', '/devices/enrolment/mdm', 'MDM-only enrolments'],
    ['/fleet/ade-devices', '/devices/enrolment/automated', 'Automated'],
  ]) {
    assert.equal(consoleRedirectForPath(from), to)
    const route = consoleRouteForPath(to)
    assert.equal(route.tab, route.id)
    assert.equal(route.navigation, true)
    assert.equal(consoleTitleForPath(to), `${label} - BrewMDM`)
  }
  const preauthorisations = consoleRouteForPath(
    '/devices/enrolment/pre-authorisations',
  )
  assert.equal(preauthorisations.id, 'enrolment-preauthorisations')
  assert.equal(preauthorisations.tab, 'enrolment-preauthorisations')
  assert.equal(preauthorisations.navigation, true)
  assert.equal(preauthorisations.capability, 'device.approve')
  assert.equal(
    consoleRedirectForPath('/devices/enrolment/pre-authorisations'),
    undefined,
  )
  // The ADE record opened from Automated keeps its task tab current.
  assert.equal(
    consoleRouteForPath('/devices/automated/QUNUSVZF').tab,
    'ade-devices',
  )
})

test('old Access authorisation links redirect to Pre-authorisations and keep other parameters', () => {
  assert.equal(
    preauthorisationsRedirect('/access', '?tab=authorisations'),
    '/devices/enrolment/pre-authorisations',
  )
  assert.equal(
    preauthorisationsRedirect('/settings', '?usersSearch=a&tab=authorisations'),
    '/devices/enrolment/pre-authorisations?usersSearch=a',
  )
  assert.equal(preauthorisationsRedirect('/settings', '?tab=people'), undefined)
  assert.equal(preauthorisationsRedirect('/settings', ''), undefined)
  assert.equal(
    preauthorisationsRedirect('/devices', '?tab=authorisations'),
    undefined,
  )
  // Settings hosts People and roles at /settings/people; its old tab link and
  // the router's case and trailing-slash tolerance reach the sub-tab too.
  assert.equal(
    preauthorisationsRedirect('/settings/people', '?tab=authorisations&x=1'),
    '/devices/enrolment/pre-authorisations?x=1',
  )
  assert.equal(
    preauthorisationsRedirect('/Settings/', '?tab=authorisations'),
    '/devices/enrolment/pre-authorisations',
  )
  assert.equal(
    preauthorisationsRedirect('/settings/people', '?tab=roles'),
    undefined,
  )
  // Settings no longer sends the Authorisations tab to People and roles.
  assert.equal(
    settingsAccessRedirect('/settings', '?tab=authorisations'),
    undefined,
  )
})

test('the link manager resolves on the enrolment route for Admin without opening Owner methods', () => {
  const path = '/devices/enrolment/mdm?view=links'
  assert.equal(consoleRouteForPath(path.split('?')[0]).capability, 'fleet.read')
  const admin = render(path, 'profiles', [
    ...readerCapabilities,
    'mdm.enrolment-links.manage',
  ])
  assert.match(admin, /<h1[^>]*>Enrolment links<\/h1>/)
  assert.match(admin, /name="expiryPreset"/)
  assert.match(admin, /value="custom"/)
  assert.match(admin, /name="maxUses"/)
  assert.match(admin, /name="requireSignIn"/)
  assert.doesNotMatch(
    admin,
    /Download macOS enrolment profile|Waiting for approval/,
  )

  const reader = render(path, 'profiles', readerCapabilities)
  assert.match(reader, /<h1[^>]*>MDM-only enrolments<\/h1>/)
  assert.doesNotMatch(reader, /Create enrolment link/)
})

test('selection toggles return a new set', () => {
  const empty = new Set()
  const one = toggledSelection(empty, 'a', true)
  assert.deepEqual([...one], ['a'])
  assert.equal(empty.size, 0)
  assert.deepEqual([...toggledSelection(one, 'a', false)], [])
})

test('the MDM-only enrolments list keeps its own actions without repeating the Devices menu', () => {
  const markup = render('/devices/enrolment/mdm', 'profiles', ownerCapabilities)
  assert.match(markup, /<h1[^>]*>MDM-only enrolments<\/h1>/)
  assert.doesNotMatch(markup, /aria-label="Enrolment sections"/)
  assert.doesNotMatch(
    markup,
    /href="\/devices\/enrolment"[^>]*>Back to Add a device</,
  )
  const actions = markup.slice(
    markup.indexOf('aria-label="MDM-only enrolment actions"'),
  )
  assert.notEqual(actions, markup)
  // Downloading a profile belongs to Add a device, so the list carries none.
  assert.doesNotMatch(markup, /Download (macOS|iPhone\/iPad) enrolment profile/)
  assert.doesNotMatch(
    actions,
    /href="\/devices\/enrolment"[^>]*>[^<]*Add a device</,
  )
  assert.ok(actions.indexOf('Retire inactive enrolments') >= 0)
  assert.ok(actions.indexOf('Refused re-enrolments') >= 0)
})

test('returning from enrolment work restores the Add a device selection', () => {
  const state = { addDeviceSearch: '?platform=mac&method=automated' }
  const markup = render(
    '/devices/enrolment/automated',
    'automated',
    ownerCapabilities,
    state,
  )
  assert.match(
    markup,
    /href="\/devices\/enrolment\?platform=mac&amp;method=automated"[^>]*>Back to Add a device/,
  )
})

test('a fleet reader gets the list pages its capabilities open and no Owner actions', () => {
  const markup = render(
    '/devices/enrolment/mdm',
    'profiles',
    readerCapabilities,
  )
  assert.match(markup, /<h1[^>]*>MDM-only enrolments<\/h1>/)
  assert.doesNotMatch(markup, /Download (macOS|iPhone\/iPad) enrolment profile/)
  assert.doesNotMatch(markup, />Retire inactive enrolments</)
  // Add a device needs device.approve; a reader would be bounced straight back.
  assert.doesNotMatch(markup, /href="\/devices\/enrolment"/)
  assert.doesNotMatch(markup, /Add a device/)
})

test('a fleet reader sees no way back to Add a device on the Automated list', () => {
  const markup = render(
    '/devices/enrolment/automated',
    'automated',
    readerCapabilities,
  )
  assert.match(markup, /<h1[^>]*>Automated<\/h1>/)
  assert.doesNotMatch(markup, /href="\/devices\/enrolment"/)
  assert.doesNotMatch(markup, /Back to Add a device/)
})

test('the Add a device root is the flow and says nothing about Mac claims until Agent is chosen', () => {
  const markup = render('/devices/enrolment', 'claims', ownerCapabilities)
  assert.match(markup, /<h1[^>]*>Add a device<\/h1>/)
  assert.doesNotMatch(markup, /aria-label="Enrolment sections"/)
  assert.doesNotMatch(markup, /Macs that completed enrolment proof/)
})

test('Pre-authorisations is a list page behind Add a device', () => {
  const markup = render(
    '/devices/enrolment/pre-authorisations',
    'preauthorisations',
    ownerCapabilities,
  )
  assert.match(markup, /<h1[^>]*>Pre-authorisations<\/h1>/)
  assert.doesNotMatch(
    markup,
    /href="\/devices\/enrolment"[^>]*>Back to Add a device</,
  )
})

test('Automated leads with the list and exposes token guidance through page help', () => {
  const markup = render(
    '/devices/enrolment/automated',
    'automated',
    ownerCapabilities,
  )
  assert.match(markup, /<h1[^>]*>Automated<\/h1>/)
  // The list is one ListPage under the h1: no second ADE devices heading.
  assert.doesNotMatch(markup, /<h2[^>]*>ADE devices<\/h2>/)
  assert.match(markup, /console-list-page__collection/)
  assert.match(markup, /About this page/)
  assert.match(markup, /Devices from the last local ADE sync\./)
  assert.doesNotMatch(markup, /Connecting an ADE server token/)
  // The ADE browser fixture opens About and checks the deferred guidance.
})
