import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { Children, createElement, Fragment, isValidElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter, Route, Routes } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { applyAppearance, readStoredAppearance, storeAppearance, SectionTabs } =
  await server.ssrLoadModule('/src/app/Navigation.tsx')
const { Breadcrumbs, shellBreadcrumbs } = await server.ssrLoadModule(
  '/src/app/Navigation.tsx',
)
const { AppShell, shellSavedViews } = await server.ssrLoadModule(
  '/src/app/AppShell.tsx',
)
const {
  DismissibleHealthStrip,
  HealthPill,
  HealthStrip,
  dismissalEnds,
  nextDismissedKey,
  healthStripKey,
  eligibleHealthSources,
  nodeHealthConditions,
} = await server.ssrLoadModule('/src/app/HealthBanner.tsx')
const { NotFoundPage } = await server.ssrLoadModule('/src/app/NotFoundPage.tsx')
const { CapabilityProvider, capabilityKeys } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  complianceDeviceRedirect,
  consoleTitleForPath,
  consoleRoutes,
  consoleSections,
  consoleRouteVisible,
  firstAccessibleRoute,
  consoleRedirectForPath,
  settingsAccessRedirect,
} = await server.ssrLoadModule('/src/app/route-manifest.ts')

test.after(async () => {
  await server.close()
})

test('the rail exposes seven operator sections over the stable route families', async () => {
  assert.deepEqual(
    [...consoleSections],
    [
      'Overview',
      'Devices',
      'Enrolment',
      'Library',
      'Software',
      'Compliance',
      'Activity',
      'Settings',
    ],
  )
  const { shellNavigation } = await server.ssrLoadModule(
    '/src/app/AppShell.tsx',
  )
  const nav = shellNavigation('/library/configuration/new', () => true)
  assert.deepEqual(
    nav.map(({ label, href }) => [label, href]),
    [
      ['Home', '/'],
      ['Devices', '/devices'],
      ['Configuration', '/library'],
      ['Software', '/software'],
      ['Security', '/compliance'],
      ['Activity', '/activity'],
      ['Settings', '/settings'],
    ],
  )
  assert.equal(nav.find(({ label }) => label === 'Configuration').active, true)
  const restricted = shellNavigation('/settings/system', () => false)
  assert.deepEqual(
    restricted.map(({ label, href }) => [label, href]),
    [['Settings', '/settings']],
  )
})

test('console landing follows the first permitted sidebar destination', async () => {
  const { shellNavigation } = await server.ssrLoadModule(
    '/src/app/AppShell.tsx',
  )
  const dashboard = consoleRoutes.find(({ id }) => id === 'dashboard')
  for (const [fleet, scoped, destination] of [
    [[], ['operations.read'], '/activity'],
    [['policy.read'], [], '/software/admission'],
    [['policy.read', 'operations.read'], [], '/software/admission'],
    [['access.read'], [], '/settings'],
    [['policy.read'], ['fleet.read'], '/devices'],
    [['fleet.read'], ['operations.read'], '/'],
    [[], [], undefined],
  ]) {
    const limited = fleet.length === 0
    const permits = (key, scope) =>
      fleet.includes(key) || (scope !== 'fleet' && scoped.includes(key))
    assert.equal(
      consoleRouteVisible(dashboard, permits, limited),
      destination === '/',
    )
    assert.equal(shellNavigation('/', permits, limited)[0]?.href, destination)
    assert.equal(firstAccessibleRoute(permits, limited), destination)
  }
  const operationsOnly = (capability) => capability === 'operations.read'
  assert.equal(
    shellNavigation('/', operationsOnly)[0]?.href,
    '/settings/third-party-patcher',
  )
  assert.equal(firstAccessibleRoute(operationsOnly), '/compliance/os-updates')
  assert.equal(
    firstAccessibleRoute(() => false, false),
    undefined,
  )
})

test('Software links to upgrade safety only with the policy activation capability', () => {
  const destination = '/software/upgrade-safety'
  const route = consoleRoutes.find(({ path }) => path === destination)
  assert.equal(route?.section, 'Software')
  for (const [role, ownerAuthority, capabilities, visible] of [
    ['owner', true, ['fleet.read', 'policy.activate'], true],
    ['admin', false, ['fleet.read'], false],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/software'] },
        createElement(
          CapabilityProvider,
          {
            role,
            ownerAuthority,
            sessionIdentity: {},
            capabilities,
          },
          createElement(SectionTabs),
        ),
      ),
    )
    assert.equal(markup.includes(`href="${destination}"`), visible)
  }
})

test('Updates retains the granted patch report address', () => {
  for (const mayReadReports of [true, false]) {
    const markup = renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: mayReadReports
            ? ['fleet.read', 'reports.read']
            : ['fleet.read'],
        },
        createElement(SectionTabs),
      ),
      '/software',
    )
    assert.match(markup, /aria-label="Software navigation"/u)
    if (mayReadReports) {
      assert.match(
        markup,
        /<a\b[^>]*href="\/software\/patch-report"[^>]*>Updates<\/a>/u,
      )
    } else {
      assert.doesNotMatch(markup, /href="\/software\/patch-report"/u)
    }
  }
})

test('Activity marks only the destination for the matched route as current', () => {
  for (const [pathname, destination] of [
    ['/activity/exports', '/activity/exports'],
    ['/activity', '/activity'],
    ['/activity/operations/22222222-2222-4222-8222-222222222222', '/activity'],
    ['/activity/ubuntu-security-updates', '/activity/ubuntu-security-updates'],
    [
      '/activity/ubuntu-security-updates/66666666-6666-4666-8666-666666666666',
      '/activity/ubuntu-security-updates',
    ],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [pathname] },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities: ['operations.read', 'fleet.read'],
          },
          createElement(SectionTabs),
        ),
      ),
    )
    const links = [...markup.matchAll(/<a\b([^>]*)>/gu)]
    assert.deepEqual(
      links.map(([, attrs]) => attrs.match(/\bhref="([^"]+)"/u)?.[1]),
      pathname.startsWith('/activity/ubuntu')
        ? [
            '/compliance',
            '/compliance/device-posture',
            '/compliance/os-updates',
            '/activity/ubuntu-security-updates',
            '/compliance/benchmarks',
            '/compliance/device-posture#posture-group-exceptions',
          ]
        : [
            '/activity',
            '/activity/exports',
            '/activity?state=completed-with-failures',
          ],
      pathname,
    )
    assert.deepEqual(
      links
        .filter(([, attrs]) => /\baria-current="page"/u.test(attrs))
        .map(([, attrs]) => attrs.match(/\bhref="([^"]+)"/u)?.[1]),
      [destination],
      pathname,
    )
  }
})

test('section tabs follow the matched destination, not URL prefixes', () => {
  const deviceId = '11111111-1111-4111-8111-111111111111'
  for (const [pathname, capabilities, expected] of [
    ['/settings/people', ['access.read'], ['/settings/people']],
    [
      '/settings/service-certificates',
      ['endpoint-secrets.manage'],
      ['/settings/service-certificates'],
    ],
    // A deep link and its children must name the same visible parent.
    ['/settings/system', capabilityKeys, ['/settings/system']],
    ['/settings/remediation', capabilityKeys, ['/settings/remediation']],
    ['/devices/users', capabilityKeys, ['/devices/users']],
    [`/devices/users/${deviceId}`, capabilityKeys, ['/devices/users']],
    ['/devices/users', ['fleet.read'], []],
    ['/library/apps', ['fleet.read'], ['/library/apps']],
    ['/devices', ['fleet.read', 'device-groups.read'], ['/devices']],
    [
      '/devices/groups',
      ['fleet.read', 'device-groups.read'],
      ['/devices/groups'],
    ],
    [
      `/devices/groups/${deviceId}`,
      ['fleet.read', 'device-groups.read'],
      ['/devices/groups'],
    ],
    ['/devices/attributes', capabilityKeys, ['/devices/attributes']],
    // Record routes have their own tab strip. A static sibling, such as
    // Attributes, still resolves its section destination.
    [`/devices/${deviceId}`, ['fleet.read'], ['/devices']],
    [`/devices/enrolments/${deviceId}`, ['fleet.read'], ['/devices']],
    [
      '/devices/automated/QUNUSVZF',
      ['fleet.read', 'device.approve'],
      ['/devices/enrolment/automated'],
    ],
    [
      '/devices/automated/QUNUSVZF',
      ['fleet.read'],
      ['/devices/enrolment/automated'],
    ],
    [
      '/devices/enrolment/automated/profiles',
      ['fleet.read'],
      ['/devices/enrolment/automated'],
    ],
    [
      `/devices/enrolment/migration/${deviceId}`,
      ['fleet.read'],
      ['/devices/enrolment/migration'],
    ],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [pathname] },
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(SectionTabs),
        ),
      ),
    )
    const current = [...markup.matchAll(/<a\b([^>]*)>/gu)]
      .filter(([, attrs]) => /\baria-current="page"/u.test(attrs))
      .map(([, attrs]) => attrs.match(/\bhref="([^"]+)"/u)?.[1])
    assert.deepEqual(current, expected, pathname)
  }
})

test('Settings keeps every destination in order even on a deep link', () => {
  for (const pathname of ['/settings', '/settings/system']) {
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [pathname] },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities: [
              'access.read',
              'notifications.manage',
              'governance.read',
              'endpoint-secrets.manage',
              'diagnostics.manage',
              'device.approve',
            ],
          },
          createElement(SectionTabs),
        ),
      ),
    )
    const primary = markup
    assert.deepEqual(
      [...primary.matchAll(/<a [^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/gu)].map(
        ([, href, label]) => [label, href],
      ),
      [
        ['Setup', '/settings'],
        ['Organisation', '/settings/organisation'],
        ['Service certificates', '/settings/service-certificates'],
        ['Enrolment identity issuer', '/settings/enrolment-identity-issuer'],
        ['Apps and Books', '/settings/apps-and-books'],
        ['Push certificate', '/settings/mdm-onboarding'],
        ['All settings', '/settings/all'],
        ['Features', '/settings/features'],
        ['Notifications', '/settings/notifications'],
        ['People and roles', '/settings/people'],
        ['Authentication', '/settings/authentication'],
        ['API tokens', '/settings/api-tokens'],
        ['Governance', '/settings/governance'],
        ['Secrets', '/settings/secrets'],
        ['System', '/settings/system'],
        ['Diagnostics', '/settings/diagnostics'],
      ],
      pathname,
    )
    assert.doesNotMatch(markup, />More</u)
    assert.match(markup, />Push certificate</u)
    assert.match(markup, />Service certificates</u)
  }
  const settingsTabs = consoleRoutes
    .filter(
      (route) =>
        route.section === 'Settings' && route.navigation && route.tab !== null,
    )
    .map((route) => route.label)
  assert.deepEqual(settingsTabs, [
    'Setup',
    'All settings',
    'Features',
    'People and roles',
    'Authentication',
    'API tokens',
    'Notifications',
    'Governance',
    'Secrets',
    'Diagnostics',
    'System',
  ])
  for (const path of [
    '/settings/mdm-onboarding',
    '/settings/service-certificates',
    '/settings/enrolment-identity-issuer',
    '/settings/policy-signing-key',
    '/settings/apps-and-books',
  ])
    assert.equal(
      consoleRoutes.find((route) => route.path === path).tab,
      'settings-setup',
    )
})

test('saved Access links reach the Settings tab that now hosts their section', () => {
  assert.equal(consoleRedirectForPath('/access'), '/settings/people')
  assert.equal(
    settingsAccessRedirect(
      '/settings',
      '?tab=invitations&invitationsStatus=expired',
    ),
    '/settings/people?tab=invitations&invitationsStatus=expired',
  )
  assert.equal(
    settingsAccessRedirect('/settings/people', '?tab=api-tokens'),
    '/settings/api-tokens',
  )
  assert.equal(
    settingsAccessRedirect('/settings', '?tab=authentication&x=1'),
    '/settings/authentication?x=1',
  )
  assert.equal(settingsAccessRedirect('/settings', ''), undefined)
  // Inherited object members are not tabs: they fall back to the page itself.
  for (const tab of ['toString', '__proto__', 'constructor', 'hasOwnProperty'])
    for (const pathname of ['/settings', '/settings/people'])
      assert.equal(
        settingsAccessRedirect(pathname, `?tab=${tab}`),
        undefined,
        `${pathname}?tab=${tab}`,
      )
  assert.equal(
    settingsAccessRedirect('/settings/people', '?tab=roles'),
    undefined,
  )
  assert.equal(
    settingsAccessRedirect('/settings/system', '?tab=people'),
    undefined,
  )
})

test('saved Access links redirect whatever the trailing slash or letter case', () => {
  // The router matches /settings/ and /Settings as /settings, so must the redirect.
  assert.equal(
    settingsAccessRedirect('/settings/', '?tab=roles'),
    '/settings/people?tab=roles',
  )
  assert.equal(
    settingsAccessRedirect('/Settings', '?tab=api-tokens'),
    '/settings/api-tokens',
  )
  assert.equal(
    settingsAccessRedirect('/settings/people/', '?tab=authentication&x=1'),
    '/settings/authentication?x=1',
  )
  assert.equal(
    settingsAccessRedirect('/SETTINGS/People', '?tab=api-tokens'),
    '/settings/api-tokens',
  )
  assert.equal(
    settingsAccessRedirect('/settings/people/', '?tab=roles'),
    undefined,
  )
  assert.equal(
    settingsAccessRedirect('/settings/system/', '?tab=people'),
    undefined,
  )
})

test('Software exposes every permitted destination directly', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/software'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [
            'fleet.read',
            'vulnerabilities.read',
            'brew-configuration.read',
            'policy.read',
            'catalogue.requests.read',
          ],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.doesNotMatch(markup, />More</u)
  assert.match(markup, /href="\/software\/policy-terms"/u)
  assert.ok([...markup.matchAll(/<a /gu)].length > 7)
})

test('declaration diagnostics keeps Configuration active for all four read roles without a duplicate tab', () => {
  for (const [role, ownerAuthority] of [
    ['owner', true],
    ['admin', false],
    ['operator', false],
    ['auditor', false],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/library/declarations'] },
        createElement(
          CapabilityProvider,
          {
            role,
            ownerAuthority,
            sessionIdentity: {},
            capabilities: ['fleet.read', 'operations.read', 'device.approve'],
          },
          createElement('div', null, createElement(SectionTabs)),
        ),
      ),
    )
    const current = [...markup.matchAll(/<a\b([^>]*)>([^<]+)<\/a>/gu)]
      .filter(([, attrs]) => /\baria-current="page"/u.test(attrs))
      .map(([, attrs, label]) => [attrs.match(/\bhref="([^"]+)"/u)?.[1], label])
    assert.deepEqual(current, [['/library', 'Profiles and declarations']], role)
    assert.doesNotMatch(
      markup,
      /href="\/library\/declarations"|>Declarations<\/a>/u,
    )
    assert.match(markup, /href="\/library"/u)
    assert.doesNotMatch(markup, /href="\/library\/apps"/u)
  }
  assert.equal(
    consoleTitleForPath('/library/declarations'),
    'Declarations - BrewMDM',
  )
  const declaration = consoleRoutes.find(
    (route) => route.id === 'mdm-declarations',
  )
  assert.equal(
    consoleRedirectForPath('/fleet/mdm-declarations'),
    '/library/declarations',
  )
  assert.deepEqual(
    shellBreadcrumbs('/library/declarations', () => true),
    [
      { label: 'Configuration', href: '/library' },
      { label: 'Profiles and declarations', href: '/library' },
      { label: 'Declarations', href: null },
    ],
  )
  assert.equal(declaration.capability, 'fleet.read')
  assert.equal(declaration.section, 'Library')
})

test('Apps is reachable from Software navigation with the existing fleet read grant', () => {
  const apps = consoleRoutes.find((route) => route.id === 'mdm-apps-catalogue')
  assert.equal(apps.path, '/library/apps')
  assert.equal(apps.navigation, true)
  assert.equal(apps.section, 'Software')
  assert.equal(apps.capability, 'fleet.read')
  assert.equal(consoleTitleForPath('/library/apps'), 'Apps - BrewMDM')
  const markup = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/library/apps'] },
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(SectionTabs),
        ),
      ),
    )
  const granted = markup(['fleet.read', 'operations.read'])
  assert.match(
    granted,
    /href="\/library\/apps"[^>]*aria-current="page"|aria-current="page"[^>]*href="\/library\/apps"/u,
  )
  assert.match(granted, />Catalogue<\/a>/u)
  assert.ok(!markup(['operations.read']).includes('/library/apps'))
})

test('Enrolment exposes work according to the session grants', () => {
  const markup = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/devices/enrolment/mdm'] },
        createElement(
          CapabilityProvider,
          {
            role: 'member',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(SectionTabs),
        ),
      ),
    )
  const reader = markup(['fleet.read'])
  const approver = markup(['fleet.read', 'device.approve'])
  for (const html of [reader, approver]) {
    assert.match(html, /href="\/devices\/enrolment\/automated"/u)
    assert.match(html, /href="\/devices\/enrolment\/mdm"/u)
    assert.match(html, /href="\/devices\/enrolment\/migration"/u)
  }
  for (const path of [
    '/devices/enrolment',
    '/devices/enrolment/pre-authorisations',
  ]) {
    assert.ok(approver.includes(`href="${path}"`), path)
    assert.ok(!reader.includes(`href="${path}"`), path)
  }
})

test('a session without the read capability has no declarations navigation entry', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/library/configuration/import'] },
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['operations.read'],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.ok(!markup.includes('/library/declarations'))
  assert.ok(!markup.includes('/library/configuration/import'))
})

const condition = (id) => ({
  id,
  message: `${id} needs attention.`,
  href: '/settings/system',
})

function renderInRouter(element, path = '/') {
  return renderToStaticMarkup(
    createElement(MemoryRouter, { initialEntries: [path] }, element),
  )
}

function healthStorage(initial) {
  const values = new Map(initial)
  return {
    getItem: (name) => values.get(name) ?? null,
    setItem: (name, value) => values.set(name, value),
    removeItem: (name) => values.delete(name),
  }
}

test('the signed-in shell renders no Sign in text', () => {
  // The shell reads the stored appearance while rendering; give it a browser
  // that has one, and remove it afterwards so no other test sees a window.
  globalThis.window = { localStorage: storage(), sessionStorage: storage() }
  let markup
  try {
    markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/devices'] },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities: ['fleet.read', 'device-groups.read'],
          },
          createElement(AppShell),
        ),
      ),
    )
  } finally {
    delete globalThis.window
  }
  assert.match(markup, /console-v2-shell/u)
  assert.doesNotMatch(markup, /Sign in/iu)
})

test('the shell supplies one title below the navigation when the outlet has none', () => {
  globalThis.window = { localStorage: storage(), sessionStorage: storage() }
  let markup
  try {
    markup = renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(
          Routes,
          null,
          createElement(
            Route,
            { element: createElement(AppShell) },
            createElement(Route, {
              path: '/devices',
              element: createElement('p', null, 'Fleet results unavailable'),
            }),
          ),
        ),
      ),
      '/devices',
    )
  } finally {
    delete globalThis.window
  }
  assert.equal([...markup.matchAll(/<h1\b[^>]*>All devices<\/h1>/gu)].length, 1)
  assert.match(
    markup,
    /aria-label="Devices navigation".*All devices<\/h1>.*Fleet results unavailable/u,
  )
})

test('Apps and Books keeps one heading with its location controls across permissions', async () => {
  const { AppsBooksSetupPage } = await server.ssrLoadModule(
    '/src/features/mdm-apps-locations/AppsBooksSetupPage.tsx',
  )
  const path = '/settings/apps-and-books'
  globalThis.window = { localStorage: storage(), sessionStorage: storage() }
  try {
    for (const owner of [true, false]) {
      const markup = renderInRouter(
        createElement(
          CapabilityProvider,
          {
            role: owner ? 'owner' : 'auditor',
            ownerAuthority: owner,
            sessionIdentity: {},
            capabilities: owner ? ['device.approve'] : [],
          },
          createElement(
            Routes,
            null,
            createElement(
              Route,
              { element: createElement(AppShell) },
              createElement(Route, {
                path,
                element: createElement(AppsBooksSetupPage, { api: {} }),
              }),
            ),
          ),
        ),
        path,
      )
      assert.equal([...markup.matchAll(/<h1\b/gu)].length, 1)
      assert.match(
        markup,
        /<h1\b[^>]*>Apps and Books<\/h1>.*Search locations/su,
      )
    }
  } finally {
    delete globalThis.window
  }
})

test('Fleet shortcuts appear in the rail only under Devices', () => {
  const granted = () => true
  const labels = (pathname, hasCapability = granted) =>
    shellSavedViews(pathname, hasCapability).map(({ label }) => label)
  assert.deepEqual(labels('/devices'), [
    'Stale devices',
    'Policy deviations',
    'Retired',
  ])
  assert.deepEqual(labels('/devices/groups'), [
    'Stale devices',
    'Policy deviations',
    'Retired',
  ])
  for (const pathname of [
    '/',
    '/library',
    '/software',
    '/compliance',
    '/activity',
    '/settings',
  ])
    assert.deepEqual(labels(pathname), [], pathname)
  assert.deepEqual(
    labels('/devices', () => false),
    [],
  )
})

test('a record page breadcrumb names its section and record, never Fleet', () => {
  const trail = (pathname) =>
    shellBreadcrumbs(pathname, () => true).map(({ label, href }) => [
      label,
      href,
    ])
  assert.deepEqual(trail('/devices/11111111-1111-4111-8111-111111111111'), [
    ['Devices', '/devices'],
    ['All devices', '/devices'],
    ['Device detail', null],
  ])
  assert.deepEqual(
    trail('/devices/enrolments/11111111-1111-4111-8111-111111111111'),
    [
      ['Devices', '/devices'],
      ['All devices', '/devices'],
      ['MDM device enrolment', null],
    ],
  )
  assert.deepEqual(trail('/devices/automated/QUNUSVZF'), [
    ['Devices', '/devices'],
    ['Add devices', '/devices/enrolment'],
    ['ADE device', null],
  ])
  // A destination page and the dashboard have no trail: the tab strip says
  // where they are.
  assert.deepEqual(trail('/devices'), [])
  assert.deepEqual(trail('/'), [])
  for (const route of consoleRoutes) {
    for (const [label] of trail(route.testPath))
      assert.doesNotMatch(label, /fleet/iu, route.id)
  }
  const markup = renderInRouter(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['fleet.read'],
      },
      createElement(Breadcrumbs),
    ),
    '/devices/11111111-1111-4111-8111-111111111111',
  )
  assert.match(markup, /aria-label="Breadcrumb"/u)
  assert.match(markup, /<span aria-current="page">Device detail<\/span>/u)
  assert.doesNotMatch(markup, /Fleet/u)
})

test('the loaded device name replaces only the final crumb and keeps task navigation available', () => {
  const chrome = (entry) =>
    renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['fleet.read', 'device-groups.read'],
        },
        createElement(
          Fragment,
          null,
          createElement(Breadcrumbs, { recordTitle: 'Fixture short name' }),
          createElement(SectionTabs),
        ),
      ),
      entry,
    )
  const id = '11111111-1111-4111-8111-111111111111'
  for (const path of [
    `/devices/${id}`,
    `/devices/enrolments/${id}`,
    '/devices/automated/QUNUSVZF',
  ]) {
    const markup = chrome(path)
    assert.match(
      markup,
      /<span aria-current="page">Fixture short name<\/span>/u,
    )
    assert.match(markup, /aria-label="Devices navigation"/u)
  }
  for (const path of ['/devices', '/devices/groups', `/devices/groups/${id}`]) {
    const markup = chrome(path)
    assert.doesNotMatch(markup, /Fixture short name/u)
    assert.match(markup, /aria-label="Devices navigation"/u)
  }
})

test('the 404 page offers Back to devices', () => {
  for (const subject of ['page', 'endpoint']) {
    const markup = renderInRouter(createElement(NotFoundPage, { subject }))
    assert.match(markup, /href="\/devices"[^>]*>Back to devices</u)
    assert.doesNotMatch(markup, /Back to fleet/u)
  }
})

test('the top-bar health pill opens the alert list and links to System when healthy', () => {
  const healthy = renderInRouter(createElement(HealthPill, { conditions: [] }))
  assert.match(healthy, /href="\/settings\/system"/u)
  assert.match(healthy, />OK</u)
  assert.match(healthy, /aria-label="Platform health OK,/u)
  assert.doesNotMatch(healthy, /WARN|attention/u)

  const failing = renderInRouter(
    createElement(HealthPill, {
      conditions: [
        condition('maintenance:a'),
        condition('credential:tls-chain'),
      ],
    }),
  )
  assert.match(failing, /open alerts/u)
  assert.match(failing, /WARN/u)
  assert.match(failing, /2 need attention/u)
  assert.doesNotMatch(failing, /data-status="ok"|>OK</u)
  assert.match(failing, />WARN</u)
})

test('the health pill reserves OK for reads that all answered', () => {
  const checking = renderInRouter(
    createElement(HealthPill, { conditions: [], readState: 'checking' }),
  )
  assert.match(checking, />Checking</u)
  assert.match(checking, /data-status="queued"/u)
  assert.doesNotMatch(checking, /OK/u)
  const unavailable = renderInRouter(
    createElement(HealthPill, { conditions: [], readState: 'unavailable' }),
  )
  assert.match(unavailable, />Unavailable</u)
  assert.match(unavailable, /data-status="info"/u)
  assert.doesNotMatch(unavailable, /OK/u)
  // A failing condition outranks the read state.
  const failing = renderInRouter(
    createElement(HealthPill, {
      conditions: [condition('maintenance:a')],
      readState: 'unavailable',
    }),
  )
  assert.match(failing, /WARN/u)
  assert.match(failing, /1 needs attention/u)
  const checked = renderInRouter(
    createElement(HealthPill, { conditions: [], readState: 'checked' }),
  )
  assert.match(checked, /OK/u)
})

test('with no failing condition neither the strip nor a warning state renders', () => {
  assert.equal(
    renderInRouter(
      createElement(DismissibleHealthStrip, {
        conditions: [],
        storage: healthStorage(),
      }),
    ),
    '',
  )
  assert.equal(
    renderInRouter(createElement(HealthStrip, { conditions: [] })),
    '',
  )
})

test('the health strip has a dismiss control only when dismissal is handled', () => {
  const conditions = [condition('maintenance:a')]
  const plain = renderInRouter(createElement(HealthStrip, { conditions }))
  assert.doesNotMatch(plain, /Dismiss/u)
  const dismissible = renderInRouter(
    createElement(DismissibleHealthStrip, {
      conditions,
      storage: healthStorage(),
    }),
  )
  assert.match(dismissible, /Platform health needs attention/u)
  assert.match(dismissible, /<button[^>]*>Hide strip<\/button>/u)
})

test('routine notices stay in the header while blocking warnings and emergency actions stay separate', () => {
  const markup = renderInRouter(
    createElement(HealthStrip, {
      conditions: [
        condition('advisory:one'),
        condition('notification:two'),
        condition('nodes:check-in-refused'),
        {
          ...condition('emergency:three'),
          occurredAt: '2026-01-01T01:02:03.000Z',
        },
      ],
      onDismiss: () => {},
      onDismissEvents: () => {},
    }),
  )
  assert.match(markup, /nodes:check-in-refused needs attention/u)
  assert.doesNotMatch(markup, /advisory:one|notification:two|more warning/u)
  assert.match(markup, />Acknowledge alert</u)
  assert.match(markup, />Hide strip</u)
})

test('many emergency alerts share one row and acknowledge only the events shown', () => {
  const event = (index, occurredAt) => ({
    id: `emergency:${index.toString(16).padStart(64, '0')}`,
    message: 'Emergency access used to sign in.',
    href: `/activity/audit-export?eventId=11111111-1111-4111-8111-${String(index).padStart(12, '0')}`,
    occurredAt,
  })
  const latestTime = '2026-01-01T01:02:03.000Z'
  const latest = event(0, latestTime)
  const events = [
    latest,
    ...Array.from({ length: 63 }, (_, index) =>
      event(index + 1, '2026-01-01T01:02:02.000Z'),
    ),
  ]
  const dismissed = new Set()
  const strip = (items) =>
    HealthStrip({
      conditions: [
        condition('maintenance:a'),
        ...items.filter(({ id }) => !dismissed.has(id)),
      ],
      onDismissEvents: (ids) => {
        for (const id of ids) dismissed.add(id)
      },
    })

  const before = strip(events)
  const markup = renderInRouter(before)
  assert.equal(
    [...markup.matchAll(/<li>/gu)].length,
    2,
    'one emergency row alongside the maintenance row',
  )
  assert.equal(
    [...markup.matchAll(/>Open Audit log<\/a>/gu)].length,
    1,
    'one Audit link regardless of how many events are showing',
  )
  assert.match(markup, /64 emergency access events/u)
  assert.deepEqual(
    [...markup.matchAll(/<time\b[^>]*dateTime="([^"]+)"/gu)].map(
      ([, datetime]) => datetime,
    ),
    [latestTime],
  )
  assert.ok(markup.includes(`href="${latest.href}"`))

  function* buttons(element) {
    if (!isValidElement(element)) return
    if (element.type === 'button') yield element
    for (const child of Children.toArray(element.props.children))
      yield* buttons(child)
  }
  const controls = [...buttons(before)]
  assert.equal(controls.length, 1)
  controls[0].props.onClick()
  assert.deepEqual(dismissed, new Set(events.map(({ id }) => id)))
  const after = renderInRouter(strip(events))
  assert.doesNotMatch(after, /Open Audit log/u)
  assert.match(after, /maintenance:a needs attention/u)
  assert.doesNotMatch(after, /Open System settings/u)

  // Same time, different event: the refresh does not inherit the dismissal.
  const next = event(64, latestTime)
  const refreshed = renderInRouter(strip([next, ...events]))
  assert.match(refreshed, /1 emergency access event\./u)
  assert.ok(refreshed.includes(`href="${next.href}"`))
  assert.ok(!refreshed.includes(latest.href))
})

test('a dismissed health strip stays hidden until the set of failing conditions changes', () => {
  const first = [condition('maintenance:a'), condition('credential:tls-chain')]
  // The key is the set, not the order the sources answered in.
  assert.equal(healthStripKey(first), healthStripKey([...first].reverse()))
  const dismissed = healthStorage([
    ['brewmdm.platform-health.dismissed', healthStripKey(first)],
  ])
  const render = (conditions) =>
    renderInRouter(
      createElement(DismissibleHealthStrip, { conditions, storage: dismissed }),
    )
  assert.equal(render([...first].reverse()), '')
  assert.match(
    render([...first, condition('notification:b')]),
    /Platform health needs attention/u,
  )
  assert.match(render([condition('maintenance:a')]), /needs attention/u)
})

test('a dismissal survives the partial sets published while the first reads settle', () => {
  const full = [condition('maintenance:a'), condition('credential:tls-chain')]
  const dismissed = healthStorage([
    ['brewmdm.platform-health.dismissed', healthStripKey(full)],
  ])
  const render = (conditions, settled) =>
    renderInRouter(
      createElement(DismissibleHealthStrip, {
        conditions,
        settled,
        storage: dismissed,
      }),
    )
  // The first response carries only one of the dismissed conditions.
  assert.equal(render([full[0]], false), '')
  assert.equal(render(full, false), '')
  assert.equal(render(full, true), '')
  // A condition the dismissal never covered shows it again at once.
  assert.match(
    render([full[0], condition('maintenance:b')], false),
    /Platform health needs attention/u,
  )
  // Once settled, a smaller set is a real change.
  assert.match(render([full[0]], true), /Platform health needs attention/u)

  const key = healthStripKey(full)
  assert.equal(dismissalEnds(key, healthStripKey([full[0]]), false), false)
  assert.equal(dismissalEnds(key, healthStripKey([full[0]]), true), true)
  assert.equal(dismissalEnds(key, key, true), false)
  assert.equal(
    dismissalEnds(key, healthStripKey([...full, condition('x:y')]), false),
    true,
  )
})

test('a confirmed healthy interval ends a dismissal, an unread one does not', () => {
  const key = healthStripKey([condition('advisory:osv')])
  // Before every source has answered, no conditions is not yet healthy.
  assert.equal(dismissalEnds(key, '', false), false)
  assert.equal(nextDismissedKey(key, '', false), key)
  // Settled and empty is a healthy platform: the same failure recurring later
  // is a new incident and must show.
  assert.equal(dismissalEnds(key, '', true), true)
  assert.equal(nextDismissedKey(key, '', true), null)
  assert.equal(nextDismissedKey(null, '', true), null)
  assert.equal(nextDismissedKey(key, key, true), key)
})

function root() {
  const classes = new Set()
  const attributes = new Map()
  return {
    classList: {
      toggle(name, enabled) {
        if (enabled) classes.add(name)
        else classes.delete(name)
      },
      contains(name) {
        return classes.has(name)
      },
    },
    setAttribute(name, value) {
      attributes.set(name, value)
    },
    removeAttribute(name) {
      attributes.delete(name)
    },
    getAttribute(name) {
      return attributes.get(name) ?? null
    },
  }
}

function storage() {
  const values = new Map()
  return {
    getItem(name) {
      return values.get(name) ?? null
    },
    setItem(name, value) {
      values.set(name, value)
    },
  }
}

test('an explicit appearance projects one atomic root theme across every themed surface', () => {
  const documentElement = root()

  applyAppearance('light', documentElement, true)

  assert.equal(documentElement.classList.contains('dark'), false)
  assert.equal(documentElement.getAttribute('data-appearance'), 'light')
  assert.equal(documentElement.getAttribute('data-theme'), 'light')

  applyAppearance('dark', documentElement, false)

  assert.equal(documentElement.classList.contains('dark'), true)
  assert.equal(documentElement.getAttribute('data-appearance'), 'dark')
  assert.equal(documentElement.getAttribute('data-theme'), 'dark')
})

test('system appearance remains the fallback and follows a live OS change', () => {
  const documentElement = root()

  applyAppearance('system', documentElement, true)
  assert.equal(documentElement.classList.contains('dark'), true)
  assert.equal(documentElement.getAttribute('data-appearance'), null)
  assert.equal(documentElement.getAttribute('data-theme'), 'dark')

  applyAppearance('system', documentElement, false)
  assert.equal(documentElement.classList.contains('dark'), false)
  assert.equal(documentElement.getAttribute('data-appearance'), null)
  assert.equal(documentElement.getAttribute('data-theme'), 'light')
})

test('appearance selection persists for a reload or a newly opened tab', () => {
  const preferences = storage()

  assert.equal(readStoredAppearance(preferences), 'system')
  storeAppearance('dark', preferences)

  assert.equal(readStoredAppearance(preferences), 'dark')
})

test('Configuration is reachable from Library navigation with the builder read grant', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/library/configuration/new'] },
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement('div', null, createElement(SectionTabs)),
      ),
    ),
  )
  assert.match(
    markup,
    /href="\/library"[^>]*aria-current="page"[^>]*>Profiles and declarations<\/a>|aria-current="page"[^>]*href="\/library"[^>]*>Profiles and declarations<\/a>/u,
  )
  for (const id of [
    'mdm-configuration',
    'mdm-configuration-new',
    'mdm-configuration-detail',
    'mdm-configuration-edit',
  ]) {
    const route = consoleRoutes.find((candidate) => candidate.id === id)
    assert.equal(route.section, 'Library')
    assert.equal(route.capability, 'fleet.read')
    assert.equal(route.tab, 'mdm-configuration')
    assert.equal(route.navigation, id === 'mdm-configuration')
  }
  assert.equal(consoleTitleForPath('/library'), 'Configuration - BrewMDM')
})

test('Import sits under the Configuration tab and its trail reads Library, Configuration, Import', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/library/configuration/import'] },
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read', 'operations.read'],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.match(
    markup,
    /href="\/library"[^>]*aria-current="page"[^>]*>Profiles and declarations<\/a>|aria-current="page"[^>]*href="\/library"[^>]*>Profiles and declarations<\/a>/u,
  )
  assert.deepEqual(
    shellBreadcrumbs('/library/configuration/import', () => true).map(
      ({ label, href }) => [label, href],
    ),
    [
      ['Configuration', '/library'],
      ['Profiles and declarations', '/library'],
      ['Import', null],
    ],
  )
  assert.equal(
    consoleTitleForPath('/library/configuration/import'),
    'Import - BrewMDM',
  )
})

test('every page has one home, with at most seven primary tasks per section', async () => {
  const { tasks, taskViews, operatorHome, operatorSections } =
    await server.ssrLoadModule('/src/app/operator-navigation.ts')
  const seen = new Set()
  for (const section of operatorSections) {
    const views = taskViews.filter((view) => view.section === section)
    assert.ok(tasks[section].length + views.length <= 7, section)
    const ids = tasks[section].flatMap((group) => group.pages)
    for (const id of ids) {
      assert.ok(!seen.has(id), id)
      seen.add(id)
    }
    const entry = consoleRoutes.find((route) => route.id === ids[0])
    const markup = renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: capabilityKeys,
        },
        createElement(SectionTabs),
      ),
      entry.testPath,
    )
    if (section === 'Home') {
      assert.equal(markup, '')
      continue
    }
    assert.doesNotMatch(markup, />More</u)
    assert.deepEqual(
      [...markup.matchAll(/<a [^>]*href="([^"]+)"/gu)].map((match) => match[1]),
      [
        ...ids.map((id) => consoleRoutes.find((r) => r.id === id).path),
        ...views.map(
          (view) =>
            consoleRoutes.find((r) => r.id === view.target).path + view.suffix,
        ),
      ],
      section,
    )
  }
  for (const route of consoleRoutes) {
    assert.ok(consoleSections.includes(route.section), route.id)
    const home = operatorHome(route)
    assert.ok(home, route.id)
    if (route.navigation) assert.ok(seen.has(route.id), route.id)
    else
      assert.equal(
        shellBreadcrumbs(route.testPath, () => true)[0]?.label,
        home.section,
        route.id,
      )
  }
})
test('each role sees exactly its permitted destinations, including nested tasks', async () => {
  const { tasks, operatorSections, visibleTasks } = await server.ssrLoadModule(
    '/src/app/operator-navigation.ts',
  )
  const ids = new Set(
    Object.values(tasks)
      .flat()
      .flatMap((group) => group.pages),
  )
  for (const grant of [...capabilityKeys, null, '*'])
    for (const scoped of [true, false]) {
      const permits = (key) => grant === '*' || key === grant
      const expected = consoleRoutes
        .filter((r) => ids.has(r.id) && consoleRouteVisible(r, permits, scoped))
        .map((r) => r.path)
        .sort()
      const actual = operatorSections
        .flatMap((s) => visibleTasks(s, permits, scoped))
        .flatMap((g) => [g.first, ...g.rest])
        .map((r) => r.path)
        .sort()
      assert.deepEqual(actual, expected, String(grant))
    }
})

test('Configuration rollouts needs both fleet-wide grants in the menu and search', async () => {
  const { visibleTasks } = await server.ssrLoadModule(
    '/src/app/operator-navigation.ts',
  )
  const { pageSearchResults } = await server.ssrLoadModule(
    '/src/features/global-search/global-search-api.ts',
  )
  const path = '/library/configuration/rollouts'
  const all = ['fleet.read', 'operations.read']
  for (const [grants, scoped, expected] of [
    [all, false, true],
    [all, true, false],
    [['fleet.read'], false, false],
    [['operations.read'], false, false],
  ]) {
    const permits = (capability, scope) =>
      scope === 'fleet' && grants.includes(capability)
    const groups = visibleTasks('Configuration', permits, scoped)
    const task = groups.find(
      (group) => group.title === 'Profiles and declarations',
    )
    assert.equal(
      task?.rest.some((route) => route.path === path) ?? false,
      expected,
    )
    assert.equal(
      pageSearchResults(
        'Configuration rollouts',
        consoleRoutes,
        permits,
        scoped,
      ).some((result) => result.href === path),
      expected,
    )
  }
})

test('device detail redirects and shared record frame cover the retired detail destinations', async () => {
  const [routerSource, devicePage, enrolmentPage, adeSurface] =
    await Promise.all([
      readFile(new URL('./router.tsx', import.meta.url), 'utf8'),
      readFile(
        new URL('../features/fleet/DeviceDetailPage.tsx', import.meta.url),
        'utf8',
      ),
      readFile(
        new URL(
          '../features/mdm-enrolments/MDMEnrolmentDetailPage.tsx',
          import.meta.url,
        ),
        'utf8',
      ),
      readFile(
        new URL('../features/fleet/ade-surface.tsx', import.meta.url),
        'utf8',
      ),
    ])

  assert.match(
    routerSource,
    /id: 'mdm-posture-device',\s*path: 'compliance\/devices\/:enrolmentId',\s*Component: ComplianceDeviceRedirect/u,
  )
  const sampleId = '11111111-1111-4111-8111-111111111111'
  assert.equal(
    complianceDeviceRedirect(`/compliance/devices/${sampleId}`),
    `/devices/enrolments/${sampleId}?tab=compliance`,
  )
  assert.equal(
    complianceDeviceRedirect(
      `/compliance/devices/${sampleId}`,
      '?source=agent',
    ),
    `/devices/${sampleId}?source=agent&tab=compliance#device-posture`,
  )

  const profilesRoute = consoleRoutes.find(
    (route) => route.id === 'mdm-profiles',
  )
  assert.equal(profilesRoute?.section, 'Library')
  assert.equal(profilesRoute?.navigation, false)
  assert.equal(profilesRoute?.tab, 'mdm-configuration')

  for (const [name, source] of [
    ['DeviceDetailPage.tsx', devicePage],
    ['MDMEnrolmentDetailPage.tsx', enrolmentPage],
    ['ade-surface.tsx', adeSurface],
  ]) {
    assert.match(source, /<DeviceRecordFrame\b/u, name)
  }
})

test('setup and connector routes belong to Settings and nowhere else', () => {
  const setupAndConnectorRouteIds = [
    'settings-setup',
    'runtime-settings',
    'authentication',
    'notifications',
    'endpoint-secrets',
    'diagnostics-level',
    'system',
    'remediation-settings',
    'settings-directory',
    'mdm-onboarding',
    'organisation',
    'mdm-service-certificates',
    'enrolment-identity-issuer',
    'policy-signing-key',
    'apps-books-setup',
  ]
  for (const id of setupAndConnectorRouteIds) {
    const route = consoleRoutes.find((candidate) => candidate.id === id)
    assert.equal(route?.section, 'Settings', id)
  }
  for (const route of consoleRoutes) {
    if (route.id === 'third-party-patcher') {
      assert.equal(route.section, 'Software')
      assert.equal(route.path, '/settings/third-party-patcher')
    } else if (route.section !== 'Settings') {
      assert.doesNotMatch(route.path, /^\/settings(?:\/|$)/u, route.id)
    }
  }
})

test('screen-pattern-map.md Section column matches the shipped manifest in order', async () => {
  const screenPatternMap = await readFile(
    new URL('./screen-pattern-map.md', import.meta.url),
    'utf8',
  )
  const coverage = screenPatternMap
    .split('### Complete current manifest coverage')[1]
    .split('### Mounted consumers')[0]
  const mappedRows = [
    ...coverage.matchAll(/^\|\s*`([^`]+)`\s*\|\s*([^|]+?)\s*\|/gmu),
  ].map(([, id, section]) => [id, section])
  assert.deepEqual(
    mappedRows,
    consoleRoutes.map(({ id, section }) => [id, section]),
  )
})

test('a device-group scoped session hides fleet-wide sections, tabs, settings and platform health', async () => {
  const { shellNavigation } = await server.ssrLoadModule(
    '/src/app/AppShell.tsx',
  )
  const {
    createBrowserGlobalSearch,
    pageSearchResults,
    settingSearchResults,
    visibleRecentResults,
  } = await server.ssrLoadModule(
    '/src/features/global-search/global-search-api.ts',
  )
  const allGranted = () => true
  // Even with every capability, the server-issued deviceGroupScoped flag hides
  // fleet-wide sections. Software opens Signed packages and Activity opens operations.
  const scopedNav = shellNavigation('/devices', allGranted, true)
  assert.deepEqual(
    scopedNav.map(({ label, href }) => [label, href]),
    [
      ['Devices', '/devices'],
      ['Configuration', '/library/scripts'],
      ['Software', '/library/signed-packages'],
      ['Security', '/software/vulnerabilities'],
      ['Activity', '/activity'],
    ],
  )
  assert.equal(
    shellNavigation('/devices', (cap) => cap === 'reports.read', true).find(
      (item) => item.label === 'Activity',
    )?.href,
    '/activity/reports',
  )
  // An unscoped session with the same capabilities keeps all seven sections.
  assert.equal(shellNavigation('/devices', allGranted, false).length, 7)

  const richCapabilities = [
    'fleet.read',
    'scripts.run',
    'vulnerabilities.read',
    'device-groups.read',
    'operations.read',
    'policy.read',
    'access.read',
    'governance.read',
    'notifications.manage',
    'audit.read',
    'device.approve',
  ]
  // Under Devices, SectionTabs shows only All devices (no Groups, Enrolment, Automated, etc.).
  const scopedTabs = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/devices'] },
      createElement(
        CapabilityProvider,
        {
          role: 'admin',
          ownerAuthority: false,
          deviceGroupScoped: true,
          sessionIdentity: {},
          capabilities: richCapabilities,
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.match(scopedTabs, /href="\/devices"/u)
  assert.doesNotMatch(scopedTabs, /href="\/devices\/groups"/u)
  assert.doesNotMatch(scopedTabs, /href="\/devices\/enrolment/u)
  assert.doesNotMatch(scopedTabs, /href="\/devices\/certificates"/u)
  assert.doesNotMatch(scopedTabs, /href="\/devices\/attributes"/u)

  // Breadcrumbs for a scoped device record stay inside Devices > All devices.
  assert.deepEqual(
    shellBreadcrumbs(
      '/devices/11111111-1111-4111-8111-111111111111',
      allGranted,
      true,
    ).map(({ label, href }) => [label, href]),
    [
      ['Devices', '/devices'],
      ['All devices', '/devices'],
      ['Device detail', null],
    ],
  )

  // AppShell hides fleet-wide sections and the platform health pill for scoped
  // sessions, and an Owner (ownerAuthority: true) is never scoped even if the
  // prop were set.
  globalThis.window = { localStorage: storage(), sessionStorage: storage() }
  let scopedShell
  let scopedExportsShell
  let ownerShell
  try {
    scopedShell = renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'admin',
          ownerAuthority: false,
          deviceGroupScoped: true,
          sessionIdentity: {},
          capabilities: richCapabilities,
        },
        createElement(AppShell),
      ),
      '/devices',
    )
    // With no operations or report read, Activity opens saved exports.
    scopedExportsShell = renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          deviceGroupScoped: true,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(AppShell),
      ),
      '/devices',
    )
    ownerShell = renderInRouter(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          deviceGroupScoped: true,
          sessionIdentity: {},
          capabilities: richCapabilities,
        },
        createElement(AppShell),
      ),
      '/devices',
    )
  } finally {
    delete globalThis.window
  }
  assert.match(scopedShell, /href="\/devices"/u)
  assert.match(scopedShell, /href="\/library\/signed-packages"/u)
  const libraryTabs = renderInRouter(
    createElement(
      CapabilityProvider,
      {
        role: 'operator',
        ownerAuthority: false,
        deviceGroupScoped: true,
        sessionIdentity: {},
        capabilities: richCapabilities,
      },
      createElement(SectionTabs),
    ),
    '/library/signed-packages',
  )
  assert.doesNotMatch(libraryTabs, /href="\/library\/scripts"/u)
  assert.match(scopedShell, /href="\/library\/scripts"/u)
  assert.doesNotMatch(libraryTabs, /href="\/software\/vulnerabilities"/u)
  assert.match(scopedShell, /href="\/software\/vulnerabilities"/u)
  assert.match(libraryTabs, /href="\/library\/signed-packages"/u)
  assert.doesNotMatch(libraryTabs, /href="\/library"/u)
  assert.match(scopedShell, /href="\/activity"/u)
  assert.match(ownerShell, /href="\/activity"/u)
  assert.doesNotMatch(scopedShell, /href="\/activity\/audit-export"/u)
  assert.match(scopedExportsShell, /href="\/activity\/exports"/u)
  assert.match(scopedExportsShell, /href="\/library\/signed-packages"/u)
  for (const hidden of [
    'href="/settings"',
    'href="/settings/system"',
    'href="/library"',
    'href="/software"',
    'href="/compliance"',
    'href="/activity/audit-export"',
  ]) {
    assert.equal(
      scopedShell.includes(hidden),
      false,
      `scoped shell leaked ${hidden}`,
    )
    if (hidden !== 'href="/activity/audit-export"') {
      assert.equal(
        ownerShell.includes(hidden),
        true,
        `owner shell missing ${hidden}`,
      )
    }
  }

  // Global search skips fleet-wide sources, pages, settings and recents when scoped.
  let fleetWideCalled = false
  const search = createBrowserGlobalSearch({
    devices: {
      listDevices: async () => ({ items: [], nextCursor: null }),
    },
    mdm: {
      getMDMEnrolments: async () => ({ enrolments: [], nextCursor: null }),
    },
    ade: {
      list: async () => {
        fleetWideCalled = true
        return { status: 'no-token' }
      },
    },
    groups: {
      list: async () => {
        fleetWideCalled = true
        return { items: [], nextCursor: null }
      },
    },
    packages: {
      getFleetPackages: async () => {
        fleetWideCalled = true
        return { items: [], nextCursor: null }
      },
    },
    operations: {
      listOperations: async () => {
        fleetWideCalled = true
        return { items: [], nextCursor: null }
      },
    },
  })
  const reply = await search('mac', richCapabilities, undefined, true)
  assert.equal(fleetWideCalled, false)
  assert.deepEqual(reply.unavailable, [])
  const scopedGrant = (key, scope) =>
    scope !== 'fleet' && richCapabilities.includes(key)
  assert.deepEqual(
    pageSearchResults('settings', consoleRoutes, scopedGrant, true),
    [],
  )
  assert.deepEqual(
    pageSearchResults('devices', consoleRoutes, scopedGrant, true).map(
      ({ href }) => href,
    ),
    ['/devices'],
  )
  assert.deepEqual(settingSearchResults('idle', scopedGrant, [], true), [])
  assert.deepEqual(
    visibleRecentResults(
      [
        {
          kind: 'device',
          id: 'd1',
          label: 'Mac',
          description: '',
          href: '/devices/d1',
        },
        {
          kind: 'group',
          id: 'g1',
          label: 'Eng',
          description: '',
          href: '/devices/groups/g1',
        },
        {
          kind: 'page',
          id: 'settings-setup',
          label: 'Setup',
          description: '',
          href: '/settings',
        },
        {
          kind: 'page',
          id: 'fleet',
          label: 'All devices',
          description: '',
          href: '/devices',
        },
      ],
      scopedGrant,
      true,
    ).map(({ id }) => id),
    ['d1', 'fleet'],
  )
})

test('the health strip waits for the node read wherever it asks for it', () => {
  const access = {
    canReadMaintenance: true,
    canReadNotifications: false,
    canReadCredentials: false,
  }
  assert.deepEqual(eligibleHealthSources(access), [
    'advisory',
    'maintenance',
    'nodes',
  ])
  assert.deepEqual(
    eligibleHealthSources({ ...access, canReadMaintenance: false }),
    ['advisory'],
  )
})

test('the health strip explains why a clock offset matters', () => {
  const [warning] = nodeHealthConditions({ warnings: ['clock-step'] })
  assert.match(warning?.message ?? '', /time synchronisation/)
  assert.match(warning.message, /PostgreSQL/)
  assert.equal(warning.href, '/settings/system')
})

test('the health strip warns about sign-in discovery until the provider recovers', () => {
  const [warning] = nodeHealthConditions({
    warnings: ['sign-in-discovery-unavailable'],
  })
  assert.match(warning?.message ?? '', /sign-in provider/i)
  assert.equal(warning.href, '/settings/system')
  assert.deepEqual(nodeHealthConditions({ warnings: [] }), [])
})

test('the health strip reports the node warnings that mean work has stopped', () => {
  assert.deepEqual(
    nodeHealthConditions({
      warnings: ['mixed-release', 'configuration-differs'],
    }),
    [],
  )
  assert.deepEqual(
    nodeHealthConditions({
      warnings: [
        'mixed-release',
        'no-lease-holder',
        'superseded-waiting',
        'storage-not-verified',
      ],
    }),
    [
      {
        id: 'nodes:no-lease-holder',
        message: 'No control plane node is running scheduled work.',
        href: '/settings/system',
      },
      {
        id: 'nodes:superseded-waiting',
        message: 'A control plane node on an older release is still serving.',
        href: '/settings/system',
      },
    ],
  )
})

test('package storage failures appear once in the health banner', () => {
  for (const warning of ['package-store-full', 'package-store-unwritable']) {
    const conditions = nodeHealthConditions({ warnings: [warning, warning] })
    assert.equal(conditions.length, 1)
    assert.equal(conditions[0].href, '/settings/system')
    assert.match(conditions[0].message, /package store/)
  }
})

test('database-disk-full gives an administrator one recovery action', () => {
  const conditions = nodeHealthConditions({
    warnings: ['database-disk-full', 'database-disk-full'],
  })
  assert.equal(conditions.length, 1)
  assert.equal(conditions[0].href, '/settings/system')
  assert.match(conditions[0].message, /PostgreSQL.*data and WAL/i)
})

test('clock-step gives an administrator one recovery action', () => {
  const conditions = nodeHealthConditions({
    warnings: ['clock-step', 'clock-step'],
  })
  assert.equal(conditions.length, 1)
  assert.equal(conditions[0].href, '/settings/system')
  assert.match(conditions[0].message, /clock.*synchronisation/i)
})

test('device-path-unavailable gives an administrator one recovery action', () => {
  const conditions = nodeHealthConditions({
    warnings: ['device-path-unavailable', 'device-path-unavailable'],
  })
  assert.equal(conditions.length, 1)
  assert.equal(conditions[0].href, '/settings/system')
  assert.match(conditions[0].message, /device.*tunnel/i)
})

test('issuer-renewal-due gives an administrator one recovery action', () => {
  const conditions = nodeHealthConditions({
    warnings: ['issuer-renewal-due', 'issuer-renewal-due'],
  })
  assert.equal(conditions.length, 1)
  assert.equal(conditions[0].href, '/settings/system')
  assert.match(conditions[0].message, /issuing CA.*renew/i)
})

test('tls-unobserved gives an administrator one recovery action', () => {
  const conditions = nodeHealthConditions({
    warnings: ['tls-unobserved', 'tls-unobserved'],
  })
  assert.equal(conditions.length, 1)
  assert.equal(conditions[0].href, '/settings/system')
  assert.match(conditions[0].message, /certificates.*origins/i)
})

test('a fleet refusal count adds one condition beside node warnings', () => {
  const conditions = nodeHealthConditions({
    warnings: ['no-lease-holder'],
    refusedDeviceCount: 2,
  })
  assert.equal(conditions.length, 2)
  assert.match(
    conditions.map(({ message }) => message).join(' '),
    /2 devices.*check-in/u,
  )
  assert.deepEqual(nodeHealthConditions({ warnings: [] }), [])
})

test('search finds original page names and new task labels with the same grants', async () => {
  const { tasks } = await server.ssrLoadModule(
    '/src/app/operator-navigation.ts',
  )
  const { pageSearchResults } = await server.ssrLoadModule(
    '/src/features/global-search/global-search-api.ts',
  )
  for (const group of Object.values(tasks).flat()) {
    for (const id of group.pages) {
      const page = consoleRoutes.find((page) => page.id === id)
      for (const word of [
        page.label,
        ...(group.pages[0] === id ? [group.title] : []),
      ]) {
        const found = pageSearchResults(word, consoleRoutes, () => true)
        assert.ok(
          found.some((item) => item.href === page.path),
          word,
        )
        if (page.capability !== null)
          assert.ok(
            !pageSearchResults(word, consoleRoutes, () => false).some(
              (item) => item.href === page.path,
            ),
            word,
          )
      }
    }
  }
  for (const word of ['Exceptions', 'Failed operations']) {
    assert.ok(
      pageSearchResults(word, consoleRoutes, () => true).some(
        (item) => item.label === word,
      ),
    )
    assert.ok(
      !pageSearchResults(word, consoleRoutes, () => false).some(
        (item) => item.label === word,
      ),
    )
  }
})

test('header alerts offer a list and routine notices never occupy the urgent strip', () => {
  const conditions = [
    condition('notification:failure'),
    condition('advisory:provider'),
  ]
  const pill = renderInRouter(createElement(HealthPill, { conditions }))
  assert.match(pill, /2 need attention, open alerts/)
  assert.doesNotMatch(pill, /href="\/settings\/system"/)
  assert.equal(renderInRouter(createElement(HealthStrip, { conditions })), '')
  const mixed = renderInRouter(
    createElement(HealthStrip, {
      conditions: [...conditions, condition('credential:tls-chain')],
    }),
  )
  assert.match(mixed, /credential:tls-chain/)
  assert.doesNotMatch(mixed, /notification:failure|advisory:provider/)
})
