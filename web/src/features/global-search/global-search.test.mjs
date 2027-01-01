import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { matchRoutes, MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const {
  createBrowserGlobalSearch,
  pageSearchResults,
  rankGlobalSearchResults,
  readRecentGlobalSearchResults,
  settingSearchResults,
  storeRecentGlobalSearchResult,
  visibleRecentResults,
} = await server.ssrLoadModule(
  '/src/features/global-search/global-search-api.ts',
)
const { GlobalSearchPalette } = await server.ssrLoadModule(
  '/src/features/global-search/GlobalSearchPalette.tsx',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { createDeviceGroupsAPI } = await server.ssrLoadModule(
  '/src/features/fleet/device-groups-api.ts',
)
const { createPackageCatalogueAPI } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/package-catalogue-api.ts',
)
const { createAppsCatalogueAPI } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/apps-catalogue-api.ts',
)
const { CapabilityProvider, useCapabilities } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { adePageLimit, mdmPageLimit } = await server.ssrLoadModule(
  '/src/features/fleet/all-devices-sources.ts',
)

test.after(async () => {
  await server.close()
})

const deviceId = '11111111-1111-4111-8111-111111111111'
const groupId = '22222222-2222-4222-8222-222222222222'

test('recent search entries expire after one day and reject future timestamps', () => {
  const now = 2_000_000_000_000
  const entry = (id, selectedAt) => ({
    kind: 'page',
    id,
    label: id,
    description: id,
    href: `/${id}`,
    recent: true,
    selectedAt,
  })
  const storage = {
    getItem: () =>
      JSON.stringify([
        entry('old', now - 86_400_001),
        entry('current', now - 86_400_000),
        entry('future', now + 1),
      ]),
  }
  assert.deepEqual(
    readRecentGlobalSearchResults(storage, 'operator-a', now).map(
      (item) => item.id,
    ),
    ['current'],
  )
})

test('one failing source leaves the other results and names what is unavailable', async () => {
  const search = createBrowserGlobalSearch({
    devices: {
      listDevices: async () => ({
        items: [{ id: deviceId, name: 'Synthetic device' }],
      }),
    },
    groups: {
      list: async () => {
        throw new Error('unavailable')
      },
    },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const response = await search('synthetic', [
    'fleet.read',
    'device-groups.read',
    'operations.read',
  ])
  assert.deepEqual(response.unavailable, ['group'])
  assert.deepEqual(
    response.results.map((item) => item.id),
    [deviceId],
  )
})

test('every source failing rejects the search when no device retry is available', async () => {
  const fail = async () => {
    throw new Error('unavailable')
  }
  const search = createBrowserGlobalSearch({
    devices: { listDevices: fail },
    groups: { list: fail },
    packages: { getFleetPackages: fail },
    operations: { listOperations: fail },
  })
  await assert.rejects(
    search('synthetic', ['device-groups.read', 'operations.read']),
  )
  const recoverable = await search('synthetic', [
    'fleet.read',
    'device-groups.read',
    'operations.read',
  ])
  assert.deepEqual(recoverable.results, [])
  assert.deepEqual(recoverable.unavailable, [
    'device',
    'group',
    'package',
    'operation',
  ])
  assert.equal(typeof recoverable.loadMoreDevices, 'function')
})

test('recent results are stored per operator and not read by another', () => {
  const entries = new Map([['brewmdm.global-search.recent', 'legacy']])
  const storage = {
    getItem: (key) => entries.get(key) ?? null,
    setItem: (key, value) => entries.set(key, value),
    removeItem: (key) => entries.delete(key),
  }
  const result = {
    kind: 'device',
    id: deviceId,
    label: 'Synthetic',
    description: 'synthetic',
    href: `/fleet/devices/${deviceId}`,
  }
  storeRecentGlobalSearchResult(storage, null, result, 100)
  assert.equal(entries.size, 1)
  assert.deepEqual(readRecentGlobalSearchResults(storage, null, 100), [])
  assert.deepEqual(readRecentGlobalSearchResults(storage, 'a', 100), [])
  storeRecentGlobalSearchResult(storage, 'a', result, 100)
  assert.equal(entries.has('brewmdm.global-search.recent'), false)
  assert.deepEqual(readRecentGlobalSearchResults(storage, 'b', 100), [])
  assert.equal(readRecentGlobalSearchResults(storage, 'a', 100)[0].id, deviceId)
})

function grants(...capabilities) {
  return (capability) => capabilities.includes(capability)
}

test('recent results are filtered by capability', () => {
  const recent = [
    {
      kind: 'device',
      id: deviceId,
      label: 'Synthetic',
      description: '',
      href: '/fleet/devices/1',
      recent: true,
      selectedAt: 1,
    },
  ]
  assert.deepEqual(visibleRecentResults(recent, grants()), [])
  assert.deepEqual(visibleRecentResults(recent, grants('fleet.read')), recent)
  const other = [
    { ...recent[0], kind: 'group' },
    { ...recent[0], kind: 'operation' },
    { ...recent[0], kind: 'page', id: 'operations', href: '/activity' },
    { ...recent[0], kind: 'page', id: 'unknown', href: '/activity' },
  ]
  assert.deepEqual(visibleRecentResults(other, grants()), [])
  assert.deepEqual(visibleRecentResults(other, grants('operations.read')), [
    other[1],
    other[2],
  ])
})

test('global search fans out to server search and returns deep links', async () => {
  const calls = []
  const search = createBrowserGlobalSearch({
    devices: {
      async listDevices(query) {
        calls.push(['devices', query])
        return {
          items: [
            {
              id: deviceId,
              name: 'Build Mac',
              facts: { serialNumber: 'C02TEST12345' },
            },
          ],
        }
      },
    },
    groups: {
      async list(query) {
        calls.push(['groups', query])
        return { items: [{ id: groupId, name: 'Build lab' }] }
      },
    },
    packages: {
      async getFleetPackages(kind, query) {
        calls.push([kind, query])
        return {
          items:
            kind === 'formula'
              ? [{ kind, identity: 'homebrew/core/build-tool' }]
              : [],
        }
      },
    },
    operations: {
      async listOperations(query) {
        calls.push(['operations', query])
        return {
          items: [
            {
              operationId: 'operation-build-1',
              operation: {
                kind: 'homebrew-install',
                target: {
                  kind: 'formula',
                  identity: 'homebrew/core/build-tool',
                },
              },
              state: 'active',
              createdAt: 1_777_000_000,
            },
          ],
        }
      },
    },
  })

  const { results } = await search('build', [
    'fleet.read',
    'device-groups.read',
    'operations.read',
  ])

  assert.deepEqual(calls, [
    ['devices', { search: 'build' }],
    ['groups', { search: 'build' }],
    ['formula', 'build'],
    ['cask', 'build'],
    ['operations', { search: 'build' }],
  ])
  assert.deepEqual(
    results.map(({ kind, href }) => ({ kind, href })),
    [
      { kind: 'device', href: `/devices/${deviceId}` },
      {
        kind: 'group',
        href: `/devices/groups/${groupId}`,
      },
      {
        kind: 'package',
        href: `/software/packages/formula~${encodeURIComponent('homebrew/core/build-tool')}`,
      },
      { kind: 'operation', href: '/activity/operations/operation-build-1' },
    ],
  )
})

test('global search never calls a source withheld by capability', async () => {
  const forbidden = async () => {
    throw new Error('withheld source was called')
  }
  const search = createBrowserGlobalSearch({
    devices: { listDevices: forbidden },
    mdm: { getMDMEnrolments: forbidden },
    ade: { list: forbidden },
    groups: { list: forbidden },
    packages: { getFleetPackages: forbidden },
    operations: { listOperations: forbidden },
  })

  assert.deepEqual(await search('build', []), { results: [], unavailable: [] })
})

test('palette finds bounded library objects and people only from readable sources', async () => {
  const peopleCalls = []
  let brewfileCalls = 0
  const search = createBrowserGlobalSearch({
    devices: { listDevices: async () => ({ items: [] }) },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
    configurations: async (query) => ({
      truncated: query === 'fixture',
      items:
        query === 'fixture'
          ? [{ kind: 'profile', id: deviceId, name: 'Fixture profile' }]
          : [],
    }),
    brewfiles: {
      search: async (query) => {
        brewfileCalls += 1
        assert.equal(query, 'fixture')
        return {
          items: Array.from({ length: 9 }, (_, id) => ({
            id: `fixture-${id}`,
            name: `Fixture ${id}`,
          })),
          truncated: true,
        }
      },
    },
    signedPackages: {
      read: async (query) => ({
        items:
          query === 'fixture'
            ? [
                {
                  id: groupId,
                  displayName: 'Fixture signing client',
                  installerIdentifier: 'org.example.pkg',
                  targetBundleIdentifier: 'org.example.app',
                },
              ]
            : [],
        truncated: false,
      }),
    },
    people: {
      search: async (query) => {
        peopleCalls.push(query)
        return {
          items: [
            {
              id: deviceId,
              displayName: 'Fixture person',
              userName: 'assigned@example.test',
              subjectId: 'directory-subject@example.test',
            },
          ],
          nextCursor: null,
        }
      },
    },
  })
  const fleetOnly = await search('fixture', ['fleet.read'])
  assert.deepEqual(
    fleetOnly.results.map(({ kind }) => kind),
    ['configuration', 'signed-package'],
  )
  assert.deepEqual(fleetOnly.incomplete, ['configuration'])
  assert.equal(brewfileCalls, 0)
  assert.deepEqual(
    (await search('fixture', ['fleet.metadata.read'])).results,
    [],
  )
  assert.deepEqual(peopleCalls, [])

  const all = await search(' fixture ', [
    'fleet.read',
    'brewfiles.manage',
    'fleet.metadata.read',
  ])
  assert.deepEqual(peopleCalls, ['fixture'])
  assert.deepEqual(all.incomplete, ['configuration', 'brewfile'])
  assert.deepEqual(
    all.results.map(({ kind, href }) => [kind, href]),
    [
      ['configuration', `/library/configuration/profile/${deviceId}`],
      ['brewfile', '/library/brewfiles?search=fixture-0'],
      ['brewfile', '/library/brewfiles?search=fixture-1'],
      ['brewfile', '/library/brewfiles?search=fixture-2'],
      ['brewfile', '/library/brewfiles?search=fixture-3'],
      ['brewfile', '/library/brewfiles?search=fixture-4'],
      ['brewfile', '/library/brewfiles?search=fixture-5'],
      ['brewfile', '/library/brewfiles?search=fixture-6'],
      ['brewfile', '/library/brewfiles?search=fixture-7'],
      ['brewfile', '/library/brewfiles?search=fixture-8'],
      ['signed-package', `/library/signed-packages?item=${groupId}`],
      ['person', `/devices/users/${deviceId}`],
    ],
  )
  for (const { href } of all.results)
    assert.ok(matchRoutes(consoleRoutes, href), href)
  assert.ok(!JSON.stringify(all).includes('assigned@example.test'))
  assert.deepEqual(visibleRecentResults(all.results, grants()), [])

  const reader = ['fleet.read', 'fleet.metadata.read']
  const byUsername = await search('assigned@example.test', reader)
  assert.deepEqual(
    byUsername.results.map(({ kind }) => kind),
    ['person'],
  )
  const bySubject = await search('directory-subject@example.test', reader)
  assert.deepEqual(bySubject.results, [])
})

test('signed-package search passes all eligible rows to palette ranking', async () => {
  const catalogue = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/httpapi/testdata/mdm-package-catalogue/catalogue.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const rows = Array.from({ length: 6 }, (_, i) => ({
    ...catalogue.items[0],
    id: `44444444-4444-4444-8444-44444444444${i}`,
    displayName: `Fixture %_ready & Test ${i}`,
  }))
  const calls = []
  const search = createBrowserGlobalSearch({
    devices: { listDevices: async () => ({ items: [] }) },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
    signedPackages: createPackageCatalogueAPI({
      read: async (path) => {
        calls.push(path)
        const query = new URL(path, 'https://example.test').searchParams
        return query.get('search') === '%_READY & Test'
          ? { ...catalogue, items: rows, truncated: false }
          : { ...catalogue, truncated: true }
      },
    }),
  })
  assert.deepEqual((await search('%_READY & Test', [])).results, [])
  assert.deepEqual(calls, [])
  const response = await search('  %_READY & Test  ', ['fleet.read'])
  assert.deepEqual(
    response.results.map(({ href }) => href),
    rows.map(({ id }) => `/library/signed-packages?item=${id}`),
  )
  assert.deepEqual(calls, [
    '/api/v1/mdm/package-catalogue?search=%25_READY+%26+Test',
  ])
  for (const { href } of response.results)
    assert.ok(matchRoutes(consoleRoutes, href), href)
})

test('the palette finds a managed Apple app by its title', async () => {
  const fixture = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/httpapi/testdata/apps-catalogue/ios-apps-no-token.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  fixture.iosApps[1].displayName = 'Fixture Field Notes'
  const calls = []
  const search = createBrowserGlobalSearch({
    devices: { listDevices: async () => ({ items: [] }) },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
    managedApps: createAppsCatalogueAPI(async (path) => {
      calls.push(path)
      return fixture
    }),
  })

  assert.deepEqual((await search('field notes', [])).results, [])
  assert.deepEqual(
    (await search('field notes', ['fleet.read'], undefined, true)).results,
    [],
  )
  assert.deepEqual(calls, [])

  const found = await search(' field NOTES ', ['fleet.read'])
  assert.deepEqual(found.results, [
    {
      kind: 'managed-app',
      id: fixture.iosApps[1].id,
      label: 'Fixture Field Notes',
      description: 'Managed app',
      href: `/library/apps?app=${fixture.iosApps[1].id}`,
    },
  ])
  assert.deepEqual(calls, ['/api/v1/mdm/apps-catalogue'])
  for (const { href } of found.results)
    assert.ok(matchRoutes(consoleRoutes, href), href)
  // An app with no title is found by its identifiers.
  assert.deepEqual(
    (await search('com.example.utility', ['fleet.read'])).results.map(
      ({ label }) => label,
    ),
    ['com.example.catalogue.utility'],
  )

  // A live read's names are shown to readers only, and never stored.
  assert.deepEqual(visibleRecentResults(found.results, grants()), [])
  assert.equal(
    visibleRecentResults(found.results, grants('fleet.read')).length,
    1,
  )
  storeRecentGlobalSearchResult(
    {
      getItem: () => null,
      setItem: () => assert.fail('a managed app name was stored'),
      removeItem: () => {},
    },
    'operator',
    found.results[0],
  )
})

test('the production group source rejects an open response shape', async () => {
  const group = {
    id: groupId,
    name: 'Build lab',
    description: null,
    ownership: null,
    currentRevision: 1,
    kind: 'static',
    memberCount: 1,
    endpointCount: 1,
    createdAt: '2026-08-25T08:00:00Z',
    updatedAt: '2026-08-25T08:00:00Z',
  }
  let item = group
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ items: [item], nextCursor: null }),
  })

  assert.deepEqual((await api.list({ search: 'build' })).items, [group])
  item = { ...group, unexpected: true }
  await assert.rejects(api.list({ search: 'build' }), (error) => {
    assert.equal(error.name, 'ConsoleAPIError')
    assert.equal(error.cause.kind, 'invalid-response')
    return true
  })
})

test('page search is capability-aware and excludes entity-only route templates', () => {
  const routes = [
    ...consoleRoutes.filter(({ id }) => id === 'dashboard' || id === 'system'),
    {
      id: 'fleet',
      path: '/fleet',
      label: 'Fleet',
      section: 'Fleet',
      capability: 'fleet.read',
    },
    {
      id: 'fleet-device',
      path: '/fleet/devices/:deviceId',
      label: 'Device detail',
      section: 'Fleet',
      capability: 'fleet.read',
    },
  ]

  assert.deepEqual(
    pageSearchResults('fleet', routes, grants('fleet.read')).map(
      ({ href }) => href,
    ),
    ['/fleet'],
  )
  assert.deepEqual(pageSearchResults('fleet', routes, grants()), [])
  assert.deepEqual(
    pageSearchResults('system', routes, grants()).map(({ href }) => href),
    ['/settings/system'],
  )
  assert.deepEqual(pageSearchResults('dash', routes, grants()), [])
  assert.deepEqual(
    pageSearchResults('dash', routes, grants('fleet.read'), true),
    [],
  )
  assert.deepEqual(
    pageSearchResults('dash', routes, grants('fleet.read')).map(
      ({ href }) => href,
    ),
    ['/'],
  )
})

test('destination aliases retain fleet and limited route grants', () => {
  const lookup = [
    ['inventory', '/devices'],
    ['device groups', '/devices/groups'],
    ['maintenance windows', '/compliance/maintenance-windows'],
  ]
  for (const [fleet, limited, expected] of [
    [
      ['fleet.read', 'device-groups.read', 'remediation.manage'],
      [],
      [true, true, true],
    ],
    [
      [],
      ['fleet.read', 'device-groups.read', 'remediation.manage'],
      [true, false, false],
    ],
    [
      ['fleet.read', 'device-groups.read'],
      ['remediation.manage'],
      [true, true, false],
    ],
  ]) {
    const seen = []
    function SearchRoutes() {
      const { deviceGroupScoped, hasCapability } = useCapabilities()
      for (const [query, href] of lookup) {
        seen.push(
          pageSearchResults(
            query,
            consoleRoutes,
            hasCapability,
            deviceGroupScoped,
          ).some((result) => result.href === href),
        )
      }
      return null
    }
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'custom',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: [...fleet, ...limited],
          assignments: [
            { limited: false, capabilities: fleet },
            { limited: true, capabilities: limited },
          ].filter(({ capabilities }) => capabilities.length > 0),
        },
        createElement(SearchRoutes),
      ),
    )
    assert.deepEqual(seen, expected)
  }
})

test('recent matching results rank first without changing the closed result set', () => {
  const results = [
    {
      kind: 'page',
      id: '/fleet',
      label: 'Fleet',
      description: 'Fleet page',
      href: '/fleet',
    },
    {
      kind: 'device',
      id: deviceId,
      label: 'Build Mac',
      description: deviceId,
      href: `/fleet/devices/${deviceId}`,
    },
  ]
  const ranked = rankGlobalSearchResults(results, [
    { ...results[1], selectedAt: 200 },
    { ...results[0], selectedAt: 100 },
  ])

  assert.deepEqual(
    ranked.map(({ kind }) => kind),
    ['device', 'page'],
  )
  assert.equal(ranked[0].recent, true)
  assert.equal(ranked[1].recent, true)
})

test('global search breaks reported device name ties by logical name after recent use', async () => {
  const deviceName = 'Shared Mac'
  const agent = (id, logicalName) => ({
    id,
    name: 'Legacy endpoint name',
    deviceName,
    logicalName,
    platform: 'macos',
  })
  const enrolment = (enrolmentId, logicalName) => ({
    enrolmentId,
    deviceName,
    logicalName,
    state: 'active',
    platform: 'macos',
    modelFamily: 'Mac',
    lastSeenAt: null,
  })
  const search = createBrowserGlobalSearch({
    devices: {
      listDevices: async () => ({
        items: [
          {
            ...agent('synthetic-dual', 'Zulu Lab'),
            ddmFacts: { enrolmentId: 'synthetic-linked' },
          },
          agent('synthetic-agent', 'Bravo Lab'),
        ],
        nextCursor: null,
      }),
    },
    mdm: {
      getMDMEnrolments: async () => ({
        enrolments: [
          enrolment('synthetic-linked', 'Zulu Lab'),
          enrolment('synthetic-mdm', 'Alpha Lab'),
        ],
        nextCursor: null,
      }),
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const { results } = await search(deviceName, ['fleet.read'])
  const dual = '/devices/synthetic-dual'
  const agentOnly = '/devices/synthetic-agent'
  const mdmOnly = '/devices/enrolments/synthetic-mdm'
  assert.deepEqual(
    results.map(({ label, href }) => [label, href]),
    [
      [deviceName, dual],
      [deviceName, agentOnly],
      [deviceName, mdmOnly],
    ],
  )
  assert.deepEqual(
    rankGlobalSearchResults(results, []).map(({ href }) => href),
    [mdmOnly, agentOnly, dual],
  )

  const entries = new Map()
  const storage = {
    getItem: (key) => entries.get(key) ?? null,
    setItem: (key, value) => entries.set(key, value),
    removeItem: (key) => entries.delete(key),
  }
  storeRecentGlobalSearchResult(storage, 'synthetic-operator', results[0], 100)
  const recent = readRecentGlobalSearchResults(
    storage,
    'synthetic-operator',
    100,
  )
  assert.deepEqual(
    recent.map(({ href }) => href),
    [dual],
  )
  assert.deepEqual(
    rankGlobalSearchResults(results, recent).map(({ href }) => href),
    [dual, mdmOnly, agentOnly],
  )
})

for (const [profile, fleet, scoped, expected] of [
  [
    'mixed-fleet-policy-scoped-fleet',
    ['policy.read', 'remediation.manage'],
    ['fleet.read'],
    ['Admission', 'All settings', 'Quiet hours'],
  ],
  [
    'mixed-fleet-read-scoped-ops',
    ['fleet.read'],
    ['operations.read', 'remediation.manage'],
    ['Operations', 'All settings', 'Cached device'],
  ],
  [
    'scoped only',
    [],
    ['fleet.read', 'operations.read', 'policy.read', 'remediation.manage'],
    ['Operations'],
  ],
  [
    'owner',
    ['fleet.read', 'operations.read', 'policy.read', 'remediation.manage'],
    [],
    ['Admission', 'Operations', 'All settings', 'Quiet hours', 'Cached device'],
  ],
]) {
  test(`palette recents follow route scope: ${profile}`, () => {
    const items = [
      ['page', 'policy', 'Admission', '/software/admission'],
      ['page', 'operations', 'Operations', '/activity'],
      ['page', 'settings-directory', 'All settings', '/settings/all'],
      [
        'setting',
        'quiet-hours',
        'Quiet hours',
        '/compliance/maintenance-windows',
      ],
      ['device', 'd1', 'Cached device', '/devices/d1'],
    ].map(([kind, id, label, href]) => ({
      kind,
      id,
      label,
      href,
      description: '',
      recent: true,
      selectedAt: Date.now(),
    }))
    const assignments = [
      { limited: false, capabilities: fleet },
      { limited: true, capabilities: scoped },
    ].filter(({ capabilities }) => capabilities.length > 0)
    const markup = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: profile === 'owner' ? 'owner' : 'custom',
            ownerAuthority: profile === 'owner',
            sessionIdentity: { userId: 'fixture-operator' },
            capabilities: [...fleet, ...scoped],
            assignments,
          },
          createElement(GlobalSearchPalette, {
            initiallyOpen: true,
            storage: { getItem: () => JSON.stringify(items) },
          }),
        ),
      ),
    )
    for (const { label } of items) {
      assert.equal(
        markup.includes(label),
        expected.includes(label),
        `${profile}: ${label} visibility`,
      )
    }
  })
}

test('palette exposes a keyboard-operable combobox and listbox contract', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [],
        },
        createElement(GlobalSearchPalette, {
          initiallyOpen: true,
          search: async () => ({ results: [], unavailable: [] }),
          navigate: () => {},
          storage: null,
        }),
      ),
    ),
  )

  assert.match(markup, /role="combobox"/)
  assert.match(markup, /aria-controls="[^"]+"/)
  assert.match(markup, /aria-expanded="true"/)
  assert.match(markup, /role="listbox"/)
  assert.match(
    markup,
    /Search devices, packages, groups, operations, and pages/,
  )
  assert.match(markup, /⌘K/)
})

test('a setting the server publishes is found by its task and opened at its control', async () => {
  const absent = async () => ({ items: [] })
  const search = createBrowserGlobalSearch({
    devices: { listDevices: absent },
    groups: { list: absent },
    packages: { getFleetPackages: absent },
    operations: { listOperations: absent },
    settings: {
      read: async () => ({
        settings: [
          {
            key: 'mdm.lostMode.locationRetentionSeconds',
            group: 'lost-mode',
            groupLabel: 'Lost Mode',
            label: 'Keep a Lost Mode location for',
            description: 'How long the last location is kept.',
          },
        ],
        features: [],
        writeAvailable: false,
      }),
    },
  })
  const found = await search('lost mode', ['governance.read'])
  assert.deepEqual(
    found.results.map(({ kind, href }) => [kind, href]),
    [
      [
        'setting',
        '/settings/features#setting-mdm.lostMode.locationRetentionSeconds',
      ],
    ],
  )
  // Not read, and not listed, for a session without governance.read.
  assert.deepEqual(await search('lost mode', []), {
    results: [],
    unavailable: [],
  })
})

test('an unreadable settings source is named, never an empty answer', async () => {
  const search = createBrowserGlobalSearch({
    devices: { listDevices: async () => ({ items: [] }) },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
    settings: {
      read: async () => {
        throw new Error('unavailable')
      },
    },
  })
  const { unavailable } = await search('lost mode', [
    'fleet.read',
    'governance.read',
  ])
  assert.deepEqual(unavailable, ['setting'])
})

test('a scoped editor grant does not inherit the scope of fleet.read', () => {
  const mixed = (key, scope) =>
    key === 'fleet.read' ||
    (scope !== 'fleet' &&
      ['remediation.manage', 'governance.read'].includes(key))
  assert.deepEqual(settingSearchResults('quiet hours', mixed), [])
  assert.deepEqual(
    visibleRecentResults([{ kind: 'setting', id: 'runtime:a.b' }], mixed),
    [],
  )
  assert.deepEqual(
    pageSearchResults('All settings', consoleRoutes, mixed).map(
      ({ href }) => href,
    ),
    ['/settings/all'],
  )
})

test('editors that are pages are found by task, and recents follow the grants', () => {
  const quiet = settingSearchResults(
    'quiet hours',
    grants('remediation.manage'),
  )
  assert.deepEqual(
    quiet.map(({ href }) => href),
    ['/compliance/maintenance-windows'],
  )
  assert.deepEqual(settingSearchResults('quiet hours', grants()), [])
  // The page itself already answers: it is listed once.
  assert.deepEqual(
    settingSearchResults('quiet hours', grants('remediation.manage'), [
      { ...quiet[0], kind: 'page' },
    ]),
    [],
  )
  const recent = quiet.map((item) => ({ ...item, recent: true, selectedAt: 1 }))
  assert.deepEqual(
    visibleRecentResults(recent, grants('remediation.manage')),
    recent,
  )
  assert.deepEqual(visibleRecentResults(recent, grants()), [])
  const runtime = [{ ...recent[0], id: 'runtime:a.b' }]
  assert.deepEqual(
    visibleRecentResults(runtime, grants('governance.read')),
    runtime,
  )
  assert.deepEqual(visibleRecentResults(runtime, grants()), [])
})

test('device search finds an MDM-only device past the first page and an awaiting-enrolment record, once per physical Mac', async () => {
  const mdmCalls = []
  const linkedADE = adeRecord('ade-dup', 'SER-CORRELATED')
  linkedADE.enrollment.history.push({ enrolmentId: 'enrol-correlated' })
  const enrolment = (enrolmentId, serialNumber) => ({
    enrolmentId,
    state: 'active',
    platform: 'macos',
    modelFamily: 'Mac',
    osVersion: '15.1',
    serialNumber,
    lastSeenAt: '2026-11-01T00:00:00Z',
  })
  const search = createBrowserGlobalSearch({
    devices: {
      // The real source filters on the server; the fake matches by serial.
      listDevices: async ({ search }) => ({
        items: 'SER-CORRELATED'.includes(search)
          ? [
              {
                id: deviceId,
                name: 'Build Mac',
                platform: 'macos',
                facts: { serialNumber: 'SER-CORRELATED' },
                ddmFacts: { enrolmentId: 'enrol-correlated' },
                liveness: 'current',
                lastSeenAt: '2026-11-01T00:00:00Z',
              },
            ]
          : [],
      }),
    },
    mdm: {
      async getMDMEnrolments({ cursor, search }) {
        mdmCalls.push([cursor ?? null, search])
        return cursor === undefined
          ? { enrolments: [], nextCursor: 'page-2' }
          : {
              enrolments:
                search === 'SER-SYNTH-LATE'
                  ? [enrolment('enrol-late', 'SER-SYNTH-LATE')]
                  : [],
              nextCursor: null,
            }
      },
    },
    ade: {
      async list(_cursor, search) {
        return {
          status: 'ready',
          nextCursor: null,
          devices: [
            adeRecord('ade-pending-1', 'SER-SYNTH-AWAIT'),
            linkedADE,
          ].filter(({ serial }) => serial === search),
        }
      },
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const late = await search('SER-SYNTH-LATE', ['fleet.read'])
  assert.deepEqual(mdmCalls, [
    [null, 'SER-SYNTH-LATE'],
    ['page-2', 'SER-SYNTH-LATE'],
  ])
  assert.deepEqual(
    late.results.map(({ kind, href }) => [kind, href]),
    [['enrolment', '/devices/enrolments/enrol-late']],
  )
  assert.equal(late.incomplete, undefined)
  const waiting = await search('SER-SYNTH-AWAIT', ['fleet.read'])
  assert.deepEqual(
    waiting.results.map((item) => item.href),
    ['/devices/automated/ade-pending-1'],
  )
  // A correlated Mac is the agent row only: its ADE record is not a second result.
  const correlated = await search('SER-CORRELATED', ['fleet.read'])
  assert.deepEqual(
    correlated.results.map((item) => item.href),
    [`/devices/${deviceId}`],
  )
})

test('device search recognises retired MDM records and ranks them after active matches', async () => {
  const lastSeenAt = '2026-07-20T12:34:56Z'
  const enrolments = ['retired', 'disabled', 'active', 'checked-out'].map(
    (state) => ({
      enrolmentId: `${state}-fixture`,
      deviceName: 'Fixture shared iPad',
      state,
      platform: 'ios',
      modelFamily: 'iPad',
      lastSeenAt,
    }),
  )
  const search = createBrowserGlobalSearch({
    devices: {
      listDevices: async () => ({
        items: [
          {
            id: deviceId,
            name: 'Fixture shared iPad',
            retiredAt: '2026-08-05T08:00:00Z',
            ddmFacts: { enrolmentId: 'active-fixture' },
            lastSeenAt,
          },
        ],
        nextCursor: null,
      }),
    },
    mdm: {
      getMDMEnrolments: async ({ state }) => ({
        enrolments:
          state === 'all'
            ? enrolments
            : enrolments.filter((item) => item.state === state),
        nextCursor: null,
      }),
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const query = 'Fixture shared iPad'
  const { results } = await search(query, ['fleet.read'])
  assert.deepEqual(
    rankGlobalSearchResults(results, [], query).map(
      ({ href, deviceStatus, lastSeenAt }) => [href, deviceStatus, lastSeenAt],
    ),
    [
      ['/devices/enrolments/active-fixture', 'enrolled', lastSeenAt],
      [`/devices/${deviceId}`, 'retired', lastSeenAt],
      ['/devices/enrolments/retired-fixture', 'retired', lastSeenAt],
    ],
  )
})

test('device search advances one page per source and replaces the cached enrolment when its agent arrives', async () => {
  const agentCalls = []
  const mdmCalls = []
  const adeCalls = []
  let packageCalls = 0
  const agents = Array.from({ length: 7 }, (_, index) => ({
    id: `synthetic-agent-${index}`,
    name: `Synthetic Mac ${index}`,
    platform: 'macos',
    facts: null,
  }))
  const cachedMDM = {
    enrolmentId: 'enrol-cached',
    state: 'active',
    platform: 'macos',
    modelFamily: 'Mac',
    serialNumber: 'SYNTH-LAB',
    lastSeenAt: null,
  }
  const otherMDM = { ...cachedMDM, enrolmentId: 'enrol-other' }
  const later = {
    ...agents[0],
    id: 'synthetic-agent-later',
    name: 'Synthetic later Mac',
    // Only the enrolment ID links this agent to the cached MDM row.
    facts: { serialNumber: 'SYNTH-LAB-AGENT' },
    ddmFacts: { enrolmentId: cachedMDM.enrolmentId },
  }
  const otherMDMHref = `/devices/enrolments/${otherMDM.enrolmentId}`
  const historical = adeRecord('historical-ade', 'SYNTH-LAB-HISTORY')
  historical.enrollment.history.push({ enrolmentId: cachedMDM.enrolmentId })
  const search = createBrowserGlobalSearch({
    devices: {
      async listDevices({ cursor, search }) {
        assert.equal(search, 'SYNTH-LAB')
        agentCalls.push(cursor)
        return cursor === undefined
          ? { items: agents, nextCursor: 'agent-next' }
          : {
              items: [agents[0], later],
              nextCursor: null,
            }
      },
    },
    mdm: {
      async getMDMEnrolments({ cursor, state }) {
        assert.equal(state, 'all')
        mdmCalls.push(cursor)
        if (mdmCalls.length <= mdmPageLimit)
          return {
            enrolments: cursor === undefined ? [cachedMDM, otherMDM] : [],
            nextCursor: `mdm-${mdmCalls.length}`,
          }
        if (mdmCalls.length === mdmPageLimit + 1) throw new Error('unavailable')
        return {
          enrolments: [
            {
              enrolmentId: 'enrol-late',
              state: 'active',
              platform: 'macos',
              modelFamily: 'Mac',
              serialNumber: 'SYNTH-LAB-MDM',
              lastSeenAt: null,
            },
          ],
          nextCursor: null,
        }
      },
    },
    ade: {
      async list(cursor) {
        adeCalls.push(cursor)
        if (adeCalls.length === 1)
          return {
            status: 'observed',
            devices: [
              adeRecord('provisional-ade', later.facts.serialNumber),
              historical,
            ],
            nextCursor: 'ade-1',
          }
        if (adeCalls.length <= adePageLimit)
          return {
            status: 'observed',
            devices: [],
            nextCursor: `ade-${adeCalls.length}`,
          }
        return cursor === 'ade-final'
          ? {
              status: 'observed',
              devices: [adeRecord('final-ade', 'SYNTH-LAB-FINAL')],
              nextCursor: null,
            }
          : {
              status: 'observed',
              devices: [adeRecord('late-ade', 'SYNTH-LAB-ADE')],
              nextCursor: 'ade-final',
            }
      },
    },
    groups: { list: async () => ({ items: [] }) },
    packages: {
      getFleetPackages: async () => {
        packageCalls += 1
        return { items: [] }
      },
    },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const expectedAgents = agents.map(({ id }) => `/devices/${id}`)
  const initial = await search('SYNTH-LAB', ['fleet.read'])
  assert.deepEqual(
    initial.results.map(({ href }) => href),
    [
      ...expectedAgents,
      `/devices/enrolments/${cachedMDM.enrolmentId}`,
      otherMDMHref,
      '/devices/automated/provisional-ade',
    ],
  )
  assert.deepEqual(initial.incomplete, ['device'])
  assert.deepEqual(agentCalls, [undefined])
  assert.equal(mdmCalls.length, mdmPageLimit)
  assert.equal(adeCalls.length, adePageLimit)

  const [partial, duplicate] = await Promise.all([
    initial.loadMoreDevices(),
    initial.loadMoreDevices(),
  ])
  assert.deepEqual(duplicate.results, partial.results)
  const loadedAgents = [...expectedAgents, `/devices/${later.id}`]
  assert.equal(partial.incomplete, true)
  assert.equal(partial.failed, true)
  assert.deepEqual(
    partial.results.map(({ href }) => href),
    [
      ...loadedAgents,
      otherMDMHref,
      '/devices/automated/provisional-ade',
      '/devices/automated/late-ade',
    ],
  )
  assert.deepEqual(agentCalls, [undefined, 'agent-next'])
  assert.deepEqual(mdmCalls.slice(mdmPageLimit), [`mdm-${mdmPageLimit}`])
  assert.deepEqual(adeCalls.slice(adePageLimit), [`ade-${adePageLimit}`])

  const complete = await partial.loadMore()
  assert.equal(complete.incomplete, false)
  assert.equal(complete.failed, false)
  assert.equal(complete.loadMore, undefined)
  assert.deepEqual(
    complete.results.map(({ href }) => href),
    [
      ...loadedAgents,
      otherMDMHref,
      '/devices/enrolments/enrol-late',
      '/devices/automated/provisional-ade',
      '/devices/automated/late-ade',
      '/devices/automated/final-ade',
    ],
  )
  assert.deepEqual(agentCalls, [undefined, 'agent-next'])
  assert.deepEqual(adeCalls.slice(adePageLimit), [
    `ade-${adePageLimit}`,
    'ade-final',
  ])
  assert.deepEqual(mdmCalls.slice(mdmPageLimit), [
    `mdm-${mdmPageLimit}`,
    `mdm-${mdmPageLimit}`,
  ])
  assert.equal(packageCalls, 2)
})

test('action lookup continues past twelve candidates and retries failures without skipping source pages', async () => {
  const enrolments = Array.from({ length: 13 }, (_, index) => ({
    enrolmentId: `enrol-${index + 1}`,
    deviceName: `Lab ${String(index + 1).padStart(2, '0')}`,
    platform: 'macos',
    modelFamily: 'Mac',
    state: 'active',
    enrolmentType: 'device',
  }))
  const later = {
    ...enrolments[0],
    enrolmentId: 'enrol-later',
    deviceName: 'Lab',
  }
  const calls = []
  let failure = true
  const setup = (paged, beforeEligibility = () => {}) => {
    let sourceReads = 0
    const search = createBrowserGlobalSearch({
      devices: {
        async listDevices({ cursor }) {
          sourceReads++
          return {
            items:
              cursor === 'next'
                ? [
                    {
                      id: 'agent-later',
                      name: 'Lab',
                      platform: 'macos',
                      authorityStatus: 'active',
                    },
                  ]
                : [],
            nextCursor: paged && !cursor ? 'next' : null,
          }
        },
      },
      mdm: { getMDMEnrolments: async () => ({ enrolments, nextCursor: null }) },
      actionReads: {
        async getDeviceMDMIdentity(agentId) {
          return { deviceId: agentId, enrolmentId: later.enrolmentId }
        },
        async getMDMEnrolment(id) {
          calls.push(id)
          await beforeEligibility(id)
          if (paged && id === 'enrol-2' && failure)
            throw new Error('read unavailable')
          return {
            enrolment: {
              enrolmentId: id,
              enrolmentType: 'device',
              state: 'active',
            },
            actions: [
              {
                action: 'restart',
                available:
                  ['enrol-13', 'enrol-2', later.enrolmentId].includes(id) &&
                  (paged || id === 'enrol-13'),
              },
            ],
            ...(id === later.enrolmentId
              ? { verifiedAgentDeviceId: 'agent-later' }
              : {}),
          }
        },
      },
    })
    return { search, sourceReads: () => sourceReads }
  }
  const capabilities = ['fleet.read', 'mdm.remote-operations']
  const exhausted = setup(false)
  const denied = await exhausted.search(
    'Lab',
    ['fleet.read'],
    undefined,
    true,
    'restart',
  )
  assert.deepEqual(denied.results, [])
  assert.equal(denied.loadMoreDevices, undefined)
  assert.equal(exhausted.sourceReads(), 0)
  const first = await exhausted.search(
    'Lab',
    capabilities,
    undefined,
    true,
    'restart',
  )
  assert.equal(exhausted.sourceReads(), 1)
  assert.equal(calls.length, 12)
  assert.deepEqual(first.results, [])
  assert.deepEqual(first.incomplete, ['device'])
  assert.equal(typeof first.loadMoreDevices, 'function')
  const last = await first.loadMoreDevices()
  assert.deepEqual(
    last.results.map(({ id }) => id),
    ['enrol-13'],
  )
  assert.equal(last.incomplete, false)
  assert.equal(last.loadMore, undefined)
  assert.equal(calls.length, 13)

  calls.length = 0
  const pipelined = setup(true)
  const start = await pipelined.search(
    'Lab',
    capabilities,
    undefined,
    true,
    'restart',
  )
  const [remaining, duplicate] = await Promise.all([
    start.loadMoreDevices(),
    start.loadMoreDevices(),
  ])
  assert.equal(remaining, duplicate)
  assert.equal(pipelined.sourceReads(), 1)
  assert.equal(calls.length, 13)
  assert.deepEqual(
    remaining.results.map(({ id }) => id),
    ['enrol-13'],
  )
  assert.equal(remaining.failed, true)
  failure = false
  const sourcePage = await remaining.loadMore()
  assert.equal(pipelined.sourceReads(), 2)
  assert.deepEqual(calls.slice(13), [later.enrolmentId])
  assert.deepEqual(
    sourcePage.results.map(({ id }) => id),
    [later.enrolmentId, 'enrol-13'],
  )
  assert.equal(sourcePage.failed, true)
  const finished = await sourcePage.loadMore()
  assert.equal(pipelined.sourceReads(), 2)
  assert.deepEqual(calls.slice(13), [later.enrolmentId, 'enrol-2'])
  assert.deepEqual(
    finished.results.map(({ id }) => id),
    [later.enrolmentId, 'enrol-2', 'enrol-13'],
  )
  assert.equal(finished.incomplete, false)
  assert.equal(finished.loadMore, undefined)

  const controller = new AbortController()
  const started = Promise.withResolvers()
  const finish = Promise.withResolvers()
  const interrupted = setup(false, (id) => {
    if (id !== 'enrol-13') return
    started.resolve()
    return finish.promise
  })
  const available = await interrupted.search(
    'Lab',
    capabilities,
    controller.signal,
    true,
    'restart',
  )
  const stalePage = available.loadMoreDevices()
  await started.promise
  controller.abort()
  finish.resolve()
  await assert.rejects(stalePage, { name: 'AbortError' })
  assert.equal(interrupted.sourceReads(), 1)
})

test('device search withdraws awaiting-enrolment results when the ADE source becomes unavailable', async () => {
  let tokenAvailable = true
  const query = 'SYNTH-LAB'
  const pending = adeRecord('pending-ade', query)
  const mdmId = 'enrol-synthetic'
  const search = createBrowserGlobalSearch({
    devices: {
      listDevices: async () => ({
        items: [{ id: deviceId, name: 'Synthetic Mac', platform: 'macos' }],
        nextCursor: null,
      }),
    },
    mdm: {
      getMDMEnrolments: async () => ({
        enrolments: [
          {
            enrolmentId: mdmId,
            state: 'active',
            platform: 'macos',
            modelFamily: 'Mac',
            serialNumber: query,
            lastSeenAt: null,
          },
        ],
        nextCursor: null,
      }),
    },
    ade: {
      async list(cursor, searchTerm) {
        assert.equal(searchTerm, query)
        if (!tokenAvailable)
          return { status: 'no-token', devices: [], nextCursor: null }
        return {
          status: 'observed',
          devices: cursor === undefined ? [pending] : [],
          nextCursor: `${cursor ?? 'ade'}-next`,
        }
      },
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const otherHrefs = [`/devices/${deviceId}`, `/devices/enrolments/${mdmId}`]
  const initial = await search(query, ['fleet.read'])
  assert.deepEqual(
    initial.results.map(({ href }) => href),
    [...otherHrefs, '/devices/automated/pending-ade'],
  )

  tokenAvailable = false
  const continued = await initial.loadMoreDevices()
  assert.deepEqual(
    continued.results.map(({ href }) => href),
    otherHrefs,
  )
  assert.equal(continued.incomplete, true)
  assert.equal(continued.loadMore, undefined)

  const fresh = await search(query, ['fleet.read'])
  assert.deepEqual(
    fresh.results.map(({ href }) => href),
    otherHrefs,
  )
  assert.deepEqual(fresh.incomplete, ['device'])
  assert.equal(fresh.loadMoreDevices, undefined)
})

test('device search labels a bounded or failed channel as incomplete and keeps agent results', async () => {
  const base = {
    devices: {
      listDevices: async () => ({
        items: [
          {
            id: deviceId,
            name: 'Build Mac',
            platform: 'macos',
            facts: null,
            liveness: 'current',
            lastSeenAt: '2026-11-01T00:00:00Z',
          },
        ],
      }),
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  }
  const endless = createBrowserGlobalSearch({
    ...base,
    mdm: {
      getMDMEnrolments: async () => ({ enrolments: [], nextCursor: 'more' }),
    },
  })
  assert.deepEqual((await endless('build', ['fleet.read'])).incomplete, [
    'device',
  ])
  const broken = createBrowserGlobalSearch({
    ...base,
    ade: {
      list: async () => {
        throw new Error('unavailable')
      },
    },
  })
  const response = await broken('build', ['fleet.read'])
  assert.deepEqual(response.incomplete, ['device'])
  assert.deepEqual(response.unavailable, [])
  assert.equal(response.results.length, 1)
})

test('device search keeps MDM and ADE record links when the agent read fails', async () => {
  const fail = async () => {
    throw new Error('unavailable')
  }
  const base = {
    devices: { listDevices: fail },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  }
  const search = createBrowserGlobalSearch({
    ...base,
    mdm: {
      getMDMEnrolments: async () => ({
        enrolments: [
          {
            enrolmentId: 'enrol-mdm',
            state: 'active',
            platform: 'macos',
            modelFamily: 'Mac',
            serialNumber: 'SER-SYNTH-MDM',
            lastSeenAt: null,
          },
        ],
        nextCursor: null,
      }),
    },
    ade: {
      list: async () => ({
        status: 'ready',
        devices: [adeRecord('ade-pending', 'SER-SYNTH-ADE')],
        nextCursor: null,
      }),
    },
  })
  const partial = await search('SER-SYNTH', ['fleet.read'])
  assert.deepEqual(
    partial.results.map(({ href }) => href),
    ['/devices/enrolments/enrol-mdm', '/devices/automated/ade-pending'],
  )
  assert.deepEqual(partial.incomplete, ['device'])
  assert.deepEqual(partial.unavailable, [])

  const failed = await createBrowserGlobalSearch({
    ...base,
    mdm: { getMDMEnrolments: fail },
    ade: { list: fail },
  })('SER-SYNTH', ['fleet.read'])
  assert.deepEqual(failed.results, [])
  assert.deepEqual(failed.unavailable, ['device'])
  assert.deepEqual(failed.incomplete, ['device'])
  assert.equal(typeof failed.loadMoreDevices, 'function')
})

test('device search retries a missing first page without restarting answered sources or the query', async () => {
  const calls = { agent: [], mdm: [], ade: [] }
  let packageCalls = 0
  const search = createBrowserGlobalSearch({
    devices: {
      async listDevices({ cursor, search }) {
        calls.agent.push([search, cursor])
        if (calls.agent.length === 1) throw new Error('unavailable')
        return {
          items: [{ id: deviceId, name: 'Synthetic Mac' }],
          nextCursor: null,
        }
      },
    },
    mdm: {
      async getMDMEnrolments({ cursor, state }) {
        calls.mdm.push([state, cursor])
        if (calls.mdm.length === 1) throw new Error('unavailable')
        return {
          enrolments: [],
          nextCursor: cursor === undefined ? 'mdm-next' : null,
        }
      },
    },
    ade: {
      async list(cursor) {
        calls.ade.push(cursor)
        if (calls.ade.length === 1) throw new Error('unavailable')
        return { status: 'observed', devices: [], nextCursor: null }
      },
    },
    groups: { list: async () => ({ items: [] }) },
    packages: {
      async getFleetPackages() {
        packageCalls++
        throw new Error('unavailable')
      },
    },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const initial = await search('Synthetic', ['fleet.read'])
  assert.deepEqual(initial.results, [])
  assert.deepEqual(initial.incomplete, ['device'])
  assert.deepEqual(initial.unavailable, ['device', 'package'])
  assert.equal(typeof initial.loadMoreDevices, 'function')
  assert.deepEqual(calls, {
    agent: [['Synthetic', undefined]],
    mdm: [['all', undefined]],
    ade: [undefined],
  })

  const recovered = await initial.loadMoreDevices()
  assert.deepEqual(
    recovered.results.map(({ href }) => href),
    [`/devices/${deviceId}`],
  )
  assert.equal(recovered.answered, true)
  assert.equal(recovered.failed, false)
  assert.equal(recovered.incomplete, true)
  assert.deepEqual(calls, {
    agent: [
      ['Synthetic', undefined],
      ['Synthetic', undefined],
    ],
    mdm: [
      ['all', undefined],
      ['all', undefined],
    ],
    ade: [undefined, undefined],
  })

  const complete = await recovered.loadMore()
  assert.deepEqual(complete.results, recovered.results)
  assert.equal(complete.failed, false)
  assert.equal(complete.incomplete, false)
  assert.equal(complete.loadMore, undefined)
  assert.deepEqual(calls, {
    agent: [
      ['Synthetic', undefined],
      ['Synthetic', undefined],
    ],
    mdm: [
      ['all', undefined],
      ['all', undefined],
      ['all', 'mdm-next'],
    ],
    ade: [undefined, undefined],
  })
  assert.equal(packageCalls, 2)
})

test('closing an in-flight device search stops the remaining secondary reads', async () => {
  const controller = new AbortController()
  const firstRead = Promise.withResolvers()
  const releaseFirstPage = Promise.withResolvers()
  const cursors = []
  const search = createBrowserGlobalSearch({
    devices: { listDevices: async () => ({ items: [], nextCursor: null }) },
    mdm: {
      async getMDMEnrolments({ cursor }) {
        cursors.push(cursor)
        if (cursor === undefined) {
          firstRead.resolve()
          await releaseFirstPage.promise
        }
        return { enrolments: [], nextCursor: 'mdm-next' }
      },
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const pending = search('Synthetic', ['fleet.read'], controller.signal)
  await firstRead.promise
  controller.abort()
  releaseFirstPage.resolve()
  const abandoned = await pending
  assert.deepEqual(cursors, [undefined])
  assert.equal(abandoned.loadMoreDevices, undefined)
})

test('device search keeps same-serial ADE candidates unless their enrolment links to a displayed device', async () => {
  const serial = 'SYNTH-SHARED'
  const agent = {
    id: deviceId,
    name: 'Synthetic Mac',
    platform: 'macos',
    facts: { serialNumber: serial },
    ddmFacts: { enrolmentId: 'enrol-linked' },
  }
  const unlinked = adeRecord('candidate-unlinked', serial)
  const linked = adeRecord('candidate-linked', `${serial}-HISTORY`)
  linked.enrollment.history.push({ enrolmentId: 'enrol-linked' })
  const search = createBrowserGlobalSearch({
    devices: {
      listDevices: async () => ({ items: [agent], nextCursor: null }),
    },
    ade: {
      list: async () => ({
        status: 'observed',
        devices: [unlinked, linked],
        nextCursor: null,
      }),
    },
    groups: { list: async () => ({ items: [] }) },
    packages: { getFleetPackages: async () => ({ items: [] }) },
    operations: { listOperations: async () => ({ items: [] }) },
  })
  const result = await search(serial, ['fleet.read'])
  assert.deepEqual(
    result.results.map(({ href }) => href),
    [`/devices/${deviceId}`, '/devices/automated/candidate-unlinked'],
  )
})

function adeRecord(id, serial) {
  return {
    id,
    serial,
    model: 'MacBook Pro',
    assignmentState: 'assigned',
    lastSyncOp: null,
    enrollment: { active: null, history: [] },
  }
}
