import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter, Route, Routes } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { fleetPackageParameters } =
  await server.ssrLoadModule('/src/admin-api.ts')
const {
  packageVersionSummariesRequired,
  packageVersionSpreads,
  packageColumnsFromSearchParams,
  packageColumnsToSearchParams,
  packagesVisibleCSV,
  packageListUpdateStatus,
  packagesListQueryKey,
  packageDeviceUpdateStatus,
  summarizePackageVersions,
} = await server.ssrLoadModule('/src/features/packages/PackagesPage.tsx')
const {
  brewConfigurationStatus,
  publishRefreshFailed,
  brewBooleanSettings,
  attestationPostureLabel,
} = await server.ssrLoadModule(
  '/src/features/brew-configuration/BrewConfigurationPage.tsx',
)
const {
  packageDeviceCsvState,
  packageHistoryHref,
  packagesListHref,
  routePackage,
  PackageDetailPage,
} = await server.ssrLoadModule('/src/features/packages/PackageDetailPage.tsx')
const { openSavedView } = await server.ssrLoadModule(
  '/src/components/saved-views-menu.tsx',
)
const { PackagesPage } = await server.ssrLoadModule(
  '/src/features/packages/PackagesPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { LicensesPage } = await server.ssrLoadModule(
  '/src/features/packages/LicensesPage.tsx',
)
const { BrewConfigurationPage } = await server.ssrLoadModule(
  '/src/features/brew-configuration/BrewConfigurationPage.tsx',
)
const { visibleCSV } = await server.ssrLoadModule(
  '/src/features/packages/software-surface.tsx',
)
const {
  catalogueEnrichmentKey,
  catalogueEnrichmentMap,
  globalPopularityLabel,
} = await server.ssrLoadModule('/src/features/packages/catalogue-enrichment.ts')

test.after(async () => {
  await server.close()
})

test('CSV guards text after whitespace and preserves genuine numbers', () => {
  for (const value of [' =1', '＋2', '\u00a0\tlabel', '\ufeff@name']) {
    const csv = visibleCSV(['Name'], [[value]])
    assert.ok(csv.includes('"' + "'" + value + '"'), csv)
  }
  assert.equal(visibleCSV(['Change'], [[-2]]), '"Change"\r\n"-2"\r\n')
})

test('package route parameters are decoded once', () => {
  assert.deepEqual(routePackage('formula~python@3.12'), [
    'formula',
    'python@3.12',
  ])
  assert.deepEqual(routePackage('formula~100%'), ['formula', '100%'])
  assert.equal(routePackage('nonsense'), null)
})

test('a package record leads back to its own kind and to its own history', () => {
  assert.equal(packagesListHref('formula', false), '/software')
  assert.equal(
    packagesListHref('cask', true),
    '/software?kind=cask&outdated=true',
  )
  assert.equal(
    packageHistoryHref('cask', 'homebrew/cask/example'),
    '/software?kind=cask&packageKind=cask&packageIdentity=homebrew%2Fcask%2Fexample',
  )
})

test('the open saved view is the chosen one while its filters hold, and none once they change', () => {
  const views = [
    { name: 'One', query: 'outdated=true' },
    { name: 'Two', query: 'outdated=true' },
  ]
  assert.equal(openSavedView(views, 'outdated=true', 'Two')?.name, 'Two')
  assert.equal(openSavedView(views, 'outdated=true', null)?.name, 'One')
  assert.equal(openSavedView(views, 'kind=cask', 'Two'), null)
})

function renderAt(path, pattern, Component) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [path] },
      createElement(
        Routes,
        null,
        createElement(Route, {
          path: pattern,
          element: createElement(Component),
        }),
      ),
    ),
  )
}

test('Packages is a table-first list page: toolbar, then the collection, no stacked forms', () => {
  const markup = renderAt('/software', '/software', () =>
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: ['fleet.read'],
      },
      createElement(PackagesPage),
    ),
  )
  assert.match(markup, /<h1[^>]*>Packages<\/h1>/)
  assert.match(markup, /aria-label="About this page"/)
  const toolbar = markup.indexOf('console-list-page__toolbar')
  const collection = markup.indexOf('console-list-page__collection')
  assert.ok(
    toolbar >= 0 && collection > toolbar,
    'toolbar precedes the collection',
  )
  const toolbarMarkup = markup.slice(toolbar, collection)
  for (const control of [
    'Search packages',
    'Columns',
    'Saved views',
    'Save current view as',
    'Save view',
    'Download visible CSV',
  ])
    assert.ok(
      toolbarMarkup.replaceAll(/<[^>]+>/gu, '').includes(control) ||
        toolbarMarkup.includes(control),
      `toolbar offers ${control}`,
    )
  assert.doesNotMatch(markup, /Visible columns/)
  // The read has not answered: the collection is a loading state, never a zero.
  assert.match(markup.slice(collection), /aria-label="Loading packages"/)
  assert.doesNotMatch(markup, /No packages found/)
})

test('Packages search can be repeated in either managed catalogue without copying package filters', () => {
  const markup = renderAt(
    '/software?kind=cask&search=Example%20%26%20Co&outdated=true',
    '/software',
    () =>
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(PackagesPage),
      ),
  )
  assert.match(markup, /href="\/library\/apps\?search=Example\+%26\+Co"/u)
  assert.match(
    markup,
    /href="\/library\/signed-packages\?search=Example\+%26\+Co"/u,
  )
  assert.match(
    markup,
    /href="\/software\?search=Example\+%26\+Co"[^>]*>Search installed formulae/u,
  )
  assert.match(
    markup,
    /href="\/devices"[^>]*>Find installed applications by device/u,
  )
  assert.doesNotMatch(markup, /No packages found/u)
})

test('Package detail is a record page that names the package before its installations load', () => {
  // The page reads capabilities (the category editor), so it renders inside
  // the provider the app supplies, as the Packages list test does.
  const DetailWithCapabilities = () =>
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: ['fleet.read'],
      },
      createElement(PackageDetailPage),
    )
  const markup = renderAt(
    '/software/packages/formula~openssl%403',
    '/software/packages/:packageId',
    DetailWithCapabilities,
  )
  assert.match(markup, /<h1[^>]*>openssl@3<\/h1>/)
  assert.match(markup, /aria-label="Package facts"/)
  assert.match(markup, /Copy package identity/)
  assert.match(markup, /href="\/software"[^>]*>Back to packages/)
  assert.match(markup, /aria-label="Loading package installations"/)
  const invalid = renderAt(
    '/software/packages/nonsense',
    '/software/packages/:packageId',
    DetailWithCapabilities,
  )
  assert.match(invalid, /Invalid package route\./)
  assert.doesNotMatch(invalid, /Loading package installations/)
})

test('a formula title can be searched in the other sources without implying a match', () => {
  const markup = renderAt(
    '/software/packages/formula~fixture-tool%403?outdated=true',
    '/software/packages/:packageId',
    () =>
      createElement(
        CapabilityProvider,
        {
          role: 'auditor',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(PackageDetailPage),
      ),
  )
  assert.match(markup, /href="\/library\/apps\?search=fixture-tool%403"/u)
  assert.match(
    markup,
    /href="\/library\/signed-packages\?search=fixture-tool%403"/u,
  )
})

test('only an explicitly identified Homebrew core formula links to version-lock drift', () => {
  const renderDetail = (kind, identity) =>
    renderAt(
      `/software/packages/${kind}~${encodeURIComponent(identity)}`,
      '/software/packages/:packageId',
      () =>
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities: ['fleet.read'],
          },
          createElement(PackageDetailPage),
        ),
    )
  const evidenceHref =
    'href="/software/version-locks?formula=homebrew%2Fcore%2Ffixture-tool"'
  assert.ok(
    renderDetail('formula', 'homebrew/core/fixture-tool').includes(
      evidenceHref,
    ),
  )
  const cask = renderDetail('cask', 'homebrew/cask/fixture-tool')
  assert.match(cask, />homebrew\/cask\/fixture-tool<\/h1>/u)
  for (const html of [
    cask,
    renderDetail('formula', 'fixture-tool'),
    renderDetail('formula', 'fixture/other/fixture-tool'),
  ])
    assert.doesNotMatch(html, /href="\/software\/version-locks\?formula=/u)
})

test('Licences is a list page with its filters and export in the toolbar', () => {
  const markup = renderAt(
    '/software/licences',
    '/software/licences',
    LicensesPage,
  )
  assert.match(markup, /<h1[^>]*>Licences<\/h1>/)
  const toolbar = markup.indexOf('console-list-page__toolbar')
  const collection = markup.indexOf('console-list-page__collection')
  assert.ok(toolbar >= 0 && collection > toolbar)
  assert.ok(markup.slice(toolbar, collection).includes('Download visible CSV'))
  assert.match(markup.slice(collection), /aria-label="Loading licences"/)
})

test('Homebrew settings creates through a toolbar button, not a form on the page', () => {
  const markup = renderAt(
    '/software/homebrew-settings',
    '/software/homebrew-settings',
    () =>
      createElement(
        CapabilityProvider,
        {
          role: 'admin',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: [
            'brew-configuration.read',
            'brew-configuration.manage',
          ],
        },
        createElement(BrewConfigurationPage),
      ),
  )
  assert.match(markup, /<h1[^>]*>Homebrew settings<\/h1>/)
  const toolbar = markup.indexOf('console-list-page__toolbar')
  const collection = markup.indexOf('console-list-page__collection')
  assert.ok(toolbar >= 0 && collection > toolbar)
  assert.ok(markup.slice(toolbar, collection).includes('New configuration'))
  assert.doesNotMatch(
    markup,
    /Publish configuration|Boolean settings|Integer settings/,
  )
  assert.match(
    markup.slice(collection),
    /aria-label="Loading Homebrew settings"/,
  )
})

test('Homebrew readers have no configuration publisher', () => {
  const path = '/software/homebrew-settings'
  const markup = renderAt(path, path, () =>
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: ['brew-configuration.read'],
      },
      createElement(BrewConfigurationPage),
    ),
  )
  assert.match(markup, /Homebrew settings/)
  assert.doesNotMatch(markup, /New configuration|Publish configuration/)
})

test('the packages list query key tells an unfiltered licence from the unknown-licence filter', () => {
  const key = (license) =>
    packagesListQueryKey('formula', undefined, false, license, false)
  assert.notEqual(key(undefined), key(null))
  assert.notEqual(key(null), key('null'))
  assert.notEqual(key(undefined), key('MIT'))
  assert.equal(key('MIT'), key('MIT'))
})

test('the Homebrew settings editor offers the attestation setting and reports it as configured, never verified', () => {
  assert.ok(brewBooleanSettings.includes('HOMEBREW_VERIFY_ATTESTATIONS'))
  assert.equal(
    attestationPostureLabel('configured'),
    'Attestations: configured',
  )
  assert.equal(
    attestationPostureLabel('not configured'),
    'Attestations: not configured',
  )
  assert.equal(attestationPostureLabel('unknown'), 'Attestations: unknown')
  for (const value of [
    'configured',
    'not configured',
    'unknown',
    'verified',
    undefined,
  ])
    assert.doesNotMatch(attestationPostureLabel(value), /verified/i)
})

test('a publish whose list reload failed warns whether or not the list had data', () => {
  assert.equal(publishRefreshFailed(true, 'partial'), true)
  assert.equal(publishRefreshFailed(true, 'error'), true)
  assert.equal(publishRefreshFailed(true, 'loading'), false)
  assert.equal(publishRefreshFailed(true, 'ready'), false)
  assert.equal(publishRefreshFailed(false, 'error'), false)
  assert.equal(publishRefreshFailed(false, 'partial'), false)
})

test('package version summaries retain the observed installed and catalogue distributions', () => {
  const summary = summarizePackageVersions(
    [
      {
        deviceId: 'device-a',
        deviceName: 'Build Mac',
        installedVersions: ['3.5.2', '3.5.2', '3.4.1'],
        outdated: false,
        currentVersion: '3.5.2',
        installation: 'explicit',
        asOf: '2026-08-18T08:00:00Z',
      },
      {
        deviceId: 'device-b',
        deviceName: 'Lab Mac',
        installedVersions: ['3.5.2'],
        outdated: false,
        currentVersion: '3.5.2',
        installation: 'transitive',
        asOf: '2026-08-18T08:01:00Z',
      },
      {
        deviceId: 'device-c',
        deviceName: 'Offline Mac',
        installedVersions: ['3.4.1'],
        outdated: true,
        currentVersion: null,
        installation: 'explicit',
        asOf: '2026-08-18T08:02:00Z',
      },
    ],
    true,
  )

  assert.deepEqual(summary, {
    installed: [
      { version: '3.4.1', endpointCount: 2 },
      { version: '3.5.2', endpointCount: 2 },
    ],
    current: [{ version: '3.5.2', endpointCount: 2 }],
    unknownCurrentEndpoints: 1,
    truncated: true,
  })
})

test('unknown catalogue versions never produce a positive update status', () => {
  const item = { outdatedDevices: 0 }
  const known = {
    status: 'ready',
    summary: {
      current: [{ version: '3.5.2', endpointCount: 1 }],
      unknownCurrentEndpoints: 0,
      truncated: false,
    },
  }
  assert.equal(packageListUpdateStatus(item, known), 'current')
  assert.equal(
    packageListUpdateStatus(item, {
      ...known,
      summary: { ...known.summary, unknownCurrentEndpoints: 1 },
    }),
    'unknown',
  )
  assert.equal(packageListUpdateStatus(item, undefined), 'unknown')
  assert.equal(
    packageListUpdateStatus({ outdatedDevices: 1 }, known),
    'outdated',
  )
  assert.equal(
    packageDeviceUpdateStatus({ outdated: false, currentVersion: null }),
    'unknown',
  )
  assert.equal(
    packageDeviceUpdateStatus({ outdated: false, currentVersion: '3.5.2' }),
    'current',
  )
  assert.equal(
    packageDeviceCsvState({ outdated: false, currentVersion: null }),
    'Unknown',
  )
})

test('unacknowledged or unreported Brew configuration is unknown', () => {
  const state = {
    intended: { revision: 2 },
    acknowledgedRevision: 2,
    effective: { revision: 2 },
    drifted: false,
  }
  assert.equal(brewConfigurationStatus(state), 'current')
  assert.equal(
    brewConfigurationStatus({ ...state, acknowledgedRevision: null }),
    'unknown',
  )
  assert.equal(
    brewConfigurationStatus({ ...state, effective: null }),
    'unknown',
  )
  assert.equal(brewConfigurationStatus({ ...state, drifted: true }), 'drifted')
})

test('a device with no Brew configuration is not shown as unknown or current', () => {
  const none = {
    intended: null,
    acknowledgedRevision: null,
    effective: null,
    drifted: false,
  }
  assert.equal(brewConfigurationStatus(none), 'none')
  // Until the Mac reports the removal, its last answer is an old one.
  assert.equal(
    brewConfigurationStatus({
      ...none,
      acknowledgedRevision: 2,
      effective: { revision: 2 },
    }),
    'unknown',
  )
})

test('package catalogue enrichment keeps human metadata and a raw global signal keyed to identity', () => {
  const entry = {
    kind: 'formula',
    identity: 'homebrew/core/gh',
    displayName: 'gh',
    description: 'Command-line tool',
    homepage: 'https://example.test/gh',
    availableVersion: '2.0',
    globalPopularity: {
      metric: 'formula-install-on-request',
      windowDays: 30,
      installs30Days: 321,
    },
    required: false,
    selfInstallable: true,
    selfInstallUnavailableReason: null,
  }
  assert.equal(
    catalogueEnrichmentMap([entry]).get(
      catalogueEnrichmentKey(entry.kind, entry.identity),
    ),
    entry,
  )
  assert.equal(
    globalPopularityLabel(entry.globalPopularity),
    '321 global requested installs in the past 30 days',
  )
})

test('package columns use an ordered shareable URL contract', () => {
  const columns = packageColumnsFromSearchParams(
    new URLSearchParams('columns=identity,asOf,identity,invalid'),
  )
  assert.deepEqual(columns, ['identity', 'asOf'])
  assert.equal(
    packageColumnsToSearchParams(columns).get('columns'),
    'identity,asOf',
  )
})

test('version summaries are asked for only when something shows them', () => {
  for (const column of ['versionSpread', 'currentVersion', 'outdatedDevices']) {
    assert.equal(
      packageVersionSummariesRequired(['identity', column], 'identity'),
      true,
    )
  }
  assert.equal(
    packageVersionSummariesRequired(['identity', 'asOf'], 'identity'),
    false,
  )
  assert.equal(
    packageVersionSummariesRequired(['identity'], 'versionSpread'),
    true,
  )
  const read = (include) =>
    fleetPackageParameters(
      'formula',
      undefined,
      false,
      undefined,
      false,
      include,
    ).get('includeVersionSummaries')
  assert.equal(read(true), 'true')
  assert.equal(read(false), null)
})

test('a listed package without a version summary is unavailable and unknown', () => {
  const item = { kind: 'formula', identity: 'a', outdatedDevices: 0 }
  const spreads = packageVersionSpreads([
    item,
    {
      ...item,
      identity: 'b',
      versionSummary: {
        installed: [
          { version: 'b', endpointCount: 1 },
          { version: 'A', endpointCount: 2 },
        ],
        current: [{ version: 'b', endpointCount: 1 }],
        unknownCurrentEndpoints: 0,
        truncated: false,
      },
    },
  ])
  assert.deepEqual(spreads['formula:a'], { status: 'unavailable' })
  assert.equal(packageListUpdateStatus(item, spreads['formula:a']), 'unknown')
  assert.deepEqual(
    spreads['formula:b'].summary.installed.map(({ version }) => version),
    ['A', 'b'],
  )
  assert.equal(packageListUpdateStatus(item, spreads['formula:b']), 'current')
})

test('visible-page CSV preserves visible column order and neutralizes spreadsheet formulae', () => {
  assert.equal(
    packagesVisibleCSV(
      [
        {
          kind: 'formula',
          identity: '=unsafe',
          devicesInstalled: 2,
          outdatedDevices: 1,
          installation: 'explicit',
          asOf: '2026-08-25T01:02:03Z',
        },
      ],
      ['identity', 'devicesInstalled', 'asOf'],
    ),
    '"Package","Devices installed","Latest observation"\r\n"\'=unsafe","2","2026-08-25T01:02:03Z"\r\n',
  )
  assert.equal(
    visibleCSV(['Value'], [['quoted "value"']]),
    '"Value"\r\n"quoted ""value"""\r\n',
  )
})

test('availability is scoped to the selected package and catalogue permission', async () => {
  const { createAvailabilityBaselineAPI } = await server.ssrLoadModule(
    '/src/features/system/availability-baseline-api.ts',
  )
  const identity = 'homebrew/core/tool@2'
  const items = ['bottle', 'no-bottle', 'unknown', 'hard-refused'].map(
    (status, i) => ({
      source: 'control-plane-baseline',
      packageKind: 'formula',
      packageIdentity: identity,
      platform: i < 2 ? 'macos' : 'linux',
      architecture: i % 2 === 0 ? 'arm64' : 'x86_64',
      status,
      bottleTag: null,
    }),
  )
  const api = createAvailabilityBaselineAPI(async (path) => {
    assert.equal(
      path,
      '/api/v1/catalogue/availability/package?kind=formula&identity=homebrew%2Fcore%2Ftool%402',
    )
    return { items }
  })
  assert.deepEqual(
    (await api.package('formula', identity)).map((cell) => cell.status),
    ['bottle', 'no-bottle', 'unknown', 'hard-refused'],
  )
  items[0].bottleTag = 123
  await assert.rejects(api.package('formula', identity))
  items[0].bottleTag = null
  items[0].sourceAsOf = 'invalid'
  await assert.rejects(api.package('formula', identity))
  delete items[0].sourceAsOf
  items[0].packageIdentity = 'homebrew/core/other'
  await assert.rejects(api.package('formula', identity))
  items[0] = items[1]
  await assert.rejects(api.package('formula', identity))
  const page = (capabilities) =>
    renderAt(
      '/software/packages/formula~homebrew%2Fcore%2Ftool%402',
      '/software/packages/:packageId',
      () =>
        createElement(
          CapabilityProvider,
          {
            role: 'auditor',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(PackageDetailPage),
        ),
    )
  assert.match(
    page(['fleet.read', 'catalogue.requests.read']),
    /Loading package availability/,
  )
  assert.doesNotMatch(page(['fleet.read']), /Loading package availability/)
})
