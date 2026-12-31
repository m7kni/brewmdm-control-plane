import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { parseAppsCatalogueRead, createAppsCatalogueAPI } =
  await server.ssrLoadModule(
    '/src/features/mdm-apps-catalogue/apps-catalogue-api.ts',
  )
const { AppsCatalogueObservation, AssetDetails } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/AppsCataloguePage.tsx',
)
const { managedAppObservation } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/ManagedAppEvidence.tsx',
)
const { canDraftGroupAppBlock } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/app-block.ts',
)
// Mounted-handler captures from the Go application router test.
const capture = async (name) =>
  JSON.parse(
    await readFile(
      new URL(
        `../../../../internal/httpapi/testdata/apps-catalogue/${name}`,
        import.meta.url,
      ),
      'utf8',
    ),
  )
const captures = {
  noLibrary: await capture('no-library.json'),
  iosApps: await capture('ios-apps-no-token.json'),
  missing: await capture('missing.json'),
  partial: await capture('partial.json'),
  latestUnavailable: await capture('latest-unavailable.json'),
  unlimited: await capture('unlimited.json'),
  twoLibraries: await capture('two-libraries.json'),
}
const render = (read, view, canBlock = false) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(AppsCatalogueObservation, {
        read,
        view,
        canBlock,
      }),
    ),
  )

test('strict Apps catalogue parser accepts every captured Go-wire state', () => {
  for (const wire of Object.values(captures))
    assert.deepEqual(parseAppsCatalogueRead(wire), wire)
})

test('catalogue headings use the stored location name and keep an unnamed location identifiable', () => {
  const wire = structuredClone(captures.twoLibraries)
  const [named, unnamed] = wire.libraries
  named.displayName = 'Fixture Campus'
  delete unnamed.displayName
  const markup = render(parseAppsCatalogueRead(wire))
  assert.ok(markup.includes(`title="${named.unitId}">Fixture Campus</h2>`))
  assert.ok(
    markup.includes(
      `title="${unnamed.unitId}">Unnamed Apps and Books location</h2>`,
    ),
  )
})

test('strict Apps catalogue parser rejects contract drift and laundered states', () => {
  const asset = (p) => p.libraries[0].asset
  const cases = [
    [captures.partial, (p) => (p.secret = 'unexpected')],
    // An empty registered list is an empty success, not "no library".
    [captures.partial, (p) => (p.libraries = [])],
    [captures.noLibrary, (p) => (p.status = 'registered')],
    [captures.iosApps, (p) => (p.iosApps[0].manifestUrl = 'unexpected')],
    [captures.iosApps, (p) => (p.iosApps[0].appStoreId = '123456')],
    [captures.iosApps, (p) => p.iosApps.push(p.iosApps[0])],
    // A bundle ID belongs only to a bundle-ID declaration.
    [captures.iosApps, (p) => (p.iosApps[0].bundleId = 'com.example.utility')],
    [captures.iosApps, (p) => (p.iosApps[1].bundleId = 'com.example.utility')],
    [captures.iosApps, (p) => (p.iosApps[2].bundleId = '')],
    // No observation must stay missing with a null snapshot.
    [captures.missing, (p) => (asset(p).coverage = 'partial')],
    [captures.partial, (p) => (asset(p).coverage = 'missing')],
    [captures.partial, (p) => (asset(p).latestAttempt = null)],
    [
      captures.partial,
      (p) =>
        (asset(p).latestAttempt.at = asset(p).snapshot.recordedAt.replace(
          '09:00',
          '08:00',
        )),
    ],
    [
      captures.latestUnavailable,
      (p) => (asset(p).latestAttempt.at = '2026-10-24T08:00:00Z'),
    ],
    [
      captures.partial,
      (p) => (asset(p).snapshot.rows = asset(p).snapshot.rows.slice(1)),
    ],
    [
      captures.partial,
      (p) => (asset(p).snapshot.rows[1] = asset(p).snapshot.rows[0]),
    ],
    [
      captures.partial,
      (p) => (asset(p).snapshot.rows[0].licences.availableCount = -1),
    ],
    [
      captures.partial,
      (p) => delete asset(p).snapshot.rows[1].licences.totalCount,
    ],
    [
      captures.partial,
      (p) => (asset(p).snapshot.rows[0].licences = { kind: 'unlimited' }),
    ],
    [
      captures.unlimited,
      (p) => (asset(p).snapshot.rows[0].licences.availableCount = 0),
    ],
    [
      captures.unlimited,
      (p) => (asset(p).snapshot.rows[0].licences.kind = 'finite'),
    ],
    [captures.partial, (p) => (asset(p).snapshot.rows[1].iosQualified = true)],
    [captures.partial, (p) => (asset(p).snapshot.rows[0].productType = null)],
    [
      captures.partial,
      (p) => delete asset(p).snapshot.rows[0].bundleIdentifier,
    ],
    [
      captures.partial,
      (p) => (asset(p).snapshot.rows[0].bundleIdentifier = ''),
    ],
    [captures.partial, (p) => (asset(p).snapshot.source.nextPageIndex = 2)],
    [captures.partial, (p) => (asset(p).snapshot.observationId = 'not-uuid')],
    [captures.partial, (p) => (p.libraries[0].metadata.snapshot = {})],
    [captures.partial, (p) => (p.libraries[0].metadata.coverage = 'partial')],
  ]
  for (const [fixture, mutate] of cases) {
    const invalid = structuredClone(fixture)
    mutate(invalid)
    assert.throws(() => parseAppsCatalogueRead(invalid))
  }
})

test('Apps catalogue API reads only the owner route through the supplied transport', async () => {
  const calls = []
  const api = createAppsCatalogueAPI(async (path) => {
    calls.push(path)
    return captures.missing
  })
  assert.deepEqual(await api.read(), captures.missing)
  assert.deepEqual(calls, ['/api/v1/mdm/apps-catalogue'])
})

test('rendered copy distinguishes recorded, partial, unavailable and missing without availability claims', () => {
  const partial = render(captures.partial)
  assert.match(partial, /Recorded\s+<span class="ui-timestamp"><time/u)
  assert.doesNotMatch(partial, /Recorded at/u)
  assert.match(partial, />Partial</u)
  assert.doesNotMatch(partial, /Latest refresh unavailable/u)
  // Explicit finite zero stays zero; a missing count is Unknown, never 0.
  assert.match(partial, /Available 0 · Total 10 · Retired 0/u)
  assert.match(partial, /Available Unknown · Total Unknown · Retired Unknown/u)

  const unavailable = render(captures.latestUnavailable)
  assert.match(
    unavailable,
    /Apps and Books snapshot · Recorded[\s\S]*?date[Tt]ime="2026-10-24T09:00:00\.000Z"/u,
  )
  assert.match(
    unavailable,
    /Latest refresh unavailable[\s\S]*?date[Tt]ime="2026-10-24T10:00:00\.000Z"/u,
  )
  assert.doesNotMatch(unavailable, /Latest refresh unavailable at/u)
  assert.match(unavailable, />Partial</u)
  assert.match(unavailable, /fixture-library, finite selection, page 3 of 4/u)

  const unlimited = render(captures.unlimited)
  assert.match(unlimited, />Unlimited</u)
  assert.doesNotMatch(unlimited, /Available/u)

  const missing = render(captures.missing)
  assert.doesNotMatch(
    missing,
    /Recorded\s+<span class="ui-timestamp">|Partial/u,
  )
  assert.match(missing, /not an empty catalogue/u)
  assert.match(missing, /No metadata observation is recorded/u)

  assert.match(
    render(captures.noLibrary),
    /No Apps and Books library is registered/u,
  )

  for (const markup of [partial, unavailable, unlimited, missing])
    assert.doesNotMatch(markup, /Currently available|up to date|\bfresh\b/iu)
})

test('configured apps precede recorded asset rows and an empty library', () => {
  const read = structuredClone(captures.twoLibraries)
  const { snapshot } = read.libraries[0].asset
  snapshot.rows = []
  snapshot.source.size = 0
  read.iosApps = captures.iosApps.iosApps

  const markup = render(parseAppsCatalogueRead(read))
  const populated = markup.indexOf('Available 0 · Total 10 · Retired 0')
  const empty = markup.indexOf('The recorded page reported no assets.')
  const configured = markup.indexOf('Configured iPhone and iPad apps')
  assert.ok(populated >= 0, 'a recorded asset with licence facts is present')
  assert.ok(empty > populated, 'the empty library follows the recorded row')
  assert.ok(
    configured >= 0 && configured < populated,
    'configured apps precede the recorded row',
  )
})

test('configured iOS apps are listed without a token and only match qualified licence observations', () => {
  const read = parseAppsCatalogueRead(captures.iosApps)
  const tokenless = render(read)
  assert.match(tokenless, /com\.example\.catalogue\.custom[\s\S]*Custom app/u)
  assert.match(tokenless, /com\.example\.catalogue\.store[\s\S]*App Store/u)
  assert.match(tokenless, /Custom app[\s\S]*No App Store ID to match/u)
  assert.match(
    tokenless,
    /App Store[\s\S]*No Apps and Books library registered/u,
  )
  assert.doesNotMatch(tokenless, /No matching asset on the recorded pages/u)

  const withLibrary = structuredClone(captures.partial)
  withLibrary.iosApps = read.iosApps
  withLibrary.libraries[0].asset.snapshot.rows[0].adamId = '123456'
  withLibrary.libraries[0].asset.snapshot.rows[1].adamId = '123456'
  const authoredPanel = render(parseAppsCatalogueRead(withLibrary)).match(
    /<caption[^>]*>Configured iPhone and iPad apps<\/caption>[\s\S]*?<\/table>/u,
  )?.[0]
  assert.ok(authoredPanel, 'the configured apps table is present')
  assert.match(
    authoredPanel,
    /fixture-library \(STDQ\)<\/a>\s*: Available 0 · Total 10 · Retired 0/u,
  )
  assert.doesNotMatch(authoredPanel, /\(PLUS\)/u)
  assert.match(authoredPanel, /Custom app[\s\S]*No App Store ID to match/u)
})

test('a configured app links to its exact retained licence record, not another price or a custom app', () => {
  const read = structuredClone(captures.latestUnavailable)
  read.iosApps = captures.iosApps.iosApps
  const library = read.libraries[0]
  const [qualified, other] = library.asset.snapshot.rows
  qualified.adamId = '123456'
  other.adamId = '123456'
  const markup = render(parseAppsCatalogueRead(read))
  const links = [...markup.matchAll(/href="([^"]*\?unit=[^"]+)"/gu)].map(
    ([, href]) =>
      new URL(href.replaceAll('&amp;', '&'), 'https://example.test'),
  )
  assert.deepEqual(
    links.map(({ pathname, searchParams }) => [
      pathname,
      Object.fromEntries(searchParams),
    ]),
    [
      [
        '/library/apps',
        {
          unit: library.unitId,
          asset: '123456',
          pricing: qualified.pricingParam,
        },
      ],
    ],
  )
  const app = read.iosApps.find(({ appStoreId }) => appStoreId === '123456')
  assert.ok(markup.includes(`href="/library/apps?app=${app.id}"`))
  assert.match(markup, /Latest refresh unavailable/u)
})

test('licence evidence uses location names while keeping the exact library and price', () => {
  const read = structuredClone(captures.twoLibraries)
  read.iosApps = captures.iosApps.iosApps
  const [named, other] = read.libraries
  named.displayName = 'Fixture Campus'
  for (const library of read.libraries) {
    for (const row of library.asset.snapshot.rows) row.adamId = '123456'
  }
  const evidenceLinks = (read) =>
    [
      ...render(parseAppsCatalogueRead(read)).matchAll(
        /<a\b([^>]*href="\/library\/apps\?unit=[^"]+"[^>]*)>([^<]+)<\/a>/gu,
      ),
    ].map(([, attributes, label]) => {
      const [, href] = attributes.match(/\bhref="([^"]+)"/u)
      const title = attributes.match(/\btitle="([^"]+)"/u)?.[1]
      const url = new URL(href.replaceAll('&amp;', '&'), 'https://example.test')
      return { label, title, query: Object.fromEntries(url.searchParams) }
    })
  const expected = (library, label) => ({
    label,
    title: library.asset.snapshot.source.libraryUid,
    query: { unit: library.unitId, asset: '123456', pricing: 'STDQ' },
  })

  assert.deepEqual(evidenceLinks(read), [
    expected(named, 'Fixture Campus (STDQ)'),
    expected(other, 'fixture-library-two (STDQ)'),
  ])
  other.displayName = named.displayName
  assert.deepEqual(evidenceLinks(read), [
    expected(named, 'Fixture Campus (library fixture-library) (STDQ)'),
    expected(other, 'Fixture Campus (library fixture-library-two) (STDQ)'),
  ])
})

test('opening app or licence evidence keeps the current Apps search and sort', () => {
  const read = structuredClone(captures.latestUnavailable)
  read.iosApps = captures.iosApps.iosApps
  const library = read.libraries[0]
  const [qualified] = library.asset.snapshot.rows
  qualified.adamId = '123456'
  const app = read.iosApps.find(({ appStoreId }) => appStoreId === '123456')
  const utility = read.iosApps.find(
    ({ bundleId }) => bundleId === 'com.example.utility',
  )
  const view = {
    search: 'App Store',
    sort: { key: 'assignedCount', direction: 'descending' },
  }
  const markup = render(parseAppsCatalogueRead(read), view)
  const links = [...markup.matchAll(/href="(\/library\/apps\?[^"]+)"/gu)].map(
    ([, href]) =>
      Object.fromEntries(
        new URL(href.replaceAll('&amp;', '&'), 'https://example.test')
          .searchParams,
      ),
  )
  const filters = {
    search: 'App Store',
    sort: 'assignedCount',
    direction: 'desc',
  }
  assert.deepEqual(links, [
    {
      unit: library.unitId,
      asset: '123456',
      pricing: qualified.pricingParam,
      ...filters,
    },
    { app: app.id, ...filters },
    { app: utility.id, ...filters },
  ])
})

test('a retained licence record leads to each exact iOS declaration report without conflating the records', () => {
  const catalogue = structuredClone(captures.latestUnavailable)
  const library = catalogue.libraries[0]
  const [qualified, unqualified] = library.asset.snapshot.rows
  const app = captures.iosApps.iosApps.find(
    ({ source }) => source === 'app-store',
  )
  const second = {
    ...app,
    id: '44444444-4444-4444-8444-444444444444',
    identifier: 'com.example.second-declaration',
    displayName: 'Second declaration',
  }
  catalogue.iosApps = [
    app,
    second,
    {
      ...app,
      id: '33333333-3333-4333-8333-333333333333',
      identifier: 'com.example.different-app',
      appStoreId: `${app.appStoreId}0`,
    },
  ]
  qualified.adamId = app.appStoreId
  unqualified.adamId = app.appStoreId
  const view = {
    search: app.appStoreId,
    sort: { key: 'assignedCount', direction: 'descending' },
  }
  const drawer = (row, read) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(AssetDetails, {
          asset: {
            unitId: library.unitId,
            adamId: row.adamId,
            pricingParam: row.pricingParam,
          },
          assignments: { read: null },
          catalogue: parseAppsCatalogueRead(read),
          view,
        }),
      ),
    )
  const reportHrefs = (markup) =>
    [...markup.matchAll(/href="(\/library\/apps\?app=[^"]+)"/gu)].map(
      ([, href]) => href.replaceAll('&amp;', '&'),
    )
  const expected = [app, second].map(
    ({ id }) =>
      `/library/apps?app=${id}&search=${app.appStoreId}&sort=assignedCount&direction=desc`,
  )
  const retained = drawer(qualified, catalogue)
  assert.deepEqual(reportHrefs(retained), expected)
  assert.match(retained, /Partial observation/u)
  assert.match(retained, /Latest refresh unavailable/u)
  assert.doesNotMatch(retained, /Latest refresh unavailable at/u)
  assert.match(retained, /<time[^>]*datetime="2026-10-24T09:00:00\.000Z"/iu)
  assert.deepEqual(reportHrefs(drawer(unqualified, catalogue)), [])
  const recorded = structuredClone(catalogue)
  recorded.libraries[0].asset.latestAttempt = {
    outcome: 'recorded',
    at: library.asset.snapshot.recordedAt,
  }
  assert.deepEqual(reportHrefs(drawer(qualified, recorded)), expected)
  assert.doesNotMatch(
    drawer(qualified, recorded),
    /Latest refresh unavailable/u,
  )

  const empty = structuredClone(catalogue)
  empty.libraries[0].asset.snapshot.rows = []
  empty.libraries[0].asset.snapshot.source.size = 0
  const unavailable = structuredClone(empty)
  unavailable.libraries[0].asset.coverage = 'missing'
  unavailable.libraries[0].asset.snapshot = null
  for (const read of [empty, unavailable])
    assert.deepEqual(reportHrefs(drawer(qualified, read)), [])
})

test('an empty observation and an unavailable observation do not both imply no matching licence', () => {
  const empty = structuredClone(captures.partial)
  empty.iosApps = captures.iosApps.iosApps
  empty.libraries[0].asset.snapshot.rows = []
  empty.libraries[0].asset.snapshot.source.size = 0
  const unavailable = structuredClone(captures.latestUnavailable)
  unavailable.iosApps = empty.iosApps
  unavailable.libraries[0].asset.coverage = 'missing'
  unavailable.libraries[0].asset.snapshot = null
  assert.match(
    render(parseAppsCatalogueRead(empty)),
    /No matching asset on the recorded pages/u,
  )
  assert.match(
    render(parseAppsCatalogueRead(unavailable)),
    /No recorded asset pages to check/u,
  )
  assert.doesNotMatch(
    render(parseAppsCatalogueRead(unavailable)),
    /No matching asset on the recorded pages/u,
  )
})

test('managed app evidence uses the declaration identifier and does not turn incomplete reports into absence', () => {
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const identifier = 'com.example.management.declaration'
  const observedAt = '2026-10-24T09:00:00Z'
  const app = {
    identifier: 'com.example.app',
    'declaration-identifier': identifier,
    'short-version': '2.3',
    version: '45',
    state: 'managed',
    observedAt,
    reportId: '55555555-5555-4555-8555-555555555555',
  }
  const fact = {
    statusItem: 'app.managed.list',
    kind: 'apps',
    state: 'reported',
    observedAt,
    reportId: app.reportId,
    value: [
      app,
      { ...app, identifier, 'declaration-identifier': 'com.example.other' },
      {
        ...app,
        identifier: 'com.example.unattributed',
        'declaration-identifier': undefined,
      },
    ],
  }
  const detail = (overrides, declarativeStatus = 'observed') => ({
    enrolment: { enrolmentId, platform: 'ios' },
    declarativeStatus,
    deviceFacts: { schemaVersion: 2, items: [{ ...fact, ...overrides }] },
  })
  const observe = (response) =>
    managedAppObservation(response, identifier, enrolmentId)
  assert.deepEqual(observe(detail({})), {
    state: 'reported',
    observedAt,
    records: [app],
  })
  assert.deepEqual(observe(detail({ state: 'partial' })), {
    state: 'partial',
    observedAt,
    records: [app],
  })
  assert.deepEqual(observe(detail({ value: [] })), {
    state: 'reported',
    observedAt,
    records: [],
  })
  assert.deepEqual(observe(detail({ state: 'invalid' })), {
    state: 'invalid',
    observedAt,
    records: [],
  })
  assert.deepEqual(observe(detail({}, 'unavailable')), {
    state: 'unavailable',
    observedAt: null,
    records: [],
  })
})

test('managed app observations are confined to the selected enrolment', () => {
  const selected = '11111111-1111-4111-8111-111111111111'
  const previous = '22222222-2222-4222-8222-222222222222'
  const identifier = 'com.example.managed-title'
  const observedAt = '2026-10-24T09:00:00Z'
  const reportId = '33333333-3333-4333-8333-333333333333'
  const reported = {
    identifier: 'com.example.observed-app',
    'declaration-identifier': identifier,
    'short-version': '2.3',
    'external-version-id': 123456,
    observedAt,
    reportId,
  }
  const detail = (enrolmentId, value) => ({
    enrolment: { enrolmentId, platform: 'ios' },
    declarativeStatus: 'observed',
    deviceFacts: {
      schemaVersion: 2,
      items: [
        {
          statusItem: 'app.managed.list',
          kind: 'apps',
          state: 'reported',
          observedAt,
          reportId,
          value,
        },
      ],
    },
  })
  assert.deepEqual(
    managedAppObservation(detail(selected, [reported]), identifier, selected),
    { state: 'reported', observedAt, records: [reported] },
  )
  assert.deepEqual(
    managedAppObservation(
      detail(selected, [{ ...reported, 'declaration-identifier': undefined }]),
      identifier,
      selected,
    ),
    { state: 'reported', observedAt, records: [] },
  )
  assert.deepEqual(
    managedAppObservation(detail(previous, [reported]), identifier, selected),
    { state: 'unavailable', observedAt: null, records: [] },
    'a stale response for another enrolment is not evidence for the selected device',
  )
})

test('each library panel names its own landmarks', () => {
  assert.equal(captures.twoLibraries.libraries.length, 2)
  const labels = [
    ...render(captures.twoLibraries).matchAll(/aria-label="([^"]*)"/gu),
  ].map((match) => match[1])
  assert.equal(
    labels.filter((label) => label.startsWith('Asset observation')).length,
    2,
  )
  assert.equal(
    labels.filter((label) => label.startsWith('Metadata observation')).length,
    2,
  )
  assert.equal(new Set(labels).size, labels.length, labels.join(' | '))
})

test('verified bundle identifiers render on catalogue rows and asset details and match search', () => {
  const verified = structuredClone(captures.partial)
  const [first] = verified.libraries[0].asset.snapshot.rows
  first.bundleIdentifier = 'com.example.verified-app'
  const parsed = parseAppsCatalogueRead(verified)
  assert.equal(
    parsed.libraries[0].asset.snapshot.rows[0].bundleIdentifier,
    'com.example.verified-app',
  )
  assert.equal(
    parsed.libraries[0].asset.snapshot.rows[1].bundleIdentifier,
    null,
  )

  const tableMarkup = render(parsed)
  assert.match(tableMarkup, /com\.example\.verified-app/u)
  assert.match(tableMarkup, />Unverified</u)

  const searched = render(parsed, {
    search: 'com.example.verified-app',
    sort: null,
  })
  assert.match(searched, /com\.example\.verified-app/u)
  assert.doesNotMatch(searched, />Book</u)

  const detail = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(AssetDetails, {
        asset: {
          unitId: parsed.libraries[0].unitId,
          adamId: first.adamId,
          pricingParam: first.pricingParam,
        },
        assignments: { read: null },
        catalogue: parsed,
      }),
    ),
  )
  assert.match(detail, /Bundle ID[\s\S]*com\.example\.verified-app/u)
})

test('a configured app offers Block app only from its exact declared bundle ID', () => {
  const read = parseAppsCatalogueRead(captures.iosApps)
  const canFor = (granted) =>
    canDraftGroupAppBlock((capability) => granted.includes(capability))
  const open = render(
    read,
    undefined,
    canFor(['operations.create', 'fleet.read', 'device-groups.read']),
  )
  const links = [...open.matchAll(/href="([^"]*blockApp[^"]*)"/gu)].map(
    ([, href]) =>
      new URL(href.replaceAll('&amp;', '&'), 'https://example.test'),
  )
  assert.deepEqual(
    links.map(({ pathname, searchParams }) => [
      pathname,
      Object.fromEntries(searchParams),
    ]),
    [['/library/configuration/new', { blockApp: 'com.example.utility' }]],
  )
  // Custom and App Store ID apps name no bundle ID, so no row can guess one.
  assert.equal(
    open.match(/Not available: this declaration names no bundle ID/gu)?.length,
    2,
  )
  // A shared web clip identifier cannot target one app.
  const webClip = parseAppsCatalogueRead({
    ...captures.iosApps,
    iosApps: [
      {
        ...captures.iosApps.iosApps[2],
        bundleId: 'com.apple.webapp',
      },
    ],
  })
  const webClipMarkup = render(webClip, undefined, true)
  assert.doesNotMatch(webClipMarkup, /blockApp/u)
  assert.match(
    webClipMarkup,
    /Not available: this identifier cannot block a single app/u,
  )
  // Search also matches the declared bundle ID.
  const searched = render(read, { search: 'com.example.utility' }, true)
  assert.match(searched, /com\.example\.catalogue\.utility/u)
  assert.doesNotMatch(searched, /com\.example\.catalogue\.store/u)
  // A custom role with operations.create + fleet.read but without device-groups.read
  // cannot choose a group target, so the catalogue shortcut is hidden.
  const withoutGroups = render(
    read,
    undefined,
    canFor(['operations.create', 'fleet.read']),
  )
  assert.doesNotMatch(withoutGroups, /blockApp/u)
  assert.doesNotMatch(withoutGroups, /Not available: this declaration names/u)
  // Read-only viewers see neither Block app links nor the Block app column.
  const viewer = render(read)
  assert.doesNotMatch(viewer, /blockApp/u)
  assert.doesNotMatch(viewer, /Not available: this declaration names/u)
})
