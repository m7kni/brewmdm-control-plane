import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  createVulnerabilitiesApiClient,
  parseFindingTransitionPage,
  parsePackageFindingPage,
  parseVulnerabilityOverview,
} = await server.ssrLoadModule(
  '/src/features/vulnerabilities/vulnerabilities-api.ts',
)
const {
  VulnerabilityAffectedDevicesLink,
  ProviderHealthCard,
  VulnerabilityTrendCaveat,
  groupPackageFindings,
  providerLastSuccessAge,
  vulnerabilityFleetPath,
  RetainedFindings,
  PackageFindingEvidence,
  orderedFindings,
  orderedPackageGroups,
} = await server.ssrLoadModule(
  '/src/features/vulnerabilities/VulnerabilitiesPage.tsx',
)
const { findingFilters, isFiltered, transitionState } =
  await server.ssrLoadModule(
    '/src/features/vulnerabilities/vulnerability-filters.ts',
  )
const { readSeverity, compareFindingsWorstFirst } = await server.ssrLoadModule(
  '/src/features/vulnerabilities/vulnerability-severity.ts',
)

test.after(async () => {
  await server.close()
})

test('vulnerability API client sends the mandatory CSRF header on GET', async () => {
  const calls = []
  const client = createVulnerabilitiesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, init) => {
      calls.push([path, init])
      return Response.json(sampleOverview())
    },
  })
  await client.overview()
  assert.equal(calls[0]?.[0], '/api/v1/vulnerabilities')
  assert.equal(calls[0]?.[1]?.method, 'GET')
  assert.equal(
    new Headers(calls[0]?.[1]?.headers).get('X-CSRF-Token'),
    'csrf-token',
  )
})

test('package finding depth uses its additive endpoint and preserves bounded totals', async () => {
  const calls = []
  const body = samplePackageFindings()
  const client = createVulnerabilitiesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path) => {
      calls.push(path)
      return Response.json(body)
    },
  })
  assert.deepEqual(
    await client.packageFindings(),
    parsePackageFindingPage(body),
  )
  assert.equal(calls[0], '/api/v1/vulnerabilities/packages')
})

test('finding changes use the closed state and encoded formula search', async () => {
  const calls = []
  const body = sampleTransitions()
  const client = createVulnerabilitiesApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path) => {
      calls.push(path)
      return Response.json(body)
    },
  })
  assert.deepEqual(
    await client.findingTransitions('resolved', 'curl & tls'),
    parseFindingTransitionPage(body),
  )
  assert.equal(
    calls[0],
    '/api/v1/vulnerabilities/changes?state=resolved&q=curl+%26+tls',
  )
})

test('finding change parser refuses an unproven upgraded reason', () => {
  const body = sampleTransitions()
  body.items[0].resolutionReason = 'upgraded'
  assert.throws(() => parseFindingTransitionPage(body))
})

test('finding change parser requires the persisted package kind', () => {
  const body = sampleTransitions()
  delete body.items[0].kind
  assert.throws(() => parseFindingTransitionPage(body))
})

test('package finding rows group without summing duplicate affected devices', () => {
  const groups = groupPackageFindings(
    parsePackageFindingPage(samplePackageFindings()).items,
  )
  assert.equal(groups.length, 1)
  assert.equal(groups[0].affectedDevices, 2)
  assert.equal(groups[0].advisoryCount, 2)
  assert.equal(groups[0].advisories.length, 2)
  assert.equal(groups[0].advisories[1].fixedVersion, null)
})

test('vulnerability drill-through keeps package identity and optional advisory distinct', () => {
  assert.equal(
    vulnerabilityFleetPath('formula', 'homebrew/core/curl'),
    '/devices?vulnerabilityKind=formula&vulnerabilityIdentity=homebrew%2Fcore%2Fcurl',
  )
  assert.equal(
    vulnerabilityFleetPath('formula', 'homebrew/core/curl', 'GHSA-test'),
    '/devices?vulnerabilityKind=formula&vulnerabilityIdentity=homebrew%2Fcore%2Fcurl&vulnerabilityAdvisoryId=GHSA-test',
  )
})

test('advisory affected-device counts link to the advisory-filtered Fleet view', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(VulnerabilityAffectedDevicesLink, {
        finding: {
          kind: 'formula',
          identity: 'homebrew/core/curl',
          advisoryId: 'OSV-A',
          affectedDevices: 2,
        },
        canReadFleet: true,
      }),
    ),
  )
  assert.match(
    markup,
    /href="\/devices\?vulnerabilityKind=formula&amp;vulnerabilityIdentity=homebrew%2Fcore%2Fcurl&amp;vulnerabilityAdvisoryId=OSV-A"/,
  )
  assert.match(markup, />2<\/span><\/a>/)
})

test('open finding trend keeps unavailable refresh gaps distinct from zero findings', () => {
  const markup = renderToStaticMarkup(createElement(VulnerabilityTrendCaveat))
  assert.match(markup, /Gaps are unavailable observations, not zero findings\./)
})

test('the vulnerabilities view exports the filtered visible rows', async () => {
  const source = await import('node:fs/promises').then(({ readFile }) =>
    readFile(new URL('./VulnerabilitiesPage.tsx', import.meta.url), 'utf8'),
  )
  assert.match(source, /vulnerabilities-visible\.csv/)
  assert.match(source, /visibleFindings\.map\(\(item\) =>/)
  assert.match(source, /Download visible CSV/)
})

test('vulnerability API parser preserves the five assessment states and provider health', () => {
  const overview = parseVulnerabilityOverview(sampleOverview())
  assert.deepEqual(overview.states, {
    unmapped: 3,
    providerUnavailable: 2,
    zeroFindings: 4,
    findings: 1,
    disabled: 0,
  })
  assert.equal(overview.providers[0].status, 'healthy')
  assert.equal(overview.providers[0].consecutiveFailures, 0)
})

test('vulnerability API parser requires an exact recorded failure count', () => {
  const body = sampleOverview()
  delete body.providers[0].consecutiveFailures
  assert.throws(() => parseVulnerabilityOverview(body))
  for (const invalid of [null, -1, 1.5, '7', Number.MAX_SAFE_INTEGER + 1]) {
    body.providers[0].consecutiveFailures = invalid
    assert.throws(() => parseVulnerabilityOverview(body))
  }
})

test('vulnerability API parser requires the counts of unanswered versions', () => {
  for (const key of ['versionsWaiting', 'versionsStale'])
    for (const invalid of [undefined, null, -1, 1.5, '7']) {
      const body = sampleOverview()
      if (invalid === undefined) delete body.providers[0][key]
      else body.providers[0][key] = invalid
      assert.throws(() => parseVulnerabilityOverview(body))
    }
})

test('a provider health card says how many app versions wait or have an old answer', () => {
  const card = (versionsWaiting, versionsStale) =>
    renderToStaticMarkup(
      createElement(ProviderHealthCard, {
        provider: {
          ...sampleOverview().providers[0],
          provider: 'nvd',
          versionsWaiting,
          versionsStale,
        },
        assessedAt: '2026-08-11T12:01:00Z',
      }),
    )
  const waiting = /waiting for a first answer<\/dt><dd[^>]*>182</
  const stale = /over 36 hours old<\/dt><dd[^>]*>9</
  const both = card(182, 9)
  assert.match(both, waiting)
  assert.match(both, stale)
  assert.match(both, /not shown as clean/)
  assert.match(card(182, 0), waiting)
  assert.doesNotMatch(card(182, 0), /over 36 hours old/)
  assert.doesNotMatch(card(0, 9), /waiting for a first answer/)
  assert.doesNotMatch(card(0, 0), /not shown as clean/)
})

test('provider health cards preserve four provider states and their distinct evidence', () => {
  const assessedAt = '2026-08-11T12:01:00Z'
  const states = [
    ['healthy', '✓', 'OK', 'Assessed at'],
    ['failing', '●', 'FAIL', 'Latest attempt'],
    ['stale', '◆', 'WARN', 'may be incomplete'],
    ['disabled', '□', 'DISABLED', 'No provider request is made'],
  ]
  for (const [status, glyph, word, evidence] of states) {
    const markup = renderToStaticMarkup(
      createElement(ProviderHealthCard, {
        provider: {
          provider: 'osv',
          status,
          lastAttemptAt: '2026-08-11T12:01:00Z',
          lastSuccessAt: '2026-08-11T10:00:00Z',
          advisoriesSeen: 1,
          consecutiveFailures: 0,
          versionsWaiting: 0,
          versionsStale: 0,
          remedyPath: '/software/vulnerabilities',
        },
        assessedAt,
      }),
    )
    assert.match(markup, new RegExp(`vulnerabilities-state--${status}`))
    assert.ok(markup.includes(glyph))
    assert.ok(markup.includes(word))
    assert.ok(markup.includes(evidence))
  }
  assert.equal(
    providerLastSuccessAge(
      '2026-08-11T10:00:00Z',
      new Date('2026-08-11T12:30:00Z'),
    ),
    '2h ago',
  )
})

test('disabled assessment coverage remains visible outside the four-state strip', async () => {
  const source = await import('node:fs/promises').then(({ readFile }) =>
    readFile(new URL('./VulnerabilitiesPage.tsx', import.meta.url), 'utf8'),
  )
  assert.match(source, /\{overview\.states\.disabled\}/)
  assert.match(source, /overview\.states\.disabled > 0/)
  assert.match(source, /mapped package observations were not queried/)
})

test('vulnerability API parser refuses a response that conflates state keys', () => {
  assert.throws(() =>
    parseVulnerabilityOverview({
      refresh: null,
      coverage: {
        seedCoverage: 'partial',
        assessedInstallations: 0,
        mappedInstallations: 0,
        unmappedInstallations: 0,
        catalogueVersion: '2026-08-28.1',
        catalogueApprovedFormulae: 5,
        cataloguePendingFormulae: 0,
        catalogueAmbiguousFormulae: 0,
        catalogueRejectedFormulae: 0,
        catalogueStaleFormulae: 0,
      },
      states: { unmapped: 0, zeroFindings: 0, findings: 0, disabled: 0 },
      findings: [],
      truncated: false,
    }),
  )
})

test('severity is graded only from a supported single value', () => {
  assert.deepEqual(readSeverity('HIGH', false), {
    kind: 'graded',
    severity: 'high',
    rank: 3,
  })
  assert.equal(readSeverity('Moderate', false).severity, 'medium')
  assert.equal(readSeverity('critical', false).rank, 4)
  // The stored value of a varying severity is an arbitrary one of several.
  assert.equal(readSeverity('LOW', true).kind, 'varies')
  assert.equal(readSeverity('', false).kind, 'ungraded')
  const unknown = readSeverity('NEGLIGIBLE', false)
  assert.equal(unknown.kind, 'ungraded')
  assert.equal(unknown.raw, 'NEGLIGIBLE')
})

test('findings order worst severity first, then exploitation, then EPSS', () => {
  const finding = (advisoryId, severity, extra = {}) => ({
    advisoryId,
    severity,
    severityVaries: false,
    knownExploited: false,
    epssScore: null,
    ...extra,
  })
  const ordered = [
    finding('E', ''),
    finding('D', 'LOW', { knownExploited: true }),
    finding('C', 'HIGH', { epssScore: 0.2 }),
    finding('B', 'HIGH', { epssScore: 0.9 }),
    finding('F', 'LOW', { severityVaries: true }),
    finding('A', 'CRITICAL'),
    finding('G', 'HIGH', { knownExploited: true }),
  ].sort(compareFindingsWorstFirst)
  assert.deepEqual(
    ordered.map((item) => item.advisoryId),
    ['A', 'G', 'B', 'C', 'D', 'F', 'E'],
  )
})

function findingRow(identity, advisoryId, severity, extra = {}) {
  return {
    kind: 'formula',
    identity,
    advisoryId,
    severity,
    severityVaries: false,
    fixedVersion: '1.0',
    source: 'osv.dev',
    mappingConfidence: 'curated',
    epssScore: null,
    epssPercentile: null,
    knownExploited: false,
    exploitationAsOf: null,
    affectedDevices: 1,
    acceptedDevices: 0,
    packageAdvisories: 1,
    packageAffectedDevices: 1,
    assessmentIncomplete: false,
    ...extra,
  }
}

const noFilters = { signal: 'all', severity: 'all', risk: 'all', search: '' }

function renderFindings(items, filters = {}, truncated = false) {
  const activeFilters = { ...noFilters, ...filters }
  const sort = { key: 'worst', direction: 'descending' }
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(RetainedFindings, {
        findings: { items, truncated },
        groups: orderedPackageGroups(items, activeFilters, sort),
        filtered: isFiltered(activeFilters),
        canReadFleet: true,
        canBrowsePackages: true,
        canOpenPackage: true,
        onClearFilters: () => undefined,
        sort,
        onSortChange: () => undefined,
        refresh: sampleOverview().refresh,
      }),
    ),
  )
}

function renderPackageEvidence(items) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(PackageFindingEvidence, {
        group: groupPackageFindings(items)[0],
        filtered: false,
        canReadFleet: true,
        canOpenPackage: true,
        refresh: sampleOverview().refresh,
      }),
    ),
  )
}

test('retained findings list packages worst severity first with a gauge and a word', () => {
  const markup = renderFindings([
    findingRow('homebrew/core/low-pkg', 'LOW-1', 'LOW'),
    findingRow('homebrew/core/critical-pkg', 'CRIT-1', 'CRITICAL'),
    findingRow('homebrew/core/varies-pkg', 'VAR-1', 'LOW', {
      severityVaries: true,
    }),
    findingRow('homebrew/core/blank-pkg', 'BLANK-1', ''),
  ])
  const positions = ['critical-pkg', 'low-pkg', 'varies-pkg', 'blank-pkg'].map(
    (name) => markup.indexOf('homebrew/core/' + name),
  )
  assert.ok(
    positions.every((index) => index >= 0),
    'every package renders',
  )
  assert.deepEqual(
    positions,
    [...positions].sort((left, right) => left - right),
    'packages are ordered critical, low, varies, not supplied',
  )
  assert.match(markup, /console-severity/)
  assert.match(markup, />CRITICAL</)
  assert.match(markup, />LOW</)
})

test('a package whose advisory list is incomplete qualifies its severity as the worst shown', () => {
  const partial = renderFindings([
    findingRow('homebrew/core/curl', 'A-LOW', 'LOW', { packageAdvisories: 2 }),
  ])
  assert.match(partial, /Worst shown: /)
  const complete = renderFindings([
    findingRow('homebrew/core/curl', 'A-LOW', 'LOW', { packageAdvisories: 1 }),
  ])
  assert.doesNotMatch(complete, /Worst shown/)
  const truncated = renderFindings(
    [findingRow('homebrew/core/curl', 'A-LOW', 'LOW')],
    {},
    true,
  )
  assert.match(truncated, /in package order, so a more severe advisory/)
  assert.doesNotMatch(truncated, /worst severity first\. Package totals/)
})

test('a partial provider answer shows its finding and says it is incomplete', () => {
  const body = samplePackageFindings()
  for (const item of body.items) item.assessmentIncomplete = true
  const { items } = parsePackageFindingPage(body)
  const list = renderFindings(items)
  assert.match(list, /homebrew\/core\/curl/)
  assert.match(list, /Worst shown: /)
  assert.match(list, />2<\/span> \(incomplete\)/)
  assert.match(list, /More advisories or affected devices\s+may exist/)
  const evidence = renderPackageEvidence(items)
  assert.match(evidence, /OSV-A/)
  assert.match(evidence, /no complete answer for some installed version/)

  const complete = parsePackageFindingPage(samplePackageFindings()).items
  assert.doesNotMatch(renderFindings(complete), /incomplete/)
  assert.doesNotMatch(renderPackageEvidence(complete), /no complete answer/)
  const truncated = renderFindings(items, {}, true)
  assert.match(truncated, /cover only what the latest assessment reported/)
  assert.doesNotMatch(truncated, /complete latest\s+assessment/)
  assert.match(
    renderFindings(complete, {}, true),
    /describe the complete latest assessment/,
  )
  delete body.items[0].assessmentIncomplete
  assert.throws(() => parsePackageFindingPage(body))
})

test('an MDM app keeps a finding from an incomplete provider answer', () => {
  const item = {
    enrolmentId: '00000000-0000-4000-8000-000000000291',
    identity: 'org.mozilla.firefox',
    platform: 'macos',
    state: 'provider-unavailable',
    installedVersion: '2.9',
    advisoryId: 'CVE-2099-1020',
    fixedVersion: '2.10',
    severity: 'CRITICAL',
    observedAt: '2026-12-01T12:00:00Z',
  }
  const parse = (change) =>
    parseVulnerabilityOverview({
      ...sampleOverview(),
      appAssessments: { items: [{ ...item, ...change }], truncated: false },
    })
  assert.deepEqual(parse({}).appAssessments.items, [item])
  for (const invalid of [
    { state: 'zero-findings' },
    { severity: null },
    { advisoryId: null, severity: null },
  ])
    assert.throws(() => parse(invalid))
})

test('an advisory without a supported severity is never drawn as a grade', () => {
  const markup = renderPackageEvidence([
    findingRow('homebrew/core/curl', 'VAR-1', 'LOW', { severityVaries: true }),
    findingRow('homebrew/core/curl', 'BLANK-1', '', { packageAdvisories: 3 }),
    findingRow('homebrew/core/curl', 'ODD-1', 'NEGLIGIBLE'),
  ])
  assert.match(markup, /Varies across affected versions/)
  assert.match(markup, /Not supplied/)
  assert.match(markup, /Not graded: NEGLIGIBLE/)
  assert.doesNotMatch(markup, /console-severity/)
  assert.doesNotMatch(markup, />LOW</)
})

test('the exploitation filter keeps the worst-first order of what remains', () => {
  const items = orderedFindings(
    [
      findingRow('homebrew/core/a', 'A', 'LOW', { knownExploited: true }),
      findingRow('homebrew/core/b', 'B', 'CRITICAL', { knownExploited: true }),
      findingRow('homebrew/core/c', 'C', 'CRITICAL'),
    ],
    { ...noFilters, signal: 'kev' },
  )
  assert.deepEqual(
    items.map((item) => item.advisoryId),
    ['B', 'A'],
  )
})

test('findings filter by severity and by package or advisory', () => {
  const items = [
    findingRow('homebrew/core/curl', 'CVE-1', 'Moderate'),
    findingRow('homebrew/core/wget', 'CVE-2', 'CRITICAL'),
    findingRow('homebrew/core/git', 'GHSA-3', 'LOW', { severityVaries: true }),
    findingRow('homebrew/core/jq', 'GHSA-4', ''),
  ]
  const ids = (filters) =>
    orderedFindings(items, { ...noFilters, ...filters }).map(
      (item) => item.advisoryId,
    )
  assert.deepEqual(ids({ severity: 'medium' }), ['CVE-1'])
  // A varying severity stores one of several values and is never that grade.
  assert.deepEqual(ids({ severity: 'low' }), [])
  assert.deepEqual(ids({ severity: 'ungraded' }), ['GHSA-3', 'GHSA-4'])
  assert.deepEqual(ids({ search: ' WGET ' }), ['CVE-2'])
  assert.deepEqual(ids({ search: 'ghsa' }), ['GHSA-3', 'GHSA-4'])
  assert.deepEqual(ids({ search: 'ghsa', severity: 'critical' }), [])
})

test('risk filters retain a partially accepted row in both views', () => {
  const items = [
    findingRow('homebrew/core/a', 'CVE-2099-12341', 'LOW'),
    findingRow('homebrew/core/b', 'CVE-2099-12342', 'LOW', {
      acceptedDevices: 1,
    }),
    findingRow('homebrew/core/c', 'CVE-2099-12343', 'LOW', {
      affectedDevices: 2,
      packageAffectedDevices: 2,
      acceptedDevices: 1,
    }),
  ]
  const ids = (risk) =>
    orderedFindings(items, { ...noFilters, risk }).map((row) => row.advisoryId)
  assert.equal(ids('all').length, 3)
  assert.deepEqual(ids('active'), ['CVE-2099-12341', 'CVE-2099-12343'])
  assert.deepEqual(ids('accepted'), ['CVE-2099-12342', 'CVE-2099-12343'])
})

test('filters come from the URL and an unknown value is no filter', () => {
  assert.deepEqual(
    findingFilters(
      new URLSearchParams('signal=kev&severity=ungraded&risk=accepted'),
    ),
    { signal: 'kev', severity: 'ungraded', risk: 'accepted' },
  )
  assert.deepEqual(
    findingFilters(new URLSearchParams('signal=toString&severity=worst')),
    { signal: 'all', severity: 'all', risk: 'all' },
  )
  assert.equal(
    transitionState(new URLSearchParams('changes=resolved')),
    'resolved',
  )
  assert.equal(
    transitionState(new URLSearchParams('changes=anything')),
    'detected',
  )
})

test('filters that match nothing never read as no retained findings', () => {
  const items = [findingRow('homebrew/core/curl', 'A-LOW', 'LOW')]
  const hidden = renderFindings(items, { signal: 'kev' })
  assert.match(hidden, /No finding matches these filters/)
  assert.match(hidden, /Show every finding/)
  assert.doesNotMatch(hidden, /No retained findings/)
  // With nothing retained, the filters are not the reason.
  assert.match(renderFindings([], { signal: 'kev' }), /No retained findings/)
})

test('a filter over a bounded answer says what it did not search', () => {
  const items = [findingRow('homebrew/core/curl', 'A-LOW', 'LOW')]
  const bounded = /A match beyond them is not shown\./
  assert.match(renderFindings(items, { search: 'curl' }, true), bounded)
  assert.match(renderFindings(items, { signal: 'kev' }, true), bounded)
  assert.doesNotMatch(renderFindings(items, { search: 'curl' }), bounded)
})

test('a package with findings links to its package record', () => {
  assert.match(
    renderPackageEvidence([findingRow('homebrew/core/curl', 'A-LOW', 'LOW')]),
    /href="\/software\/packages\/formula~homebrew%2Fcore%2Fcurl"[^>]*>Open package/,
  )
})

test(
  'Software Vulnerabilities shows mapping gaps and incomplete trend totals',
  { timeout: 60_000 },
  async (t) => {
    const app = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => app.close())
    await app.listen()
    const origin = `http://127.0.0.1:${app.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const overview = sampleOverview()
    overview.states.findings = 0
    overview.states.disabled = 1
    overview.providers[0].status = 'stale'
    const trend = { items: [] }
    let failTrend = false
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort()
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: '11111111-1111-4111-8111-111111111111',
              displayName: 'Fixture auditor',
              role: 'auditor',
              ownerAuthority: false,
              scope: 'general',
              capabilities: ['fleet.read', 'vulnerabilities.read'],
              idleExpiresAt: '2099-01-01T01:00:00Z',
              absoluteExpiresAt: '2099-01-01T02:00:00Z',
            },
          })
        case '/api/v1/vulnerabilities':
          return route.fulfill({ json: overview })
        case '/api/v1/vulnerabilities/packages':
        case '/api/v1/vulnerabilities/changes':
          return route.fulfill({ json: { items: [], truncated: false } })
        case '/api/v1/vulnerabilities/trend':
          return failTrend
            ? route.fulfill({ status: 503, json: {} })
            : route.fulfill({ json: trend })
        default:
          return url.pathname.startsWith('/api/')
            ? route.fulfill({ status: 404, json: {} })
            : route.continue()
      }
    })

    await page.goto(`${origin}/software`)
    await page.getByRole('link', { name: 'Security', exact: true }).click()
    await page
      .getByRole('navigation', { name: 'Security navigation' })
      .getByRole('link', { name: 'Vulnerabilities', exact: true })
      .click()
    await expect(page).toHaveURL(`${origin}/software/vulnerabilities`)
    const table = page.getByRole('table', {
      name: 'Packages with retained findings',
    })
    const empty = table.getByRole('heading', { name: 'No retained findings' })
    const coverage = page.getByRole('region', { name: 'Mapping coverage' })
    const states = page.getByRole('region', { name: 'Assessment states' })
    const pending = /unmapped formulae are pending review/i
    await expect(empty).toBeVisible()
    await expect(
      states.getByRole('heading', { name: 'Valid zero findings' }),
    ).toBeVisible()
    await expect(
      states.getByRole('heading', { name: 'Provider unavailable' }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'Disabled-provider coverage' }),
    ).toBeVisible()
    await expect(page.getByText(/real but may be incomplete/i)).toBeVisible()
    await expect(
      table.getByText(pending),
      'zero-finding view should mark unmapped formulae as pending review',
    ).toBeVisible()
    await expect(coverage.getByText(pending)).toBeVisible()
    await expect(states.getByText(pending)).toBeVisible()

    // Unmapped casks alone do not imply any formula observation needs review.
    overview.coverage.unmappedInstallations =
      overview.coverage.caskUnmappedInstallations
    overview.coverage.mappedInstallations = 9
    overview.states.unmapped = 1
    overview.states.zeroFindings = 6
    await page.reload()
    await expect(empty).toBeVisible()
    await expect(coverage).toContainText('9 mapped and 1 unmapped')
    await expect(page.getByText(pending)).toHaveCount(0)
    await expect(
      page.getByRole('heading', { name: 'No available-provider trend yet' }),
    ).toBeVisible()

    trend.items = [
      {
        occurredAt: '2026-01-01T01:00:00Z',
        openFindings: 0,
        completeness: 'complete',
      },
      {
        occurredAt: '2026-01-01T02:00:00Z',
        openFindings: 2,
        completeness: 'partial',
      },
      {
        occurredAt: '2026-01-01T03:00:00Z',
        openFindings: 0,
        completeness: 'missing',
      },
    ]
    await page.reload()
    const history = page.getByRole('table', {
      name: 'Vulnerability findings reported by each refresh',
    })
    const rows = history.locator('tbody tr')
    await expect(rows.nth(0).getByRole('cell').nth(2)).toHaveText('0')
    await expect(rows.nth(1).getByRole('cell').nth(1)).toHaveText('2')
    await expect(rows.nth(1).getByRole('cell').nth(2)).toHaveText('Unknown')
    await expect(rows.nth(2).getByRole('cell').nth(1)).toHaveText('0')
    await expect(rows.nth(2).getByRole('cell').nth(2)).toHaveText('Unknown')

    failTrend = true
    await page.reload()
    await expect(
      page.getByRole('button', { name: 'Try again', exact: true }),
    ).toBeVisible()
    await expect(history).toHaveCount(0)
  },
)

test(
  'retained findings workbench keeps list state, evidence and advisory CSV',
  { timeout: 60_000 },
  async (t) => {
    const fixtureServer = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    const { promise: initialRead, resolve: finishInitialRead } =
      Promise.withResolvers()
    let browser
    try {
      await fixtureServer.listen()
      const origin = `http://127.0.0.1:${fixtureServer.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({ serviceWorkers: 'block' })
      const page = await context.newPage()
      const fixtureURL = `${origin}/src/features/vulnerabilities/vulnerabilities.fixture.html`
      await page.addInitScript((fixtureOrigin) => {
        if (window.location.origin === fixtureOrigin)
          document.cookie = '__Host-brewmdm-csrf=fixture-csrf; Path=/; Secure'
      }, origin)
      const overview = sampleOverview()
      overview.providers[0].status = 'stale'
      const enrolmentId = '00000000-0000-4000-8000-000000000291'
      const mappedApp = {
        enrolmentId,
        identity: 'org.mozilla.firefox',
        platform: 'macos',
        state: 'findings',
        installedVersion: '2.9',
        advisoryId: 'CVE-2099-1020',
        fixedVersion: '2.10',
        severity: 'CRITICAL',
        observedAt: '2026-12-01T12:00:00Z',
      }
      overview.appAssessments = {
        items: [
          mappedApp,
          {
            ...mappedApp,
            identity: 'test.example.unmapped',
            state: 'unmapped',
            advisoryId: null,
            fixedVersion: null,
            severity: null,
          },
          {
            ...mappedApp,
            identity: '$(PRODUCT_BUNDLE_IDENTIFIER)',
            state: 'unmapped',
            advisoryId: null,
            fixedVersion: null,
            severity: null,
          },
        ],
        truncated: true,
      }
      const findings = samplePackageFindings()
      findings.items.push(findingRow('homebrew/core/blank-pkg', 'BLANK-1', ''))
      findings.truncated = true
      let read = 'populated'
      let packageReads = 0
      await page.route('**/*', (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin || request.method() !== 'GET')
          return route.abort()
        switch (url.pathname) {
          case '/api/v1/vulnerabilities':
            return route.fulfill({ json: overview })
          case '/api/v1/vulnerabilities/packages':
            packageReads += 1
            return initialRead.then(() =>
              read === 'failed'
                ? route.fulfill({ status: 503, json: {} })
                : route.fulfill({
                    json:
                      read === 'empty'
                        ? { items: [], truncated: false }
                        : findings,
                  }),
            )
          case '/api/v1/vulnerabilities/changes':
            return route.fulfill({ json: sampleTransitions() })
          case '/api/v1/vulnerabilities/trend':
            return route.fulfill({ json: { items: [] } })
          default:
            return url.pathname.startsWith('/api/')
              ? route.abort()
              : route.continue()
        }
      })

      await page.goto(fixtureURL)
      const coverage = page.getByText(
        /not assessed:.*macOS, iOS and iPadOS versions/i,
      )
      const csv = page.getByRole('button', { name: 'Download visible CSV' })
      const downloadRows = async () => {
        const downloaded = page.waitForEvent('download')
        await csv.click()
        const file = await downloaded
        assert.equal(file.suggestedFilename(), 'vulnerabilities-visible.csv')
        return (await readFile(await file.path(), 'utf8')).trim().split('\r\n')
      }
      await expect(
        page.getByRole('status', {
          name: 'Loading vulnerability intelligence',
        }),
      ).toBeVisible()
      await expect(coverage).toBeVisible()
      await expect(csv).toBeDisabled()
      finishInitialRead()
      await expect(
        page.getByText('homebrew/core/curl', { exact: true }),
      ).toBeVisible()
      const loadedPackageReads = packageReads

      const appTable = page.getByRole('table', { name: 'MDM app assessments' })
      await expect(
        appTable.getByRole('cell', {
          name: 'Identifier not resolved',
          exact: true,
        }),
      ).toBeVisible()
      await expect(
        appTable.getByText('$(PRODUCT_BUNDLE_IDENTIFIER)', { exact: true }),
      ).toHaveCount(0)
      const mappedRow = appTable.getByRole('row', {
        name: /org.mozilla.firefox/,
      })
      await expect(mappedRow.getByRole('link')).toHaveAttribute(
        'href',
        `/devices/enrolments/${enrolmentId}?tab=software`,
      )
      await expect(
        mappedRow.getByRole('cell', { name: '2.9', exact: true }),
      ).toBeVisible()
      await expect(
        mappedRow.getByRole('cell', { name: '2.10', exact: true }),
      ).toBeVisible()
      await expect(
        mappedRow.getByText('CVE-2099-1020 · CRITICAL'),
      ).toBeVisible()
      await expect(
        appTable.getByRole('row', { name: /test.example.unmapped/ }),
      ).toContainText('Unassessed')
      await expect(
        page.getByText('Only the first rows are shown.', { exact: false }),
      ).toBeVisible()

      // Comparator: the base renders the same package, but has no sort control.
      const packageSort = page.getByRole('button', {
        name: 'Package',
        exact: true,
      })
      await expect(packageSort).toBeVisible()
      const table = page.getByRole('table', {
        name: 'Packages with retained findings',
      })
      const packageRow = (name) =>
        table.getByRole('row', { name: new RegExp(name) })
      const rowButton = packageRow('curl').getByRole('button', {
        name: 'homebrew/core/curl',
      })
      const drawer = page.getByRole('dialog', { name: 'homebrew/core/curl' })
      const closeDrawer = async () => {
        await drawer
          .getByRole('button', { name: 'Close homebrew/core/curl' })
          .click()
        await expect(drawer).toHaveCount(0)
        await expect(rowButton).toBeFocused()
      }
      await expect(table.getByRole('row').nth(1)).toContainText(
        'homebrew/core/curl',
      )
      await packageSort.click()
      await expect(table.getByRole('row').nth(1)).toContainText(
        'homebrew/core/blank-pkg',
      )
      await expect(packageRow('curl').getByRole('cell').nth(3)).toHaveText('2')
      await expect(packageRow('curl').getByRole('cell').nth(4)).toHaveText('2')
      await expect(
        page.getByText(
          /findings from this provider are real but may be incomplete/i,
        ),
      ).toBeVisible()

      await rowButton.click()
      const advisoryRows = drawer
        .getByRole('table', { name: 'Advisories affecting homebrew/core/curl' })
        .getByRole('row')
      for (const [index, advisory] of ['OSV-A', 'OSV-B'].entries())
        await expect(
          advisoryRows
            .nth(index + 1)
            .getByRole('cell')
            .first(),
        ).toHaveText(advisory)
      await closeDrawer()
      const [, ...sortedRows] = await downloadRows()
      assert.deepEqual(
        sortedRows.map((row) => row.split(',').slice(1, 3).join(',')),
        [
          '"homebrew/core/blank-pkg","BLANK-1"',
          '"homebrew/core/curl","OSV-A"',
          '"homebrew/core/curl","OSV-B"',
        ],
        'visible CSV follows the package table and advisory drawer order',
      )

      const search = page.getByRole('searchbox', { name: 'Search findings' })
      await search.fill('OSV-A')
      await expect(packageRow('blank-pkg')).toHaveCount(0)
      await rowButton.click()
      await expect(
        drawer.getByRole('button', { name: 'Copy package identity' }),
      ).toBeVisible()
      await expect(
        drawer.getByRole('link', { name: 'Open package' }),
      ).toHaveAttribute(
        'href',
        '/software/packages/formula~homebrew%2Fcore%2Fcurl',
      )
      await expect(drawer.getByText('OSV-A', { exact: true })).toBeVisible()
      await expect(drawer.getByText('OSV-B', { exact: true })).toHaveCount(0)
      await expect(drawer.getByText('8.10.2', { exact: true })).toBeVisible()
      await expect(
        drawer.locator('time[datetime="2026-08-11T00:00:00.000Z"]'),
      ).toHaveCount(1)
      await closeDrawer()
      await expect(search).toHaveValue('OSV-A')
      await expect(
        table.getByRole('columnheader', { name: 'Package' }),
      ).toHaveAttribute('aria-sort', 'ascending')

      assert.deepEqual(await downloadRows(), [
        '"Package kind","Package identity","Advisory","Severity","Provider","Match confidence","EPSS","Known exploited","Fixed version","Affected devices","Devices with accepted risk","Provider answer"',
        '"formula","homebrew/core/curl","OSV-A","HIGH","osv.dev","curated","75.0%","Yes","8.10.2","2","0","Complete"',
      ])
      assert.equal(packageReads, loadedPackageReads)
      await search.fill('blank-pkg')
      await expect(packageRow('curl')).toHaveCount(0)
      await search.fill('no matching package')
      await expect(
        page.getByText('No finding matches these filters'),
      ).toBeVisible()
      await expect(csv).toBeDisabled()
      await page.getByRole('button', { name: 'Show every finding' }).click()

      await page.goto(`${fixtureURL}?scoped`)
      const transition = page.getByText('homebrew/cask/firefox', {
        exact: true,
      })
      await expect(transition).toBeVisible()
      assert.equal(
        await page.locator('a[href^="/software/packages/"]').count(),
        0,
        'scoped finding changes must not link to fleet-wide package records',
      )
      await rowButton.click()
      await expect(drawer).toBeVisible()
      await expect(
        drawer.getByRole('link', { name: /affected devices? in Fleet/ }),
      ).toBeVisible()
      await expect(
        drawer.getByRole('link', { name: 'Open package' }),
      ).toHaveCount(0)
      await closeDrawer()
      await page.goto(fixtureURL)
      await expect(rowButton).toBeVisible()

      read = 'failed'
      await page.getByRole('button', { name: 'Refresh', exact: true }).click()
      await expect(
        page.getByRole('heading', { name: 'Refresh is partial' }),
      ).toBeVisible()
      await expect(rowButton).toBeVisible()
      await page.reload()
      await expect(
        page.getByRole('heading', {
          name: 'The vulnerability intelligence could not be loaded',
        }),
      ).toBeVisible()
      await expect(coverage).toBeVisible()
      await expect(csv).toBeDisabled()

      read = 'empty'
      await page.reload()
      await expect(
        page.getByRole('heading', { name: 'No retained findings' }),
      ).toBeVisible()
      await expect(coverage).toBeVisible()
      await expect(csv).toBeDisabled()

      await t.test(
        'a narrow empty table keeps its message and sort indicator in frame',
        async () => {
          await page.setViewportSize({ width: 390, height: 900 })
          const message = table.getByText(
            'The latest assessment retained no advisory',
            {
              exact: false,
            },
          )
          const messageFits = await message.evaluate((paragraph) => {
            const cell = paragraph.closest('td').getBoundingClientRect()
            const lineRange = document.createRange()
            lineRange.selectNodeContents(paragraph)
            const lines = Array.from(lineRange.getClientRects())
            return (
              lines.length > 1 &&
              lines.every(
                (line) =>
                  line.left >= cell.left &&
                  line.right <= Math.min(cell.right, window.innerWidth),
              )
            )
          })
          assert.ok(
            messageFits,
            'the full empty message wraps within the visible table cell',
          )

          const sort = table.getByRole('button', {
            name: 'Total affected devices',
          })
          await sort.click()
          await expect(
            table.getByRole('columnheader', { name: 'Total affected devices' }),
          ).toHaveAttribute('aria-sort', 'descending')
          const geometry = await sort.evaluate((button) => {
            const label = document.createRange()
            label.selectNodeContents(button.firstChild)
            const lines = label.getClientRects()
            const first = lines[0]
            const caret = button.querySelector('svg').getBoundingClientRect()
            const header = button.closest('th').getBoundingClientRect()
            return {
              lineCount: lines.length,
              firstLineTop: first.top,
              firstLineBottom: first.bottom,
              caretCentre: caret.top + caret.height / 2,
              caretFits:
                caret.left >= first.right && caret.right <= header.right,
            }
          })
          assert.ok(
            geometry.lineCount > 1,
            'the fixture wraps the column label',
          )
          assert.ok(
            geometry.caretFits,
            'the sort indicator stays beside the text inside the heading',
          )
          assert.ok(
            geometry.caretCentre >= geometry.firstLineTop &&
              geometry.caretCentre <= geometry.firstLineBottom,
            `the sort indicator aligns with the first line of the heading: ${JSON.stringify(geometry)}`,
          )
        },
      )

      overview.refresh = null
      await page.reload()
      await expect(
        page.getByRole('heading', {
          name: 'No advisory assessment is available yet',
        }),
      ).toBeVisible()
      await expect(coverage).toBeVisible()
    } finally {
      finishInitialRead()
      try {
        await browser?.close()
      } finally {
        await fixtureServer.close()
      }
    }
  },
)

test(
  'empty-state package inventory links stay hidden in scoped and mixed sessions',
  { timeout: 60_000 },
  async (t) => {
    const app = await createServer({
      server: { host: '127.0.0.1', port: 0, ws: false },
    })
    t.after(() => app.close())
    await app.listen()
    const origin = `http://127.0.0.1:${app.httpServer.address().port}`
    const browser = await chromium.launch({
      headless: true,
      ...browserLaunchOptions(),
    })
    t.after(() => browser.close())
    const page = await browser.newPage({ serviceWorkers: 'block' })
    const overview = sampleOverview()
    overview.states.findings = 0
    const sessions = {
      fleet: {
        authenticated: true,
        userId: '11111111-1111-4111-8111-111111111111',
        displayName: 'Fixture auditor',
        role: 'auditor',
        ownerAuthority: false,
        scope: 'general',
        capabilities: ['fleet.read', 'vulnerabilities.read'],
        idleExpiresAt: '2099-01-01T01:00:00Z',
        absoluteExpiresAt: '2099-01-01T02:00:00Z',
      },
      scoped: {
        authenticated: true,
        userId: '11111111-1111-4111-8111-111111111111',
        displayName: 'Fixture scoped reader',
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: ['fleet.read', 'vulnerabilities.read'],
        assignments: [
          {
            id: '22222222-2222-4222-8222-222222222222',
            customRoleId: '33333333-3333-4333-8333-333333333333',
            limited: true,
            capabilities: ['fleet.read', 'vulnerabilities.read'],
          },
        ],
        idleExpiresAt: '2099-01-01T01:00:00Z',
        absoluteExpiresAt: '2099-01-01T02:00:00Z',
      },
      mixed: {
        authenticated: true,
        userId: '11111111-1111-4111-8111-111111111111',
        displayName: 'Fixture mixed reader',
        role: 'custom',
        ownerAuthority: false,
        deviceGroupScoped: true,
        scope: 'general',
        capabilities: ['fleet.read', 'vulnerabilities.read'],
        assignments: [
          {
            id: '22222222-2222-4222-8222-222222222222',
            customRoleId: '33333333-3333-4333-8333-333333333333',
            limited: false,
            capabilities: ['vulnerabilities.read'],
          },
          {
            id: '44444444-4444-4444-8444-444444444444',
            customRoleId: '55555555-5555-4555-8555-555555555555',
            limited: true,
            capabilities: ['fleet.read'],
          },
        ],
        idleExpiresAt: '2099-01-01T01:00:00Z',
        absoluteExpiresAt: '2099-01-01T02:00:00Z',
      },
    }
    let session = sessions.fleet
    await page.route('**/*', (route) => {
      const request = route.request()
      const url = new URL(request.url())
      if (url.origin !== origin || request.method() !== 'GET')
        return route.abort()
      switch (url.pathname) {
        case '/api/v1/session':
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=fixture; Path=/; Secure; SameSite=Strict',
            },
            json: session,
          })
        case '/api/v1/vulnerabilities':
          return route.fulfill({ json: overview })
        case '/api/v1/vulnerabilities/packages':
        case '/api/v1/vulnerabilities/changes':
          return route.fulfill({ json: { items: [], truncated: false } })
        case '/api/v1/vulnerabilities/trend':
          return route.fulfill({ json: { items: [] } })
        default:
          return url.pathname.startsWith('/api/')
            ? route.fulfill({ status: 404, json: {} })
            : route.continue()
      }
    })

    const softwareLinks = page.locator('a[href="/software"]')
    const reviewLinks = page.getByRole('link', {
      name: 'Review package inventory',
    })

    await page.goto(`${origin}/software/vulnerabilities`)
    await expect(
      page.getByRole('heading', { name: 'No retained findings' }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'No detected finding changes' }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'No available-provider trend yet' }),
    ).toBeVisible()
    await expect(reviewLinks).toHaveCount(3)

    session = sessions.scoped
    await page.reload()
    await expect(
      page.getByRole('heading', { name: 'No retained findings' }),
    ).toBeVisible()
    await expect(
      page.getByText('The latest assessment retained no advisory'),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'No detected finding changes' }),
    ).toBeVisible()
    await expect(
      page.getByText('Change history begins with the first available advisory'),
    ).toBeVisible()
    await expect(
      page.getByText('unavailable in a group-scoped session'),
    ).toBeVisible()
    await expect(softwareLinks).toHaveCount(0)

    session = sessions.mixed
    await page.reload()
    await expect(
      page.getByRole('heading', { name: 'No retained findings' }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'No detected finding changes' }),
    ).toBeVisible()
    await expect(
      page.getByRole('heading', { name: 'No available-provider trend yet' }),
    ).toBeVisible()
    await expect(
      page.getByText('Trend points begin with available advisory refreshes.'),
    ).toBeVisible()
    await expect(softwareLinks).toHaveCount(0)
  },
)

function sampleOverview() {
  return {
    refresh: {
      provider: 'osv',
      providerState: 'available',
      inventoryAsOf: '2026-08-11T12:00:00Z',
      providerAsOf: '2026-08-11T12:01:00Z',
      completedAt: '2026-08-11T12:01:00Z',
    },
    coverage: {
      seedCoverage: 'partial',
      assessedInstallations: 10,
      mappedInstallations: 7,
      unmappedInstallations: 3,
      caskAssessedInstallations: 2,
      caskMappedInstallations: 1,
      caskUnmappedInstallations: 1,
      catalogueVersion: '2026-08-28.1',
      catalogueApprovedFormulae: 5,
      cataloguePendingFormulae: 0,
      catalogueAmbiguousFormulae: 0,
      catalogueRejectedFormulae: 0,
      catalogueStaleFormulae: 0,
    },
    states: {
      unmapped: 3,
      providerUnavailable: 2,
      zeroFindings: 4,
      findings: 1,
      disabled: 0,
    },
    findings: [],
    truncated: false,
    providers: [
      {
        provider: 'osv',
        status: 'healthy',
        lastAttemptAt: '2026-08-11T12:01:00Z',
        lastSuccessAt: '2026-08-11T12:01:00Z',
        advisoriesSeen: 1,
        consecutiveFailures: 0,
        versionsWaiting: 0,
        versionsStale: 0,
        remedyPath: '/software/vulnerabilities',
      },
    ],
  }
}

function samplePackageFindings() {
  return {
    items: [
      {
        kind: 'formula',
        identity: 'homebrew/core/curl',
        advisoryId: 'OSV-A',
        severity: 'HIGH',
        severityVaries: false,
        fixedVersion: '8.10.2',
        source: 'osv.dev',
        mappingConfidence: 'curated',
        epssScore: 0.75,
        epssPercentile: 0.9,
        knownExploited: true,
        exploitationAsOf: '2026-08-11T00:00:00Z',
        affectedDevices: 2,
        acceptedDevices: 0,
        packageAdvisories: 2,
        packageAffectedDevices: 2,
        assessmentIncomplete: false,
      },
      {
        kind: 'formula',
        identity: 'homebrew/core/curl',
        advisoryId: 'OSV-B',
        severity: '',
        severityVaries: true,
        fixedVersion: null,
        source: 'osv.dev',
        mappingConfidence: 'curated',
        epssScore: null,
        epssPercentile: null,
        knownExploited: false,
        exploitationAsOf: '2026-08-11T00:00:00Z',
        affectedDevices: 1,
        acceptedDevices: 0,
        packageAdvisories: 2,
        packageAffectedDevices: 2,
        assessmentIncomplete: false,
      },
    ],
    truncated: false,
  }
}

function sampleTransitions() {
  return {
    items: [
      {
        kind: 'cask',
        identity: 'homebrew/cask/firefox',
        advisoryId: 'CVE-2026-0001',
        transition: 'resolved',
        resolutionReason: 'uninstalled',
        installedVersions: ['8.10.1'],
        occurredAt: '2026-08-11T12:02:00Z',
        affectedDevices: 2,
      },
    ],
    truncated: false,
  }
}
