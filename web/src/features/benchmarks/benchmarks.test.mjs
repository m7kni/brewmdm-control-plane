import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/benchmarks/benchmark-api.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/benchmarks/benchmark-model.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const manifest = await server.ssrLoadModule('/src/app/route-manifest.ts')
const { createElement } = await import('react')
const { renderToStaticMarkup } = await import('react-dom/server')
const { MemoryRouter } = await import('react-router')

test.after(async () => {
  await server.close()
})

const revision = `sha256:${'a'.repeat(64)}`
const enrolmentId = '11111111-1111-4111-8111-111111111111'
const policyId = '22222222-2222-4222-8222-222222222222'
const binding = {
  policyId: 'macos',
  policyVersion: 3,
  ruleId: 'firewall',
  fact: 'firewall-enabled',
}
const configuration = {
  family: 'profile',
  schema: 'com.apple.security.firewall',
  payloadType: 'com.apple.security.firewall',
  keys: [{ path: 'EnableFirewall', boolean: true }],
  target: {
    os: 'macOS',
    osVersion: '27.0',
    channel: 'device',
    enrollment: 'device',
    scope: 'system',
    supervised: false,
  },
}
const rule = (over = {}) => ({
  id: 'system_settings_firewall_enable',
  path: 'src/mscp/data/rules/system_settings/system_settings_firewall_enable.yaml',
  blob: 'b'.repeat(40),
  checkId: 'system_settings_firewall_enable',
  disposition: 'enforceable',
  reason: 'validated-setting-and-evidence',
  configuration,
  posture: binding,
  missing: null,
  ...over,
})
const unsupported = (missing) =>
  rule({
    id: 'audit_auditd_enabled',
    disposition: 'unsupported',
    reason: 'no-equivalent-evidence',
    configuration: null,
    posture: null,
    missing,
  })
const importRecord = (over = {}) => ({
  id: '33333333-3333-4333-8333-333333333333',
  baselineId: 'baseline',
  version: 1,
  revision,
  checkPolicyId: policyId,
  checkPolicyName: 'Moderate v1',
  checkPolicyRetired: false,
  checkPolicyRevision: 1,
  checkPolicyCurrentRevision: 1,
  importedBy: enrolmentId,
  importedAt: '2026-11-30T10:00:00Z',
  ...over,
})
const summary = {
  title: 'Moderate',
  revision,
  release: 'release_27.1',
  baseline: { id: 'baseline', os: 'macOS', version: '27.0' },
  counts: { enforceable: 1, checkOnly: 0, unsupported: 1 },
}
const result = (over = {}) => ({
  ruleId: 'firewall',
  fact: 'firewall-enabled',
  expected: 'true',
  state: 'excepted',
  reason: 'excepted',
  evidence: [
    {
      source: 'mdm-security-info',
      observedAt: '2026-11-30T09:00:00Z',
      ageSeconds: 3600,
      observed: false,
    },
  ],
  exception: {
    id: policyId,
    expiresAt: '2026-12-30T10:00:00Z',
    scope: 'device',
    groupId: null,
  },
  sources: [0],
  ...over,
})
const deviceReport = (line) => ({
  schemaVersion: 1,
  revision,
  enrolmentId,
  asOf: '2026-11-30T10:00:00Z',
  checkPolicies: [{ id: policyId, name: 'Moderate v1', revision: 1 }],
  rules: [
    {
      id: 'system_settings_firewall_enable',
      disposition: 'enforceable',
      reason: 'validated-setting-and-evidence',
      posture: binding,
      ...line,
    },
  ],
})

test('a rule must carry exactly the outputs its disposition allows', () => {
  assert.equal(api.parseBenchmarkRule(rule()).disposition, 'enforceable')
  assert.equal(
    api.parseBenchmarkRule(unsupported('audit-configuration')).missing,
    'audit-configuration',
  )
  for (const bad of [
    rule({ posture: null }),
    rule({ configuration: null }),
    rule({ missing: 'gatekeeper-state' }),
    rule({ disposition: 'check-only', reason: 'no-supported-setting' }),
    rule({ disposition: 'supported' }),
    unsupported(null),
    { ...unsupported('x'), posture: binding },
    { ...rule(), title: 'upstream text' },
  ])
    assert.throws(() => api.parseBenchmarkRule(bad))
})

test('every rule says why it has its coverage', () => {
  assert.match(
    model.ruleReasonText(api.parseBenchmarkRule(rule())),
    /configuration sets it and a posture check confirms it/u,
  )
  assert.match(
    model.ruleReasonText(
      api.parseBenchmarkRule(unsupported('audit-configuration')),
    ),
    /audit subsystem/u,
  )
  assert.match(
    model.ruleReasonText(api.parseBenchmarkRule(unsupported('new-code'))),
    /new-code/u,
  )
  assert.equal(
    model.ruleMappingText(api.parseBenchmarkRule(rule())),
    'Check: Firewall on. Setting: com.apple.security.firewall EnableFirewall = true',
  )
})

test('only a verdict carries a result, and an exception is never a pass', () => {
  const excepted = api.parseDeviceReport(
    deviceReport({ evidence: 'verdict', result: result() }),
  )
  assert.deepEqual(excepted.rules[0].result.sources, [policyId])
  const deviceWaiver = model.deviceRuleText(excepted.rules[0])
  assert.match(deviceWaiver, /^Excepted until 2026-12-30T10:00:00Z/u)
  assert.doesNotMatch(deviceWaiver, /Device group exception/u)
  assert.match(deviceWaiver, /MDM security query reported off, 1 h old/u)
  assert.match(deviceWaiver, /observed 2026-11-30T09:00:00Z/u)

  const cohortWaiver = api.parseDeviceReport(
    deviceReport({
      evidence: 'verdict',
      result: result({
        exception: {
          ...result().exception,
          scope: 'cohort',
          groupId: policyId,
        },
      }),
    }),
  )
  assert.match(
    model.deviceRuleText(cohortWaiver.rules[0]),
    /Device group exception/u,
  )
  const absent = api.parseDeviceReport(
    deviceReport({
      evidence: 'unavailable',
      unavailable: 'rule-absent',
      result: null,
    }),
  )
  assert.match(model.deviceRuleText(absent.rules[0]), /^No evidence\./u)
  const gap = api.parseDeviceReport(
    deviceReport({ evidence: 'coverage-gap', posture: null, result: null }),
  )
  assert.equal(model.deviceRuleText(gap.rules[0]), 'Not covered')
  const elsewhere = api.parseDeviceReport(
    deviceReport({ evidence: 'not-applicable', result: null }),
  )
  assert.match(model.deviceRuleText(elsewhere.rules[0]), /^Not applicable\./u)
  for (const bad of [
    { evidence: 'not-applicable', result: result() },
    { evidence: 'verdict', result: null },
    { evidence: 'unavailable', result: null },
    { evidence: 'coverage-gap', result: result() },
    { evidence: 'compliant', result: null },
    { evidence: 'verdict', result: result({ sources: [1] }) },
  ])
    assert.throws(() => api.parseDeviceReport(deviceReport(bad)))
})

test('fleet counts show every state and the Macs with no evidence', () => {
  const parsed = api.parseFleetReport({
    schemaVersion: 1,
    revision,
    asOf: '2026-11-30T10:00:00Z',
    macs: 4,
    rules: [
      {
        id: 'r',
        states: { compliant: 1, 'non-compliant': 1, excepted: 1 },
        unavailable: 1,
        notApplicable: 2,
      },
    ],
  })
  assert.equal(
    model.fleetRuleText(parsed.rules[0]),
    '1 Compliant, 1 Non-compliant, 1 Excepted, 1 no evidence, 2 other macOS version',
  )
  assert.equal(model.fleetRuleText(undefined), 'Not checked')
  assert.throws(() =>
    api.parseFleetReport({
      schemaVersion: 1,
      revision,
      asOf: '2026-11-30T10:00:00Z',
      macs: 1,
      rules: [
        { id: 'r', states: { passed: 1 }, unavailable: 0, notApplicable: 0 },
      ],
    }),
  )
})

test('a live import and the next version are known on an older history page', () => {
  const catalogue = api.parseCatalogue({
    schemaVersion: 1,
    releases: [{ ...summary, latestImportVersion: 3, hasLiveImport: true }],
    refusedReleases: [],
    imports: [importRecord({ checkPolicyRetired: true })],
    nextCursor: 'older-imports',
  })
  assert.equal(catalogue.releases[0].hasLiveImport, true)
  assert.equal(catalogue.nextCursor, 'older-imports')
  const retired = api.parseCatalogue({
    schemaVersion: 1,
    releases: [{ ...summary, latestImportVersion: 3, hasLiveImport: false }],
    refusedReleases: [],
    imports: [importRecord({ checkPolicyRetired: true })],
    nextCursor: null,
  })
  assert.equal(retired.releases[0].hasLiveImport, false)
  assert.equal(model.suggestedPolicyName(retired.releases[0]), 'Moderate v4')
})

test('new reviewed benchmarks keep distinct import identities and show coverage gaps', async () => {
  const shipped = new URL(
    '../../../../internal/mdm/benchmark/published/',
    import.meta.url,
  )
  const read = async (name) =>
    JSON.parse(await readFile(new URL(name, shipped), 'utf8'))
  const releases = []
  for (const stem of ['800-171_macos_27.0', 'disa_stig_macos_27.0']) {
    const candidate = await read(`${stem}.candidate.json`)
    const review = await read(`${stem}.review.json`)
    const count = (disposition) =>
      review.rules.filter((item) => item.disposition === disposition).length
    const { id, os, version } = candidate.baseline
    releases.push({
      title: review.title,
      revision: review.revision,
      release: candidate.source.release,
      baseline: { id, os, version },
      counts: {
        enforceable: count('enforceable'),
        checkOnly: count('check-only'),
        unsupported: count('unsupported'),
      },
      latestImportVersion: 0,
      hasLiveImport: false,
    })
    const gap = (id) => {
      const { check, ...reviewed } = review.rules.find((item) => item.id === id)
      const parsed = api.parseBenchmarkRule({
        configuration: null,
        posture: null,
        ...reviewed,
        checkId: check ? id : null,
        reason: 'no-equivalent-evidence',
      })
      assert.equal(parsed.disposition, 'unsupported')
      assert.equal(model.ruleMappingText(parsed), 'None')
      return model.ruleReasonText(parsed)
    }
    assert.match(gap('system_settings_filevault_enforce'), /FileVault/u)
    if (stem.startsWith('disa_stig')) {
      assert.match(
        gap('os_supported_operating_system'),
        /vendor still supports/u,
      )
    }
    if (stem.startsWith('800-171')) {
      assert.match(
        gap('system_settings_hot_corners_secure'),
        /last signed-in user/u,
      )
    }
  }
  const catalogue = api.parseCatalogue({
    schemaVersion: 1,
    releases,
    refusedReleases: [],
    imports: [],
    nextCursor: null,
  })
  assert.notEqual(
    catalogue.releases[0].revision,
    catalogue.releases[1].revision,
  )
  assert.deepEqual(catalogue.releases.map(model.suggestedPolicyName), [
    'NIST SP 800-171 for macOS 27 v1',
    'DISA STIG for macOS 27 v1',
  ])
})

test('a refused release is named with why, and leaves the imports readable', () => {
  const catalogue = api.parseCatalogue({
    schemaVersion: 1,
    releases: [],
    refusedReleases: [
      { name: 'moderate', code: 'consumer-drift' },
      { name: 'other', code: 'new-code' },
    ],
    imports: [importRecord()],
    nextCursor: null,
  })
  const [drifted, unknown] = catalogue.refusedReleases
  assert.match(
    model.refusedReleaseText(drifted),
    /^moderate is not offered\. Apple's settings schema/u,
  )
  assert.match(model.refusedReleaseText(unknown), /new-code/u)
  assert.equal(catalogue.imports.length, 1)
  assert.throws(() =>
    api.parseCatalogue({
      schemaVersion: 1,
      releases: [],
      imports: [],
      nextCursor: null,
    }),
  )
})

test('an import shows its check policy revision then and now', () => {
  assert.equal(
    model.importedPolicyText(api.parseImport(importRecord())),
    'Moderate v1, revision 1',
  )
  assert.equal(
    model.importedPolicyText(
      api.parseImport(
        importRecord({
          checkPolicyRetired: true,
          checkPolicyCurrentRevision: 3,
        }),
      ),
    ),
    'Moderate v1 (retired), revision 3, imported as revision 1',
  )
})

test('a benchmark says the macOS version it was reviewed for', () => {
  assert.equal(model.reviewedVersionText(summary), 'macOS 27')
})

test('a conflict says what to check, and any other failure keeps its message', () => {
  const conflict = ConsoleAPIError.fromHTTPStatus(409)
  assert.match(model.assignFailureText(conflict), /layer priority/u)
  assert.match(model.importFailureText(conflict), /imported already/u)
  const refused = ConsoleAPIError.fromHTTPStatus(403)
  assert.equal(model.assignFailureText(refused), refused.message)
  assert.equal(model.importFailureText({}), 'The request failed.')
})

test('Device posture offers Benchmarks in Security without a duplicate body link', async () => {
  const entry = manifest.consoleRoutes.find(
    (route) => route.id === 'benchmarks',
  )
  assert.ok(entry)
  assert.equal(entry.path, '/compliance/benchmarks')
  assert.equal(entry.section, 'Compliance')
  assert.equal(entry.tab, 'mdm-posture')
  assert.equal(entry.capability, 'fleet.read')
  const posture = await server.ssrLoadModule(
    '/src/features/mdm-posture/MDMPosturePage.tsx',
  )
  const page = await server.ssrLoadModule(
    '/src/features/benchmarks/BenchmarksPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const { SectionTabs } = await server.ssrLoadModule('/src/app/Navigation.tsx')
  const render = (component, capabilities = ['fleet.read']) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/compliance/device-posture'] },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities,
          },
          createElement(component),
        ),
      ),
    )
  const destination =
    /<a [^>]*href="\/compliance\/benchmarks"[^>]*>Benchmarks<\/a>/u
  assert.match(render(SectionTabs), destination)
  assert.doesNotMatch(render(SectionTabs, []), destination)
  assert.doesNotMatch(render(posture.MDMPosturePage), destination)
  assert.match(render(page.BenchmarksPage), /Benchmarks<\/h1>/u)
})
