import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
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

const model = await server.ssrLoadModule(
  '/src/features/compliance/compliance-model.ts',
)
const api = await server.ssrLoadModule(
  '/src/features/compliance/compliance-api.ts',
)
const { BaselineControlRows, ComplianceOverview } = await server.ssrLoadModule(
  '/src/features/compliance/CompliancePage.tsx',
)
const { MDMBaselinePage } = await server.ssrLoadModule(
  '/src/features/mdm-baseline/MDMBaselinePage.tsx',
)
const { complianceIndex } = await server.ssrLoadModule(
  '/src/features/fleet/all-devices-sources.ts',
)
const fleetPage = await server.ssrLoadModule(
  '/src/features/fleet/FleetPage.tsx',
)
const { applyInactivityVisibility } = await server.ssrLoadModule(
  '/src/features/fleet/all-devices-model.ts',
)
const { SectionTabs } = await server.ssrLoadModule('/src/app/Navigation.tsx')
const { shellNavigation } = await server.ssrLoadModule('/src/app/AppShell.tsx')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const manifest = await server.ssrLoadModule('/src/app/route-manifest.ts')

const postureFleet = JSON.parse(
  readFileSync(
    new URL('../mdm-posture/fleet.fixture.json', import.meta.url),
    'utf8',
  ),
)
const index = complianceIndex(postureFleet)

// The fixture's devices, in order: a compliant Mac (agent 5555), three more
// Macs and two iPhones or iPads, none of them linked to an agent endpoint.
const [mac, macFail, macStale, macPass, phoneFail, phoneUnknown] =
  postureFleet.devices
const agentRow = (id) => ({
  key: `agent:${id}`,
  agent: { id },
  mdm: null,
  ade: null,
})
const mdmRow = (enrolmentId, platformValue = 'macos') => ({
  key: `mdm:${enrolmentId}`,
  platformValue,
  agent: null,
  mdm: { enrolmentId, state: 'active' },
  ade: null,
})
const rows = [
  agentRow(mac.deviceId),
  mdmRow(macFail.enrolmentId),
  mdmRow(macStale.enrolmentId),
  mdmRow(macPass.enrolmentId),
  mdmRow(phoneFail.enrolmentId, 'ios'),
  mdmRow(phoneUnknown.enrolmentId, 'ipados'),
  // An agent endpoint with no MDM verdict and one ADE-pending record.
  agentRow('99999999-9999-4999-8999-999999999999'),
  { key: 'ade:x', agent: null, mdm: null, ade: { id: 'x' } },
]
const noAgentVerdict = '99999999-9999-4999-8999-999999999999'

const evidence = {
  conformance: new Map([
    [
      mac.deviceId,
      new Map([
        ['forbidden-package', 'forbidden'],
        ['licence-coverage-gap', 'unknown'],
      ]),
    ],
  ]),
  conformanceTruncated: false,
  deviating: new Set([mac.deviceId]),
  assessed: new Set([mac.deviceId, noAgentVerdict]),
  declarationDrift: new Map([
    [macFail.enrolmentId, 'drifting'],
    [macPass.enrolmentId, 'in-sync'],
    [macStale.enrolmentId, 'unreported'],
  ]),
}

test('Security groups all seven Compliance destinations and opens the Overview first', () => {
  const tabs = manifest.consoleRoutes
    .filter(
      (route) =>
        route.section === 'Compliance' &&
        route.navigation &&
        route.tab !== null,
    )
    .map((route) => [route.label, route.path])
  assert.deepEqual(tabs, [
    ['Overview', '/compliance'],
    ['Device posture', '/compliance/device-posture'],
    ['Conformance', '/compliance/conformance'],
    ['OS updates', '/compliance/os-updates'],
    ['macOS baseline', '/compliance/macos-baseline'],
    ['Remediation', '/compliance/remediation'],
    ['Quiet hours', '/compliance/maintenance-windows'],
  ])
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/compliance'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [
            'fleet.read',
            'conformance.read',
            'operations.read',
            'endpoint-secrets.manage',
            'remediation.manage',
          ],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  assert.deepEqual(
    [...markup.matchAll(/<a [^>]*href="([^"]+)"[^>]*>([^<]+)<\/a>/gu)].map(
      ([, href, label]) => [label, href],
    ),
    [
      ['Compliance', '/compliance'],
      ['Device posture', '/compliance/device-posture'],
      ['OS updates', '/compliance/os-updates'],
      ['Ubuntu security updates', '/activity/ubuntu-security-updates'],
      ['Standards', '/compliance/conformance'],
      ['macOS baseline', '/compliance/macos-baseline'],
      ['Benchmarks', '/compliance/benchmarks'],
      ['Auto-fix', '/compliance/remediation'],
      ['Quiet hours', '/compliance/maintenance-windows'],
      ['Automatic remediation', '/settings/remediation'],
      ['Exceptions', '/compliance/device-posture#posture-group-exceptions'],
    ],
  )
  assert.doesNotMatch(markup, />More</u)
  // Overview is the section's own tab: it is the current one on /compliance.
  assert.match(
    markup,
    /<a [^>]*aria-current="page"[^>]*href="\/compliance"|<a [^>]*href="\/compliance"[^>]*aria-current="page"/u,
  )
})

test('the Security rail entry opens the Overview and the old paths redirect', () => {
  const rail = shellNavigation('/', (capability) => capability === 'fleet.read')
  assert.ok(
    rail.some(
      (entry) => entry.label === 'Security' && entry.href === '/compliance',
    ),
  )
  for (const [from, to] of [
    ['/conformance', '/compliance/conformance'],
    ['/fleet/mdm-posture', '/compliance/device-posture'],
    [
      '/fleet/mdm-posture/11111111-1111-4111-8111-111111111111',
      '/compliance/devices/11111111-1111-4111-8111-111111111111',
    ],
    ['/fleet/mdm-update-latest', '/compliance/os-updates'],
    ['/fleet/mdm-baseline', '/compliance/macos-baseline'],
    ['/remediation', '/compliance/remediation'],
    ['/maintenance-windows', '/compliance/maintenance-windows'],
  ])
    assert.equal(manifest.consoleRedirectForPath(from), to, from)
  // The Overview and Device posture are distinct routes.
  assert.equal(
    manifest.consoleRouteForPath('/compliance').id,
    'compliance-overview',
  )
  assert.equal(
    manifest.consoleRouteForPath('/compliance/device-posture').id,
    'mdm-posture',
  )
  assert.equal(manifest.consoleRedirectForPath('/compliance'), undefined)
})

test('the Homebrew health rules are posture rules, not the macOS baseline', () => {
  const policy = { platform: 'macos' }
  for (const rule of [
    'agent-reporting',
    'homebrew-policy-conformance',
    'critical-vulnerabilities',
    'homebrew-current',
  ])
    assert.equal(model.postureRuleSet(policy, rule), 'posture')
  assert.equal(model.postureRuleSet(policy, 'firewall'), 'baseline')
})

test('a named inventory check appears under posture rules, not the macOS baseline', () => {
  const id = 'inventory-22222222-2222-4222-8222-222222222222'
  const rules = model.postureRules([
    {
      id: 'macos',
      platform: 'macos',
      version: 3,
      rules: [
        {
          id,
          fact: id,
          name: 'Free storage floor',
          expect: 'true',
          collected: true,
          switchedOff: false,
        },
      ],
    },
  ])
  const custom = rules.find((rule) => rule.key === `posture.${id}`)
  assert.equal(custom?.ruleSet, 'posture')
  assert.equal(custom?.label, 'Free storage floor')
})

test('rules without a collector are kept separately from measured rule sets', () => {
  const rules = model.complianceRules(postureFleet.policies)
  const bySet = (id) =>
    rules.filter((rule) => rule.ruleSet === id).map((r) => r.key)
  assert.deepEqual(bySet('posture'), [
    'posture.agent-reporting',
    'posture.homebrew-policy-conformance',
    'posture.passcode-required',
    'posture.passcode-compliance',
  ])
  assert.deepEqual(bySet('outdated-os'), ['posture.os-current'])
  assert.deepEqual(bySet('baseline'), [
    'posture.system-integrity-protection',
    'posture.storage-encryption',
    'posture.firewall',
  ])
  assert.deepEqual(bySet('unsupported-posture'), [
    'posture.gatekeeper-app-source',
    'posture.password-required',
    'posture.password-expiration',
    'posture.jailbreak-blocked',
  ])
  assert.deepEqual(bySet('conformance'), [
    'conformance.forbidden-package',
    'conformance.forbidden-licence',
    'conformance.licence-coverage-gap',
    'conformance.tap-not-allowed',
  ])
  assert.deepEqual(bySet('policy-deviations'), ['policy-deviations'])
  assert.deepEqual(
    model.ruleSetDefinitions.map((set) => set.title),
    [
      'Posture rules',
      'Conformance checks',
      'Policy deviations',
      'Outdated OS',
      'Baseline drift',
    ],
  )
  // The outdated-OS rule set counts Macs as well as iPhones and iPads, under
  // each platform's own policy, and still points at the OS updates tab.
  const outdated = model.ruleSetDefinitions.find(
    (set) => set.id === 'outdated-os',
  )
  assert.match(outdated.description, /Macs, iPhones and iPads/u)
  assert.match(outdated.description, /update delay/u)
  assert.doesNotMatch(outdated.description, /not counted/u)
  assert.equal(outdated.href, '/compliance/os-updates')
  const osCurrent = rules.find((rule) => rule.key === 'posture.os-current')
  assert.match(osCurrent.detail, /macOS policy/u)
  assert.match(osCurrent.detail, /iOS/u)
  // A rule BrewMDM does not collect says so, and one an Owner switched off too.
  const detail = (key) => rules.find((rule) => rule.key === key).detail
  assert.match(detail('posture.gatekeeper-app-source'), /not yet supported/u)
  assert.match(detail('posture.password-expiration'), /switched off/u)
})

test('a rule counts passing, failing and unknown devices and leaves out the devices it does not cover', () => {
  const count = (key) => model.countRule(key, rows, index, evidence)
  // Macs: compliant, compliant, stale, compliant. No agent-only row has a verdict.
  assert.deepEqual(count('posture.firewall'), {
    passing: 3,
    failing: 0,
    unknown: 1,
  })
  assert.deepEqual(count('posture.storage-encryption'), {
    passing: 2,
    failing: 1,
    unknown: 1,
  })
  // Unsupported, excepted and switched-off rules do not count either way.
  assert.deepEqual(count('posture.gatekeeper-app-source'), {
    passing: 0,
    failing: 0,
    unknown: 0,
  })
  assert.deepEqual(count('posture.password-expiration'), {
    passing: 0,
    failing: 0,
    unknown: 0,
  })
  // Macs: compliant, behind, stale and reference-missing; the iPhone and the
  // iPad have no reference. Every one is counted, Macs included.
  assert.deepEqual(count('posture.os-current'), {
    passing: 1,
    failing: 1,
    unknown: 4,
  })
  assert.deepEqual(count('posture.passcode-compliance'), {
    passing: 1,
    failing: 1,
    unknown: 0,
  })
  // Agent endpoints only: the five MDM rows and the ADE record are out.
  assert.deepEqual(count('conformance.forbidden-package'), {
    passing: 1,
    failing: 1,
    unknown: 0,
  })
  assert.deepEqual(count('conformance.licence-coverage-gap'), {
    passing: 1,
    failing: 0,
    unknown: 1,
  })
  assert.deepEqual(count('policy-deviations'), {
    passing: 1,
    failing: 1,
    unknown: 0,
  })
})

test('an agent endpoint with no Homebrew inventory is unknown for conformance, never passing', () => {
  const unassessed = { ...evidence, assessed: new Set([mac.deviceId]) }
  const row = agentRow(noAgentVerdict)
  for (const rule of model.conformanceRules)
    assert.equal(model.classifyRow(rule.key, row, index, unassessed), 'unknown')
  assert.deepEqual(
    model.countRule('conformance.forbidden-package', rows, index, unassessed),
    { passing: 0, failing: 1, unknown: 1 },
  )
  // Without the assessed list the findings cannot tell who passed.
  assert.equal(
    model.classifyRow('conformance.forbidden-package', row, index, {
      ...evidence,
      assessed: null,
    }),
    null,
  )
})

test('a rule whose evidence is not loaded counts nobody, and never counts a device as passing', () => {
  const none = model.noComplianceEvidence
  for (const key of ['policy-deviations', 'conformance.tap-not-allowed'])
    assert.deepEqual(model.countRule(key, rows, index, none), {
      passing: 0,
      failing: 0,
      unknown: 0,
    })
  assert.deepEqual(model.countRule('posture.firewall', rows, null, evidence), {
    passing: 0,
    failing: 0,
    unknown: 0,
  })
  assert.equal(
    model.classifyRow(
      'posture.firewall',
      agentRow(noAgentVerdict),
      index,
      evidence,
    ),
    null,
  )
})

test('every count and the list its link opens are computed by the same function', () => {
  const rules = model.complianceRules(postureFleet.policies)
  for (const rule of rules) {
    const counts = model.countRule(rule.key, rows, index, evidence)
    for (const outcome of model.complianceOutcomes) {
      const listed = model.filterByCompliance(
        rows,
        { key: rule.key, outcome },
        index,
        evidence,
      )
      assert.equal(listed.length, counts[outcome], `${rule.key} ${outcome}`)
    }
  }
  const failing = model.filterByCompliance(
    rows,
    { key: 'posture.storage-encryption', outcome: 'failing' },
    index,
    evidence,
  )
  assert.deepEqual(
    failing.map((row) => row.mdm.enrolmentId),
    [macFail.enrolmentId],
  )
})

test('the compliance filter parses only a known rule and outcome', () => {
  assert.deepEqual(model.parseComplianceSelection('posture.firewall:failing'), {
    key: 'posture.firewall',
    outcome: 'failing',
  })
  assert.deepEqual(
    model.parseComplianceSelection('policy-deviations:passing'),
    { key: 'policy-deviations', outcome: 'passing' },
  )
  assert.deepEqual(
    model.parseComplianceSelection('conformance.tap-not-allowed:unknown'),
    { key: 'conformance.tap-not-allowed', outcome: 'unknown' },
  )
  for (const bad of [
    null,
    '',
    'firewall:failing',
    'posture.firewall',
    'posture.firewall:broken',
    'posture.Firewall:failing',
    'conformance.nothing:failing',
    'posture.firewall:failing&retired=true',
    '__proto__:failing',
  ])
    assert.equal(model.parseComplianceSelection(bad), undefined, String(bad))
  assert.equal(
    model.complianceDevicesHref('posture.firewall', 'unknown'),
    '/devices?compliance=posture.firewall:unknown',
  )
})

test('All devices reads the compliance filter from the URL, shows it as a chip and writes it back', () => {
  const parameters = new URLSearchParams(
    'compliance=policy-deviations:failing&retired=true',
  )
  const filters = fleetPage.fleetFiltersFromSearchParams(parameters, false)
  assert.deepEqual(filters.compliance, {
    key: 'policy-deviations',
    outcome: 'failing',
  })
  assert.equal(fleetPage.fleetHasActiveFilters(filters), true)
  assert.deepEqual(
    fleetPage.fleetFilterChips(filters).map((chip) => chip.label),
    ['Compliance: No policy deviation: failing', 'Retired only'],
  )
  const written = fleetPage.fleetFiltersToSearchParams(filters)
  assert.equal(
    new URLSearchParams(written).get('compliance'),
    'policy-deviations:failing',
  )
  assert.equal(
    fleetPage
      .fleetFiltersToSearchParams({ ...filters, compliance: undefined })
      .has('compliance'),
    false,
  )
  // A selection that names no rule is no filter, and no chip.
  const ignored = fleetPage.fleetFiltersFromSearchParams(
    new URLSearchParams('compliance=anything'),
    false,
  )
  assert.equal(ignored.compliance, undefined)
  assert.equal(fleetPage.fleetHasActiveFilters(ignored), false)
})

test('the Policy deviations saved view opens All devices with the compliance filter', () => {
  const shell = readFileSync(
    new URL('../../app/AppShell.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    shell,
    /label: 'Policy deviations',\s*href: complianceDevicesHref\('policy-deviations', 'failing'\)/u,
  )
  assert.equal(
    model.complianceDevicesHref('policy-deviations', 'failing'),
    '/devices?compliance=policy-deviations:failing',
  )
})

function overview(
  sourceOverrides = {},
  show = undefined,
  capabilities = [
    'fleet.read',
    'endpoint-secrets.manage',
    'operations.read',
    'conformance.read',
  ],
  selected = undefined,
) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role: 'custom',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities,
        },
        createElement(ComplianceOverview, {
          show,
          selected,
          sources: {
            rows,
            index,
            fleet: postureFleet,
            evidence,
            unavailable: new Set(),
            notes: [],
            ...sourceOverrides,
          },
        }),
      ),
    ),
  )
}

test('agent-only findings use each device’s own posture and evidence time', () => {
  const second = '77777777-7777-4777-8777-777777777777'
  const fleet = {
    ...postureFleet,
    devices: [mac.deviceId, second].map((deviceId, i) => ({
      ...macStale,
      enrolmentId: '',
      deviceId,
      verdict: {
        ...macStale.verdict,
        rules: macStale.verdict.rules.map((r) =>
          r.ruleId === 'storage-encryption' && i
            ? {
                ...r,
                state: 'evaluation-error',
                evidence: [
                  { ...r.evidence[0], observedAt: '2026-10-29T07:00:00Z' },
                ],
              }
            : r,
        ),
      },
    })),
  }
  const markup = overview(
    {
      fleet,
      index: complianceIndex(fleet),
      rows: fleet.devices.map((d, i) => ({
        ...agentRow(d.deviceId),
        name: 'Agent ' + (i + 1),
        lastSeenValue: null,
        platformValue: 'macos',
      })),
    },
    undefined,
    undefined,
    { key: 'posture.storage-encryption', outcome: 'unknown' },
  )
  const tableRows = [...markup.matchAll(/<tr\b[^>]*>.*?<\/tr>/gu)].map(
    ([row]) => row,
  )
  const stale = tableRows.find((row) => row.includes('Agent 1'))
  assert.ok(stale, 'the stale agent must be present')
  assert.match(stale, /Stale/u)
  assert.match(stale, /2026-10-29T06:00:00/u)
  assert.doesNotMatch(stale, /2026-10-29T07:00:00/u)
})

test('the Overview keeps filtered findings and leaves page destinations to the menu', () => {
  for (const capabilities of [
    ['fleet.read'],
    ['fleet.read', 'operations.read', 'conformance.read'],
  ]) {
    const markup = overview({}, undefined, capabilities)
    assert.match(markup, /Baseline drift/u)
    assert.match(markup, /href="\/devices\?compliance=baseline-drift:failing/u)
    assert.doesNotMatch(
      markup,
      /aria-label="Compliance (?:investigation|management)"/u,
    )
    assert.doesNotMatch(
      markup,
      /href="\/compliance\/(?:device-posture|macos-baseline)"/u,
    )
  }
})

test('the Overview renders all rule sets in one findings table with each count linked', () => {
  const markup = overview()
  for (const title of [
    'Posture rules',
    'Conformance checks',
    'Policy deviations',
    'Outdated OS',
    'Baseline drift',
  ])
    assert.match(markup, new RegExp(`>${title}</span>`, 'u'), title)
  assert.equal((markup.match(/<table\b/gu) ?? []).length, 1)
  assert.match(markup, /8 devices in the loaded scope/u)
  for (const header of ['Passing', 'Failing', 'Unknown'])
    assert.match(markup, new RegExp(`>${header}</th>`, 'u'))
  const links = [
    ...markup.matchAll(
      /<a [^>]*href="(\/devices\?compliance=([^":]+):([a-z]+)(?:&amp;showHidden=1)?)"[^>]*>(\d+)<\/a>/gu,
    ),
  ]
  const rules = [
    ...model
      .complianceRules(postureFleet.policies)
      .filter((rule) => rule.ruleSet !== 'unsupported-posture'),
    model.baselineDriftRule,
  ]
  assert.equal(links.length, rules.length * 3)
  for (const rule of rules)
    for (const outcome of model.complianceOutcomes) {
      const link = links.find(
        ([, , key, linked]) => key === rule.key && linked === outcome,
      )
      assert.ok(link, `${rule.key} ${outcome}`)
      assert.equal(
        Number(link[4]),
        model.countRule(rule.key, rows, index, evidence)[outcome],
      )
    }
  assert.match(markup, /Not yet supported[\s\S]*?App sources restricted/u)
  assert.doesNotMatch(
    markup,
    /\/devices\?compliance=posture\.gatekeeper-app-source:/u,
  )
  // The baseline link is for the one Mac in declaration drift.
  assert.match(
    markup,
    /href="\/devices\?compliance=baseline-drift:failing(?:&amp;showHidden=1)?"[^>]*>1<\/a>/u,
  )
  // Page destinations belong to the Security menu. The findings table
  // keeps the filtered device links checked above.
  const menu = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/compliance'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [
            'fleet.read',
            'conformance.read',
            'operations.read',
            'endpoint-secrets.manage',
            'remediation.manage',
          ],
        },
        createElement(SectionTabs),
      ),
    ),
  )
  for (const href of [
    '/compliance/device-posture',
    '/compliance/conformance',
    '/compliance/os-updates',
    '/compliance/macos-baseline',
  ]) {
    const destination = new RegExp(`href="${href}"`, 'u')
    assert.match(menu, destination, href)
    assert.doesNotMatch(markup, destination, href)
  }
})

test('an Overview count opens the affected device even when MDM inactivity hides it by default', () => {
  const row = mdmRow(macFail.enrolmentId)
  row.mdm.inactivity = { hiddenByDefault: true }
  const countedRows = [row]
  const markup = overview({ rows: countedRows })
  const count = markup.match(
    /href="(\/devices\?compliance=posture\.os-current:failing[^"]*)"[^>]*>1<\/a>/u,
  )
  assert.ok(count, 'the failing device is counted by the Overview')
  const url = new URL(count[1].replaceAll('&amp;', '&'), 'https://example.test')
  const filters = fleetPage.fleetFiltersFromSearchParams(
    url.searchParams,
    false,
  )
  const matching = model.filterByCompliance(
    countedRows,
    filters.compliance,
    index,
    evidence,
  )
  assert.deepEqual(applyInactivityVisibility(matching, false).rows, [])
  assert.deepEqual(
    applyInactivityVisibility(
      matching,
      url.searchParams.get('showHidden') === '1',
    ).rows.map((device) => device.mdm.enrolmentId),
    [macFail.enrolmentId],
    'the count destination must keep the device included',
  )
})

test('OS currency keeps the unknown device count and links an unset platform delay separately', () => {
  const markup = overview()
  assert.match(
    markup,
    /href="\/devices\?compliance=posture\.os-current:unknown(?:&amp;showHidden=1)?"[^>]*>[^<]+<\/a>/u,
  )
  assert.match(
    markup,
    /href="\/compliance\/device-posture#posture-ios-update-delay-setting"/u,
  )
  assert.doesNotMatch(
    markup,
    /href="\/compliance\/device-posture#posture-macos-update-delay-setting"/u,
  )
  assert.doesNotMatch(
    overview({ fleet: null, unavailable: new Set(['posture']) }),
    /href="\/compliance\/device-posture#posture-ios-update-delay-setting"/u,
  )
  const configured = {
    ...postureFleet,
    iosUpdateDelay: { ...postureFleet.iosUpdateDelay, delayDays: 0 },
  }
  assert.doesNotMatch(
    overview({
      fleet: configured,
      notes: ['Only part of the fleet was checked.'],
    }),
    /href="\/compliance\/device-posture#posture-ios-update-delay-setting"/u,
  )
})

test('the rule filter keeps a rule whose count could not be read', () => {
  const failing = overview({}, 'failing')
  assert.match(failing, /href="\/devices\?compliance=baseline-drift:failing\b/u)
  // Every failing count still listed is above zero.
  assert.doesNotMatch(failing, /compliance=[^":]+:failing\b[^>]*>0<\/a>/u)
  const unread = overview(
    {
      unavailable: new Set(['conformance']),
      notes: ['Conformance findings could not be loaded.'],
    },
    'failing',
  )
  assert.equal((unread.match(/Unavailable/gu) ?? []).length, 4 * 3)
  // A set the filter empties leaves no repeated panel or spurious clear result.
  const none = overview(
    { evidence: { ...evidence, deviating: new Set() } },
    'failing',
  )
  assert.doesNotMatch(none, /compliance=policy-deviations:failing/u)
  assert.doesNotMatch(none, /No rules are listed for this rule set\./u)
  assert.equal(model.ruleFilter('failing'), 'failing')
  assert.equal(model.ruleFilter('passing'), 'all')
  assert.equal(model.ruleFilter(null), 'all')
})

test('a rule set whose evidence could not be read says unavailable instead of counting zero', () => {
  const markup = overview({
    unavailable: new Set(['conformance']),
    notes: ['Conformance findings could not be loaded.'],
  })
  assert.equal((markup.match(/Unavailable/gu) ?? []).length, 4 * 3)
  assert.match(markup, /Conformance findings could not be loaded\./u)
  assert.doesNotMatch(markup, /href="\/devices\?compliance=conformance\./u)
  // Posture, outdated OS and baseline rules still count.
  assert.match(
    markup,
    /href="\/devices\?compliance=baseline-drift:passing(?:&amp;showHidden=1)?"[^>]*>1<\/a>/u,
  )
})

test('a failed posture read reports the source once without losing declaration drift', () => {
  const without = overview({
    fleet: null,
    index: null,
    unavailable: new Set(['posture']),
    notes: ['Device posture could not be loaded.'],
  })
  assert.equal(
    (without.match(/Device posture could not be loaded\./gu) ?? []).length,
    1,
  )
  assert.doesNotMatch(without, /compliance=posture\./u)
  assert.match(
    without,
    /compliance=baseline-drift:failing(?:&amp;showHidden=1)?"[^>]*>1<\/a>/u,
  )
  assert.match(without, /No forbidden licence installed/u)
  const empty = overview({ fleet: { ...postureFleet, policies: [] } })
  assert.doesNotMatch(empty, /Device posture could not be loaded/u)
  assert.doesNotMatch(empty, /No rules are listed for this rule set/u)
})

test('a rule id shared by several platform policies keeps every policy status', () => {
  const policies = [
    {
      id: 'macos',
      platform: 'macos',
      version: 1,
      rules: [
        {
          id: 'os-current',
          fact: 'f',
          expect: 'true',
          collected: true,
          switchedOff: true,
        },
      ],
    },
    {
      id: 'ios',
      platform: 'ios',
      version: 1,
      rules: [
        {
          id: 'os-current',
          fact: 'f',
          expect: 'true',
          collected: false,
          switchedOff: false,
        },
      ],
    },
  ]
  const rules = model.postureRules(policies)
  assert.equal(rules.length, 1)
  assert.equal(rules[0].ruleSet, 'outdated-os')
  assert.equal(
    rules[0].detail,
    'macOS policy; switched off by an Owner. iOS and iPadOS policy; not yet supported',
  )
  // The rule that ships off was not switched off by anyone.
  policies[0].rules[0].id = 'homebrew-current'
  assert.match(
    model.postureRules(policies.slice(0, 1))[0].detail,
    /ships switched off/u,
  )
  // One policy alone reads as before.
  assert.equal(
    model.postureRules(policies.slice(1))[0].detail,
    'iOS and iPadOS policy; not yet supported',
  )
})

test('macOS baseline posture controls keep their per-control counts', () => {
  const baseline = model
    .postureRules(postureFleet.policies)
    .filter((rule) => rule.ruleSet === 'baseline')
  assert.deepEqual(
    baseline.map(({ key }) => {
      const { passing, failing, unknown } = model.countRule(
        key,
        rows,
        index,
        evidence,
      )
      return [key, passing, failing, unknown]
    }),
    [
      ['posture.system-integrity-protection', 3, 0, 1],
      ['posture.storage-encryption', 2, 1, 1],
      ['posture.firewall', 3, 0, 1],
    ],
  )
})

test('conformance findings are grouped per device and a forbidden outcome outranks an unknown one', () => {
  const byDevice = api.conformanceByDevice({
    items: [
      { deviceId: 'a', finding: 'forbidden-licence', outcome: 'unknown' },
      { deviceId: 'a', finding: 'forbidden-licence', outcome: 'forbidden' },
      { deviceId: 'a', finding: 'forbidden-licence', outcome: 'unknown' },
      { deviceId: 'b', finding: 'tap-not-allowed', outcome: 'forbidden' },
    ],
  })
  assert.equal(byDevice.get('a').get('forbidden-licence'), 'forbidden')
  assert.equal(byDevice.get('b').get('tap-not-allowed'), 'forbidden')
  assert.equal(byDevice.get('c'), undefined)
})

test('endpoint pages are read to the end and a read that hits the page bound says so', async () => {
  const pages = [
    { items: [{ id: 'a' }], nextCursor: 'one' },
    { items: [{ id: 'b' }], nextCursor: 'two' },
    { items: [{ id: 'c' }], nextCursor: null },
  ]
  const queries = []
  const listDevices = async (query) => {
    queries.push(query)
    return pages[queries.length - 1]
  }
  const complete = await api.loadAgentEndpoints(
    { listDevices },
    { policyDeviation: 'true' },
  )
  assert.deepEqual(
    complete.items.map((item) => item.id),
    ['a', 'b', 'c'],
  )
  assert.equal(complete.truncated, false)
  assert.deepEqual(
    queries.map((query) => [query.cursor, query.filters.policyDeviation]),
    [
      [undefined, 'true'],
      ['one', 'true'],
      ['two', 'true'],
    ],
  )
  queries.length = 0
  const cut = await api.loadAgentEndpoints({ listDevices }, {}, 2)
  assert.equal(cut.items.length, 2)
  assert.equal(cut.truncated, true)
  queries.length = 0
  const deviations = await api.loadPolicyDeviationIds({ listDevices })
  assert.deepEqual([...deviations.ids], ['a', 'b', 'c'])
  assert.equal(queries[0].filters.policyDeviation, 'true')
})

test('the agent read and the list read the same agents in the same order and to the same bound', async () => {
  const queries = []
  await api.loadAgentEndpoints({
    listDevices: async (query) => {
      queries.push(query)
      return { items: [], nextCursor: null }
    },
  })
  // The All devices list asks for newest first; so does the Overview.
  assert.equal(queries[0].sort, 'createdAt')
  assert.equal(queries[0].direction, 'desc')
  // The list reads its first page itself and the filter auto-pages the rest:
  // together they read exactly the pages the Overview reads, no more.
  let autoPages = 0
  while (model.mayReadAnotherAgentPage(autoPages, api.agentPageLimit))
    autoPages += 1
  assert.equal(1 + autoPages, api.agentPageLimit)
})

test('a rule filter notice tells loading from failed, and stops claiming to check after a failed page', () => {
  const base = {
    key: 'posture.firewall',
    evidence: { status: 'idle', notes: [] },
    agentsPending: false,
    hasMoreAgents: false,
    agentsLoaded: 7,
    posture: 'loaded',
  }
  const notice = (override) =>
    model.complianceFilterNotice({ ...base, ...override })
  const checking =
    'Checking every device against this compliance rule. The list fills in as devices are read.'
  // Posture still loading is a loading state, never "could not be loaded".
  assert.equal(notice({ posture: 'loading' }), checking)
  assert.equal(
    notice({ posture: 'unavailable' }),
    'Device posture could not be loaded, so this rule lists no devices.',
  )
  assert.equal(notice({}), '')
  // A rule that does not read posture ignores the posture read.
  assert.equal(notice({ key: 'policy-deviations', posture: 'unavailable' }), '')
  assert.equal(notice({ agentsPending: true }), checking)
  assert.match(
    notice({ evidence: { status: 'failed', notes: [] } }),
    /could not be loaded, so no devices are listed/u,
  )
  // After an auto-page failure the list is partial: no "Checking" line, the
  // partial note shows.
  const progress = {
    active: true,
    hasMore: true,
    listState: 'ready',
    listMessage: '',
    autoPagesRead: 3,
  }
  assert.equal(model.complianceAgentsPending(progress, 40), true)
  const failedPage = {
    ...progress,
    listMessage: 'More devices could not be loaded.',
  }
  assert.equal(model.complianceAgentsPending(failedPage, 40), false)
  assert.equal(
    model.complianceAgentsPending({ ...progress, listState: 'failed' }, 40),
    false,
  )
  assert.equal(
    model.complianceAgentsPending({ ...progress, autoPagesRead: 39 }, 40),
    false,
  )
  assert.equal(
    notice({ agentsPending: false, hasMoreAgents: true, agentsLoaded: 200 }),
    'Only the first 200 agent-managed devices were checked against this compliance rule.',
  )
})

test('the filter notice for a posture rule is not an error while All devices is still loading', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/devices?compliance=posture.firewall:failing'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(fleetPage.FleetPage),
      ),
    ),
  )
  assert.match(markup, /Checking every device against this compliance rule/u)
  assert.doesNotMatch(markup, /Device posture could not be loaded/u)
})

test('compliance reads posture for the counted identities without walking other pages', async () => {
  const first = postureFleet.devices[0]
  const target = postureFleet.devices[1]
  const calls = []
  const fakeApi = {
    listDevices: async () => ({ items: [], nextCursor: null }),
    getMDMEnrolments: async () => ({
      enrolments: [{ enrolmentId: target.enrolmentId }],
      nextCursor: null,
    }),
  }
  const prior = globalThis.fetch
  const originalDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=token' }
  globalThis.fetch = async (path) => {
    calls.push(path)
    if (path.includes('?enrolmentId='))
      return Response.json({
        ...postureFleet,
        devices: [target],
        counts: {
          compliant: 0,
          nonCompliant: 1,
          stale: 0,
          unknown: 0,
          evaluationError: 0,
        },
      })
    return Response.json({
      ...postureFleet,
      devices: [first],
      complete: false,
      nextCursor: first.enrolmentId,
    })
  }
  try {
    const result = await api.loadComplianceSources(fakeApi, {
      posturePolicyOnly: true,
    })
    assert.deepEqual(calls, [
      '/api/v1/posture/devices',
      `/api/v1/posture/devices?enrolmentId=${target.enrolmentId}`,
    ])
    assert.ok(result.index.byEnrolmentId.has(target.enrolmentId))
    assert.deepEqual(result.fleet.counts, postureFleet.counts)
  } finally {
    globalThis.fetch = prior
    if (originalDocument === undefined) delete globalThis.document
    else globalThis.document = originalDocument
  }
})

test('a baseline panel read counts posture rules only and never pages ADE records', async () => {
  const calls = { ade: 0, devices: 0, enrolments: 0, fetched: [] }
  const fakeApi = {
    ade: {
      list: async () => {
        calls.ade += 1
        return { status: 'ok', devices: [], nextCursor: null }
      },
    },
    listDevices: async () => {
      calls.devices += 1
      return { items: [], nextCursor: null }
    },
    getMDMEnrolments: async () => {
      calls.enrolments += 1
      return { enrolments: [], nextCursor: null }
    },
  }
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  globalThis.document = { cookie: '__Host-brewmdm-csrf=token' }
  globalThis.fetch = async (path) => {
    calls.fetched.push(path)
    return new Response(JSON.stringify(postureFleet), { status: 200 })
  }
  try {
    const sources = await api.loadComplianceSources(fakeApi, {
      posturePolicyOnly: true,
    })
    assert.equal(calls.ade, 0)
    assert.equal(calls.devices, 1)
    assert.equal(calls.enrolments, 1)
    assert.deepEqual(calls.fetched, ['/api/v1/posture/devices'])
    assert.equal(sources.fleet !== null, true)
    // A full read still pages ADE: the Overview counts those rows.
    calls.fetched.length = 0
    await api.loadComplianceSources(fakeApi).catch(() => undefined)
    assert.equal(calls.ade, 1)
  } finally {
    globalThis.fetch = realFetch
    if (!hadDocument) delete globalThis.document
  }
})

test('an agent list that fails makes the agent-only rule sets unavailable, not zero', async () => {
  const fakeApi = {
    ade: {
      list: async () => ({ status: 'ok', devices: [], nextCursor: null }),
    },
    // The plain agent list fails; the deviation-filtered read still answers.
    listDevices: async ({ filters }) => {
      if (filters?.policyDeviation === 'true')
        return { items: [], nextCursor: null }
      throw new Error('Agent list unavailable')
    },
    getMDMEnrolments: async () => ({ enrolments: [], nextCursor: null }),
  }
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  globalThis.document = { cookie: '__Host-brewmdm-csrf=token' }
  globalThis.fetch = async (path) => {
    if (path === '/api/v1/posture/devices') return Response.json(postureFleet)
    if (path === '/api/v1/conformance')
      return Response.json({
        items: [],
        candidateEvidence: [],
        assessedDeviceIds: [mac.deviceId],
        truncated: false,
      })
    throw new Error(`Unexpected fetch: ${path}`)
  }
  try {
    const sources = await api.loadComplianceSources(fakeApi)
    assert.ok(
      !sources.notes.includes('Conformance findings could not be loaded.'),
      'conformance read should succeed despite the agent list failure',
    )
    assert.deepEqual(sources.evidence.assessed, new Set([mac.deviceId]))
    assert.deepEqual(sources.evidence.deviating, new Set())
    assert.ok(
      sources.unavailable.has('deviations'),
      'deviations should be unavailable when the agent list fails',
    )
    assert.ok(
      sources.unavailable.has('conformance'),
      'conformance should be unavailable when the agent list fails',
    )
    assert.ok(
      sources.notes.includes(
        'Agent-managed devices could not be loaded; they are not counted.',
      ),
    )
  } finally {
    globalThis.fetch = realFetch
    if (!hadDocument) delete globalThis.document
  }
})

test('the baseline search is available before the control counts load', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: ['/compliance/macos-baseline?control=FileVault'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['endpoint-secrets.manage', 'fleet.read'],
        },
        createElement(MDMBaselinePage),
      ),
    ),
  )
  assert.match(markup, /<input[^>]*type="search"[^>]*value="FileVault"/u)
  assert.match(markup, /Loading baseline controls/u)
  assert.match(markup, /Set tenant bindings/u)
})

function baselineControls(search = '', overrides = {}) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(BaselineControlRows, {
        search,
        sources: {
          rows,
          index,
          fleet: postureFleet,
          evidence,
          unavailable: new Set(),
          notes: [
            'Only the first 2000 agent-managed devices were counted.',
            'Device posture covers part of the fleet only; devices outside it are not counted under posture rules.',
          ],
          ...overrides,
        },
      }),
    ),
  )
}

test('the baseline controls say what their counts leave out', () => {
  const markup = baselineControls()
  assert.match(
    markup,
    /<details><summary>[^<]+<\/summary><ul aria-label="What these counts leave out"/u,
  )
  assert.match(
    markup,
    /Only the first 2000 agent-managed devices were counted\./u,
  )
  assert.match(markup, /Device posture covers part of the fleet only/u)
  assert.match(markup, /FileVault on/u)
  assert.match(markup, /Not yet supported[\s\S]*?App sources restricted/u)
  assert.doesNotMatch(
    markup,
    /\/devices\?compliance=posture\.gatekeeper-app-source:/u,
  )
})

test('finding a baseline control narrows rows without changing device counts or destinations', () => {
  for (const search of ['  fIlEvAuLt ', 'storage-encryption']) {
    const markup = baselineControls(search)
    assert.doesNotMatch(markup, /compliance=posture\.firewall:/u)
    for (const [outcome, count] of [
      ['passing', 2],
      ['failing', 1],
      ['unknown', 1],
    ]) {
      assert.match(
        markup,
        new RegExp(
          `href="/devices\\?compliance=posture\\.storage-encryption:${outcome}&amp;showHidden=1"[^>]*>${count}</a>`,
          'u',
        ),
      )
    }
    assert.match(markup, /FileVault on/u)
    assert.match(markup, /Device posture covers part of the fleet only/u)
    assert.match(markup, /Not yet supported[\s\S]*?App sources restricted/u)
  }
  assert.match(
    baselineControls('no such control'),
    /No baseline controls match/u,
  )
  assert.match(
    baselineControls('no such control', {
      fleet: { ...postureFleet, policies: [] },
    }),
    /No supported baseline controls are listed/u,
  )
  assert.doesNotMatch(baselineControls('', { notes: [] }), /<details>/u)
})

for (const posturePolicyOnly of [true, false]) {
  test(`compliance limits large posture reads to the counted devices (baseline=${posturePolicyOnly})`, async () => {
    const fakeApi = {
      listDevices: async ({ filters }) => ({
        items: filters.policyDeviation
          ? []
          : [{ id: mac.deviceId, name: 'Mac', platform: 'macos' }],
        nextCursor: null,
      }),
      getMDMEnrolments: async () => ({
        enrolments: [
          {
            enrolmentId: macFail.enrolmentId,
            state: 'active',
            platform: 'macos',
          },
        ],
        nextCursor: null,
      }),
      ade: {
        list: async () => ({ status: 'ok', devices: [], nextCursor: null }),
      },
      getMDMDeclarationDrift: async () => ({ items: [], nextCursor: null }),
    }
    const calls = []
    const realFetch = globalThis.fetch
    const previous = globalThis.document
    globalThis.document = { cookie: '__Host-brewmdm-csrf=token' }
    globalThis.fetch = async (path) => {
      if (path === '/api/v1/conformance')
        return Response.json({
          items: [],
          candidateEvidence: [],
          assessedDeviceIds: [],
          truncated: false,
        })
      const params = new URL(path, 'https://example.test').searchParams
      calls.push(params)
      if (params.has('deviceId'))
        return Response.json({
          ...postureFleet,
          devices: postureFleet.devices.slice(0, 2),
          counts: {
            compliant: 1,
            nonCompliant: 1,
            stale: 0,
            unknown: 0,
            evaluationError: 0,
          },
        })
      const page = Number(params.get('cursor') ?? 0)
      return Response.json({
        ...postureFleet,
        devices: [postureFleet.devices[page]],
        counts: page === 0 ? postureFleet.counts : null,
        complete: page === 5,
        nextCursor: page === 5 ? null : String(page + 1),
      })
    }
    try {
      const sources = await api.loadComplianceSources(fakeApi, {
        posturePolicyOnly,
      })
      assert.deepEqual(sources.fleet.counts, postureFleet.counts)
      assert.equal(
        sources.index.byDeviceId.get(mac.deviceId).state,
        'compliant',
      )
      assert.equal(
        sources.index.byEnrolmentId.get(macFail.enrolmentId).state,
        'non-compliant',
      )
      assert.equal(calls.length, 2)
      assert.deepEqual(calls[1].getAll('deviceId'), [mac.deviceId])
      assert.deepEqual(calls[1].getAll('enrolmentId'), [macFail.enrolmentId])
    } finally {
      globalThis.fetch = realFetch
      if (previous === undefined) delete globalThis.document
      else globalThis.document = previous
    }
  })
}

test('overview stops reading deviations older than the bounded agent roster', async () => {
  let deviationPages = 0
  let rosterPages = 0
  const fakeApi = {
    listDevices: async ({ filters }) => {
      if (filters.policyDeviation) {
        deviationPages++
        return {
          items: [
            {
              id: deviationPages === 1 ? mac.deviceId : 'older',
              createdAt:
                deviationPages === 1
                  ? '2026-09-02T00:00:00Z'
                  : '2026-09-01T00:00:00Z',
            },
          ],
          nextCursor: String(deviationPages),
        }
      }
      rosterPages++
      return {
        items: [
          {
            id: rosterPages === 1 ? mac.deviceId : String(rosterPages),
            name: 'Mac',
            platform: 'macos',
            createdAt: '2026-09-02T00:00:00Z',
          },
        ],
        nextCursor: String(rosterPages),
      }
    },
    getMDMEnrolments: async () => ({ enrolments: [], nextCursor: null }),
    ade: {
      list: async () => ({ status: 'ok', devices: [], nextCursor: null }),
    },
    getMDMDeclarationDrift: async () => ({ items: [], nextCursor: null }),
  }
  const realFetch = globalThis.fetch
  globalThis.fetch = async () => {
    throw new Error('unavailable')
  }
  try {
    const sources = await api.loadComplianceSources(fakeApi)
    assert.equal(rosterPages, api.agentPageLimit)
    assert.ok(sources.evidence.deviating.has(mac.deviceId))
    assert.equal(deviationPages, 2)
    assert.ok(
      sources.notes.some((note) =>
        note.includes('agent-managed devices were counted'),
      ),
    )
  } finally {
    globalThis.fetch = realFetch
  }
})

test('overview and baseline batch the same first 2000 agents, including deviations', async () => {
  const realFetch = globalThis.fetch
  globalThis.fetch = async () => {
    throw new Error('no other evidence')
  }
  try {
    for (const posturePolicyOnly of [false, true]) {
      const reads = { roster: 0, deviations: 0 }
      const sources = await api.loadComplianceSources(
        {
          listDevices: async ({ filters, cursor }) => {
            const kind = filters.policyDeviation ? 'deviations' : 'roster'
            const page = reads[kind]++
            assert.equal(cursor, page === 0 ? undefined : String(page))
            const size = filters.view === 'compliance' ? 500 : 50
            return {
              items: Array.from({ length: size }, (_, i) => ({
                id: String(page * size + i),
                name: 'Mac',
                platform: 'macos',
                createdAt: '2026-09-02T00:00:00Z',
              })),
              nextCursor: String(page + 1),
            }
          },
          getMDMEnrolments: async () => ({ enrolments: [], nextCursor: null }),
          ade: {
            list: async () => ({ status: 'ok', devices: [], nextCursor: null }),
          },
          getMDMDeclarationDrift: async () => ({ items: [], nextCursor: null }),
        },
        { posturePolicyOnly },
      )
      assert.equal(sources.rows.length, 2000)
      assert.equal(sources.rows.at(-1).agent.id, '1999')
      assert.ok(
        sources.notes.includes(
          'Only the first 2000 agent-managed devices were counted.',
        ),
      )
      if (!posturePolicyOnly)
        assert.equal(sources.evidence.deviating.size, 2000)
      assert.deepEqual(reads, {
        roster: 4,
        deviations: posturePolicyOnly ? 0 : 4,
      })
    }
  } finally {
    globalThis.fetch = realFetch
  }
})

test('short roster pages preserve the cutoff and an exact final page is complete', async () => {
  for (const total of [2000, 2100]) {
    let calls = 0
    const result = await api.loadAgentEndpoints(
      {
        listDevices: async ({ cursor }) => {
          calls++
          const start = Number(cursor ?? 0)
          const end = Math.min(start + 375, total)
          return {
            items: Array.from({ length: end - start }, (_, i) => ({
              id: start + i,
            })),
            nextCursor: end === total ? null : String(end),
          }
        },
      },
      { view: 'compliance' },
    )
    assert.equal(calls, 6)
    assert.equal(result.items.length, 2000)
    assert.equal(result.items.at(-1).id, 1999)
    assert.equal(result.truncated, total > 2000)
  }
})
