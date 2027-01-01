import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/compliance-check-policies/check-policy-api.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/compliance-check-policies/check-policy-model.ts',
)
const manifest = await server.ssrLoadModule('/src/app/route-manifest.ts')
const { createElement } = await import('react')
const { renderToStaticMarkup } = await import('react-dom/server')
const { MemoryRouter } = await import('react-router')

test.after(async () => {
  await server.close()
})

const group = '11111111-1111-4111-8111-111111111111'
const policyId = '22222222-2222-4222-8222-222222222222'
const wirePolicy = {
  id: policyId,
  name: 'Laptops',
  platform: 'macos',
  revision: 2,
  graceDays: 2,
  notifyUserDuringGrace: false,
  ruleIds: ['firewall', 'storage-encryption'],
  groups: [{ id: group, memberCount: 12 }],
  retired: false,
  createdAt: '2026-11-28T10:00:00Z',
  updatedAt: '2026-11-28T11:00:00Z',
}
const limits = {
  nameMaxChars: 80,
  maxChecks: 64,
  maxGroups: 64,
  maxPolicies: 200,
  osVersionMaxChars: 32,
  maxGraceDays: 5,
  maxRestrictedBundleIds: 32,
  bundleIdMaxChars: 255,
}
const offered = [
  { id: 'system-integrity-protection', fact: 'x', collected: true },
  { id: 'storage-encryption', fact: 'y', collected: true },
  { id: 'firewall', fact: 'z', collected: true },
]

test('the check policy list parses the exact wire shape and rejects drift', () => {
  const list = api.parseCheckPolicyList({
    schemaVersion: 1,
    platforms: [{ platform: 'macos', checks: offered }],
    policies: [wirePolicy],
    limits,
  })
  assert.equal(list.policies[0].groups[0].memberCount, 12)
  assert.throws(() =>
    api.parseCheckPolicyList({
      schemaVersion: 1,
      platforms: [],
      limits,
      policies: [{ ...wirePolicy, extra: true }],
    }),
  )
  assert.throws(() =>
    api.parseCheckPolicyList({
      schemaVersion: 1,
      platforms: [],
      limits,
      policies: [{ ...wirePolicy, platform: 'linux' }],
    }),
  )
  assert.throws(() =>
    api.parseCheckPolicyResponse({ schemaVersion: 2, policy: wirePolicy }),
  )
})

test('a policy detail carries its immutable revision history', () => {
  const detail = api.parseCheckPolicyDetailResponse({
    schemaVersion: 1,
    policy: {
      ...wirePolicy,
      notifyUserDuringGrace: true,
      history: [
        {
          revision: 1,
          name: 'Laptops',
          ruleIds: ['firewall'],
          groupIds: [group],
          graceDays: 0,
          notifyUserDuringGrace: false,
          platformPolicyVersion: 2,
          retired: false,
          changedBy: group,
          changedAt: '2026-11-28T10:00:00Z',
        },
      ],
    },
  })
  assert.equal(detail.history[0].platformPolicyVersion, 2)
  assert.equal(detail.graceDays, 2)
  assert.equal(detail.history[0].graceDays, 0)
  const draft = model.checkPolicyEditForm(detail, offered)
  assert.equal(draft.notifyUserDuringGrace, true)
  assert.equal(detail.history[0].notifyUserDuringGrace, false)
  assert.match(
    model.checkPolicyFormError({ ...draft, graceDays: '0' }, offered, limits),
    /positive macOS grace period/u,
  )
  assert.throws(() =>
    api.parseCheckPolicy({ ...wirePolicy, notifyUserDuringGrace: 'true' }),
  )
})

test('editing a policy drops retired checks from the draft, not from the saved revision', () => {
  const saved = api.parseCheckPolicy({
    ...wirePolicy,
    ruleIds: ['gatekeeper-app-source', 'firewall', 'password-required'],
  })
  const draft = model.checkPolicyEditForm(saved, offered)
  assert.deepEqual(draft.ruleIds, ['firewall'])
  assert.deepEqual(draft.groupIds, [group])
  assert.equal(draft.graceDays, '2')
  assert.equal(model.checkPolicyFormError(draft, offered, limits), null)
  assert.deepEqual(saved.ruleIds, [
    'gatekeeper-app-source',
    'firewall',
    'password-required',
  ])

  const retiredOnly = model.checkPolicyEditForm(
    { ...saved, ruleIds: ['password-expiration'] },
    offered,
  )
  assert.deepEqual(retiredOnly.ruleIds, [])
  assert.match(
    model.checkPolicyFormError(retiredOnly, offered, limits),
    /at least one/u,
  )
})

test('a custom-only policy keeps the predicate when revised without resending the generated rule ID', () => {
  const predicate = {
    fact: 'storage_free_gb',
    op: 'greater_than_or_equal',
    value: '20',
  }
  const input = { name: 'Free storage floor', predicate }
  const id = 'inventory-22222222-2222-4222-8222-222222222222'
  const saved = api.parseCheckPolicy({
    ...wirePolicy,
    ruleIds: [id],
    customCheck: { id, ...input },
  })
  const draft = model.checkPolicyEditForm(saved, offered)
  assert.deepEqual(draft.customCheck, input)
  assert.deepEqual(draft.ruleIds, [])
  assert.equal(model.checkPolicyFormError(draft, offered, limits), null)
  assert.throws(() =>
    api.parseCheckPolicy({ ...wirePolicy, customCheck: { id, ...input } }),
  )
})

test('the form refuses an empty name, no checks and a check the platform does not offer', () => {
  const ok = {
    name: 'Laptops',
    platform: 'macos',
    ruleIds: ['firewall'],
    groupIds: [],
    graceDays: '0',
  }
  assert.equal(model.checkPolicyFormError(ok, offered, limits), null)
  assert.match(
    model.checkPolicyFormError({ ...ok, name: '  ' }, offered, limits),
    /Name/,
  )
  assert.match(
    model.checkPolicyFormError({ ...ok, ruleIds: [] }, offered, limits),
    /at least one/,
  )
  assert.match(
    model.checkPolicyFormError(
      { ...ok, ruleIds: ['passcode-required'] },
      offered,
      limits,
    ),
    /not offered/,
  )
  assert.match(
    model.checkPolicyFormError(
      { ...ok, name: 'x'.repeat(81) },
      offered,
      limits,
    ),
    /at most 80/,
  )
})

test('a restricted-apps draft requires exact bundle IDs and restores saved IDs', () => {
  const checks = [
    { id: 'restricted-apps', fact: 'restricted-apps-absent', collected: true },
  ]
  const saved = api.parseCheckPolicy({
    ...wirePolicy,
    platform: 'ios',
    ruleIds: ['restricted-apps'],
    restrictedBundleIds: ['com.example.App', 'com.example.app'],
  })
  const form = model.checkPolicyEditForm(saved, checks)
  assert.equal(form.restrictedBundles, 'com.example.App\ncom.example.app')
  assert.equal(model.checkPolicyFormError(form, checks, limits), null)
  assert.deepEqual(model.restrictedBundleIds(form), saved.restrictedBundleIds)
  assert.equal(model.restrictedBundleIds({ ...form, ruleIds: [] }), undefined)
  for (const invalid of [
    '',
    'com.example.*',
    'com.example.App\ncom.example.App',
  ]) {
    assert.ok(
      model.checkPolicyFormError(
        { ...form, restrictedBundles: invalid },
        checks,
        limits,
      ),
    )
  }
  assert.throws(() => api.parseCheckPolicy({ ...saved, platform: 'macos' }))
})

test('device evidence preserves the matching installed app and its age', async () => {
  const posture = await server.ssrLoadModule(
    '/src/features/mdm-posture/posture-api.ts',
  )
  const presentation = await server.ssrLoadModule(
    '/src/features/mdm-posture/presentation.ts',
  )
  const report = {
    source: 'mdm-installed-applications',
    observedAt: '2026-11-28T10:00:00Z',
    ageSeconds: 120,
    observed: false,
    restrictedApp: { bundleId: 'com.example.App', name: 'Fixture App' },
  }
  const item = posture.parseEvidence(report)
  assert.match(
    presentation.evidenceText(item, 'non-compliant'),
    /Fixture App \(com\.example\.App\).*2 min old/u,
  )
  assert.throws(() => posture.parseEvidence({ ...report, observed: true }))
  assert.throws(() =>
    posture.parseEvidence({ ...report, source: 'ddm-status' }),
  )
})

test('the grace field accepts whole days including zero up to the server limit', () => {
  const form = { ...wirePolicy, groupIds: [] }
  for (const graceDays of ['0', '5']) {
    assert.equal(
      model.checkPolicyFormError({ ...form, graceDays }, offered, limits),
      null,
    )
  }
  for (const graceDays of ['-1', '1.5', '6']) {
    assert.match(
      model.checkPolicyFormError({ ...form, graceDays }, offered, limits),
      /whole number/,
    )
  }
  assert.throws(() => api.parseCheckPolicy({ ...wirePolicy, graceDays: -1 }))
})

test('OS check policies carry version bounds and refuse an inverted range', () => {
  const wire = {
    ...wirePolicy,
    ruleIds: ['os-current'],
    minimumOSVersion: '27.9',
    maximumOSVersion: '27.10',
  }
  const parsed = api.parseCheckPolicy(wire)
  assert.equal(parsed.minimumOSVersion, '27.9')
  assert.equal(parsed.maximumOSVersion, '27.10')
  assert.equal(
    api.parseCheckPolicy({ ...wirePolicy, ruleIds: ['os-current'] })
      .minimumOSVersion,
    undefined,
  )
  const available = [
    ...offered,
    { id: 'os-current', fact: 'os-version-current', collected: true },
  ]
  const form = { ...parsed, groupIds: [], graceDays: String(parsed.graceDays) }
  assert.equal(model.checkPolicyFormError(form, available, limits), null)
  for (const bounds of [
    { minimumOSVersion: '', maximumOSVersion: '27.10' },
    { minimumOSVersion: '27.10', maximumOSVersion: '27.9' },
    { minimumOSVersion: '27.0-beta', maximumOSVersion: '' },
  ]) {
    assert.notEqual(
      model.checkPolicyFormError({ ...form, ...bounds }, available, limits),
      null,
    )
  }
})

test('chosen checks keep the platform order whatever the click order', () => {
  let chosen = []
  chosen = model.toggleCheck(chosen, 'firewall', offered)
  chosen = model.toggleCheck(chosen, 'system-integrity-protection', offered)
  assert.deepEqual(chosen, ['system-integrity-protection', 'firewall'])
  assert.deepEqual(model.toggleCheck(chosen, 'firewall', offered), [
    'system-integrity-protection',
  ])
})

test('a requirement names its policies, or the platform default', () => {
  const applied = [
    { id: policyId, name: 'Laptops' },
    { id: group, name: 'Servers' },
  ]
  assert.equal(model.sourceLabel([], []), 'Platform default')
  assert.equal(
    model.sourceLabel([policyId, group], applied),
    'Laptops, Servers',
  )
  assert.equal(
    model.sourceLabel(['33333333-3333-4333-8333-333333333333'], applied),
    'Unknown policy',
  )
})

test('check policies keep their Compliance address and open through Configuration', async () => {
  const entry = manifest.consoleRoutes.find(
    (route) => route.id === 'check-policies',
  )
  assert.ok(entry, 'the route is in the manifest')
  assert.equal(entry.section, 'Compliance')
  assert.equal(entry.path, '/compliance/check-policies')
  assert.equal(entry.tab, 'mdm-posture')
  assert.equal(entry.capability, 'fleet.read')
  // The operator task map groups this route without changing its saved address.
  assert.equal(entry.navigation, false)
  const posture = await server.ssrLoadModule(
    '/src/features/mdm-posture/MDMPosturePage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const { SectionTabs } = await server.ssrLoadModule('/src/app/Navigation.tsx')
  const render = (component, path, capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [path] },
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
  const renderPosture = (capabilities) =>
    render(posture.MDMPosturePage, '/compliance/device-posture', capabilities)
  const markup = renderPosture(['fleet.read'])
  const checkPolicies =
    /<a [^>]*href="\/compliance\/check-policies"[^>]*>Check policies<\/a>/u
  assert.match(
    render(SectionTabs, '/library', ['fleet.read', 'scripts.run']),
    checkPolicies,
  )
  assert.match(render(SectionTabs, '/library', ['fleet.read']), checkPolicies)
  assert.doesNotMatch(
    render(SectionTabs, '/library', ['scripts.run']),
    checkPolicies,
  )
  assert.doesNotMatch(markup, checkPolicies)
  const reportLink = /href="\/activity\/reports\?type=compliance-posture"/u
  assert.doesNotMatch(markup, reportLink)
  assert.match(renderPosture(['fleet.read', 'reports.read']), reportLink)
})

test('the page module is the one the router lazy-loads', async () => {
  const page = await server.ssrLoadModule(
    '/src/features/compliance-check-policies/CheckPoliciesPage.tsx',
  )
  assert.equal(typeof page.CheckPoliciesPage, 'function')
  void createElement
  void renderToStaticMarkup
  void MemoryRouter
})

test('group counts are withheld, not zero, for a reader without group read', () => {
  const parsed = api.parseCheckPolicyGroup({ id: group, memberCount: null })
  assert.equal(parsed.memberCount, null)
  const names = new Map([[group, 'Laptop fleet']])
  assert.equal(
    model.groupSummary({ ...wirePolicy, groups: [parsed] }, names),
    'Laptop fleet',
  )
  assert.equal(
    model.groupSummary({ ...wirePolicy, groups: [parsed] }),
    'Unnamed group',
  )
  assert.equal(
    model.groupSummary(
      { ...wirePolicy, groups: [{ id: group, memberCount: 12 }] },
      names,
    ),
    'Laptop fleet (12)',
  )
  assert.throws(() => api.parseCheckPolicyGroup({ id: group, memberCount: -1 }))
  // The wire no longer carries a name: one that does is drift.
  assert.throws(() =>
    api.parseCheckPolicyGroup({ id: group, name: 'x', memberCount: 1 }),
  )
})

test('the policy limit comes from the server and blocks a creation past it', () => {
  const parsed = api.parseCheckPolicyList({
    schemaVersion: 1,
    platforms: [],
    policies: [],
    limits,
  })
  assert.equal(parsed.limits.maxPolicies, 200)
  assert.throws(() =>
    api.parseCheckPolicyList({
      schemaVersion: 1,
      platforms: [],
      policies: [],
      limits: { ...limits, maxPolicies: 0 },
    }),
  )
  assert.equal(
    model.mayCreatePolicy([wirePolicy], { ...limits, maxPolicies: 2 }),
    true,
  )
  assert.equal(
    model.mayCreatePolicy([wirePolicy, wirePolicy], {
      ...limits,
      maxPolicies: 2,
    }),
    false,
  )
  // A retired policy does not count against the live limit.
  assert.equal(
    model.mayCreatePolicy([wirePolicy, { ...wirePolicy, retired: true }], {
      ...limits,
      maxPolicies: 2,
    }),
    true,
  )
  assert.match(
    model.checkPolicyFormError(
      {
        name: 'ok',
        platform: 'macos',
        ruleIds: ['firewall'],
        groupIds: [],
        graceDays: '0',
      },
      offered,
      { ...limits, nameMaxChars: 1 },
    ),
    /at most 1/,
  )
})

test('the list filters by platform, status and text, and an unknown value is no filter', () => {
  const none = { platform: null, status: null }
  const matches = (filters, search, details = 'Firewall on Laptop fleet') =>
    model.checkPolicyMatches(
      wirePolicy,
      { ...none, ...filters },
      search,
      details,
    )
  assert.equal(matches({}, ''), true)
  assert.equal(matches({ platform: 'ios' }, ''), false)
  assert.equal(matches({ status: 'active' }, ''), true)
  assert.equal(matches({ status: 'retired' }, ''), false)
  assert.equal(matches({}, ' LAPTOP FLEET '), true)
  assert.equal(matches({}, 'servers'), false)
  assert.deepEqual(
    model.checkPolicyFilters(
      new URLSearchParams('platform=ios&status=retired'),
    ),
    { platform: 'ios', status: 'retired' },
  )
  assert.deepEqual(
    model.checkPolicyFilters(new URLSearchParams('platform=tv&status=old')),
    none,
  )
})

test('check policies sort by name without changing the loaded list', () => {
  const policies = [wirePolicy, { ...wirePolicy, name: 'Kiosks' }]
  const names = (sort) =>
    model.sortCheckPolicies(policies, sort).map((policy) => policy.name)
  assert.deepEqual(names(null), ['Laptops', 'Kiosks'])
  assert.deepEqual(names({ direction: 'ascending' }), ['Kiosks', 'Laptops'])
  assert.equal(policies[0].name, 'Laptops')
})

test('remediation script wire parsing enforces macOS-only bounds and clears on edit', () => {
  const scriptId = '33333333-3333-4333-8333-333333333333'
  const approvalAssignmentId = '44444444-4444-4444-8444-444444444444'
  const action = {
    scriptId,
    scriptRevision: 2,
    approvalAssignmentId,
    retryCap: 3,
  }
  const parsed = api.parseCheckPolicy({
    ...wirePolicy,
    remediationScript: action,
    remediationSummary: { openEpisodes: 2, exhaustedEpisodes: 1 },
  })
  assert.deepEqual(parsed.remediationScript, action)
  assert.deepEqual(parsed.remediationSummary, {
    openEpisodes: 2,
    exhaustedEpisodes: 1,
  })

  // Non-macOS remediation script is rejected by the parser and form validation.
  assert.throws(() =>
    api.parseCheckPolicy({
      ...wirePolicy,
      platform: 'ios',
      remediationScript: action,
    }),
  )
  assert.throws(() =>
    api.parseCheckPolicy({
      ...wirePolicy,
      remediationScript: { ...action, retryCap: 6 },
    }),
  )
  assert.throws(() =>
    api.parseCheckPolicy({
      ...wirePolicy,
      remediationSummary: { openEpisodes: 1, exhaustedEpisodes: 0 },
    }),
  )

  // Editing an existing policy clears the remediation script so it never auto-carries.
  const draft = model.checkPolicyEditForm(parsed, offered)
  assert.equal(draft.remediationScriptId, '')
  assert.equal(draft.remediationApprovalAssignmentId, '')
  assert.equal(model.remediationScriptInput(draft), undefined)
  assert.equal(model.checkPolicyFormError(draft, offered, limits), null)

  // Form validation refuses non-macOS remediation and out-of-range retry caps.
  assert.match(
    model.checkPolicyFormError(
      {
        ...draft,
        platform: 'ios',
        remediationScriptId: scriptId,
        remediationScriptRevision: 2,
        remediationApprovalAssignmentId: approvalAssignmentId,
        remediationRetryCap: '1',
      },
      offered,
      limits,
    ),
    /macOS/u,
  )
  assert.match(
    model.checkPolicyFormError(
      {
        ...draft,
        remediationScriptId: scriptId,
        remediationScriptRevision: 2,
        remediationApprovalAssignmentId: approvalAssignmentId,
        remediationRetryCap: '6',
      },
      offered,
      limits,
    ),
    /0 to 5/u,
  )
  assert.deepEqual(
    model.remediationScriptInput({
      ...draft,
      remediationScriptId: scriptId,
      remediationScriptRevision: 2,
      remediationApprovalAssignmentId: approvalAssignmentId,
      remediationRetryCap: '0',
    }),
    { ...action, retryCap: 0 },
  )
})
