import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-api.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-model.ts',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { featurePresentation, filterFeatureRows } = await server.ssrLoadModule(
  '/src/features/runtime-settings/feature-presentation.ts',
)
const { RuntimeSettingsPage } = await server.ssrLoadModule(
  '/src/features/runtime-settings/RuntimeSettingsPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

test('ongoing settings lead the page and connection deep links do not depend on reading them', () => {
  const render = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: ['/settings/features#outbound-email'] },
        createElement(
          CapabilityProvider,
          {
            capabilities,
            role: 'member',
            ownerAuthority: false,
            sessionIdentity: {},
          },
          createElement(RuntimeSettingsPage),
        ),
      ),
    )
  const markup = render(['governance.read'])
  const settings = markup.indexOf('id="runtime-controls"')
  const mail = markup.indexOf('id="outbound-email"')
  assert.ok(settings >= 0 && settings < mail)
  assert.match(markup, /Search features/)
  assert.ok(markup.indexOf('Search features') < settings)
  assert.ok(markup.indexOf('Find runtime work') > settings)
  assert.doesNotMatch(render([]), /Search features/)
  assert.match(markup, /href="\/settings\/features#outbound-email"/)
  assert.match(markup, /href="\/settings\/features#intune-connection"/)
  assert.doesNotMatch(
    render([]),
    /href="\/settings\/features#outbound-email"|id="outbound-email"/,
  )
})

test.after(async () => {
  await server.close()
})

const boolean = {
  key: 'advisory.providersEnabled',
  group: 'vulnerabilities',
  groupLabel: 'Vulnerabilities',
  label: 'Look up vulnerability advisories',
  description: 'Checks installed packages.',
  effect: 'Package names are sent to public services.',
  kind: 'boolean',
  unit: null,
  minimum: null,
  maximum: null,
  maxItems: null,
  maxLength: null,
  default: true,
  value: true,
  isDefault: true,
  revision: 0,
  updatedAt: null,
  updatedBy: null,
}
const retention = {
  ...boolean,
  key: 'mdm.lostMode.locationRetentionSeconds',
  group: 'lost-mode',
  groupLabel: 'Lost Mode',
  label: 'Keep a Lost Mode location for',
  effect: null,
  kind: 'integer',
  unit: 'seconds',
  minimum: 3600,
  maximum: 604800,
  default: 604800,
  value: 86400,
  isDefault: false,
  revision: 3,
  updatedAt: '2026-11-28T23:00:00Z',
  updatedBy: '22222222-2222-4222-8222-222222222222',
}
const release = {
  ...boolean,
  key: 'mdm.ade.automaticRelease',
  group: 'automated-device-enrolment',
  groupLabel: 'Automated Device Enrolment',
  effect: null,
}
const minimum = {
  ...release,
  key: 'mdm.ade.macosMinimumVersion',
  kind: 'text',
  maxLength: 8,
  default: '27.0',
  value: '27.0',
}
const teams = {
  ...boolean,
  key: 'packages.approvedPublisherTeams',
  group: 'packages',
  groupLabel: 'Packages',
  effect: null,
  kind: 'text-list',
  maxItems: 2,
  maxLength: 10,
  default: [],
  value: ['ABCDE12345'],
}
const view = {
  settings: [boolean, release, retention, minimum, teams],
  features: [
    {
      id: 'filevault-escrow',
      name: 'FileVault recovery key escrow',
      state: 'unavailable',
      detail: 'Refused in production.',
      settingKey: null,
      issue: 340,
    },
    {
      id: 'advisory-providers',
      name: 'Vulnerability advisories',
      state: 'on',
      detail: 'Checks packages.',
      settingKey: 'advisory.providersEnabled',
      issue: null,
    },
  ],
  writeAvailable: true,
}

test('the feature filters use visible connector attention, not the raw On state', () => {
  const connected = { ...view.features[1], connector: 'intune' }
  const features = [view.features[0], connected]
  const row = {
    ...connected,
    view: featurePresentation(
      connected,
      features,
      [
        {
          id: 'intune',
          name: 'Intune',
          state: 'attention',
          detail: 'Sync has failed.',
          action: null,
        },
      ],
      true,
    ),
  }
  const unavailable = {
    ...features[0],
    view: featurePresentation(features[0], features, [], true),
  }
  assert.deepEqual(
    filterFeatureRows([row, unavailable], '  SYNC ', 'attention').map(
      ({ id }) => id,
    ),
    ['advisory-providers'],
  )
  assert.deepEqual(filterFeatureRows([row, unavailable], 'Intune', 'on'), [])
})

test('the client reads the published runtime settings and feature list', async () => {
  const seen = []
  const client = api.createRuntimeSettingsApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, init) => {
      seen.push({ path, init })
      return Response.json(view)
    },
  })
  assert.deepEqual(await client.read(), view)
  assert.equal(seen[0].path, '/api/v1/settings/runtime')
  assert.equal(seen[0].init.method, 'GET')
  assert.equal(seen[0].init.headers['X-CSRF-Token'], 'fixture')
  assert.equal(seen[0].init.headers['Content-Type'], undefined)
})

test('the client refuses a malformed read rather than rendering it', async () => {
  for (const body of [
    { settings: [], features: [] },
    {
      settings: [{ ...boolean, value: 'true' }],
      features: [],
      writeAvailable: true,
    },
    {
      settings: [],
      features: [{ ...view.features[0], state: 'maybe' }],
      writeAvailable: true,
    },
    {
      settings: [{ ...retention, revision: -1 }],
      features: [],
      writeAvailable: true,
    },
  ]) {
    const client = api.createRuntimeSettingsApi({
      cookies: () => '__Host-brewmdm-csrf=fixture',
      fetch: async () => Response.json(body),
    })
    await assert.rejects(
      client.read(),
      (error) => error instanceof ConsoleAPIError,
    )
  }
})

test('a save is a JSON PUT with the read revision and no Idempotency-Key', async () => {
  const request = api.runtimeSettingUpdateRequest(
    'mdm.lostMode.locationRetentionSeconds',
    3600,
    3,
    'fixture',
  )
  assert.equal(
    request.path,
    '/api/v1/settings/runtime/mdm.lostMode.locationRetentionSeconds',
  )
  assert.equal(request.init.method, 'PUT')
  assert.equal(request.init.headers['Content-Type'], 'application/json')
  assert.equal(request.init.headers['X-CSRF-Token'], 'fixture')
  assert.equal(
    Object.keys(request.init.headers).some(
      (name) => name.toLowerCase() === 'idempotency-key',
    ),
    false,
  )
  assert.deepEqual(JSON.parse(request.init.body), {
    value: 3600,
    expectedRevision: 3,
  })
  assert.equal(api.runtimeSettingPath('a/b'), '/api/v1/settings/runtime/a%2Fb')

  let sent
  const client = api.createRuntimeSettingsApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, init) => {
      sent = { path, init }
      return Response.json({
        setting: { ...retention, value: 3600, revision: 4 },
      })
    },
  })
  const saved = await client.update(retention.key, 3600, 3)
  assert.equal(saved.revision, 4)
  assert.deepEqual(JSON.parse(sent.init.body), {
    value: 3600,
    expectedRevision: 3,
  })
})

test('a stale save tells the user and asks for a reload', async () => {
  const client = api.createRuntimeSettingsApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async () =>
      Response.json({ error: 'invalid-state' }, { status: 409 }),
  })
  const error = await client
    .update(retention.key, 3600, 3)
    .catch((caught) => caught)
  const outcome = api.runtimeSettingSaveMessage(error, retention)
  assert.equal(outcome.reload, true)
  assert.equal(outcome.conflict, true)
  assert.match(
    outcome.message,
    /changed this setting since you opened the page/,
  )

  const invalid = api.runtimeSettingSaveMessage(
    ConsoleAPIError.fromHTTPStatus(400, { code: 'invalid-value' }),
    retention,
  )
  assert.equal(invalid.reload, false)
  assert.equal(
    invalid.message,
    'That value is not accepted. It must be from 1 hour to 7 days.',
  )
  assert.equal(
    api.runtimeSettingSaveMessage(
      ConsoleAPIError.fromHTTPStatus(403, { code: 'forbidden' }),
    ).reload,
    false,
  )
  const missing = api.runtimeSettingSaveMessage(
    ConsoleAPIError.fromHTTPStatus(404, { code: 'not-found' }),
  )
  assert.equal(missing.reload, true)
  assert.equal(missing.conflict, false)
})

test('settings group in the order the server lists them', () => {
  const groups = model.groupSettings(view.settings)
  assert.deepEqual(
    groups.map((group) => [
      group.label,
      group.settings.map((setting) => setting.key),
    ]),
    [
      ['Vulnerabilities', ['advisory.providersEnabled']],
      [
        'Automated Device Enrolment',
        ['mdm.ade.automaticRelease', 'mdm.ade.macosMinimumVersion'],
      ],
      ['Lost Mode', ['mdm.lostMode.locationRetentionSeconds']],
      ['Packages', ['packages.approvedPublisherTeams']],
    ],
  )
})

test('an integer draft is checked against its bounds before it is sent', () => {
  assert.deepEqual(model.valueFromDraft(retention, '3600'), {
    ok: true,
    value: 3600,
  })
  assert.deepEqual(model.valueFromDraft(retention, ' 604800 '), {
    ok: true,
    value: 604800,
  })
  for (const draft of ['3599', '604801', '1.5', '', 'an hour', '1e4']) {
    const result = model.valueFromDraft(retention, draft)
    assert.equal(result.ok, false, draft)
  }
  assert.equal(
    model.valueFromDraft(retention, '60').error,
    'Enter a value from 1 hour to 7 days.',
  )
})

test('a list draft honours its item count, length and uniqueness', () => {
  assert.deepEqual(model.valueFromDraft(teams, 'ABCDE12345\n\n FGHIJ67890 '), {
    ok: true,
    value: ['ABCDE12345', 'FGHIJ67890'],
  })
  assert.deepEqual(model.valueFromDraft(teams, ''), { ok: true, value: [] })
  assert.equal(model.valueFromDraft(teams, 'A\nB\nC').ok, false)
  assert.equal(model.valueFromDraft(teams, 'ABCDEFGHIJK').ok, false)
  assert.equal(
    model.valueFromDraft(teams, 'A\nA').error,
    'List each entry once.',
  )
  assert.equal(model.draftFromValue(teams, ['A', 'B']), 'A\nB')
  assert.equal(model.valueFromDraft(minimum, '  ').ok, false)
  assert.equal(model.valueFromDraft(minimum, '123456789').ok, false)
  assert.deepEqual(model.valueFromDraft(minimum, ' 27.1 '), {
    ok: true,
    value: '27.1',
  })
})

test('seconds read as the largest whole unit', () => {
  assert.equal(api.humanSeconds(604800), '7 days')
  assert.equal(api.humanSeconds(86400), '1 day')
  assert.equal(api.humanSeconds(3600), '1 hour')
  assert.equal(api.humanSeconds(5400), '90 minutes')
  assert.equal(api.humanSeconds(61), '61 seconds')
  assert.equal(model.displayValue(retention, 86400), '1 day')
  assert.equal(model.displayValue(boolean, false), 'Off')
  assert.equal(model.displayValue(teams, []), 'None')
})

test('a switch asks for confirmation before the change that reaches the fleet', () => {
  assert.equal(model.needsConfirmation(boolean, false), true)
  assert.equal(model.needsConfirmation(boolean, true), false)
  // Turning App Auto-Patch rollout on starts work on every assigned Mac.
  const rollout = {
    ...boolean,
    key: model.appAutoPatchRolloutKey,
    value: false,
  }
  assert.equal(model.needsConfirmation(rollout, true), true)
  assert.equal(
    model.needsConfirmation({ ...rollout, value: true }, true),
    false,
  )
  assert.equal(
    model.needsConfirmation({ ...boolean, value: false }, true),
    false,
  )
  assert.equal(model.needsConfirmation(release, false), false)
  assert.equal(
    model.needsConfirmation({ ...boolean, value: false }, false),
    false,
  )
})

test('Settings > Features is a reachable Settings tab gated by governance.read', async () => {
  const route = consoleRoutes.find(
    (candidate) => candidate.id === 'runtime-settings',
  )
  assert.ok(route)
  assert.equal(route.path, '/settings/features')
  assert.equal(route.section, 'Settings')
  assert.equal(route.navigation, true)
  assert.equal(route.capability, 'governance.read')
  assert.equal(route.label, 'Features')
  const router = await import('node:fs/promises').then((fs) =>
    fs.readFile(new URL('../../app/router.tsx', import.meta.url), 'utf8'),
  )
  assert.match(
    router,
    /path: 'settings\/features', lazy: async \(\) => \(\{ Component: \(await import\('\.\.\/features\/runtime-settings\/RuntimeSettingsPage'\)\)\.RuntimeSettingsPage \}\)/,
  )
})

test('a saved switch is reflected in the Features table without a reload', () => {
  const saved = { ...boolean, value: false, isDefault: false, revision: 1 }
  const settings = model.replaceSetting(view.settings, saved)
  assert.equal(settings.find((item) => item.key === boolean.key).value, false)
  const features = model.reconcileFeatures(view.features, settings)
  assert.equal(
    features.find((feature) => feature.id === 'advisory-providers').state,
    'off',
  )
  // A row no switch controls keeps the server's state.
  assert.equal(
    features.find((feature) => feature.id === 'filevault-escrow').state,
    'unavailable',
  )
  const back = model.reconcileFeatures(
    features,
    model.replaceSetting(settings, { ...saved, value: true, revision: 2 }),
  )
  assert.equal(
    back.find((feature) => feature.id === 'advisory-providers').state,
    'on',
  )
})

test('the Features table is fed from the settings as saved on the page', async () => {
  const source = await import('node:fs/promises').then((fs) =>
    fs.readFile(new URL('./RuntimeSettingsPage.tsx', import.meta.url), 'utf8'),
  )
  assert.match(
    source,
    /features=\{reconcileFeatures\(view\.features, settings\)\}/,
  )
  assert.match(
    source,
    /setSettings\(\(current\) => replaceSetting\(current, saved\)\)/,
  )
})

test('the audit stream private-collector switch is shown in its own group, defaults off and never asks to confirm', () => {
  const privateCollectors = {
    ...boolean,
    key: 'auditStream.allowPrivateDestinations',
    group: 'audit-stream',
    groupLabel: 'Audit log stream',
    label: 'Allow private collector addresses',
    description:
      'Risk: an Owner or Admin with governance authority can turn this on, and the server will then connect to any private address the destination names. Loopback, link-local and cloud metadata addresses are always refused.',
    effect: null,
    default: false,
    value: false,
  }
  const groups = model.groupSettings([boolean, privateCollectors])
  assert.deepEqual(
    groups.map((group) => [group.group, group.label]),
    [
      ['vulnerabilities', 'Vulnerabilities'],
      ['audit-stream', 'Audit log stream'],
    ],
  )
  assert.equal(model.needsConfirmation(privateCollectors, true), false)
  assert.equal(
    model.needsConfirmation({ ...privateCollectors, value: true }, false),
    false,
  )
  assert.match(privateCollectors.description, /Risk:/)
})

const evidence = {
  ...retention,
  key: 'compliance.evidenceMaximumAgeSeconds',
  group: 'device-compliance',
  groupLabel: 'Device compliance',
  label: 'Device reports count as current for',
  minimum: 3600,
  maximum: 2592000,
  default: 86400,
  value: 86400,
  atMostSetting: 'compliance.offlineDeadlineSeconds',
  atLeastSetting: null,
}
const offline = {
  ...evidence,
  key: 'compliance.offlineDeadlineSeconds',
  label: 'A device is non-compliant when not seen for',
  minimum: 86400,
  maximum: 10368000,
  default: 604800,
  value: 604800,
  atMostSetting: null,
  atLeastSetting: 'compliance.evidenceMaximumAgeSeconds',
}

test('an ordered pair is checked against the other value on the page', () => {
  const pair = [evidence, offline]
  assert.deepEqual(api.parseRuntimeSetting(evidence), evidence)
  assert.throws(() =>
    api.parseRuntimeSetting({ ...evidence, atMostSetting: 7 }),
  )
  assert.equal(model.orderError(evidence, 604800, pair), null)
  assert.equal(
    model.orderError(evidence, 604801, pair),
    'This cannot be more than "A device is non-compliant when not seen for", which is 7 days.',
  )
  assert.equal(model.orderError(offline, 86400, pair), null)
  assert.equal(
    model.orderError(offline, 86399, pair),
    'This cannot be less than "Device reports count as current for", which is 1 day.',
  )
  // The check follows a value saved on the same page.
  const saved = model.replaceSetting(pair, { ...offline, value: 172800 })
  assert.notEqual(model.orderError(evidence, 172801, saved), null)
  assert.equal(model.orderError(evidence, 172800, saved), null)
  assert.equal(model.orderError(retention, 604800, pair), null)
  const upper = { ...offline, strictOrder: true }
  const lower = { ...evidence, strictOrder: true }
  const strict = [lower, upper]
  assert.notEqual(model.orderError(lower, upper.value, strict), null)
  assert.notEqual(model.orderError(upper, lower.value, strict), null)
  assert.equal(model.orderError(lower, upper.value - 1, strict), null)
  assert.equal(model.orderError(upper, lower.value + 1, strict), null)

  const refused = api.runtimeSettingSaveMessage(
    ConsoleAPIError.fromHTTPStatus(400, { code: 'invalid-combination' }),
    evidence,
  )
  assert.equal(refused.reload, true)
  assert.match(refused.message, /conflicts with a related setting/u)
})

test('a save refused for its order reloads without opening a conflict', () => {
  const refused = api.runtimeSettingSaveMessage(
    ConsoleAPIError.fromHTTPStatus(400, { code: 'invalid-combination' }),
    evidence,
  )
  assert.equal(refused.reload, true)
  assert.equal(refused.conflict, false)
})

test('a link to one setting names that row on the Features route', () => {
  const href = model.settingHref(evidence.key)
  const [path, hash] = href.split('#')
  assert.ok(consoleRoutes.some((route) => route.path === path))
  assert.equal(model.settingFromHash('#' + hash), 'setting-' + evidence.key)
  assert.equal(model.settingFromHash(''), null)
  assert.equal(model.settingFromHash('#features'), null)
})

test('an explicit value equal to the default is told apart from one following it', () => {
  const following = { ...boolean, followsDefault: true, isDefault: true }
  const pinned = { ...boolean, followsDefault: false, isDefault: true }
  assert.equal(model.followsDefault(following), true)
  assert.equal(model.followsDefault(pinned), false)
  assert.equal(model.provenance(following), 'Following the shipped default')
  assert.equal(
    model.provenance(pinned),
    'Set explicitly, same as the shipped default',
  )
  assert.equal(
    model.provenance({ followsDefault: false, isDefault: false }),
    'Set explicitly',
  )
  // A saved value the server does not apply is neither: the value in force
  // equals the default, but nobody chose it.
  const ignored = { ...pinned, savedValueIgnored: true }
  assert.equal(
    model.provenance(ignored),
    'Saved value ignored, the shipped default is in force',
  )
  assert.deepEqual(model.modifiedOnly([following, ignored]), [ignored])
  assert.throws(() =>
    api.parseRuntimeSetting({ ...boolean, savedValueIgnored: 'yes' }),
  )
  // A server that does not say is read by its value.
  assert.equal(model.followsDefault({ isDefault: true }), true)
  assert.deepEqual(model.modifiedOnly([following, pinned]), [pinned])
})

test('reset is its own request carrying the revision and no value', () => {
  const request = api.runtimeSettingResetRequest(boolean.key, 4, 'csrf')
  assert.equal(request.init.method, 'PUT')
  assert.deepEqual(JSON.parse(request.init.body), {
    reset: true,
    expectedRevision: 4,
  })
})

test('history entries are parsed and worded, and a malformed one is refused', () => {
  const { entries, truncated } = api.parseRuntimeSettingHistory(
    {
      key: boolean.key,
      truncated: true,
      entries: [
        {
          at: '2026-11-30T10:00:00Z',
          actorUserId: 'u',
          revision: 2,
          before: false,
          after: true,
          beforeFollowsDefault: false,
          afterFollowsDefault: true,
        },
        {
          at: '2026-11-30T09:00:00Z',
          actorUserId: 'u',
          revision: 1,
          before: true,
          after: false,
          beforeFollowsDefault: true,
          afterFollowsDefault: false,
        },
      ],
    },
    'boolean',
  )
  assert.equal(truncated, true)
  assert.equal(
    api.parseRuntimeSettingHistory({ entries: [], truncated: false }, 'boolean')
      .truncated,
    false,
  )
  assert.equal(
    model.historyChange(boolean, entries[0]),
    'Reset to the shipped default, from Off',
  )
  assert.equal(
    model.historyChange(boolean, entries[1]),
    'Changed from the shipped default (On) to Off',
  )
  assert.throws(() =>
    api.parseRuntimeSettingHistory(
      { entries: [{ at: 1 }], truncated: false },
      'boolean',
    ),
  )
  // Whether the list is whole is never assumed.
  assert.throws(() =>
    api.parseRuntimeSettingHistory({ entries: [] }, 'boolean'),
  )
})
