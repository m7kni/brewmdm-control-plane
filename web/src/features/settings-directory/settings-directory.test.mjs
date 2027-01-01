import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import managed from '../../../../internal/httpapi/testdata/runtime-features/managed.json' with { type: 'json' }
import bootstrap from '../../../../internal/httpapi/testdata/runtime-features/bootstrap.json' with { type: 'json' }

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const directory = await server.ssrLoadModule(
  '/src/features/settings-directory/settings-directory.ts',
)
const { Directory } = await server.ssrLoadModule(
  '/src/features/settings-directory/SettingsDirectoryPage.tsx',
)
const { ChangeReviewPage } = await server.ssrLoadModule(
  '/src/features/library-change-review/ChangeReviewPage.tsx',
)
const { ComparisonResult, refreshComparison } = await server.ssrLoadModule(
  '/src/features/library-change-review/GitComparison.tsx',
)
const { AdoptGroups, GitPlanResultView, planFile, prepareGitPlan } =
  await server.ssrLoadModule('/src/features/library-change-review/GitPlan.tsx')
const { OwnershipSummary, parseOwnership } = await server.ssrLoadModule(
  '/src/features/code-ownership/ownership.tsx',
)
const { ApplyGitPlanView, applyGitPlan } = await server.ssrLoadModule(
  '/src/features/library-change-review/GitApply.tsx',
)
const { GitRefreshView, readGitRefresh } = await server.ssrLoadModule(
  '/src/features/library-change-review/GitRefresh.tsx',
)
const { gitCredentialRequest } = await server.ssrLoadModule(
  '/src/features/runtime-settings/GitCredentialPanel.tsx',
)
const { GitWebhookView, gitWebhookRequest } = await server.ssrLoadModule(
  '/src/features/runtime-settings/GitWebhookPanel.tsx',
)
const { ExportComparisonResult, compareExports } = await server.ssrLoadModule(
  '/src/features/library-change-review/ExportComparison.tsx',
)
const { SettingsFinder } = await server.ssrLoadModule(
  '/src/features/settings-directory/SettingsFinder.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { consoleRoutes, consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const { featurePresentation, featureRowId } = await server.ssrLoadModule(
  '/src/features/runtime-settings/feature-presentation.ts',
)
const {
  createOutboundMailApi,
  createPackageStorageApi,
  packageStorageSaveMessage,
  parseFeatureStatus,
} = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-api.ts',
)
const { featureStateLabels, featureStateTones } = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-model.ts',
)
const { connectorRows } = await server.ssrLoadModule(
  '/src/features/settings-setup/connector-status.ts',
)

test.after(async () => {
  await server.close()
})

const goSource = (path) =>
  readFileSync(new URL(`../../../../${path}`, import.meta.url), 'utf8')

const setting = (key, group, groupLabel, label, description, more = {}) => ({
  key,
  group,
  groupLabel,
  label,
  description,
  effect: null,
  scope: 'Every device in Lost Mode',
  applies: 'At the next sweep.',
  kind: 'integer',
  unit: 'seconds',
  minimum: 3600,
  maximum: 604800,
  maxItems: null,
  maxLength: null,
  default: 604800,
  value: 86400,
  isDefault: false,
  revision: 1,
  updatedAt: '2026-11-29T12:00:00Z',
  updatedBy: null,
  ...more,
})
const lostMode = setting(
  'mdm.lostMode.locationRetentionSeconds',
  'lost-mode',
  'Lost Mode',
  'Keep a Lost Mode location for',
  'How long the last location is kept.',
)
const stopped = setting(
  'notifications.endpointStoppedReportingSeconds',
  'notifications',
  'Notifications',
  'Report an endpoint as stopped after',
  'How long an endpoint can stay silent before BrewMDM raises a stopped-reporting notification for it.',
)
const everything = [
  ...directory.runtimeEntries([lostMode, stopped]),
  ...directory.editorEntries,
]
const hrefs = (query, entries = everything) =>
  directory.matchingEntries(query, entries).map(({ href }) => href)

test('a directory search returns to Setup with the same task, without replaying other parameters', () => {
  const markup = (url, body) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [url] },
        createElement(
          CapabilityProvider,
          {
            capabilities: ['governance.read'],
            role: 'member',
            ownerAuthority: false,
            sessionIdentity: {},
          },
          body,
        ),
      ),
    )
  const results = markup(
    '/settings/all?q=outbound+email&tab=authorisations',
    createElement(Directory, {
      settings: [],
      writeAvailable: false,
      read: 'failed',
    }),
  )
  assert.match(results, /href="\/settings\/features#outbound-email"/)
  assert.match(results, /href="\/settings\?q=outbound\+email"/)
  const setup = markup(
    '/settings?q=outbound+email',
    createElement(SettingsFinder),
  )
  assert.match(setup, /value="outbound email"/)
  const notification = {
    ...lostMode,
    key: 'fixture.lostModeNotificationDelay',
    label: 'Announce Lost Mode changes after',
  }
  const stale = markup(
    '/settings/all?q=Lost+Mode&sort.devices=label:asc',
    createElement(Directory, {
      settings: [lostMode, notification],
      writeAvailable: false,
      read: 'partial',
    }),
  )
  assert.match(stale, /role="alert"/)
  assert.match(stale, /aria-sort="ascending"/u)
  assert.deepEqual(
    [...stale.matchAll(/data-setting-value="([^"]+)">1 day</gu)].map(
      ([, key]) => key,
    ),
    [notification.key, lostMode.key],
  )
  assert.match(stale, /View only/u)
})

test('every editor in the directory is a mounted page with its own gate', () => {
  const ids = directory.editorEntries.map(({ id }) => id)
  assert.equal(new Set(ids).size, ids.length)
  for (const entry of directory.editorEntries) {
    const path = entry.href.split(/[?#]/u)[0]
    const route = consoleRouteForPath(path)
    assert.equal(route?.path, path, entry.id)
    assert.equal(route.path.includes(':'), false, entry.id)
    // Only an editor that needs more than its page names another capability.
    if (entry.id !== 'inactive-retirement')
      assert.equal(entry.capability, route.capability, entry.id)
    assert.equal(entry.settingKey, null)
  }
})

test('the signing endpoint is found under enrolment and only the Owner has the edit affordance', () => {
  const endpoint = setting(
    'mdm.push.signingEndpoint',
    'push-certificate',
    'Push certificate',
    'Push certificate signing URL',
    'The HTTPS service that signs a push certificate request.',
    {
      kind: 'text',
      default: 'https://signing.brewmdm.app/sign',
      value: 'https://signer.example.test/sign',
    },
  )
  const [entry] = directory.matchingEntries(
    'signing URL',
    directory.runtimeEntries([endpoint]),
  )
  assert.equal(entry.domain, 'enrolment')
  assert.equal(
    entry.href,
    '/settings/features#setting-mdm.push.signingEndpoint',
  )
  assert.equal(
    directory.changeable(entry, (cap) => cap === 'governance.mutate'),
    false,
  )
  assert.equal(
    directory.changeable(entry, (cap) => cap === 'device.approve'),
    true,
  )
})

test('the device identity renewal window is found under enrolment and needs governance.mutate to edit', () => {
  const renewal = setting(
    'mdm.enrolment.identityRenewalDays',
    'mdm-enrolment',
    'MDM enrolment',
    'Renew the device management identity (days before expiry)',
    "How many days before a Mac, iPhone or iPad's management identity certificate expires BrewMDM sends it a replacement enrolment profile with a new identity.",
    {
      unit: null,
      minimum: 30,
      maximum: 180,
      default: 90,
      value: 90,
      isDefault: true,
      followsDefault: true,
      revision: 0,
      updatedAt: null,
      scope: 'Every enrolled Mac, iPhone and iPad except User Enrollment',
      applies:
        'At the next maintenance sweep, within about a minute. A replacement already queued is still delivered.',
    },
  )
  const [entry] = directory.matchingEntries(
    'identity renewal',
    directory.runtimeEntries([renewal]),
  )
  assert.equal(entry.domain, 'enrolment')
  assert.equal(
    entry.href,
    '/settings/features#setting-mdm.enrolment.identityRenewalDays',
  )
  assert.equal(
    directory.changeable(entry, (cap) => cap === 'governance.read'),
    false,
  )
  assert.equal(
    directory.changeable(entry, (cap) => cap === 'governance.mutate'),
    true,
  )
})

test('a setting is found by its task or domain, its label first', () => {
  assert.deepEqual(
    hrefs('Lost Mode')[0],
    '/settings/features#setting-' + lostMode.key,
  )
  assert.deepEqual(hrefs('stopped reporting'), [
    '/settings/features#setting-' + stopped.key,
  ])
  for (const [task, href] of [
    ['enrolment', '/devices/enrolment/mdm'],
    ['automated enrolment profiles', '/devices/enrolment/automated/profiles'],
    ['enrol a device', '/devices/enrolment'],
    ['sso', '/settings/authentication'],
    ['retain', '/settings/governance'],
    ['maintenance window', '/compliance/maintenance-windows'],
    ['webhook', '/settings/notifications'],
    ['weekly digest', '/activity/reports?view=schedules'],
    ['smtp', '/settings/features#outbound-email'],
    ['s3 bucket', '/settings/features#package-storage'],
    ['rotate recovery key', '/library/configuration/import'],
    ['security', '/settings/authentication'],
    ['inactive', '/devices/enrolment/mdm'],
  ])
    assert.ok(hrefs(task).includes(href), `${task} finds ${href}`)
  // A word is matched by its start, so a search narrows as it is typed.
  assert.ok(hrefs('notif').includes('/settings/notifications'))
  assert.ok(
    hrefs('lost mo').includes('/settings/features#setting-' + lostMode.key),
  )
  assert.deepEqual(hrefs('ost mode'), [])
  assert.deepEqual(hrefs(''), [])
  assert.deepEqual(hrefs('no such setting'), [])
})

test('session policy search leads to the two existing Settings editors', () => {
  const idle = setting(
    'sessions.idleTimeoutSeconds',
    'sessions',
    'Console sessions',
    'Sign out after inactivity',
    'End a console session that has made no request for this long.',
  )
  const absolute = setting(
    'sessions.absoluteLifetimeSeconds',
    'sessions',
    'Console sessions',
    'End every session after',
    'The longest a console session lasts from sign-in, however active it is.',
  )
  const entries = directory.runtimeEntries([idle, absolute])
  for (const [query, control] of [
    ['session idle timeout', idle],
    ['absolute session lifetime', absolute],
  ]) {
    const target = '/settings/features#setting-' + control.key
    assert.deepEqual(hrefs(query, entries), [target])
    assert.equal(
      consoleRouteForPath(target.split('#')[0])?.id,
      'runtime-settings',
    )
  }
})

test('endpoint log storage opens the runtime editor from maintenance', () => {
  const key = 'endpointLogStream.perDeviceStorageMiB'
  const [entry] = directory.runtimeEntries([
    setting(
      key,
      'endpoint-log-stream',
      'Endpoint log storage',
      'Storage per device (MiB)',
      'Retained logs.',
    ),
  ])
  assert.equal(entry.domain, 'maintenance')
  assert.equal(entry.href, '/settings/features#setting-' + key)
  assert.equal(
    consoleRouteForPath(entry.href.split('#')[0])?.id,
    'runtime-settings',
  )
})

test('each domain an administrator looks in holds settings', () => {
  const domains = directory
    .entriesByDomain(everything)
    .map(({ id, entries }) => [id, entries.length])
  for (const id of [
    'enrolment',
    'security',
    'compliance',
    'notifications',
    'maintenance',
  ])
    assert.ok(domains.find(([domain]) => domain === id)?.[1] > 1, id)
})

test('every group the server ships has a domain, and a new one is still listed', () => {
  const groups = [
    ...goSource('internal/runtimesettings/shipped.go').matchAll(
      /^\tgroup[A-Za-z]+\s+= "([a-z-]+)"$/gmu,
    ),
  ].map(([, group]) => group)
  assert.ok(groups.length >= 9)
  for (const group of groups)
    assert.ok(directory.groupDomains.has(group), group)
  const [entry] = directory.runtimeEntries([
    setting('next.setting', 'next-group', 'Next', 'Next setting', 'New.'),
  ])
  assert.equal(entry.domain, 'other')
})

test('a group with a page of its own has one editor, once that page is mounted', () => {
  const name = setting(
    'organisation.displayName',
    'organisation',
    'Organisation',
    'Organisation name',
    'The name employees see.',
  )
  assert.equal(
    directory.groupEditor('organisation', () => true),
    '/settings/organisation',
  )
  assert.equal(
    directory.groupEditor('organisation', () => false),
    null,
  )
  assert.equal(
    directory.groupEditor('lost-mode', () => true),
    null,
  )
  const mounted = consoleRoutes.some(
    ({ path }) => path === '/settings/organisation',
  )
  assert.equal(
    directory.settingEditorHref(name),
    mounted
      ? '/settings/organisation'
      : '/settings/features#setting-organisation.displayName',
  )
})

test('a session sees the settings it can read and which it can change', () => {
  const auditor = new Set(['governance.read', 'access.read', 'fleet.read'])
  const may = (capability) => auditor.has(capability)
  const readable = directory.readableEntries(everything, may)
  const ids = readable.map(({ id }) => id)
  assert.ok(ids.includes('runtime:' + lostMode.key))
  assert.ok(ids.includes('single-sign-on'))
  assert.equal(ids.includes('quiet-hours'), false)
  assert.equal(ids.includes('inactive-retirement'), false)
  const byId = Object.fromEntries(readable.map((entry) => [entry.id, entry]))
  assert.equal(directory.changeable(byId['single-sign-on'], may), false)
  assert.equal(
    directory.changeable(byId['runtime:' + lostMode.key], may),
    false,
  )
  // What only its page can decide is never claimed either way.
  assert.equal(directory.changeable(byId['managed-administrator'], may), null)
})

const render = (props, capabilities) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [props.at ?? '/settings/all'] },
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities,
        },
        createElement(Directory, props),
      ),
    ),
  )

test('Settings search opens profile issuance and MDM-only enrolment records separately', () => {
  const search = (query, capabilities) =>
    render(
      {
        at: `/settings/all?q=${encodeURIComponent(query)}`,
        settings: [],
        writeAvailable: true,
        read: 'ready',
      },
      capabilities,
    )

  const profileLink =
    /href="\/devices\/enrolment"[^>]*>Enrolment profiles<\/a>/u
  const profiles = 'download enrolment profile'
  const issuer = search(profiles, [
    'device.approve',
    'identity.manage',
    'fleet.read',
  ])
  assert.match(issuer, profileLink)
  assert.match(issuer, /Can change/u)
  const approver = search(profiles, ['device.approve'])
  assert.match(approver, profileLink)
  assert.match(approver, /View only/u)
  assert.doesNotMatch(
    search(profiles, ['fleet.read', 'identity.manage']),
    />Enrolment profiles<\/a>/u,
  )

  const recordsLink =
    /href="\/devices\/enrolment\/mdm"[^>]*>MDM-only enrolments<\/a>/u
  const records = 'inactive mdm enrolments'
  assert.match(search(records, ['fleet.read']), recordsLink)
  assert.doesNotMatch(search(records, ['device.approve']), recordsLink)
  assert.match(
    search('retire inactive enrolments', ['fleet.read', 'identity.manage']),
    /href="\/devices\/enrolment\/mdm"[^>]*>Retire inactive enrolments<\/a>/u,
  )
})

function renderChangeReview(at, capabilities, deviceGroupScoped = false) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [at] },
      createElement(
        CapabilityProvider,
        {
          role: 'custom',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities,
          deviceGroupScoped,
        },
        createElement(ChangeReviewPage),
      ),
    ),
  )
}

test('Git comparison opens in Library only for a fleet-wide planner', () => {
  const at = '/library/change-review#compare-groups'
  assert.equal(
    consoleRouteForPath('/library/change-review')?.section,
    'Library',
  )
  const allowed = renderChangeReview(at, ['fleet-config:plan'])
  assert.match(allowed, /id="compare-groups"/u)
  assert.match(allowed, />Compare groups from GitHub<\/h2>/u)
  for (const denied of [
    renderChangeReview(at, ['governance.read']),
    renderChangeReview(at, ['fleet-config:plan'], true),
  ])
    assert.doesNotMatch(denied, /id="compare-groups"/u)
  assert.doesNotMatch(
    render(
      {
        at: '/settings/all?q=github',
        settings: [],
        writeAvailable: false,
        read: 'ready',
      },
      ['fleet-config:plan'],
    ),
    /Compare groups from GitHub/u,
  )
})

test('a Git plan keeps its saved connection link after moving to Change review', () => {
  const at = '/library/change-review#git-plan'
  const planner = renderChangeReview(at, ['fleet-config:plan'])
  assert.match(
    planner,
    /href="\/library\/change-review#git-plan"[^>]*>Plan changes from Git<\/a>/u,
  )
  assert.match(planner, /<div id="git-plan"/u)
  assert.match(
    planner,
    /href="\/settings\/features#setting-fleet\.git\.repository"/u,
  )
  assert.doesNotMatch(
    renderChangeReview(at, ['governance.read']),
    /id="git-plan"/u,
  )
})

test('a Git plan shows its changes and downloads only what the server planned', async () => {
  const cookie = '__Host-brewmdm-csrf=fixture'
  const result = {
    repository: 'example/config',
    ref: 'main',
    environment: 'prod',
    bundle: { root: { path: 'fleet.json', contentBase64: 'e30=' }, files: [] },
    plan: {
      sourceRevision: 'a'.repeat(40),
      bundleDigest: 'd'.repeat(64),
      planDigest: 'b'.repeat(64),
      expiresAt: '2026-01-01T12:10:00.000000Z',
      entries: [
        {
          kind: 'DynamicGroup',
          key: 'macs',
          action: 'update',
          before: btoa('{"name":"Old"}'),
          after: btoa('{"name":"New"}'),
        },
        {
          kind: 'ProfileAssignment',
          key: 'office-wifi',
          action: 'create',
          before: null,
          after: btoa('{"groupKey":"office"}'),
        },
      ],
    },
    environmentDifferences: [
      {
        kind: 'DynamicGroup',
        key: 'trial',
        preprod: btoa('{"name":"Trial Macs"}'),
        prod: null,
      },
    ],
  }
  const html = (view) =>
    renderToStaticMarkup(createElement(GitPlanResultView, view))
  const planned = await prepareGitPlan(cookie, async (path, init) => {
    assert.equal(path, '/api/v1/fleet-config/plan')
    assert.equal(init.headers['X-CSRF-Token'], 'fixture')
    assert.deepEqual(JSON.parse(init.body), { source: 'connection' })
    return Response.json(result)
  })
  const shown = html(planned)
  assert.match(shown, /Change/u)
  assert.match(shown, /office-wifi/u)
  assert.match(shown, /Profile assignment/u)
  assert.match(shown, /Preprod and prod/u)
  assert.doesNotMatch(shown, /Old|New|Trial Macs/u)
  assert.match(
    html({ result: { ...result, environmentDifferences: [] } }),
    /Preprod and prod are the same in Git/u,
  )
  assert.match(shown, /Download plan/u)
  assert.ok(shown.includes(`--plan-digest ${result.plan.planDigest}`))
  assert.deepEqual(JSON.parse(planFile(planned.result)), {
    bundle: result.bundle,
    plan: result.plan,
  })
  const unmanaged = { ...result.plan.entries[0], action: 'unmanaged' }
  assert.doesNotMatch(
    html({
      result: { ...result, plan: { ...result.plan, entries: [unmanaged] } },
    }),
    /Download plan/u,
  )
  const definitions = html({
    result: {
      ...result,
      adeDefinitions: [
        { key: 'office-macs', state: 'waiting' },
        { key: 'lab-macs', state: 'failed', cause: 'rejected' },
      ],
    },
  })
  assert.match(definitions, /office-macs: left out of this plan/u)
  assert.match(definitions, /lab-macs: not published.*Reason: rejected/u)
  const refused = await prepareGitPlan(cookie, async () =>
    Response.json({ cause: 'Group macs: name in use' }, { status: 422 }),
  )
  assert.equal(refused.result, undefined)
  assert.match(html(refused), /Group macs: name in use/u)
})

test('a plan names the devices that join, leave and wait in a static group from Git', async () => {
  const entry = (members) => ({
    kind: 'StaticGroup',
    key: 'studio',
    action: 'update',
    before: null,
    after: btoa('{"name":"Studio"}'),
    members,
  })
  const prepare = (members) =>
    prepareGitPlan('__Host-brewmdm-csrf=fixture', async () =>
      Response.json({
        repository: 'example/config',
        ref: 'main',
        environment: 'preprod',
        bundle: { root: {}, files: [] },
        plan: {
          sourceRevision: 'a'.repeat(40),
          bundleDigest: 'd'.repeat(64),
          planDigest: 'b'.repeat(64),
          expiresAt: '2026-12-23T12:00:00Z',
          entries: [entry(members)],
        },
        environmentDifferences: [],
      }),
    )
  const html = (view) =>
    renderToStaticMarkup(createElement(GitPlanResultView, view))
  const shown = html(
    await prepare({
      joining: ['EXAMPLE-JOIN'],
      agentOnly: ['EXAMPLE-JOIN'],
      leaving: ['EXAMPLE-LEAVE'],
      waiting: ['EXAMPLE-WAIT-1', 'EXAMPLE-WAIT-2'],
      leavingUnidentified: 3,
      appRemovals: [
        {
          bundleIdentifier: 'com.example.studio-app',
          serialNumbers: ['EXAMPLE-LEAVE'],
          unidentified: 1,
        },
      ],
    }),
  )
  assert.match(shown, /Static group/u)
  assert.match(shown, /reported by the agent only .*EXAMPLE-JOIN/u)
  assert.match(shown, /Joins the group \(1\):.*EXAMPLE-JOIN/u)
  assert.match(shown, /Leaves the group \(1\):.*EXAMPLE-LEAVE/u)
  assert.match(
    shown,
    /Waiting, not enrolled here \(2\):.*EXAMPLE-WAIT-1, EXAMPLE-WAIT-2/u,
  )
  assert.match(shown, /no usable serial number: 3/u)
  assert.match(shown, /from .*2 devices .*EXAMPLE-LEAVE/u)
  assert.match(
    shown,
    /Removes the app .*com\.example\.studio-app.* from .*EXAMPLE-LEAVE, 1 with no usable serial number/u,
  )
  assert.match(
    shown,
    /does not list apps that a dynamic group may remove later/u,
  )
  assert.doesNotMatch(shown, /Left as it is/u)
  assert.match(html(await prepare({})), /No device joins or leaves/u)
  // An App Store assignment that ends has no members of its own to list.
  const withdrawn = html(
    await prepare({
      appRemovals: [
        {
          bundleIdentifier: 'com.example.studio-app',
          serialNumbers: ['EXAMPLE-MEMBER'],
        },
      ],
    }),
  )
  assert.match(
    withdrawn,
    /Removes the app .*com\.example\.studio-app.* from .*EXAMPLE-MEMBER/u,
  )
  assert.match(withdrawn, /from .*1 device .*EXAMPLE-MEMBER/u)
  assert.doesNotMatch(withdrawn, /joins or leaves|dynamic group/u)
  assert.equal((await prepare({ waiting: 'EXAMPLE-WAIT-1' })).result, undefined)
  assert.equal((await prepare({ appRemovals: [{}] })).result, undefined)
})

test('the console applies exactly the reviewed plan and offers to prepare again on refusal', async () => {
  const cookie = '__Host-brewmdm-csrf=fixture'
  const reviewed = {
    bundle: { root: { path: 'fleet.json' }, files: [{ path: 'a.json' }] },
    plan: {
      sourceRevision: 'a'.repeat(40),
      bundleDigest: 'b'.repeat(64),
      planDigest: 'c'.repeat(64),
      expiresAt: '2026-01-01T00:00:00.000000Z',
      entries: ['create', 'create', 'update', 'adopt', 'delete', 'noop'].map(
        (action) => ({ action }),
      ),
    },
  }
  const applied = await applyGitPlan(
    cookie,
    async (path, init) => {
      assert.equal(path, '/api/v1/fleet-config/git-apply')
      assert.equal(init.headers['X-CSRF-Token'], 'fixture')
      assert.equal(init.headers['Idempotency-Key'], 'retry-key')
      assert.deepEqual(JSON.parse(init.body), {
        ...reviewed.bundle,
        planDigest: reviewed.plan.planDigest,
        bundleDigest: reviewed.plan.bundleDigest,
        sourceRevision: reviewed.plan.sourceRevision,
        expiresAt: reviewed.plan.expiresAt,
      })
      return Response.json({ mutations: [{}, {}] })
    },
    reviewed,
    'retry-key',
  )
  assert.deepEqual(applied, { applied: 2 })
  const refuse = (status, error) =>
    applyGitPlan(
      cookie,
      async () => Response.json({ error }, { status }),
      reviewed,
      'retry-key',
    )
  const stale = await refuse(409, 'stale-plan')
  assert.match(stale.error, /Nothing was changed/u)
  assert.equal(stale.planAgain, true)
  assert.match((await refuse(403, 'step-up-required')).error, /recent sign-in/u)
  assert.match((await refuse(403, 'forbidden')).error, /Owner or Admin/u)
  const ownerOnly = async () =>
    Response.json(
      { error: 'owner-required', cause: 'Setting sample: only an Owner.' },
      { status: 403 },
    )
  assert.equal(
    (await applyGitPlan(cookie, ownerOnly, reviewed, 'retry-key')).error,
    'Setting sample: only an Owner. Nothing was changed.',
  )
  const view = (outcome) =>
    renderToStaticMarkup(
      createElement(ApplyGitPlanView, {
        reviewed,
        outcome,
        busy: false,
        onApply: () => {},
        onPlanAgain: () => {},
      }),
    )
  assert.match(view(), /Apply plan/u)
  assert.doesNotMatch(view(stale), /Apply plan/u)
  assert.match(view(stale), /Prepare again/u)
  assert.match(view(applied), /2 resources were written/u)
})

test('a Git plan shows how many devices an assignment affects and any licence shortfall', async () => {
  const entry = (kind, key, action) => ({
    kind,
    key,
    action,
    before: null,
    after: btoa('{"groupKey":"office"}'),
  })
  const effect = (kind, key, devices, licencesShort) => ({
    kind,
    key,
    devices,
    licencesShort,
  })
  const result = {
    repository: 'example/config',
    ref: 'main',
    environment: 'prod',
    bundle: { root: { path: 'fleet.json', contentBase64: 'e30=' }, files: [] },
    plan: {
      sourceRevision: 'a'.repeat(40),
      bundleDigest: 'c'.repeat(64),
      planDigest: 'b'.repeat(64),
      expiresAt: '2026-01-01T12:10:00.000000Z',
      entries: [
        entry('PackageAssignment', 'office-editor', 'create'),
        entry('AppStoreAssignment', 'office-notes', 'create'),
        entry('AppStoreAssignment', 'lab-notes', 'create'),
      ],
    },
    environmentDifferences: [],
    assignmentEffects: [
      effect('PackageAssignment', 'office-editor', 1, null),
      effect('AppStoreAssignment', 'office-notes', 12, 3),
      effect('AppStoreAssignment', 'lab-notes', null, 0),
    ],
  }
  const plan = (body) =>
    prepareGitPlan('__Host-brewmdm-csrf=fixture', async () =>
      Response.json(body),
    )
  const shown = renderToStaticMarkup(
    createElement(GitPlanResultView, await plan(result)),
  )
  assert.match(shown, /Package assignment/u)
  assert.match(shown, /App Store assignment/u)
  assert.match(shown, />1 device</u)
  assert.match(shown, />12 devices, 3 licences short</u)
  assert.match(
    shown,
    />devices not known until this plan creates the group, enough licences</u,
  )
  const invalid = await plan({
    ...result,
    assignmentEffects: [effect('PackageAssignment', 'office-editor', -1, null)],
  })
  assert.equal(invalid.result, undefined)
})

test('a refused Git plan offers existing groups for adoption, none chosen for the reader', async () => {
  const cookie = '__Host-brewmdm-csrf=fixture'
  const groups = [
    { key: 'macs', name: 'All Macs' },
    { key: 'shared', name: 'Shared' },
  ]
  const bodies = []
  const send = async (_path, init) => {
    bodies.push(JSON.parse(init.body))
    return Response.json(
      { cause: 'Group macs: name in use', adoptable: groups },
      { status: 422 },
    )
  }
  const refused = await prepareGitPlan(cookie, send)
  assert.deepEqual(refused.adoptable, groups)
  assert.match(refused.error, /name in use/u)
  await prepareGitPlan(cookie, send, ['macs'])
  assert.deepEqual(bodies, [
    { source: 'connection' },
    { source: 'connection', adopt: ['macs'] },
  ])
  const choice = (chosen) =>
    renderToStaticMarkup(
      createElement(AdoptGroups, { groups, chosen, onChange: () => {} }),
    )
  assert.match(choice([]), /All Macs \(Git key macs\)/u)
  assert.doesNotMatch(choice([]), /checked=""/u)
  assert.equal(choice(['macs']).match(/checked=""/gu).length, 1)
})

test('a failed scheduled comparison keeps the last result and marks it out of date', async () => {
  const cookie = '__Host-brewmdm-csrf=fixture'
  const refresh = {
    repository: 'example/config',
    ref: 'main',
    environment: 'prod',
    attemptedAt: '2026-01-01T13:00:00Z',
    commit: 'a'.repeat(40),
    observedAt: '2026-01-01T12:00:00Z',
    resources: [
      { kind: 'DynamicGroup', key: 'macs', action: 'update' },
      { kind: 'DynamicGroup', key: 'phones', action: 'noop' },
    ],
  }
  const html = (status) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(GitRefreshView, { status }),
      ),
    )
  const read = await readGitRefresh(cookie, async (path, init) => {
    assert.equal(path, '/api/v1/fleet-config/git-refresh')
    assert.equal(init.headers['X-CSRF-Token'], 'fixture')
    return Response.json({ connected: true, refresh })
  })
  const current = html(read)
  assert.match(current, /macs/u)
  assert.match(current, /Dynamic group/u)
  assert.doesNotMatch(current, /DynamicGroup/u)
  assert.doesNotMatch(current, /phones|Out of date/u)
  assert.match(current, /dateTime="2026-01-01T12:00:00\.000Z"/u)
  const stale = html({
    connected: true,
    refresh: {
      ...refresh,
      failingSince: '2026-01-01T13:00:00Z',
      cause: 'access-refused',
    },
  })
  assert.match(stale, /Out of date.*GitHub refused access/u)
  assert.match(stale, /href="\/settings\/features#git-credential"/u)
  assert.match(stale, /Last result.*macs/u)
  assert.doesNotMatch(stale, /A plan would/u)
  assert.match(stale, /Last comparison proposed/u)
  assert.match(stale, /Out of date.*dateTime="2026-01-01T13:00:00\.000Z"/u)
  assert.match(html({ connected: false, refresh: null }), /No repository/u)
})

test('a scheduled comparison names the ADE profiles it left out and never calls them a match', async () => {
  const refresh = {
    repository: 'example/config',
    ref: 'main',
    environment: 'prod',
    attemptedAt: '2026-01-01T12:00:00Z',
    commit: 'a'.repeat(40),
    observedAt: '2026-01-01T12:00:00Z',
    resources: [{ kind: 'DynamicGroup', key: 'macs', action: 'noop' }],
  }
  const shown = async (extra) => {
    const status = await readGitRefresh(
      '__Host-brewmdm-csrf=fixture',
      async () =>
        Response.json({ connected: true, refresh: { ...refresh, ...extra } }),
    )
    return renderToStaticMarkup(createElement(GitRefreshView, { status }))
  }
  assert.match(await shown({}), /matched Git/u)
  assert.match(await shown({ adeDefinitions: [] }), /matched Git/u)
  for (const [state, expected] of [
    ['no-token', /office-macs: not published.*no Automated Device Enrolment/u],
    ['waiting', /office-macs: not published yet.*one ADE profile change/u],
    ['publishing', /office-macs: applied, and waiting for Apple/u],
    ['failed', /office-macs: not published by Apple.*Reason: rejected/u],
  ]) {
    const cause = state === 'failed' ? { cause: 'rejected' } : {}
    const deferred = await shown({
      adeDefinitions: [{ key: 'office-macs', state, ...cause }],
    })
    assert.doesNotMatch(deferred, /matched Git/u, state)
    assert.match(deferred, expected)
  }
  const both = await shown({
    resources: [{ kind: 'ADEDefinition', key: 'lab-macs', action: 'create' }],
    adeDefinitions: [{ key: 'office-macs', state: 'waiting' }],
  })
  assert.match(both, /lab-macs/u)
  assert.match(both, /office-macs: not published yet/u)
  await assert.rejects(shown({ adeDefinitions: [{ key: 'office-macs' }] }))
})

test('the repository token is sent once and dropped from any response', async () => {
  const token = 'synthetic-repository-token'
  const view = await gitCredentialRequest(
    '__Host-brewmdm-csrf=fixture',
    async (path, init) => {
      assert.equal(path, '/api/v1/settings/git-credential')
      assert.equal(init.method, 'PUT')
      assert.deepEqual(JSON.parse(init.body), { expectedRevision: 1, token })
      return Response.json({ revision: 2, saved: true, token })
    },
    { expectedRevision: 1, token },
  )
  assert.deepEqual(view, { revision: 2, saved: true })
})

test('a proposal token has its own save and remove route and never returns to the form', async () => {
  for (const token of ['synthetic-proposal', null]) {
    const view = await gitCredentialRequest(
      '__Host-brewmdm-csrf=fixture',
      async (path, init) => {
        assert.equal(path, '/api/v1/settings/git-proposal-token')
        assert.equal(init.method, 'PUT')
        assert.deepEqual(JSON.parse(init.body), { expectedRevision: 3, token })
        return Response.json({ revision: 4, saved: token !== null, token })
      },
      { expectedRevision: 3, token },
      undefined,
      'git-proposal-token',
    )
    assert.deepEqual(view, { revision: 4, saved: token !== null })
  }
})

test('a webhook secret is kept only from the answer that creates it', async () => {
  const secret = 'synthetic-webhook-secret'
  const answer = (body) =>
    gitWebhookRequest(
      '__Host-brewmdm-csrf=fixture',
      async (path, init) => {
        assert.equal(path, '/api/v1/settings/git-webhook')
        assert.equal(init.method, body === undefined ? 'GET' : 'PUT')
        return Response.json({ revision: 2, saved: true, secret })
      },
      body,
    )
  const created = await answer({ expectedRevision: 1, enabled: true })
  const read = await answer()
  assert.equal(created.secret, secret)
  assert.deepEqual(read, { revision: 2, saved: true })

  const html = (props) =>
    renderToStaticMarkup(
      createElement(GitWebhookView, {
        webhook: read,
        secret: '',
        origin: 'https://console.example.test',
        writable: true,
        busy: false,
        error: '',
        onSave: () => {},
        ...props,
      }),
    )
  assert.match(
    html({ secret }),
    /https:\/\/console\.example\.test\/api\/v1\/fleet-config\/git-webhook.*synthetic-webhook-secret/u,
  )
  assert.match(html({}), /Remove webhook/u)
  assert.doesNotMatch(html({}), /synthetic-webhook-secret/u)
  assert.doesNotMatch(html({ writable: false }), /Remove|Replace|Create/u)
  assert.match(
    html({ webhook: { revision: 0, saved: false } }),
    /Create webhook secret/u,
  )
})

test('offline comparison forms open only from their own Library tool', () => {
  const finder = renderToStaticMarkup(
    createElement(MemoryRouter, null, createElement(SettingsFinder)),
  )
  assert.match(finder, /href="\/settings\/all"[^>]*>All settings<\/a>/u)
  assert.equal(consoleRouteForPath('/settings/all')?.id, 'settings-directory')
  const path = '/library/change-review'
  const tools = renderChangeReview(path, ['fleet-config:plan'])
  assert.match(
    tools,
    /href="\/library\/change-review#compare-exports"[^>]*>Compare Git exports<\/a>/u,
  )
  assert.doesNotMatch(tools, /id="git-preprod-export"/u)
  const comparison = renderChangeReview(path + '#compare-exports', [
    'fleet-config:plan',
  ])
  assert.match(
    comparison,
    /<div id="compare-exports"[^>]*><[^>]+><h2[^>]*>Compare Git exports<\/h2>/u,
  )
  assert.match(comparison, /id="git-preprod-export"/u)
  assert.match(comparison, /id="git-prod-export"/u)
  assert.doesNotMatch(
    renderChangeReview(path + '#compare-exports', ['governance.read']),
    /git-preprod-export/u,
  )
})

test('offline comparison forwards exact files and shows one-sided and empty results', async () => {
  const preprodJSON = '{\n  "apiVersion": "config.brewmdm.io/v2"\n}\n'
  const prodJSON = '{"apiVersion":"config.brewmdm.io/v2"}'
  const preprod = new Blob([preprodJSON])
  const prod = new Blob([prodJSON])
  const cookie = '__Host-brewmdm-csrf=fixture'
  const result = {
    sourceRevision: 'a'.repeat(40),
    comparedAt: '2026-01-01T12:00:00Z',
    resources: [
      {
        kind: 'MDMProfile',
        key: 'settings-policy',
        preprod: 'present',
        prod: 'not-listed',
        comparison: 'preprod-only',
      },
    ],
  }
  const show = (view) =>
    renderToStaticMarkup(createElement(ExportComparisonResult, view))
  const compared = await compareExports(
    preprod,
    prod,
    cookie,
    async (path, init) => {
      assert.equal(path, '/api/v1/fleet-config/plan')
      assert.equal(init.method, 'POST')
      assert.equal(init.credentials, 'same-origin')
      assert.equal(init.headers['X-CSRF-Token'], 'fixture')
      assert.deepEqual(JSON.parse(init.body), {
        preprod: preprodJSON,
        prod: prodJSON,
      })
      return Response.json(result)
    },
  )
  const html = show(compared)
  assert.match(html, /settings-policy/u)
  assert.match(html, /Not listed/u)
  assert.match(html, /Only in preprod/u)
  assert.match(html, /2026-01-01T12:00:00Z/u)
  assert.match(
    show({ result: { ...result, resources: [] } }),
    /No ADE profiles/u,
  )
  const failure = await compareExports(
    preprod,
    prod,
    cookie,
    async () => new Response('private diagnostic', { status: 400 }),
  )
  assert.match(show(failure), /same Git revision/u)
  assert.doesNotMatch(
    show(failure),
    /settings-policy|private diagnostic|No ADE profiles/u,
  )
  const mismatch = await compareExports(preprod, prod, cookie, async () =>
    Response.json(
      {
        error: 'invalid-request',
        cause:
          'Export scopes differ. Preprod: no additional selectors; prod: kind StaticGroup. Choose exports with the same scope.',
      },
      { status: 400 },
    ),
  )
  assert.match(show(mismatch), /prod: kind StaticGroup/u)
  assert.doesNotMatch(show(mismatch), /Only in prod|No ADE profiles/u)
})

test('Git refresh distinguishes no result from stale, empty and changed source', async () => {
  const source = {
    repository: 'example/config',
    ref: 'main',
    environment: 'prod',
  }
  const cookie = '__Host-brewmdm-csrf=fixture'
  const html = (view) =>
    renderToStaticMarkup(createElement(ComparisonResult, view))
  const failed = async () => new Response('upstream details', { status: 503 })
  const first = html(await refreshComparison(source, undefined, cookie, failed))
  assert.match(first, /No comparison available/)
  assert.doesNotMatch(first, /Stale|No groups declared|upstream details/)
  const result = {
    ...source,
    commit: 'a'.repeat(40),
    observedAt: '2026-01-01T12:00:00Z',
    bundleDigest: 'b'.repeat(64),
    observedStateDigest: 'c'.repeat(64),
    groups: [
      {
        key: 'macs',
        preprod: {
          state: 'present',
          path: 'base/groups.json',
          digest: 'd'.repeat(64),
        },
        prod: {
          state: 'absent',
          path: 'environments/prod/groups.json',
          digest: 'e'.repeat(64),
        },
        action: 'delete',
      },
    ],
  }
  const good = await refreshComparison(
    source,
    undefined,
    cookie,
    async (path, init) => {
      assert.equal(path, '/api/v1/fleet-config/plan')
      assert.equal(init.method, 'POST')
      assert.equal(init.headers['X-CSRF-Token'], 'fixture')
      assert.deepEqual(JSON.parse(init.body), source)
      return Response.json(result)
    },
  )
  assert.deepEqual(good.result, result)
  assert.match(html(good), /Different/)
  assert.match(html(good), /delete/)
  assert.match(
    html({ result: { ...result, groups: [] } }),
    /No groups declared/,
  )
  const stale = html(
    await refreshComparison(source, good.result, cookie, failed),
  )
  assert.match(stale, /Stale/)
  assert.match(
    stale,
    /<time[^>]*dateTime="2026-01-01T12:00:00\.000Z"[^>]*title="1 Jan 2026, 12:00:00 UTC"/u,
  )
  assert.doesNotMatch(stale, />2026-01-01T12:00:00/u)
  assert.match(stale, /macs/)
  assert.equal(
    (
      await refreshComparison(
        { ...source, environment: 'preprod' },
        result,
        cookie,
        failed,
      )
    ).result,
    undefined,
  )
  assert.equal(
    (
      await refreshComparison(
        source,
        result,
        cookie,
        async () => new Response(null, { status: 403 }),
      )
    ).result,
    undefined,
  )
})

test('portable Git comparison separates intended differences, an unpublished ADE profile and target refusal', async () => {
  const source = {
    repository: 'example/config',
    ref: 'a'.repeat(40),
    environment: 'prod',
    layout: 'portable',
  }
  const cookie = '__Host-brewmdm-csrf=fixture'
  const result = {
    ...source,
    commit: source.ref,
    observedAt: '2026-01-01T12:00:00Z',
    resources: [
      {
        kind: 'ADEDefinition',
        key: 'ade-common',
        preprod: {
          state: 'present',
          path: 'base/ade-definitions.json',
          digest: 'b'.repeat(64),
        },
        prod: {
          state: 'present',
          path: 'environments/prod/ade-definitions.json',
          digest: 'c'.repeat(64),
        },
        action: 'create',
      },
    ],
  }
  const html = (view) =>
    renderToStaticMarkup(createElement(ComparisonResult, view))
  const compared = await refreshComparison(
    source,
    undefined,
    cookie,
    async (path, init) => {
      assert.equal(path, '/api/v1/fleet-config/plan')
      assert.deepEqual(JSON.parse(init.body), source)
      return Response.json(result)
    },
  )
  assert.match(html(compared), /Intended configuration: preprod versus prod/)
  assert.match(html(compared), /Different/)
  assert.match(html(compared), /Desired prod versus this instance/)
  assert.match(html(compared), /ade-common \(ADEDefinition\)/)
  assert.match(html(compared), /Not present here/)
  const settings = await refreshComparison(
    source,
    undefined,
    cookie,
    async () =>
      Response.json({
        ...result,
        resources: ['Setting', 'PlatformDefault'].map((kind) => ({
          ...result.resources[0],
          kind,
          key: kind.toLowerCase(),
          action: 'update',
        })),
      }),
  )
  assert.match(html(settings), /setting \(Setting\)/)
  assert.match(html(settings), /platformdefault \(PlatformDefault\)/)
  const groups = await refreshComparison(source, undefined, cookie, async () =>
    Response.json({
      ...result,
      resources: [
        {
          ...result.resources[0],
          kind: 'StaticGroup',
          key: 'studio',
          action: 'update',
          members: {
            joining: ['EXAMPLE-MAC-2'],
            leaving: ['EXAMPLE-MAC-1'],
          },
        },
      ],
    }),
  )
  assert.match(html(groups), /studio \(StaticGroup\)/)
  assert.match(html(groups), /Joins the group \(1\):.*EXAMPLE-MAC-2/)
  assert.match(html(groups), /Leaves the group \(1\):.*EXAMPLE-MAC-1/)
  assert.match(
    html({ result: { ...result, resources: [] } }),
    /No resources declared/,
  )
  const refused = () =>
    Response.json(
      {
        error: 'unrepresentable-resource',
        cause: 'Profile assignment profile-pilot: library revision not found',
      },
      { status: 422 },
    )
  assert.match(
    html(await refreshComparison(source, undefined, cookie, refused)),
    /No comparison available.*profile-pilot/,
  )
  assert.match(
    html(await refreshComparison(source, compared.result, cookie, refused)),
    /Stale.*profile-pilot/,
  )
  assert.equal(
    (
      await refreshComparison(
        { ...source, layout: undefined },
        compared.result,
        cookie,
        refused,
      )
    ).result,
    undefined,
  )
})

test('Platform SSO search links to the Setup Assistant and enrolled Mac controls', () => {
  const html = render(
    {
      at: '/settings/all?q=platform%20sso',
      settings: [],
      writeAvailable: true,
      read: 'ready',
    },
    [
      'governance.read',
      'governance.mutate',
      'operations.read',
      'operations.create',
    ],
  )
  for (const [href, id] of [
    [
      '/settings/features#setting-mdm.ade.platformSso.tenant',
      'runtime-settings',
    ],
    ['/library/configuration/import', 'mdm-profiles'],
  ]) {
    assert.ok(html.includes(`href="${href}"`), href)
    assert.equal(consoleRouteForPath(href.split('#')[0])?.id, id)
  }
})

test('finding the Intune connector opens its existing Settings editor only with governance read', () => {
  const props = {
    at: '/settings/all?q=intune',
    settings: [],
    writeAvailable: false,
    read: 'ready',
  }
  const link = /href="\/settings\/features#intune-connection"/u
  assert.match(render(props, ['governance.read']), link)
  assert.doesNotMatch(render({ ...props, read: 'denied' }, []), link)
})

test('a readiness search links to System without runtime settings access', () => {
  const html = render(
    {
      at: '/settings/all?q=readiness',
      settings: [],
      writeAvailable: false,
      read: 'denied',
    },
    [],
  )
  assert.match(html, /href="\/settings\/system"/)
})

test('an administrator searching Settings for rollout thresholds finds the remediation editor', () => {
  for (const query of ['promotion dwell', 'evidence age', 'rate window']) {
    const html = render(
      {
        at: `/settings/all?q=${encodeURIComponent(query)}`,
        settings: [],
        writeAvailable: false,
        read: 'denied',
      },
      ['remediation.manage'],
    )
    const href = html.match(
      /href="([^"]+)"[^>]*>Automatic remediation<\/a>/u,
    )?.[1]
    assert.ok(href, query)
    assert.equal(consoleRouteForPath(href)?.id, 'remediation-settings')
  }
})

test('the directory shows the value in force and its default beside the link', () => {
  const html = render(
    {
      at: '/settings/all?q=lost%20mode',
      settings: [lostMode, stopped],
      writeAvailable: true,
      read: 'ready',
    },
    ['governance.read', 'governance.mutate'],
  )
  assert.match(
    html,
    /href="\/settings\/features#setting-mdm\.lostMode\.locationRetentionSeconds"/,
  )
  assert.match(
    html,
    /data-setting-value="mdm\.lostMode\.locationRetentionSeconds">1 day</,
  )
  assert.match(html, /Default: 7 days/)
  assert.match(html, /Every device in Lost Mode/)
  assert.match(html, /Can change/)
  assert.doesNotMatch(html, /View only/)
  assert.doesNotMatch(html, /Report an endpoint as stopped/)
})

test('a read that failed or is not allowed is said, never shown as off', () => {
  const failed = render(
    {
      at: '/settings/all?q=retain',
      settings: [],
      writeAvailable: false,
      read: 'failed',
    },
    ['governance.read', 'governance.mutate'],
  )
  assert.match(failed, /unknown, not off/)
  // The editors that are pages are still there.
  assert.match(failed, /href="\/settings\/governance"/)
  const denied = render(
    { settings: [], writeAvailable: false, read: 'denied' },
    [],
  )
  assert.match(denied, /cannot read runtime settings/)
  const readOnly = render(
    {
      at: '/settings/all?q=lost%20mode',
      settings: [lostMode],
      writeAvailable: false,
      read: 'ready',
    },
    ['governance.read', 'governance.mutate'],
  )
  assert.match(readOnly, /View only/)
})

// The server's own list, as TestFeatureStatusWireMatchesTheConsoleFixtures holds it.
const ready = (value) => ({ kind: 'ready', value })
const connectors = (overrides = {}, session = { registerAppsLocation: true }) =>
  connectorRows(
    {
      push: ready({ readAt: '', certificate: null, pending: false }),
      alarms: ready({ asOf: '', alarms: [] }),
      serviceCertificates: ready([]),
      enrolmentIssuer: ready({}),
      identityProvider: ready({ connection: null }),
      notificationSinks: ready([]),
      adeToken: { kind: 'not-read' },
      appsLocations: ready({ asOf: '', locations: [] }),
      ...overrides,
    },
    session,
  )
const present = (features, id, rows = connectors(), writable = true) =>
  featurePresentation(
    features.find((feature) => feature.id === id),
    features,
    rows,
    writable,
  )

test('the console reads the feature list the server sends', () => {
  for (const feature of [...managed, ...bootstrap])
    assert.deepEqual(parseFeatureStatus(feature), feature)
  for (const broken of [
    { ...managed[0], connector: 7 },
    {
      ...managed[0],
      prerequisite: { kind: 'guess', feature: null, keys: [], guide: null },
    },
    {
      ...managed[0],
      prerequisite: { kind: 'host', feature: null, keys: [1], guide: null },
    },
  ])
    assert.throws(() => parseFeatureStatus(broken))
})

test('every state and connector the server names is one the console knows', () => {
  const source = goSource('internal/runtimesettings/features.go')
  const states = [...source.matchAll(/FeatureState = "([a-z-]+)"/gu)].map(
    ([, state]) => state,
  )
  assert.equal(states.length, 5)
  for (const state of states) {
    assert.ok(featureStateLabels[state], state)
    assert.ok(featureStateTones[state], state)
  }
  const named = [...source.matchAll(/Connector = "([a-z-]+)"/gu)].map(
    ([, id]) => id,
  )
  assert.equal(named.length, 5)
  const known = connectors().map(({ id }) => id)
  for (const id of named) assert.ok(known.includes(id), id)
})

test('a feature that needs setup names what is missing and where to supply it', () => {
  const sso = present(bootstrap, 'single-sign-on')
  assert.equal(sso.label, 'Needs setup')
  assert.match(sso.reason, /BREWMDM_OIDC_CLIENT_SECRET_REFERENCE/)
  assert.deepEqual(
    sso.actions.map(({ href, external }) => [href, external]),
    [
      [
        'https://docs.brewmdm.app/brewmdm-control-plane/operator-guide/#oidc-custody',
        true,
      ],
    ],
  )
  const apps = present(bootstrap, 'apps-and-books')
  assert.deepEqual(apps.actions, [
    {
      label: 'Go to Apple device management',
      href: '#' + featureRowId('mdm'),
      external: false,
    },
  ])
  const ade = present(managed, 'ade-sync')
  assert.equal(ade.label, 'Needs setup')
  assert.equal(ade.actions[0].label, 'Open the import instructions')
})

test('outbound email settings keep the credential write-only and preserve the pending restart', async () => {
  const input = {
    transport: 'smtp',
    fromAddress: 'sender@example.test',
    fromName: 'Reports',
    accountId: '',
    credential: 'synthetic-mail-credential',
  }
  const { credential, ...readable } = input
  const saved = {
    ...readable,
    revision: 2,
    restartPending: true,
    state: 'not-tested',
  }
  const api = createOutboundMailApi(
    async (url, request) => {
      assert.equal(url, '/api/v1/settings/outbound-mail')
      assert.equal(request.headers['X-CSRF-Token'], 'synthetic-csrf')
      assert.equal(request.headers['Idempotency-Key'], undefined)
      if (request.method === 'PUT') {
        assert.deepEqual(JSON.parse(request.body), {
          expectedRevision: 1,
          connection: input,
        })
      } else {
        assert.equal(request.method, 'GET')
        assert.equal(request.body, undefined)
      }
      return Response.json({ ...saved, credential })
    },
    () => '__Host-brewmdm-csrf=synthetic-csrf',
  )
  assert.deepEqual(await api.save(1, input), saved)
  assert.deepEqual(await api.read(), saved)
})

test('package storage keeps the secret key write-only and explains a refused bucket', async () => {
  const input = {
    endpoint: 'https://storage.example.test',
    region: 'auto',
    bucket: 'packages',
    prefix: '',
    accessKeyId: 'synthetic-key-id',
    secretAccessKey: 'synthetic-secret-key',
  }
  const { secretAccessKey, ...readable } = input
  const saved = {
    ...readable,
    revision: 1,
    restartPending: true,
    location: 'bucket',
  }
  let status = 200
  const api = createPackageStorageApi(
    async (url, request) => {
      assert.equal(url, '/api/v1/settings/package-storage')
      assert.equal(request.headers['X-CSRF-Token'], 'synthetic-csrf')
      if (request.method === 'PUT') {
        assert.equal(request.headers['Content-Type'], 'application/json')
        assert.deepEqual(JSON.parse(request.body), {
          expectedRevision: 0,
          connection: input,
        })
      } else {
        assert.equal(request.method, 'GET')
        assert.equal(request.body, undefined)
      }
      return status === 200
        ? Response.json({ ...saved, secretAccessKey })
        : Response.json({ error: 'bucket-test-failed' }, { status })
    },
    () => '__Host-brewmdm-csrf=synthetic-csrf',
  )
  assert.deepEqual(await api.save(0, input), saved)
  assert.deepEqual(await api.read(), saved)
  status = 422
  await assert.rejects(api.save(0, input), (error) => {
    assert.match(packageStorageSaveMessage(error), /nothing was saved/u)
    return true
  })
})

test('Apple Business points to its editor on the Settings navigation route', () => {
  const appleBusiness = present(managed, 'apple-business')
  assert.match(appleBusiness.reason, /BREWMDM_APPLE_BUSINESS_CUSTODY_DIR/)
  const destination = appleBusiness.actions.find(({ external }) => !external)
  assert.equal(destination?.href, '/settings#apple-business-connection')
  const page = consoleRouteForPath(destination.href.split('#')[0])
  assert.equal(page?.id, 'settings-setup')
  assert.equal(page.navigation, true)
  assert.equal(
    directory.settingEditorHref({
      group: 'apple-business',
      key: 'mdm.appleBusiness.binding',
    }),
    destination.href,
  )
})

test('Apple device management distinguishes server setup from missing push certificate setup', () => {
  const deployment = present(bootstrap, 'mdm')
  const certificate = present(managed, 'mdm')

  assert.equal(deployment.state, 'needs-setup')
  assert.equal(certificate.state, 'needs-setup')
  assert.notEqual(deployment.label, certificate.label)
  assert.deepEqual(
    deployment.actions.map(({ href, external }) => [
      href.split('#')[1],
      external,
    ]),
    [['apple-mdm', true]],
  )
  assert.deepEqual(
    certificate.actions.map(({ href, external }) => [href, external]),
    [['/settings/mdm-onboarding', false]],
  )
})

test('a feature takes its connector state, its reason and its action from Setup', () => {
  for (const [feature, connector, href] of [
    ['apps-and-books', 'apps-token', '/settings/apps-and-books'],
    ['mdm', 'push-certificate', '/settings/mdm-onboarding'],
    ['single-sign-on', 'identity-provider', '/settings/authentication'],
    ['notifications', 'notification-sink', '/settings/notifications'],
    [
      'service-certificates',
      'service-certificates',
      '/settings/service-certificates',
    ],
  ]) {
    const features = managed.map((item) =>
      item.id === 'single-sign-on'
        ? {
            ...item,
            state: 'on',
            prerequisite: null,
            connector: 'identity-provider',
          }
        : item,
    )
    const rows = connectors()
    const row = rows.find(({ id }) => id === connector)
    const view = present(features, feature, rows)
    assert.equal(view.state, 'needs-setup', feature)
    assert.equal(view.reason, row.detail, feature)
    assert.equal(view.connector.label, 'Not configured', feature)
    assert.deepEqual(
      view.actions,
      [{ ...row.action, external: false }],
      feature,
    )
    assert.equal(view.actions[0].href, href, feature)
  }
})

test('a connector that cannot be read never changes the server state', () => {
  for (const [read, label] of [
    [{ kind: 'failed', cause: 'Server returned HTTP 503.' }, 'Unavailable'],
    [{ kind: 'denied' }, 'Unknown'],
  ]) {
    const view = present(
      managed,
      'notifications',
      connectors({ notificationSinks: read }),
    )
    assert.equal(view.state, 'on')
    assert.equal(view.connector.label, label)
  }
})

test('a view-only session is offered nothing it cannot do', () => {
  const rows = connectors(
    {},
    { registerAppsLocation: false, configureIdentityProvider: false },
  )
  assert.deepEqual(present(managed, 'apps-and-books', rows).actions, [])
  const identity = rows.find(({ id }) => id === 'identity-provider')
  assert.equal(identity.state, 'not-configured')
  assert.equal(identity.action.label, 'Open identity provider')
  assert.equal(identity.holdsSetup, false)
  assert.match(identity.detail, /read it but not configure/)
  assert.equal(
    present(managed, 'advisory-providers', rows, false).actions[0].label,
    'View the setting',
  )
})

test('an unreadable switch is unknown and an unavailable feature says why', () => {
  const advisory = managed.find(({ id }) => id === 'advisory-providers')
  assert.ok(advisory?.settingKey)
  const unknown = {
    ...advisory,
    state: 'unknown',
    detail: 'The setting could not be read.',
  }
  const view = featurePresentation(unknown, [unknown], [], true)
  assert.equal(view.label, 'Unknown')
  assert.notEqual(view.label, featureStateLabels.off)
  // The current production fixture has no unavailable features. Exercise
  // the state with a valid synthetic server response, not a retired hold.
  const remoteOperations = managed.find(({ id }) => id === 'remote-operations')
  assert.ok(remoteOperations)
  const unavailable = {
    ...remoteOperations,
    state: 'unavailable',
    detail:
      'The deployment cannot serve remote operations until delivery is complete.',
    issue: 900001,
  }
  const refused = present([unavailable], unavailable.id)
  assert.equal(refused.label, 'Unavailable')
  assert.equal(refused.detail, unavailable.detail)
  assert.notEqual(refused.detail, '')
})

test('the plan says when evaluating a changed group rule may remove apps later', async () => {
  const entry = (key, notes) => ({
    kind: 'DynamicGroup',
    key,
    action: 'update',
    before: btoa('{"name":"Old"}'),
    after: btoa('{"name":"New"}'),
    ...(notes ? { notes } : {}),
  })
  const prepare = (...entries) =>
    prepareGitPlan('__Host-brewmdm-csrf=fixture', async () =>
      Response.json({
        repository: 'example/config',
        ref: 'main',
        environment: 'preprod',
        bundle: { root: {}, files: [] },
        plan: {
          sourceRevision: 'a'.repeat(40),
          bundleDigest: 'd'.repeat(64),
          planDigest: 'b'.repeat(64),
          expiresAt: '2026-12-23T12:00:00Z',
          entries,
        },
        environmentDifferences: [],
      }),
    )
  const html = (view) =>
    renderToStaticMarkup(createElement(GitPlanResultView, view))
  const later = /cannot list the apps that the new rule may remove later/u
  const noted = await prepare(
    entry('macs', ['later-app-removals']),
    entry('lab'),
  )
  assert.match(html(noted), later)

  const plain = await prepare(entry('macs'))
  assert.doesNotMatch(html(plain), later)

  const changed = await prepare(entry('lab', ['later-membership']))
  const membership = /which devices belong to this group after you apply/u
  assert.match(html(changed), membership)
  assert.doesNotMatch(html(changed), later)

  const both = await prepare(
    entry('macs', ['later-membership', 'later-app-removals']),
  )
  assert.match(html(both), membership)
  assert.match(html(both), later)

  const moved = await prepare(entry('editor', ['requirement-added-again']))
  assert.match(html(moved), /moves the requirement to the entry added again/u)

  // A note this console does not know is not hidden from the reader.
  assert.equal((await prepare(entry('macs', ['unknown']))).result, undefined)
})

test('code ownership names who applied: a person, or an API token', () => {
  const owned = {
    state: 'code-owned',
    resourceKey: 'studio',
    sourceRevision: 'a'.repeat(40),
    bundleDigest: 'b'.repeat(64),
    receiptId: '00000000-0000-4000-8000-000000000001',
    lastApply: '2026-12-23T10:00:00Z',
    drift: 'in-sync',
    version: 1,
  }
  const id = '00000000-0000-4000-8000-000000000002'
  const html = (ownership, capabilities = []) =>
    renderToStaticMarkup(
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
          createElement(OwnershipSummary, {
            ownership: parseOwnership(ownership),
          }),
        ),
      ),
    )
  // Only a person who may prepare a plan is sent to the Git plan.
  const link = /href="\/library\/change-review#git-plan"/u
  const applied = { ...owned, tokenId: id }
  assert.match(html(applied, ['fleet-config:plan']), link)
  assert.doesNotMatch(html(applied, ['governance.read']), link)
  assert.match(
    html({ ...owned, userId: id, userName: 'Example Admin' }),
    /Applied by.*Example Admin/u,
  )
  assert.match(html({ ...owned, userId: id }), /Applied by.*name unavailable/u)
  assert.match(html({ ...owned, tokenId: id }), /Applied by.*API token/u)
  assert.throws(() => parseOwnership(owned))
  assert.throws(() => parseOwnership({ ...owned, tokenId: id, userId: id }))
})
