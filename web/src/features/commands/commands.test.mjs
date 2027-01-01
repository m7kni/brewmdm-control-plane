import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { capabilityKeys } = await server.ssrLoadModule('/src/auth-client.ts')
const { SectionTabs } = await server.ssrLoadModule('/src/app/Navigation.tsx')
const { shellNavigation } = await server.ssrLoadModule('/src/app/AppShell.tsx')

test.after(async () => {
  await server.close()
})

function renderNavigation(path, capabilities = capabilityKeys) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      { initialEntries: [path] },
      createElement(
        CapabilityProvider,
        { capabilities, role: 'owner', ownerAuthority: true },
        createElement('div', null, createElement(SectionTabs)),
      ),
    ),
  )
}

test('commands are reachable from the primary navigation', async () => {
  const [manifest, navigation, appShell] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
    readFile(new URL('../../app/AppShell.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'commands', path: '\/activity\/commands', testPath: '\/activity\/commands', label: 'Homebrew commands', navigation: true, section: 'Activity', rail: false, tab: 'commands', capability: 'commands\.read'/,
  )
  assert.match(
    navigation,
    /visibleTasks\(section, hasCapability, deviceGroupScoped\)/,
  )
  assert.match(appShell, /<SectionTabs key=\{pathname\} \/>/)
  assert.match(
    renderNavigation('/activity', ['commands.read']),
    /href="\/activity\/commands"/,
  )
  assert.doesNotMatch(
    renderNavigation('/activity', ['operations.read']),
    /href="\/activity\/commands"/,
  )
})

test('the eight-section navigation regroups every stable route ID without changing its capability', async () => {
  const [manifest, navigation] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
  ])
  const routes = [
    ['dashboard', '/', 'Overview', true, null, 'fleet.read'],
    ['fleet', '/devices', 'Devices', true, 'fleet', 'fleet.read'],
    [
      'fleet-groups',
      '/devices/groups',
      'Devices',
      false,
      'fleet-groups',
      'device-groups.read',
    ],
    [
      'fleet-group-detail',
      '/devices/groups/:groupId',
      'Devices',
      false,
      'fleet-groups',
      'device-groups.read',
    ],
    [
      'fleet-enrollment',
      '/devices/enrolment',
      'Enrolment',
      true,
      'fleet-enrollment',
      'device.approve',
    ],
    [
      'fleet-device',
      '/devices/:deviceId',
      'Devices',
      false,
      'fleet',
      'fleet.read',
    ],
    [
      'fleet-device-effective-policy',
      '/devices/:deviceId/effective-policy',
      'Devices',
      false,
      'fleet',
      'policy.read',
    ],
    [
      'fleet-device-effective-configuration',
      '/devices/:deviceId/effective-configuration',
      'Devices',
      false,
      'fleet',
      'fleet.read',
    ],
    ['packages', '/software', 'Software', true, 'packages', 'fleet.read'],
    [
      'vulnerabilities',
      '/software/vulnerabilities',
      'Software',
      false,
      'vulnerabilities',
      'vulnerabilities.read',
    ],
    [
      'package-detail',
      '/software/packages/:packageId',
      'Software',
      false,
      'packages',
      'fleet.read',
    ],
    [
      'licences',
      '/software/licences',
      'Software',
      false,
      'licences',
      'fleet.read',
    ],
    [
      'brew-configuration',
      '/software/homebrew-settings',
      'Software',
      false,
      'brew-configuration',
      'brew-configuration.read',
    ],
    [
      'version-locks',
      '/software/version-locks',
      'Software',
      false,
      'version-locks',
      'fleet.read',
    ],
    [
      'lifecycle-deadlines',
      '/software/lifecycle-deadlines',
      'Software',
      false,
      'lifecycle-deadlines',
      'fleet.read',
    ],
    [
      'operations',
      '/activity',
      'Activity',
      true,
      'operations',
      'operations.read',
    ],
    [
      'operation-detail',
      '/activity/operations/:operationId',
      'Activity',
      false,
      'operations',
      'operations.read',
    ],
    [
      'releases',
      '/activity/releases',
      'Activity',
      false,
      'releases',
      'endpoint.update.read',
    ],
    [
      'release-detail',
      '/activity/releases/:releaseId',
      'Activity',
      false,
      'releases',
      'endpoint.update.read',
    ],
    [
      'policy',
      '/software/admission',
      'Software',
      false,
      'policy',
      'policy.read',
    ],
    [
      'policy-revision',
      '/software/admission/revisions/:revision',
      'Software',
      false,
      'policy',
      'policy.read',
    ],
    ['settings-setup', '/settings', 'Settings', true, 'settings-setup', null],
    ['access', '/settings/people', 'Settings', false, 'access', 'access.read'],
    [
      'authentication',
      '/settings/authentication',
      'Settings',
      false,
      'authentication',
      'access.read',
    ],
    [
      'api-tokens',
      '/settings/api-tokens',
      'Settings',
      false,
      'api-tokens',
      'access.read',
    ],
    [
      'governance',
      '/settings/governance',
      'Settings',
      false,
      'governance',
      'governance.read',
    ],
    [
      'requests',
      '/software/requests',
      'Software',
      false,
      'requests',
      'catalogue.requests.read',
    ],
    [
      'reports',
      '/activity/reports',
      'Activity',
      false,
      'reports',
      'reports.read',
    ],
    [
      'exports',
      '/activity/exports',
      'Activity',
      false,
      'exports',
      'fleet.read',
    ],
    ['system', '/settings/system', 'Settings', false, 'system', null],
    [
      'commands',
      '/activity/commands',
      'Activity',
      false,
      'commands',
      'commands.read',
    ],
    [
      'command-analytics',
      '/activity/command-analytics',
      'Activity',
      false,
      'command-analytics',
      'commands.read',
    ],
    [
      'custom-attributes',
      '/devices/attributes',
      'Devices',
      false,
      'custom-attributes',
      'custom-attributes.read',
    ],
    ['taps', '/software/taps', 'Software', false, 'taps', 'fleet.read'],
    [
      'endpoint-secrets',
      '/settings/secrets',
      'Settings',
      false,
      'endpoint-secrets',
      'endpoint-secrets.manage',
    ],
    [
      'policy-terms',
      '/software/policy-terms',
      'Software',
      false,
      'policy-terms',
      'policy.read',
    ],
    [
      'conformance',
      '/compliance/conformance',
      'Compliance',
      false,
      'conformance',
      'conformance.read',
    ],
    [
      'diagnostics-level',
      '/settings/diagnostics',
      'Settings',
      false,
      'diagnostics-level',
      'endpoint.update.read',
    ],
    [
      'vetted-commands',
      '/library/commands',
      'Library',
      false,
      'vetted-commands',
      'commands.read',
    ],
    [
      'notifications',
      '/settings/notifications',
      'Settings',
      false,
      'notifications',
      'notifications.manage',
    ],
    [
      'brewfiles',
      '/library/brewfiles',
      'Software',
      false,
      'brewfiles',
      'brewfiles.manage',
    ],
    [
      'audit-export',
      '/activity/audit-export',
      'Activity',
      false,
      'audit-export',
      'audit.read',
    ],
    [
      'remediation',
      '/compliance/remediation',
      'Compliance',
      false,
      'remediation',
      'remediation.manage',
    ],
    [
      'maintenance-windows',
      '/compliance/maintenance-windows',
      'Compliance',
      false,
      'maintenance-windows',
      'remediation.manage',
    ],
    [
      'fleet-group-assigned',
      '/devices/groups/:groupId/assigned',
      'Devices',
      false,
      'fleet-groups',
      'device-groups.read',
    ],
    [
      'fleet-group-history',
      '/devices/groups/:groupId/history',
      'Devices',
      false,
      'fleet-groups',
      'device-groups.read',
    ],
    [
      'mdm-cohorts',
      '/devices/groups/assignments',
      'Devices',
      false,
      'fleet-groups',
      'operations.read',
    ],
    [
      'mdm-configuration',
      '/library',
      'Library',
      true,
      'mdm-configuration',
      'fleet.read',
    ],
    [
      'mdm-configuration-new',
      '/library/configuration/new',
      'Library',
      false,
      'mdm-configuration',
      'fleet.read',
    ],
    [
      'mdm-configuration-detail',
      '/library/configuration/:family/:configurationId',
      'Library',
      false,
      'mdm-configuration',
      'fleet.read',
    ],
    [
      'mdm-configuration-edit',
      '/library/configuration/:family/:configurationId/edit',
      'Library',
      false,
      'mdm-configuration',
      'fleet.read',
    ],
    [
      'mdm-update-latest',
      '/compliance/os-updates',
      'Compliance',
      false,
      'mdm-update-latest',
      'operations.read',
    ],
    [
      'compliance-overview',
      '/compliance',
      'Compliance',
      true,
      'compliance-overview',
      'fleet.read',
    ],
    [
      'mdm-posture',
      '/compliance/device-posture',
      'Compliance',
      false,
      'mdm-posture',
      'fleet.read',
    ],
    [
      'mdm-posture-device',
      '/compliance/devices/:enrolmentId',
      'Compliance',
      false,
      'mdm-posture',
      'fleet.read',
    ],
    [
      'mdm-declarations',
      '/library/declarations',
      'Library',
      false,
      'mdm-configuration',
      'fleet.read',
    ],
    [
      'mdm-profiles',
      '/library/configuration/import',
      'Library',
      false,
      'mdm-configuration',
      'operations.read',
    ],
    [
      'mdm-enrolments',
      '/devices/enrolment/mdm',
      'Enrolment',
      false,
      'mdm-enrolments',
      'fleet.read',
    ],
    [
      'mdm-enrolment-detail',
      '/devices/enrolments/:enrolmentId',
      'Devices',
      false,
      'fleet',
      'fleet.read',
    ],
    [
      'ade-devices',
      '/devices/enrolment/automated',
      'Enrolment',
      false,
      'ade-devices',
      'fleet.read',
    ],
    [
      'ade-profiles',
      '/devices/enrolment/automated/profiles',
      'Enrolment',
      false,
      'ade-devices',
      'fleet.read',
    ],
    [
      'enrolment-preauthorisations',
      '/devices/enrolment/pre-authorisations',
      'Enrolment',
      false,
      'enrolment-preauthorisations',
      'device.approve',
    ],
    [
      'ade-device-detail',
      '/devices/automated/:recordId',
      'Enrolment',
      false,
      'ade-devices',
      'fleet.read',
    ],
    [
      'mdm-onboarding',
      '/settings/mdm-onboarding',
      'Settings',
      false,
      'settings-setup',
      'device.approve',
    ],
    [
      'mdm-baseline',
      '/compliance/macos-baseline',
      'Compliance',
      false,
      'mdm-baseline',
      'endpoint-secrets.manage',
    ],
    [
      'mdm-service-certificates',
      '/settings/service-certificates',
      'Settings',
      false,
      'settings-setup',
      'endpoint-secrets.manage',
    ],
    [
      'apps-books-setup',
      '/settings/apps-and-books',
      'Settings',
      false,
      'settings-setup',
      'device.approve',
    ],
    [
      'mdm-apps-catalogue',
      '/library/apps',
      'Software',
      false,
      'mdm-apps-catalogue',
      'fleet.read',
    ],
  ]
  const nonNavigableRouteIDs = new Set([
    'fleet-group-detail',
    'fleet-group-assigned',
    'fleet-group-history',
    'fleet-device',
    'fleet-device-effective-policy',
    'fleet-device-effective-configuration',
    'package-detail',
    'operation-detail',
    'release-detail',
    'policy-revision',
    'mdm-cohorts',
    'mdm-configuration-new',
    'mdm-configuration-detail',
    'mdm-configuration-edit',
    // Reached from Configuration's Declaration diagnostics link.
    'mdm-declarations',
    'mdm-posture-device',
    'mdm-profiles',
    'mdm-enrolment-detail',
    'ade-profiles',
    'ade-device-detail',
    // Reached from their Settings > Setup connector row.
    'mdm-onboarding',
    'mdm-service-certificates',
    'apps-books-setup',
  ])

  for (const [id, path, section, rail, tab, capability] of routes) {
    const escapedPath = path.replace(/[\\/]/g, '\\$&')
    const navigation = !nonNavigableRouteIDs.has(id)
    const escapedCapability =
      capability === null ? 'null' : `'${capability.replace('.', '\\.')}'`
    assert.match(
      manifest,
      new RegExp(
        `id: '${id}', path: '${escapedPath}', testPath: '[^']+', label: '[^']+', navigation: ${navigation}, section: '${section}', rail: ${rail}, tab: ${tab === null ? 'null' : `'${tab}'`}, capability: ${escapedCapability}`,
      ),
    )
  }

  assert.equal((manifest.match(/rail: true/g) ?? []).length, 8)
  for (const section of [
    'Overview',
    'Devices',
    'Enrolment',
    'Library',
    'Software',
    'Compliance',
    'Activity',
    'Settings',
  ]) {
    assert.match(manifest, new RegExp(`'${section}'`))
  }
  assert.match(navigation, /tabIsActive\(tab, activeRoute\)/)
  assert.match(
    navigation,
    /console-navigation__tab-link console-navigation__tab-link--active/,
  )
})

test('command analytics has an in-page entry under its active capability-aware section', () => {
  const markup = renderNavigation('/activity/command-analytics')
  const rail = shellNavigation('/activity/command-analytics', () => true)
  const tabs = markup.match(
    /<nav class="console-navigation__tabs"[\s\S]*?<\/nav>/,
  )?.[0]

  assert.ok(tabs)
  assert.equal(rail.length, 7)
  assert.deepEqual(
    rail
      .filter((entry) => entry.active)
      .map((entry) => [entry.label, entry.href]),
    [['Activity', '/activity']],
  )
  assert.equal(
    (tabs.match(/console-navigation__tab-link--active/g) ?? []).length,
    1,
  )
  assert.match(
    tabs,
    /<a(?=[^>]*class="[^"]*console-navigation__tab-link--active[^"]*")(?=[^>]*href="\/activity\/command-analytics")[^>]*>(?:(?!<\/a>)[\s\S])*Command analytics<\/a>/,
  )

  const commandsOnly = renderNavigation('/activity/command-analytics', [
    'commands.read',
  ])
  assert.match(
    commandsOnly,
    /href="\/activity\/command-analytics"[^>]*>Command analytics<\/a>/,
  )
  assert.doesNotMatch(commandsOnly, /href="\/activity\/releases"/)
})

test('commands UI marks package targets as required only for target-bearing subcommands', async () => {
  const page = await readFile(
    new URL('./CommandsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(page, /new Set\(\['info', 'deps', 'uses'\]\)/)
  assert.match(page, /<EntityPicker[\s\S]*?id="commands-package"/)
  assert.match(page, /validatePackageIdentifier/)
  assert.doesNotMatch(page, /Endpoint IDs \(comma separated\)/)
  assert.match(page, /This command does not accept a package target/)
})

test('commands UI has the closed read-only vocabulary and a narrow API client contract', async () => {
  const page = await readFile(
    new URL('./CommandsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    page,
    /\[\s*'config',\s*'doctor',\s*'info',\s*'leaves',\s*'list',\s*'outdated',\s*'search',\s*'services',\s*'deps',\s*'uses',?\s*\]/,
  )
  assert.match(
    page,
    /Pick<\s*OwnerApiClient,\s*'listCommands' \| 'createCommand'\s*>/,
  )
  assert.match(
    page,
    /Output was truncated; it is not the complete command output/,
  )
  assert.match(
    page,
    /<pre>\s*<code>\{selected\.output \?\? ''\}<\/code>\s*<\/pre>/,
  )
})

test('a command page names the devices that failed without a result', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const id = '7f2f8d4e-2c39-4c3b-9d2e-0b8a1c6b5a01'
  const failures = [{ endpointId: id, reason: 'attempts-exhausted' }]
  const item = {
    id,
    subcommand: 'list',
    targetEndpointIds: [id],
    results: [],
    failures,
  }
  const client = createOwnerApiClient({
    cookies: () => `__Host-brewmdm-csrf=${'a'.repeat(43)}`,
    fetch: async () =>
      new Response(JSON.stringify({ items: [item] }), {
        headers: { 'content-type': 'application/json' },
      }),
  })
  assert.deepEqual((await client.listCommands()).items[0].failures, failures)
})
