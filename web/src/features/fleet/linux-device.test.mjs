import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createMemoryRouter, MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import ubuntuFacts from './ubuntu-device-facts.fixture.json' with { type: 'json' }

// Shaped like the protocol's Linux device-facts v3 vector and the owner device
// read.
const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
test.after(() => server.close())
const load = (path) => server.ssrLoadModule(path)
const { createOwnerApiClient } = await load('/src/admin-api.ts')
const { mergeAllDevices } = await load(
  '/src/features/fleet/all-devices-model.ts',
)
const { allDevicesCellText, fleetDeviceFactsLabel } = await load(
  '/src/features/fleet/FleetPage.tsx',
)
const { consoleRoutes } = await load('/src/app/route-manifest.ts')
const { DeviceDetailTabContents } = await load(
  '/src/features/fleet/DeviceDetailPage.tsx',
)
const { agentDeviceRecordModel } = await load(
  '/src/features/fleet/device-detail-record-model.tsx',
)
const { LinuxInventorySummary } = await load(
  '/src/features/fleet/device-detail-inventory-panels.tsx',
)

const { DevicesBulkBar } = await load('/src/features/fleet/device-bulk-bar.tsx')

const deviceId = '11111111-1111-4111-8111-111111111111'

const linuxFacts = {
  hashRevision: 'brewmdm.device-facts/v3',
  platform: 'linux',
  collectedAt: '2026-11-30T12:00:00Z',
  operatingSystem: {
    name: 'Linux',
    distributionId: 'debian',
    version: '13',
    kernelRelease: '6.12.57+deb13-arm64',
  },
  hardware: {
    modelIdentifier: 'Example Virtual Machine',
    marketingName: null,
    architecture: 'arm64',
    chip: 'Example CPU',
    physicalMemoryBytes: 8589934592,
    storageCapacityBytes: 107374182400,
    storageFreeBytes: 60000000000,
    serialNumber: null,
  },
  runtime: {
    uptimeSeconds: 3600,
    lastBootAt: '2026-11-30T11:00:00Z',
    locale: 'en_GB',
    timeZone: 'Europe/London',
  },
  security: {
    uefiSecureBoot: 'enabled',
    kernelLockdown: 'integrity',
    selinux: 'not-active',
    appArmor: 'enabled',
    rootVolumeEncryption: 'dm-crypt',
  },
}

function readFacts(facts) {
  return createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test',
    fetch: async () =>
      Response.json({
        deviceId,
        observationId: '22222222-2222-4222-8222-222222222222',
        collectedAt: '2026-11-30T12:00:00Z',
        acceptedAt: '2026-11-30T12:00:01Z',
        facts,
      }),
  }).getDeviceFacts(deviceId)
}

test('the facts read accepts the Linux record and refuses Apple members on it', async () => {
  assert.deepEqual((await readFacts(linuxFacts)).facts, linuxFacts)
  for (const [name, facts] of Object.entries({
    serial: {
      ...linuxFacts,
      hardware: { ...linuxFacts.hardware, serialNumber: 'SERIAL' },
    },
    profiles: { ...linuxFacts, configurationProfiles: [] },
    revision: { ...linuxFacts, hashRevision: 'brewmdm.device-facts/v4' },
    security: {
      ...linuxFacts,
      security: { ...linuxFacts.security, selinux: 'off' },
    },
  }))
    await assert.rejects(readFacts(facts), name)
})

test('the facts read binds an Ubuntu assessment to the right Linux revision, release and observation', async () => {
  assert.deepEqual((await readFacts(ubuntuFacts)).facts, ubuntuFacts)
  const { ubuntuSecurityUpdates: report, ...base } = ubuntuFacts
  const invalid = (name, facts) =>
    assert.rejects(
      readFacts(facts),
      (error) => error.cause?.kind === 'invalid-response',
      name,
    )
  for (const [name, facts] of Object.entries({
    missing: base,
    revision: { ...ubuntuFacts, hashRevision: 'brewmdm.device-facts/v3' },
    platform: { ...ubuntuFacts, platform: 'macos' },
    distribution: {
      ...ubuntuFacts,
      operatingSystem: { ...base.operatingSystem, distributionId: 'debian' },
    },
    release: {
      ...ubuntuFacts,
      operatingSystem: { ...base.operatingSystem, version: '22.04' },
    },
    mismatchedCollection: {
      ...ubuntuFacts,
      collectedAt: '2026-11-30T12:00:01Z',
    },
  }))
    await invalid(name, facts)
  const [row, second] = report.updates
  for (const [name, assessment] of Object.entries({
    staleWithRows: { state: 'stale', updates: [] },
    unavailableWithRows: { ...report, state: 'unavailable' },
    unknown: { ...report, state: 'unknown' },
    missingRows: { ...report, updates: undefined },
    invalidDay: { ...report, indexExpiresAt: '2026-11-31T11:58:30Z' },
    fractional: { ...report, observedAt: '2026-11-30T11:58:30.000Z' },
    future: { ...report, observedAt: '2026-11-30T12:00:01Z' },
    tooOld: { ...report, observedAt: '2026-11-30T04:00:00Z' },
    expired: { ...report, indexExpiresAt: base.collectedAt },
    longLifetime: { ...report, indexExpiresAt: '2026-12-30T12:00:00Z' },
    duplicate: { ...report, updates: [row, { ...row, eligibility: 'held' }] },
    excessive: {
      ...report,
      updates: Array.from({ length: 4096 }, (_, i) => ({
        ...row,
        name: 'example-' + i,
      })),
    },
  }))
    await invalid(name, { ...base, ubuntuSecurityUpdates: assessment })
  for (const [name, patch] of Object.entries({
    unexpected: { extra: 'field' },
    name: { name: 'example:amd64' },
    architecture: { architecture: 'x86_64' },
    version: { installed: '1 2' },
    unchanged: { candidate: second.installed },
    overlong: { candidate: '1'.repeat(4096) },
    eligibility: { eligibility: 'unknown' },
  }))
    await invalid(name, {
      ...base,
      ubuntuSecurityUpdates: {
        ...report,
        updates: [row, { ...second, ...patch }],
      },
    })
})

function workspace(platform) {
  return {
    device: {
      id: deviceId,
      name: platform === 'linux' ? 'build-host' : 'Studio Mac',
      placement: 'Studio',
      platform,
      liveness: 'current',
      lastSeenAt: '2026-11-22T10:00:00Z',
      authorityStatus: 'active',
      enrollmentApprovalSource: 'preauthorized',
      endpointUpdateVariant: 'production',
      createdAt: '2026-11-01T10:00:00Z',
      revokedAt: null,
      retiredAt: null,
      retiredByOwnerUserId: null,
      sourceVersions: {
        agentVersion: '1.2.3',
        homebrewVersion: '5.0.0',
        workbrewVersion: null,
      },
      facts: null,
      mdmEnrolment: null,
    },
    compliance: { status: 'not-evaluated' },
  }
}

const enrolment = (platform, modelFamily) => ({
  enrolmentId: `33333333-3333-4333-8333-${modelFamily === 'iPad' ? '4' : '5'}33333333333`,
  platform,
  modelFamily,
  osVersion: '26.1',
  state: 'active',
  lastSeenAt: '2026-11-22T10:00:00Z',
  createdAt: '2026-11-01T10:00:00Z',
  supervised: true,
  serialNumber: `SERIAL-${modelFamily}`,
})

const rows = mergeAllDevices({
  agents: [
    workspace('linux').device,
    {
      ...workspace('macos').device,
      id: '44444444-4444-4444-8444-444444444444',
    },
  ],
  mdm: [enrolment('ios', 'iPhone'), enrolment('ios', 'iPad')],
  ade: [],
  compliance: null,
  groups: null,
})
const cells = (platform, keys) =>
  keys.map((key) =>
    allDevicesCellText(
      rows.find((row) => row.platformValue === platform),
      key,
    ),
  )

test('the list shows Linux with Apple-only columns not applicable and leaves Mac, iPhone and iPad alone', () => {
  const appleColumns = [
    'platform',
    'mdmEnrolment',
    'supervision',
    'serialNumber',
    'endpointUpdateVariant',
    'updateRing',
  ]
  assert.deepEqual(cells('linux', appleColumns), [
    'Linux',
    'Not applicable',
    'Not applicable',
    'Not applicable',
    'Not applicable',
    'Not applicable',
  ])
  const mac = cells('macos', appleColumns)
  assert.equal(mac[0], 'macOS')
  assert.equal(mac[3], 'Not reported')
  assert.equal(mac[4], 'production')
  assert.equal(mac[5], 'Not reported')
  assert.ok(!mac.includes('Not applicable'))
  for (const [platform, label, family] of [
    ['ios', 'iOS', 'iPhone'],
    ['ipados', 'iPadOS', 'iPad'],
  ])
    assert.deepEqual(
      cells(platform, ['platform', 'supervision', 'serialNumber']),
      [label, 'Supervised', `SERIAL-${family}`],
    )
})

test('the Linux list row opens the device record route', () => {
  const { href } = rows.find((row) => row.platformValue === 'linux')
  const router = createMemoryRouter(
    consoleRoutes.map(({ id, path }) => ({ id, path })),
    { initialEntries: [href] },
  )
  try {
    assert.equal(router.state.matches.at(-1)?.route.id, 'fleet-device')
  } finally {
    router.dispose()
  }
})

test('the Linux attributes tab explains missing access to operator records', () => {
  const markup = renderToStaticMarkup(
    DeviceDetailTabContents({
      workspace: workspace('linux'),
      selectedTab: 'attributes',
      hasCapability: () => false,
      onRefresh: async () => {},
    }),
  )
  assert.match(markup, /Your role cannot read device records and files/)
})

function panels(platform, selectedTab) {
  const names = new Set()
  const visit = (node) => {
    if (Array.isArray(node)) return node.forEach(visit)
    if (node === null || typeof node !== 'object') return
    if (typeof node.type === 'function') names.add(node.type.name)
    visit(node.props?.children)
  }
  visit(
    DeviceDetailTabContents({
      workspace: workspace(platform),
      selectedTab,
      hasCapability: () => true,
      onRefresh: async () => {},
    }),
  )
  return names
}

test('the Linux record leaves out panels for MDM, Apple state and agent updates, and a Mac keeps them', () => {
  const appleOnly = {
    software: ['PackageAdoptionSection', 'DeviceUpdateStatus'],
    configuration: [
      'MDMConfiguration',
      'DeviceDeclarationsTab',
      'SecurityBaselinePanel',
    ],
    compliance: ['ADEPanel', 'MDMDevicePanel', 'DevicePostureSection'],
    activity: [
      'DeviceNoticePanel',
      'AgentMDMCommandHistory',
      'DeviceScriptRunsSection',
    ],
    attributes: [
      'DeviceAttributeObservations',
      'DiagnosticsLevelsPanel',
      'DeviceLogStreamPanel',
    ],
  }
  for (const [tab, expected] of Object.entries(appleOnly)) {
    const linux = panels('linux', tab)
    const mac = panels('macos', tab)
    for (const name of expected) {
      assert.ok(mac.has(name), `Mac ${tab} ${name}`)
      assert.ok(!linux.has(name), `Linux ${tab} ${name}`)
    }
  }
  assert.ok(panels('linux', 'inventory').has('DeviceFactsPanel'))
  assert.ok(panels('linux', 'software').has('InventorySection'))
  assert.ok(panels('linux', 'compliance').has('ComplianceSection'))
  assert.equal(
    agentDeviceRecordModel(workspace('linux'), null).subtitle,
    'Studio',
  )
  assert.equal(
    agentDeviceRecordModel(workspace('macos'), null).subtitle,
    'Studio · Model not reported',
  )
})

test('the Linux package list names its taps and says the metadata age is not reported', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(LinuxInventorySummary, {
        inventory: {
          collectedAt: '2026-11-30T12:00:00Z',
          items: [
            { tap: 'homebrew/core' },
            { tap: 'example/tools' },
            { tap: 'homebrew/core' },
            { tap: null },
          ],
        },
      }),
    ),
  )
  assert.match(markup, /example\/tools, homebrew\/core\./)
  assert.match(markup, /age is not reported/)
})

test('the bulk bar offers no operation for a Linux selection', () => {
  const render = (platform) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(DevicesBulkBar, {
          rows: rows.filter((row) => row.platformValue === platform),
          hasCapability: (capability) => capability === 'operations.create',
          api: {},
          groupsAPI: {},
          groups: [],
          mdmTargetCache: new Map(),
        }),
      ),
    )
  assert.doesNotMatch(render('linux'), /Run operation/)
  assert.match(render('macos'), /Run operation/)
})

const summary = {
  observationId: '22222222-2222-4222-8222-222222222222',
  collectedAt: '2026-11-30T12:00:00Z',
  acceptedAt: '2026-11-30T12:00:01Z',
  status: 'current',
  osVersion: '13',
  osBuild: '',
  modelIdentifier: null,
  marketingName: null,
  architecture: 'arm64',
  serialNumber: null,
  distributionId: 'debian',
}

test('a Linux summary is labelled by distribution and version, with no build', () => {
  assert.equal(fleetDeviceFactsLabel('linux', summary), 'debian 13')
  assert.equal(
    fleetDeviceFactsLabel('linux', {
      ...summary,
      distributionId: null,
      osVersion: '',
    }),
    'Linux',
  )
})
