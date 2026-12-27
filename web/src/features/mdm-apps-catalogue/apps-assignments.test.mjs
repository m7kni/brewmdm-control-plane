import assert from 'node:assert/strict'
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
const api = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/apps-catalogue-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/AppsCataloguePage.tsx',
)
const { AssignmentDeviceLicenceRows } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/AssignmentDeviceLicences.tsx',
)
const { directUpdateReach, groupUpdateReach } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/AutomaticUpdatesSelect.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { ManagementAppAdvice } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/ManagementAppAdvice.tsx',
)
const { DeviceAppInstallRows, appAssetHref } = await server.ssrLoadModule(
  '/src/features/mdm-apps-catalogue/DeviceAppInstalls.tsx',
)
const {
  createAppsCatalogueAPI,
  parseAppsAssignmentRead,
  assignmentFor,
  parseDeviceInstalls,
} = api
const {
  AppsCatalogueObservation,
  AssetDetails,
  assetFromSearchParams,
  licenceCountsText,
  recordedAsset,
  visibleAssets,
} = page

const unit = 'abf603d3-3d1c-4902-aa11-e07852d95653'
const alpha = '33333333-3333-4333-8333-333333333333'
const beta = '44444444-4444-4444-8444-444444444444'
const wire = {
  asOf: '2026-11-28T09:00:00Z',
  items: [
    {
      unitId: unit,
      adamId: 'opaque-id',
      pricingParam: 'STDQ',
      groups: [
        {
          groupId: alpha,
          installMode: 'required',
          assignedAt: '2026-11-27T09:00:00Z',
          removeOnUnassign: false,
          removeOnUnenrol: false,
          automaticUpdates: 'always-on',
        },
        {
          groupId: beta,
          installMode: 'required',
          assignedAt: '2026-11-27T10:00:00Z',
          removeOnUnassign: false,
          removeOnUnenrol: false,
          automaticUpdates: 'always-on',
        },
      ],
      counts: { deployed: 3, pending: 4, failed: 1 },
    },
  ],
}
const directory = {
  kind: 'loaded',
  directory: {
    complete: true,
    groups: [
      { id: alpha, name: 'Design Macs' },
      { id: beta, name: 'Finance Macs' },
    ],
  },
}

test('the assignment read keeps the exact counts the ledger reported', () => {
  const read = parseAppsAssignmentRead(wire)
  assert.deepEqual(assignmentFor(read, wire.items[0]).counts, {
    deployed: 3,
    pending: 4,
    failed: 1,
  })
  assert.equal(
    licenceCountsText(assignmentFor(read, wire.items[0]).counts),
    '3 deployed, 4 pending, 1 failed',
  )
})

test('an asset the server does not list has no groups and zero counts, not unknown ones', () => {
  const read = parseAppsAssignmentRead(wire)
  const other = assignmentFor(read, {
    unitId: unit,
    adamId: 'opaque-id',
    pricingParam: 'PLUS',
  })
  assert.deepEqual(other.groups, [])
  assert.equal(
    licenceCountsText(other.counts),
    '0 deployed, 0 pending, 0 failed',
  )
  // A read that failed is unknown, never zero.
  assert.equal(assignmentFor(null, wire.items[0]), null)
  assert.equal(licenceCountsText(undefined), 'Unavailable')
})

test('the assignment parser rejects drift, negative counts and repeated assets', () => {
  const mutations = [
    (v) => (v.extra = 1),
    (v) => (v.items[0].counts.deployed = -1),
    (v) => (v.items[0].counts.extra = 1),
    (v) => delete v.items[0].counts.failed,
    (v) => (v.items[0].groups[0].installMode = 'Optional'),
    (v) => (v.items[0].groups[0].removeOnUnassign = 'false'),
    (v) => (v.items[0].groups[0].removeOnUnenrol = 'false'),
    (v) => (v.items[0].groups[0].automaticUpdates = 'AlwaysOn'),
    (v) => (v.items[0].groups[0].groupId = 'not-a-uuid'),
    (v) => (v.items[0].groups[1].groupId = alpha),
    (v) => v.items.push(structuredClone(v.items[0])),
    (v) => (v.items[0].adamId = ''),
  ]
  for (const mutate of mutations) {
    const invalid = structuredClone(wire)
    mutate(invalid)
    assert.throws(() => parseAppsAssignmentRead(invalid))
  }
})

test('the API reads assignments and writes the exact groups for one asset', async () => {
  const reads = []
  const writes = []
  const client = createAppsCatalogueAPI(
    async (path) => {
      reads.push(path)
      return wire
    },
    async (path, body) => {
      writes.push([path, body])
    },
  )
  assert.deepEqual(await client.readAssignments(), wire)
  await client.replaceAssignment(
    {
      unitId: unit,
      adamId: 'opaque-id',
      pricingParam: 'STDQ',
      extra: 'dropped',
    },
    [alpha],
  )
  await client.replaceAssignment(
    { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' },
    [],
  )
  assert.deepEqual(reads, ['/api/v1/mdm/apps-catalogue/assignments'])
  assert.deepEqual(writes, [
    [
      '/api/v1/mdm/apps-catalogue/assignments',
      {
        unitId: unit,
        adamId: 'opaque-id',
        pricingParam: 'STDQ',
        groupIds: [alpha],
      },
    ],
    [
      '/api/v1/mdm/apps-catalogue/assignments',
      { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ', groupIds: [] },
    ],
  ])
})

test('group removal choices round-trip independently, including an explicit reset', async () => {
  const saved = structuredClone(wire)
  saved.items[0].groups[1].removeOnUnassign = true
  saved.items[0].groups[0].removeOnUnenrol = true
  const writes = []
  const asset = { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' }
  const client = createAppsCatalogueAPI(
    async () => saved,
    async (_path, body) => writes.push(body),
  )
  const read = await client.readAssignments()
  assert.deepEqual(
    read.items[0].groups.map(
      ({ groupId, removeOnUnassign, removeOnUnenrol }) => [
        groupId,
        removeOnUnassign,
        removeOnUnenrol,
      ],
    ),
    [
      [alpha, false, true],
      [beta, true, false],
    ],
  )
  await client.replaceAssignment(asset, [alpha, beta], undefined, undefined, [
    beta,
  ])
  await client.replaceAssignment(
    asset,
    [alpha, beta],
    undefined,
    undefined,
    undefined,
    [alpha],
  )
  await client.replaceAssignment(
    asset,
    [alpha, beta],
    undefined,
    undefined,
    undefined,
    [],
  )
  assert.deepEqual(writes, [
    { ...asset, groupIds: [alpha, beta], removeOnUnassignGroupIds: [beta] },
    { ...asset, groupIds: [alpha, beta], removeOnUnenrolGroupIds: [alpha] },
    { ...asset, groupIds: [alpha, beta], removeOnUnenrolGroupIds: [] },
  ])
  const markup = render(
    createElement(AssetDetails, {
      asset,
      assignments: {
        read,
        directory,
        canEdit: true,
        canRemove: true,
        onOpen: () => {},
      },
      api: client,
      onSaved: () => {},
    }),
  )
  const removalControls =
    markup.match(
      /<legend[^>]*>Remove when unassigned<\/legend>(.*?)<\/fieldset>/su,
    )?.[1] ?? ''
  assert.match(removalControls, /<input type="checkbox"\/>Design Macs/u)
  assert.match(
    removalControls,
    /<input type="checkbox" checked=""\/>Finance Macs/u,
  )
})

test('automatic updates are chosen per group and say what they do not change', async () => {
  const saved = structuredClone(wire)
  saved.items[0].groups[1].automaticUpdates = 'always-off'
  const writes = []
  const asset = { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' }
  const client = createAppsCatalogueAPI(
    async () => saved,
    async (_path, body) => writes.push(body),
  )
  const save = (updates) =>
    client.replaceAssignment(
      asset,
      [alpha, beta],
      undefined,
      undefined,
      undefined,
      undefined,
      undefined,
      updates,
    )
  await save(new Map())
  await save(new Map([[alpha, 'store-settings']]))
  assert.deepEqual(writes, [
    { ...asset, groupIds: [alpha, beta] },
    {
      ...asset,
      groupIds: [alpha, beta],
      groupAutomaticUpdates: [
        { groupId: alpha, automaticUpdates: 'store-settings' },
      ],
    },
  ])
  const markup = render(
    createElement(AssetDetails, {
      asset,
      assignments: {
        read: await client.readAssignments(),
        directory,
        canEdit: true,
        onOpen: () => {},
      },
      api: client,
      onSaved: () => {},
    }),
  )
  const chosen = (group) =>
    new RegExp(
      `<label>${group}<.*?<option value="([^"]+)" selected=""`,
      'su',
    ).exec(markup)?.[1]
  assert.equal(chosen('Design Macs'), 'always-on')
  assert.equal(chosen('Finance Macs'), 'always-off')
  assert.match(markup, /Devices that already have the app get the change/u)
})

test('installed apps bound what a changed automatic update choice reaches', async () => {
  const counts = {
    devices: 9,
    alwaysOn: 6,
    groups: [
      { groupId: alpha, devices: 4, alwaysOn: 3 },
      { groupId: beta, devices: 6, alwaysOn: 6 },
    ],
  }
  const page = { asOf: wire.asOf, devices: [], nextAfter: null }
  const read = async (installedApps) =>
    (
      await createAppsCatalogueAPI(async () => ({
        ...page,
        installedApps,
      })).readAssignmentDevices(
        { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' },
        null,
      )
    ).installedApps
  const installed = await read(counts)
  const reach = (...choices) => groupUpdateReach(installed, new Map(choices))
  assert.equal(reach([alpha, 'always-on']), 1)
  assert.equal(reach([beta, 'always-on']), 0)
  assert.equal(reach([alpha, 'always-off']), 4)
  assert.equal(reach([alpha, 'always-off'], [beta, 'store-settings']), 9)
  assert.equal(reach([unit, 'always-on']), 3, 'a new group has no count yet')
  assert.equal(directUpdateReach(installed, 'always-on', 'always-on'), 0)
  assert.equal(directUpdateReach(installed, null, 'always-on'), 3)
  assert.equal(directUpdateReach(installed, 'always-on', 'always-off'), 9)
  await assert.rejects(read(undefined))
  await assert.rejects(read({ devices: 1, alwaysOn: 2 }))
})

const ownership = {
  state: 'code-owned',
  resourceKey: 'office-notes',
  sourceRevision: 'a'.repeat(40),
  bundleDigest: 'b'.repeat(64),
  receiptId: '11111111-1111-4111-8111-111111111111',
  tokenId: '22222222-2222-4222-8222-222222222222',
  lastApply: '2026-01-01T12:00:00Z',
  drift: 'in-sync',
  version: 1,
}

test('a group that Git assigns is read-only with its reason, and the other groups are not', () => {
  const assignment = structuredClone(wire)
  const [item] = assignment.items
  const owned = item.groups.find(({ groupId }) => groupId === alpha)
  Object.assign(owned, {
    ownership,
    ownedAssignmentId: '33333333-3333-4333-8333-333333333333',
  })
  const show = (value) =>
    render(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: [],
        },
        createElement(AssetDetails, {
          asset: {
            unitId: item.unitId,
            adamId: item.adamId,
            pricingParam: item.pricingParam,
          },
          assignments: {
            read: parseAppsAssignmentRead(value),
            directory,
            canEdit: true,
            onOpen: () => {},
          },
          api: createAppsCatalogueAPI(async () => value),
          onSaved: () => {},
        }),
      ),
    )
  const markup = show(assignment)
  const groups =
    markup.match(
      /<legend[^>]*>Assigned groups<\/legend>(.*?)<\/fieldset>/su,
    )?.[1] ?? ''
  assert.match(
    groups,
    /<input type="checkbox" disabled="" checked=""\/>Design Macs \(managed in Git\)/u,
  )
  assert.match(groups, /<input type="checkbox" checked=""\/>Finance Macs</u)
  assert.match(markup, /Managed in code\./u)
  assert.match(markup, /review a fresh plan before applying changes/u)
  assert.match(markup, /Suspend code ownership/u)
  assert.match(markup, /<select[^>]* disabled=""/u)
  owned.ownership = { ...ownership, state: 'suspended', drift: 'suspended' }
  assert.doesNotMatch(show(assignment), /managed in Git/u)
  delete owned.ownedAssignmentId
  assert.throws(() => parseAppsAssignmentRead(assignment))
})

test('device licensing sends explicit intent and keeps failures separate from Apple evidence', async () => {
  const assignment = structuredClone(wire)
  assignment.items[0].allocateDeviceLicences = true
  const devices = {
    asOf: wire.asOf,
    devices: [
      {
        enrolmentId: alpha,
        licence: 'unrecorded',
        licenceAt: null,
        request: null,
        licenceAutomation: 'location-unavailable',
        install: null,
      },
    ],
    nextAfter: null,
    installedApps: { devices: 0, alwaysOn: 0 },
  }
  const writes = []
  const client = createAppsCatalogueAPI(
    async (url) => (url.includes('/devices?') ? devices : assignment),
    async (_url, body) => writes.push(body),
  )
  const asset = assignment.items[0]
  assert.equal(
    (await client.readAssignments()).items[0].allocateDeviceLicences,
    true,
  )
  await client.replaceAssignment(asset, [alpha], false, 'optional')
  assert.deepEqual(writes, [
    {
      unitId: unit,
      adamId: asset.adamId,
      pricingParam: 'STDQ',
      groupIds: [alpha],
      allocateDeviceLicences: false,
      installMode: 'optional',
    },
  ])
  const parsed = () => ({
    ...devices,
    installedApps: { ...devices.installedApps, groups: new Map() },
  })
  assert.deepEqual(await client.readAssignmentDevices(asset, null), parsed())
  devices.devices[0].licenceAutomation = 'managed-account-pending'
  assert.deepEqual(await client.readAssignmentDevices(asset, null), parsed())
  for (const outcome of ['management-app-only', 'installed']) {
    devices.devices[0].licenceAutomation = outcome
    await assert.rejects(() => client.readAssignmentDevices(asset, null))
  }
})

test('managed app removals preserve device outcomes and require a blocker for a refusal', async () => {
  const path = '/api/v1/mdm/apps-catalogue/removals'
  const input = {
    targetId: alpha,
    targetKind: 'group',
    bundleIdentifier: 'com.example.fixture-app',
  }
  const receipt = { requestId: unit, checksQueued: 2, skipped: 1 }
  const preview = { confirmation: 'a'.repeat(64), enrolmentIds: [alpha, beta] }
  let currentPreview = preview
  const posts = []
  let rows = [
    { enrolmentId: alpha, state: 'acknowledged', blocker: null },
    {
      enrolmentId: beta,
      state: 'blocked',
      blocker: 'A required assignment covers this device.',
    },
  ]
  const client = createAppsCatalogueAPI(
    async (url) => {
      assert.equal(url, `${path}/${unit}`)
      return rows
    },
    undefined,
    async (url, body, status) => {
      assert.equal(url, path)
      posts.push([body, status])
      return status === 200 ? currentPreview : receipt
    },
  )
  assert.deepEqual(await client.previewRemoval(input), preview)
  assert.deepEqual(
    await client.requestRemoval(input, preview.confirmation),
    receipt,
  )
  assert.deepEqual(posts, [
    [input, 200],
    [{ ...input, confirmation: preview.confirmation }, 202],
  ])
  currentPreview = { ...preview, enrolmentIds: [alpha, alpha] }
  await assert.rejects(() => client.previewRemoval(input))
  currentPreview = { ...preview, enrolmentIds: [beta] }
  await assert.rejects(() =>
    client.previewRemoval({ ...input, targetKind: 'enrolment' }),
  )
  assert.deepEqual(await client.readRemoval(unit), rows)
  rows = [{ ...rows[1], blocker: null }]
  await assert.rejects(() => client.readRemoval(unit))
})

const catalogue = {
  status: 'registered',
  asOf: '2026-11-28T09:00:00Z',
  iosApps: [],
  libraries: [
    {
      unitId: unit,
      asset: {
        coverage: 'partial',
        latestAttempt: { outcome: 'recorded', at: '2026-11-28T08:00:00Z' },
        snapshot: {
          observationId: '55555555-5555-4555-8555-555555555555',
          recordedAt: '2026-11-28T08:00:00Z',
          source: {
            libraryUid: 'fixture-library',
            selection: 'finite',
            pageIndex: 0,
            nextPageIndex: null,
            totalPages: 1,
            size: 2,
            versionId: 'fixture-version',
          },
          rows: ['STDQ', 'PLUS'].map((pricingParam) => ({
            adamId: 'opaque-id',
            pricingParam,
            bundleIdentifier: null,
            productType: 'App',
            deviceAssignable: true,
            revocable: true,
            supportedPlatforms: ['macOS'],
            iosQualified: false,
            assignedCount: 1,
            licences: {
              kind: 'finite',
              availableCount: 1,
              totalCount: 2,
              retiredCount: 0,
            },
          })),
        },
      },
      metadata: { coverage: 'missing', latestAttempt: null, snapshot: null },
    },
  ],
}

const render = (element) =>
  renderToStaticMarkup(createElement(MemoryRouter, null, element))

test('licence evidence distinguishes a pending Apple request from an allocation', async () => {
  const devices = {
    asOf: wire.asOf,
    devices: [
      {
        enrolmentId: alpha,
        licence: 'unrecorded',
        licenceAt: null,
        request: { operation: 'ASSOCIATE', state: 'pending', at: wire.asOf },
        install: {
          installMode: 'Required',
          state: 'awaiting-licence',
          reason: null,
          bundleIdentifier: 'com.example.fixture',
          at: wire.asOf,
        },
      },
      {
        enrolmentId: beta,
        licence: 'identity-ambiguous',
        licenceAt: null,
        request: null,
        install: null,
      },
    ],
    nextAfter: beta,
    installedApps: { devices: 0, alwaysOn: 0 },
  }
  const client = createAppsCatalogueAPI(async (path) => {
    const request = new URL(path, 'https://console.example.test')
    assert.equal(
      request.pathname,
      '/api/v1/mdm/apps-catalogue/assignments/devices',
    )
    assert.deepEqual(Object.fromEntries(request.searchParams), {
      unitId: unit,
      adamId: 'opaque-id',
      pricingParam: 'PLUS',
      after: unit,
    })
    return devices
  })
  const page = await client.readAssignmentDevices(
    { unitId: unit, adamId: 'opaque-id', pricingParam: 'PLUS' },
    unit,
  )
  const markup = render(createElement(AssignmentDeviceLicenceRows, { page }))
  assert.match(markup, /Allocation: Acceptance recorded/u)
  assert.match(markup, /Install: Waiting for a licence/u)
  assert.match(markup, /com\.example\.fixture/u)
  assert.match(markup, /No licence confirmation recorded/u)
  assert.match(markup, /Device serial shared by multiple active channels/u)
  assert.doesNotMatch(markup, /Licence assignment recorded/u)
  devices.devices[1].request = devices.devices[0].request
  await assert.rejects(() =>
    client.readAssignmentDevices(
      { unitId: unit, adamId: 'opaque-id', pricingParam: 'PLUS' },
      unit,
    ),
  )
})

test('a declared app shows what the device reported for its declaration', async () => {
  const install = (state, reason) => ({
    installMode: 'Optional',
    state,
    reason,
    bundleIdentifier: 'com.example.fixture',
    at: wire.asOf,
  })
  const devices = {
    asOf: wire.asOf,
    devices: [
      {
        enrolmentId: alpha,
        licence: 'assigned',
        licenceAt: wire.asOf,
        request: null,
        install: install('declaration-reported', 'downloading'),
      },
      {
        enrolmentId: beta,
        licence: 'assigned',
        licenceAt: wire.asOf,
        request: null,
        install: install('installed', null),
      },
    ],
    nextAfter: null,
    installedApps: { devices: 0, alwaysOn: 0 },
  }
  const client = createAppsCatalogueAPI(async () => devices)
  const read = () =>
    client.readAssignmentDevices(
      { unitId: unit, adamId: 'opaque-id', pricingParam: 'PLUS' },
      null,
    )
  const markup = render(
    createElement(AssignmentDeviceLicenceRows, { page: await read() }),
  )
  assert.match(markup, /Install: Device reports the app \(downloading\)/u)
  assert.match(
    markup,
    /Install: Installed and managed, reported by the device/u,
  )
  devices.devices[0].install = install('declaration-reported', 'optional')
  devices.devices[1].install = install(
    'declaration-reported',
    'prompting-for-management',
  )
  const pending = render(
    createElement(AssignmentDeviceLicenceRows, { page: await read() }),
  )
  assert.match(pending, /Optional offer reported.*installation unconfirmed/u)
  assert.match(pending, /Waiting for the person.*manage the existing app/u)
  assert.doesNotMatch(pending, /Installed and managed/u)
  devices.devices[0].install = install('declaration-assigned', null)
  assert.match(
    render(createElement(AssignmentDeviceLicenceRows, { page: await read() })),
    /Install: App declaration sent, no device report yet/u,
  )
  devices.devices[0].install = install('install-failed', 'Error.DownloadFailed')
  devices.devices[1].install = install('install-failed', null)
  const failedMarkup = render(
    createElement(AssignmentDeviceLicenceRows, { page: await read() }),
  )
  assert.match(
    failedMarkup,
    /Install: Install failed on the device \(Error\.DownloadFailed\)/u,
  )
  assert.match(failedMarkup, /Install: Install failed on the device ·/u)
  devices.devices[0].install = install('not-an-install-state', null)
  await assert.rejects(read)
})

test('an Optional offer held back below the OS floor says why on each device and counts them on the assignment', async () => {
  const held = {
    installMode: 'Optional',
    state: 'blocked',
    reason: 'optional-needs-os-17.2',
    bundleIdentifier: 'com.example.fixture',
    at: wire.asOf,
  }
  const devices = {
    asOf: wire.asOf,
    devices: [
      {
        enrolmentId: alpha,
        licence: 'assigned',
        licenceAt: wire.asOf,
        request: null,
        install: held,
      },
    ],
    nextAfter: null,
    installedApps: { devices: 0, alwaysOn: 0 },
    optionalHeldBack: { count: 2, minimumVersion: '17.2' },
  }
  const client = createAppsCatalogueAPI(async () => devices)
  const read = () =>
    client.readAssignmentDevices(
      { unitId: unit, adamId: 'opaque-id', pricingParam: 'PLUS' },
      null,
    )
  const markup = render(
    createElement(AssignmentDeviceLicenceRows, { page: await read() }),
  )
  assert.match(
    markup,
    /Install blocked \(Optional apps need iOS 17\.2 or later\)/u,
  )
  assert.match(markup, /2 devices are held back from this Optional offer\./u)
  assert.match(markup, /published when the device reports that version/u)
  // The device-side read words the same reason the same way.
  assert.match(
    render(
      createElement(AssignmentDeviceLicenceRows, {
        page: {
          ...(await read()),
          optionalHeldBack: { count: 1, minimumVersion: '17.2' },
        },
      }),
    ),
    /1 device is held back/u,
  )
  delete devices.optionalHeldBack
  assert.doesNotMatch(
    render(createElement(AssignmentDeviceLicenceRows, { page: await read() })),
    /held back from this Optional offer/u,
  )
  // A zero or malformed count is a contract break, not a silent line.
  devices.optionalHeldBack = { count: 0, minimumVersion: '17.2' }
  await assert.rejects(read)
  devices.optionalHeldBack = { count: 1 }
  await assert.rejects(read)
})

test('every asset row shows its groups by name and its own counts', () => {
  const view = {
    read: parseAppsAssignmentRead(wire),
    directory,
    canEdit: true,
    onOpen: () => {},
  }
  const markup = render(
    createElement(AppsCatalogueObservation, {
      read: catalogue,
      assignments: view,
    }),
  )
  assert.match(markup, /Design Macs/u)
  assert.match(markup, /Finance Macs/u)
  assert.match(markup, /3 deployed, 4 pending, 1 failed/u)
  // The second price of the same app is a different asset with nothing recorded.
  assert.match(markup, /No groups/u)
  assert.match(markup, /0 deployed, 0 pending, 0 failed/u)
  assert.match(markup, /View details/u)
})

test('without a readable assignment read the row says unavailable instead of zero', () => {
  const view = { read: null, directory, canEdit: true, onOpen: () => {} }
  const markup = render(
    createElement(AppsCatalogueObservation, {
      read: catalogue,
      assignments: view,
    }),
  )
  assert.match(markup, /Unavailable/u)
  assert.doesNotMatch(markup, /0 deployed/u)
})

test('a first assignment read still running says loading, not unavailable', () => {
  const view = {
    read: null,
    loading: true,
    directory,
    canEdit: true,
    onOpen: () => {},
  }
  const markup = render(
    createElement(AppsCatalogueObservation, {
      read: catalogue,
      assignments: view,
    }),
  )
  assert.match(markup, />Loading</u)
  assert.doesNotMatch(markup, /Unavailable/u)
  const detail = render(
    createElement(AssetDetails, {
      asset: { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' },
      assignments: view,
      api: createAppsCatalogueAPI(async () => wire),
      onSaved: () => {},
    }),
  )
  assert.match(detail, /Loading the groups this asset is assigned to/u)
  assert.doesNotMatch(detail, /could not be read/u)
})

test('recorded assets are searched and sorted, with an unreported value last both ways', () => {
  const [first, second] = catalogue.libraries[0].asset.snapshot.rows
  const rows = [
    { ...first, assignedCount: null },
    { ...second, assignedCount: 2, productType: 'Book' },
    { ...first, adamId: 'other', assignedCount: 10 },
  ]
  const counts = (direction) =>
    visibleAssets(rows, {
      search: '',
      sort: { key: 'assignedCount', direction },
    }).map((row) => row.assignedCount)
  assert.deepEqual(counts('ascending'), [2, 10, null])
  assert.deepEqual(counts('descending'), [10, 2, null])
  assert.deepEqual(
    visibleAssets(rows, { search: ' BOOK ', sort: null }).map(
      (row) => row.pricingParam,
    ),
    ['PLUS'],
  )
  assert.deepEqual(visibleAssets(rows, { search: '', sort: null }), rows)
})

test('an asset link names all three parts and opens only a recorded asset', () => {
  const key = { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' }
  assert.deepEqual(
    assetFromSearchParams(
      new URLSearchParams({ unit, asset: 'opaque-id', pricing: 'STDQ' }),
    ),
    key,
  )
  assert.equal(
    assetFromSearchParams(new URLSearchParams({ unit, asset: 'opaque-id' })),
    null,
  )
  assert.deepEqual(recordedAsset(catalogue, key), key)
  assert.equal(recordedAsset(catalogue, { ...key, adamId: 'gone' }), null)
})

test('the detail edits the assignment and never claims an installation', () => {
  const view = {
    read: parseAppsAssignmentRead(wire),
    directory,
    canEdit: true,
    onOpen: () => {},
  }
  const asset = { unitId: unit, adamId: 'opaque-id', pricingParam: 'STDQ' }
  const markup = render(
    createElement(AssetDetails, {
      asset,
      assignments: view,
      api: createAppsCatalogueAPI(
        async () => wire,
        async () => {},
      ),
      onSaved: () => {},
    }),
  )
  assert.match(markup, /3 deployed, 4 pending, 1 failed/u)
  assert.match(markup, /licences per device or Managed Apple Account/u)
  assert.match(
    markup,
    /Apple confirmed the licence assignment, not that the app is installed/u,
  )
  assert.match(markup, /does not\s+grant a licence|does not grant a licence/u)
  assert.match(markup, /Install mode for selected groups/u)
  assert.match(markup, /value="optional">Optional/u)
  // Both groups are ticked and the save is not offered until something changes.
  assert.equal((markup.match(/type="checkbox"/gu) ?? []).length, 2)
  assert.equal((markup.match(/checked=""/gu) ?? []).length, 2)
  assert.match(markup, /Save assignment/u)
  const readOnly = render(
    createElement(AssetDetails, {
      asset,
      assignments: { ...view, canEdit: false },
      api: createAppsCatalogueAPI(async () => wire),
      onSaved: () => {},
    }),
  )
  assert.equal((readOnly.match(/disabled=""/gu) ?? []).length >= 2, true)
})

const deviceInstalls = {
  asOf: '2026-12-12T10:00:00Z',
  installs: [
    {
      unitId: '11111111-1111-4111-8111-111111111111',
      adamId: '1234',
      pricingParam: 'STDQ',
      bundleIdentifier: 'com.example.app',
      installMode: 'Required',
      state: 'install-acknowledged',
      reason: null,
      at: '2026-12-12T09:00:00Z',
    },
    {
      unitId: '11111111-1111-4111-8111-111111111111',
      adamId: '5678',
      pricingParam: 'STDQ',
      bundleIdentifier: null,
      installMode: 'Optional',
      state: 'awaiting-bundle',
      reason: null,
      at: '2026-12-12T09:30:00Z',
    },
  ],
}

test('the device install read is exact and keyed by the enrolment', async () => {
  const reads = []
  const client = createAppsCatalogueAPI(async (path) => {
    reads.push(path)
    return deviceInstalls
  })
  const enrolmentId = '22222222-2222-4222-8222-222222222222'
  assert.deepEqual(await client.readDeviceInstalls(enrolmentId), deviceInstalls)
  assert.deepEqual(reads, [
    `/api/v1/mdm/apps-catalogue/installs?enrolmentId=${enrolmentId}`,
  ])
  const mutations = [
    (v) => (v.extra = true),
    (v) => (v.installs[0].installMode = 'optional'),
    (v) => (v.installs[0].state = 'installing'),
    (v) => delete v.installs[0].reason,
    (v) => (v.installs[0].adamId = ''),
    (v) => v.installs.push(structuredClone(v.installs[0])),
  ]
  for (const mutate of mutations) {
    const invalid = structuredClone(deviceInstalls)
    mutate(invalid)
    assert.throws(() => parseDeviceInstalls(invalid))
  }
  await assert.rejects(() => client.readDeviceInstalls('not-a-uuid'))
})

test('device install rows offer Block app for a verified bundle ID on this device only', () => {
  const enrolmentId = '22222222-2222-4222-8222-222222222222'
  const render = (props) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(DeviceAppInstallRows, { page: deviceInstalls, ...props }),
      ),
    )
  const markup = render({ blockEnrolmentId: enrolmentId })
  assert.equal(markup.match(/Block app/gu)?.length, 1)
  assert.match(markup, /blockApp=com\.example\.app&amp;enrolment=22222222/u)
  assert.doesNotMatch(render({}), /Block app/u)
  const unverified = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceAppInstallRows, {
        blockEnrolmentId: enrolmentId,
        page: {
          ...deviceInstalls,
          installs: [
            { ...deviceInstalls.installs[0], state: 'awaiting-bundle' },
          ],
        },
      }),
    ),
  )
  assert.doesNotMatch(unverified, /Block app/u)
})

test('a failed update is shown separately from the app being installed', () => {
  const page = parseDeviceInstalls({
    ...deviceInstalls,
    installs: [
      {
        ...deviceInstalls.installs[0],
        installMode: 'Optional',
        state: 'installed',
        reason: 'failed',
        reportedVersion: '4.5',
      },
    ],
  })
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceAppInstallRows, { page }),
    ),
  )
  assert.match(
    markup,
    /Installed and managed, reported by the device \(version 4\.5, the last update failed\)/u,
  )
  assert.doesNotMatch(markup, /Install failed on the device/u)
})

test('device install rows show the bundle id, the outcome and a link to the asset', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceAppInstallRows, { page: deviceInstalls }),
    ),
  )
  assert.match(markup, /com\.example\.app/)
  assert.match(markup, /Install accepted by the device/)
  assert.match(markup, /Store app 5678/)
  assert.match(markup, /Waiting for a verified bundle identifier/)
  assert.match(markup, /not confirmed from device inventory/)
  const href = appAssetHref(deviceInstalls.installs[0])
  assert.equal(
    href,
    '/library/apps?unit=11111111-1111-4111-8111-111111111111&asset=1234&pricing=STDQ',
  )
  assert.ok(markup.includes(href.replaceAll('&', '&amp;')))
})

test('the device page says why an Optional offer is held back below the OS floor', () => {
  const held = {
    asOf: deviceInstalls.asOf,
    installs: [
      {
        ...deviceInstalls.installs[1],
        bundleIdentifier: 'com.example.held',
        state: 'blocked',
        reason: 'optional-needs-os-17.2',
      },
    ],
  }
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceAppInstallRows, { page: held }),
    ),
  )
  assert.match(
    markup,
    /Install blocked \(Optional apps need iOS 17\.2 or later\)/u,
  )
})
test('an iPhone or iPad with an Optional offer shows the management app state and what to do', () => {
  const html = (page) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(ManagementAppAdvice, { page }),
      ),
    )
  const withState = (managementApp, installs = deviceInstalls.installs) =>
    parseDeviceInstalls({ ...deviceInstalls, installs, managementApp })
  const notConfigured = html(withState('not-configured'))
  assert.match(notConfigured, /Settings names none/u)
  assert.match(
    notConfigured,
    /href="\/settings\/features#setting-mdm\.managementApp\.bundleId"/u,
  )
  assert.match(
    notConfigured,
    /assign the management app to this device as Required/u,
  )
  const notReported = html(withState('not-reported'))
  assert.match(notReported, /not in this device’s current managed app report/u)
  assert.match(notReported, /as Required/u)
  const installed = html(withState('installed'))
  assert.match(installed, /installed and managed on this device/u)
  assert.doesNotMatch(installed, /as Required/u)
  // No Optional offer: nothing is shown, whatever the state.
  const required = [deviceInstalls.installs[0]]
  assert.equal(html(withState('not-configured', required)), '')
  // A Mac read carries no state, so nothing is shown.
  assert.equal(html(parseDeviceInstalls(deviceInstalls)), '')
  assert.throws(() => withState('missing'))
})

test('the assignment view counts Optional targets without the management app and links to them', async () => {
  const devices = {
    asOf: wire.asOf,
    devices: [],
    nextAfter: null,
    installedApps: { devices: 0, alwaysOn: 0 },
    optionalWithoutManagementApp: { count: 3, enrolmentIds: [alpha, beta] },
  }
  const read = () =>
    createAppsCatalogueAPI(async () => devices).readAssignmentDevices(
      { unitId: unit, adamId: 'opaque-id', pricingParam: 'PLUS' },
      null,
    )
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(AssignmentDeviceLicenceRows, { page: await read() }),
    ),
  )
  assert.match(
    markup,
    /3 targeted iPhones and iPads lack confirmation of the management app/u,
  )
  assert.match(markup, /and 1 more/u)
  assert.ok(markup.includes(alpha) && markup.includes(beta))
  assert.match(
    markup,
    /href="\/devices\/enrolments\/33333333-3333-4333-8333-333333333333"/u,
  )
  devices.optionalWithoutManagementApp = { count: 0, enrolmentIds: [] }
  assert.doesNotMatch(
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(AssignmentDeviceLicenceRows, { page: await read() }),
      ),
    ),
    /confirmation of the management app/u,
  )
  delete devices.optionalWithoutManagementApp
  assert.equal((await read()).optionalWithoutManagementApp, undefined)
  devices.optionalWithoutManagementApp = {
    count: 1,
    enrolmentIds: [alpha, beta],
  }
  await assert.rejects(read)
})

test('a refused mode change is read and shown on the device page', () => {
  const page = parseDeviceInstalls({
    ...deviceInstalls,
    installs: [
      {
        ...deviceInstalls.installs[0],
        state: 'declaration-assigned',
        modeChangeReason: 'delivery-unavailable',
      },
    ],
  })
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeviceAppInstallRows, { page }),
    ),
  )
  assert.match(markup, /Still Required: The install cannot be sent yet/u)
})
