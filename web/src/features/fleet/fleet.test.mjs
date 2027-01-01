import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import React, { createElement } from 'react'
import { renderToReadableStream, renderToStaticMarkup } from 'react-dom/server'
import {
  createMemoryRouter,
  MemoryRouter,
  UNSAFE_LocationContext,
  UNSAFE_NavigationContext,
  UNSAFE_RouteContext,
} from 'react-router'
import { createServer } from 'vite'
import endpointMDMWire from '../../../../internal/httpapi/testdata/device-mdm-read/all-states-200.json' with { type: 'json' }
import enrolmentWire from '../../../../internal/httpapi/testdata/mdm-enrolment-read/detail.json' with { type: 'json' }

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  FileVaultRecoverySettingsLink,
  FileVaultRotationAction,
  fileVaultRotationFailure,
} = await server.ssrLoadModule(
  '/src/features/fleet/filevault-rotation-action.tsx',
)
test('FileVault rotation renders only server-advertised eligibility and its refusal reason', () => {
  const render = (action) =>
    renderToStaticMarkup(
      createElement(FileVaultRotationAction, {
        action,
        enrolmentId: null,
        mayReadCommands: false,
        refreshing: false,
        onRefresh: async () => {},
      }),
    )
  assert.doesNotMatch(render(undefined), /Rotate recovery key/)
  const action = {
    deviceChannelId: 'mac-channel',
    available: true,
    reason: null,
    state: null,
  }
  assert.match(render(action), /Rotate recovery key/)
  const refused = render({
    ...action,
    available: false,
    reason: 'A current escrowed recovery key is required.',
  })
  assert.match(refused, /disabled/)
  assert.match(refused, /A current escrowed recovery key is required/)
})
const { ConsoleAPIError, consoleAPIErrorMessage } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { createOwnerApiClient, loadDeviceWorkspace, OwnerApiError } =
  await server.ssrLoadModule('/src/admin-api.ts')

test('the FileVault entry opens Locks and recovery on the correlated Mac enrolment', async () => {
  const { consoleRoutes } = await server.ssrLoadModule(
    '/src/app/route-manifest.ts',
  )
  const enrolmentId = '11111111-1111-4111-8111-111111111111'
  const mdm = {
    status: 'observed',
    correlation: { status: 'verified' },
    declarative: {
      status: 'observed',
      channels: [
        { channel: 'user', enrolmentId: 'user-channel' },
        { channel: 'device', enrolmentId },
      ],
    },
  }
  const render = (read, mayReveal) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(FileVaultRecoverySettingsLink, { mdm: read, mayReveal }),
      ),
    )
  assert.equal(render({ ...mdm, correlation: { status: 'high' } }, true), '')
  const href = /href="([^"]+)"/.exec(render(mdm, true))?.[1]
  assert.ok(href)
  const router = createMemoryRouter(
    consoleRoutes.map(({ id, path }) => ({ id, path })),
    {
      initialEntries: [href.replaceAll('&amp;', '&')],
    },
  )
  try {
    assert.equal(router.state.matches.at(-1)?.route.id, 'mdm-enrolment-detail')
    assert.equal(router.state.matches.at(-1)?.params.enrolmentId, enrolmentId)
    assert.equal(
      new URLSearchParams(router.state.location.search).get('tab'),
      'configuration',
    )
    assert.equal(
      new URLSearchParams(router.state.location.search).get('section'),
      'recovery',
    )
  } finally {
    router.dispose()
  }
  assert.equal(render(mdm, false), '')
  assert.equal(
    render({ ...mdm, correlation: { status: 'uncorrelated' } }, true),
    '',
  )
})

test('only a rotation step-up refusal asks for another in-session confirmation', () => {
  const message = (code) =>
    fileVaultRotationFailure(
      new OwnerApiError(403, ConsoleAPIError.fromHTTPStatus(403, { code })),
    )
  assert.match(message('step-up-required'), /confirm your sign-in when asked/i)
  assert.doesNotMatch(message('forbidden'), /confirm|authenticate|sign in/i)
})

const { deviceRecordTabFromSearchParams, deviceRecordTabSearch } =
  await server.ssrLoadModule(
    '/src/features/device-record/device-record-tabs.ts',
  )
const { agentDeviceRecordModel } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-record-model.tsx',
)
const { mayReviewLinks } = await server.ssrLoadModule(
  '/src/features/fleet/SuggestedLinks.tsx',
)

test('Mac link review uses server Owner authority or the Admin preset', () => {
  assert.equal(mayReviewLinks(true, false, false), false)
  assert.equal(mayReviewLinks(true, false, true), true)
  assert.equal(mayReviewLinks(false, false, true), false)
  assert.equal(mayReviewLinks(true, true, true), false)
})

const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { DeviceRecordFrame } = await server.ssrLoadModule(
  '/src/features/device-record/DeviceRecordFrame.tsx',
)

// The page clients capture fetch at import. Keep these reads hermetic and
// exercise the same response parsing and error conversion as the console.
const originalFetch = globalThis.fetch
let pageFetch = async () => {
  throw new Error('No page response fixture')
}
globalThis.fetch = (...args) => pageFetch(...args)
const {
  collectDeviceOperationDetails,
  DeviceDetailTabContents,
  deviceProvenanceMessage,
  detailHistoryRefreshFailureMessage,
  detailListResponseMatchesQuery,
  deviceRefreshFailureMessage,
  inventoryQueryWithSearchDraft,
  inventoryRequestIdentity,
  mergeHomebrewInventoryPages,
  operationQueryFromSearchParams,
  operationQueryToSearchParams,
  retainDeviceWorkspaceForRoute,
  scopedQueryToSearchParams,
} = await server.ssrLoadModule('/src/features/fleet/DeviceDetailPage.tsx')
const { ComplianceSection } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-compliance-panel.tsx',
)
const { TypedDeviceFacts, macUserChannelLabel } = await server.ssrLoadModule(
  '/src/features/fleet/typed-device-facts.tsx',
)
const { BetaProgrammeStatus, ChannelSummary, DeviceDeclarationsTab } =
  await server.ssrLoadModule('/src/features/fleet/device-declarations-tab.tsx')
const {
  EnrollmentClaimQueue,
  enrollmentClaimQueryFromSearchParams,
  enrollmentClaimQueryToSearchParams,
  enrollmentClaimQueryWithSearchDraft,
  enrollmentClaimQueryWithPlacementDraft,
  enrollmentClaimPlacementDraftFromAddress,
  listResponseMatchesQuery,
} = await server.ssrLoadModule('/src/features/fleet/EnrollmentClaimQueue.tsx')
const { createEnrollmentQueueApi } = await server.ssrLoadModule(
  '/src/features/fleet/enrollment-queue-api.ts',
)
const { createDeviceMetadataClient } = await server.ssrLoadModule(
  '/src/features/fleet/device-metadata-api.ts',
)
const { createDeviceGroupsAPI } = await server.ssrLoadModule(
  '/src/features/fleet/device-groups-api.ts',
)
const {
  DeviceGroupsPanel,
  groupRevisionSaveFailureMessage,
  staleGroupRevisionMessage,
  editableDynamicRule,
  DynamicRuleEditor,
  dynamicPreviewMessage,
} = await server.ssrLoadModule('/src/features/fleet/device-groups-panel.tsx')
const { exactRetirementDevices } = await server.ssrLoadModule(
  '/src/features/fleet/device-retirement-control.tsx',
)
const { presentation } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-shared.tsx',
)
test('device status copy distinguishes compliance, rollout and permitted divergence', () => {
  assert.equal(presentation('non-compliant'), 'Non-compliant')
  assert.equal(presentation('broad'), 'Broad rollout')
  assert.equal(
    presentation('executed-with-admitted-divergence'),
    'Executed with permitted divergence',
  )
  // Future wire values retain their existing readable fallback, not an invented status.
  assert.equal(presentation('future-status'), 'future status')
})

const { IdentifierCopy } = await server.ssrLoadModule(
  '/src/components/identifier-copy.tsx',
)
const { visiblePageCSV } = await server.ssrLoadModule(
  '/src/features/fleet/fleet-surface-contracts.tsx',
)
const { DiagnosticsLevelsPanel, diagnosticsRemainingDuration } =
  await server.ssrLoadModule('/src/features/fleet/diagnostics-levels-panel.tsx')
const {
  completeFleetRingAssignment,
  defaultFleetColumnKeys,
  EndpointUpdateVariantBadge,
  fleetDeviceFactsLabel,
  fleetDeviceFactsStatusLabel,
  fleetDeviceModelLabel,
  fleetDevicePlatformLabel,
  fleetFiltersFromSearchParams,
  fleetHasActiveFilters,
  fleetPlatformFilterScopeMessage,
  fleetFiltersToSearchParams,
  FleetPage,
  fleetListRequestIsCurrent,
  fleetListResponseMatchesQuery,
  toggleFleetColumn,
} = await server.ssrLoadModule('/src/features/fleet/FleetPage.tsx')
const {
  PackageFleetHistory,
  packageSortToSearchParams,
  packageRequestIsCurrent,
  packageResponseMatchesQuery,
  resolvePackageStream,
} = await server.ssrLoadModule('/src/features/packages/PackageFleetHistory.tsx')
globalThis.fetch = originalFetch
const { CapabilityContext } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

const { inventoryUpgradeHref } = await server.ssrLoadModule(
  '/src/features/fleet/DeviceDetailPage.tsx',
)
const { cataloguePolicyTermState } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-inventory-panels.tsx',
)
const { DeviceFactsPanel, homebrewPrefixText } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-facts-panels.tsx',
)
const { privacyGrantPresentation } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-facts-panels.tsx',
)
const { ownerApi } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-shared.tsx',
)

const { AgentPackageStatusPanel } = await server.ssrLoadModule(
  '/src/features/fleet/agent-package-status-panel.tsx',
)
const { isAgentPackageStatus } = await server.ssrLoadModule(
  '/src/features/fleet/agent-package-status.ts',
)
test('agent package status keeps declared and observed installed versions separate', () => {
  const row = {
    deliveryId: '11111111-1111-4111-8111-111111111111',
    declarationIdentifier: 'app.brewmdm.agent-package.fixture',
    requestedBundleIdentifier: 'com.example.requested',
    declaredVersion: '2.0',
    intentCurrent: true,
    intentState: 'current',
    observation: 'observed',
    packageIdentifier: 'com.example.package-receipt',
    packageState: 'installed',
    installedVersion: '1.0',
    observedAt: '2026-10-18T12:00:00Z',
    reportId: '22222222-2222-4222-8222-222222222222',
  }
  assert.equal(isAgentPackageStatus(row), true)
  const html = renderToStaticMarkup(
    createElement(AgentPackageStatusPanel, { packages: [row] }),
  )
  assert.match(html, /Declared version/)
  assert.match(html, /Installed version/)
  assert.match(html, />2.0</)
  assert.match(html, />1.0</)
  assert.equal(isAgentPackageStatus({ ...row, packageState: 'queued' }), false)
  assert.equal(isAgentPackageStatus({ ...row, intentCurrent: false }), false)
  const unknown = {
    ...row,
    observation: 'unknown',
    packageIdentifier: null,
    packageState: null,
    installedVersion: null,
    observedAt: null,
    reportId: null,
  }
  assert.equal(isAgentPackageStatus(unknown), true)
  assert.equal(
    isAgentPackageStatus({ ...unknown, installedVersion: '2.0' }),
    false,
  )
  const unknownHTML = renderToStaticMarkup(
    createElement(AgentPackageStatusPanel, { packages: [unknown] }),
  )
  assert.match(unknownHTML, /Unknown/)
  assert.doesNotMatch(unknownHTML, />installed</)
  const replaced = {
    ...unknown,
    deliveryId: '33333333-3333-4333-8333-333333333333',
    intentCurrent: false,
    intentState: 'replaced',
  }
  const historical = {
    ...replaced,
    deliveryId: '44444444-4444-4444-8444-444444444444',
    intentState: 'historical',
  }
  assert.equal(isAgentPackageStatus(replaced), true)
  assert.equal(isAgentPackageStatus(historical), true)
  assert.equal(
    isAgentPackageStatus({
      ...row,
      intentCurrent: false,
      intentState: 'replaced',
    }),
    false,
  )
  const history = renderToStaticMarkup(
    createElement(AgentPackageStatusPanel, {
      packages: [unknown, replaced, historical],
      truncated: true,
    }),
  )
  assert.match(history, />Current</)
  assert.match(history, />Replaced</)
  assert.match(history, />Historical</)
  assert.match(history, /Only the most recent package history/)
})

test('CSV guards text after whitespace and preserves genuine numbers', () => {
  for (const value of [' =1', '＋2', '\u00a0\tlabel', '\ufeff@name']) {
    const csv = visiblePageCSV(['Name'], [[value]])
    assert.ok(csv.includes('"' + "'" + value + '"'), csv)
  }
  assert.equal(visiblePageCSV(['Change'], [[-2]]), '"Change"\r\n"-2"\r\n')
})

test('fleet surface identifiers expose copy affordances and visible CSV is formula-safe', () => {
  const markup = renderToStaticMarkup(
    createElement(IdentifierCopy, {
      label: 'endpoint ID',
      value: '11111111-1111-4111-8111-111111111111',
    }),
  )
  assert.match(markup, /Copy endpoint ID/)
  assert.match(markup, /11111111-1111-4111-8111-111111111111/)
  assert.equal(
    visiblePageCSV(
      ['Name', 'ID'],
      [
        ['=unsafe', '11111111-1111-4111-8111-111111111111'],
        ['quoted "name"', null],
      ],
    ),
    '"Name","ID"\r\n"\'=unsafe","11111111-1111-4111-8111-111111111111"\r\n"quoted ""name""",""\r\n',
  )
})

// These group panels now include real navigation; preserve the app router
// context rather than replacing or omitting the new link in the fixture.
function renderRoutedMarkup(tree) {
  return renderToStaticMarkup(createElement(MemoryRouter, null, tree))
}

// Filtered inventory links carry the results page for a fresh tab. Check
// that destination and its exact source row before comparing record paths.
function inventoryRecordPaths(markup, expectedQuery) {
  const paths = []
  for (const [, href] of markup.matchAll(
    /href="(\/devices\/(?:[0-9a-f]{8}-|enrolments\/|automated\/)[^"\s]+)"/gu,
  )) {
    const record = new URL(href, 'https://console.invalid')
    assert.ok(href.startsWith(record.pathname + '?'))
    assert.deepEqual([...record.searchParams.keys()], ['returnTo'])
    assert.equal(record.hash, '')
    const back = record.searchParams.get('returnTo')
    assert.ok(back.startsWith('/devices?'), back)
    const results = new URL(back, record)
    const [, , segment, id] = record.pathname.split('/')
    const source =
      segment === 'enrolments'
        ? 'mdm'
        : segment === 'automated'
          ? 'ade'
          : 'agent'
    assert.equal(results.hash, `#fleet-row-${source}%3A${id ?? segment}`)
    for (const [key, value] of new URLSearchParams(expectedQuery))
      assert.deepEqual(results.searchParams.getAll(key), [value], key)
    paths.push(record.pathname)
  }
  return paths
}

function createDeviceFactsHookHarness(Component, contexts = new Map()) {
  const slots = []
  const effects = []
  let hookIndex = 0

  function sameDependencies(first, second) {
    return (
      first !== undefined &&
      second !== undefined &&
      first.length === second.length &&
      first.every((value, index) => Object.is(value, second[index]))
    )
  }

  function render(props) {
    hookIndex = 0
    const pendingEffects = []
    const previousDispatcher =
      React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE.H
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE.H = {
      useState(initial) {
        const index = hookIndex++
        if (!(index in slots))
          slots[index] = typeof initial === 'function' ? initial() : initial
        return [
          slots[index],
          (next) => {
            slots[index] =
              typeof next === 'function' ? next(slots[index]) : next
          },
        ]
      },
      useRef(initial) {
        const index = hookIndex++
        if (!(index in slots)) slots[index] = { current: initial }
        return slots[index]
      },
      useMemo(factory, dependencies) {
        const index = hookIndex++
        const previous = slots[index]
        if (
          previous !== undefined &&
          sameDependencies(previous.dependencies, dependencies)
        )
          return previous.value
        const value = factory()
        slots[index] = { value, dependencies }
        return value
      },
      useCallback(callback, dependencies) {
        const index = hookIndex++
        const previous = slots[index]
        if (
          previous !== undefined &&
          sameDependencies(previous.dependencies, dependencies)
        )
          return previous.callback
        slots[index] = { callback, dependencies }
        return callback
      },
      useContext(context) {
        return contexts.get(context) ?? context._currentValue
      },
      useSyncExternalStore(_subscribe, getSnapshot) {
        hookIndex++
        return getSnapshot()
      },
      useId() {
        return 'test-id'
      },
      useLayoutEffect(effect, dependencies) {
        this.useEffect(effect, dependencies)
      },
      useEffect(effect, dependencies) {
        const index = hookIndex++
        const previous = effects[index]
        effects[index] = {
          dependencies,
          cleanup: previous?.cleanup,
        }
        if (
          previous === undefined ||
          !sameDependencies(previous.dependencies, dependencies)
        )
          pendingEffects.push({ effect, index, previous })
      },
    }
    let output
    try {
      output = Component(props)
    } finally {
      React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE.H =
        previousDispatcher
    }
    for (const pending of pendingEffects) {
      pending.previous?.cleanup?.()
      const cleanup = pending.effect()
      effects[pending.index].cleanup =
        typeof cleanup === 'function' ? cleanup : undefined
    }
    return output
  }

  const unmount = () => {
    for (const effect of effects) effect?.cleanup?.()
  }

  return { render, unmount }
}

/** The host tag a node renders, whether it is raw or a published control. */
function tagOf(node) {
  const published = {
    Input: 'input',
    NativeSelect: 'select',
    Textarea: 'textarea',
  }
  return published[node.type?.name] ?? node.type
}

function findElement(node, predicate) {
  if (Array.isArray(node)) {
    for (const child of node) {
      const match = findElement(child, predicate)
      if (match !== null) return match
    }
    return null
  }
  if (node === null || typeof node !== 'object') return null
  if (predicate(node)) return node
  return findElement(node.props?.children, predicate)
}

function deferred() {
  let resolve
  const promise = new Promise((next) => {
    resolve = next
  })
  return { promise, resolve }
}

function deviceFactsFor(deviceId) {
  return {
    deviceId,
    observationId: `${deviceId}-observation`,
    collectedAt: '2026-08-20T00:00:00Z',
    acceptedAt: '2026-08-20T00:00:01Z',
    facts: {
      hashRevision: 'brewmdm.device-facts/v1',
      collectedAt: '2026-08-20T00:00:00Z',
      operatingSystem: { name: 'macOS', version: '26.0', build: '26A100' },
      hardware: {
        modelIdentifier: `model-${deviceId}`,
        marketingName: `Model ${deviceId}`,
        architecture: 'arm64',
        chip: null,
        physicalMemoryBytes: null,
        storageCapacityBytes: null,
        storageFreeBytes: null,
        serialNumber: null,
      },
      runtime: {
        uptimeSeconds: null,
        lastBootAt: null,
        locale: null,
        timeZone: null,
      },
      security: {
        systemIntegrityProtectionEnabled: null,
        fileVaultEnabled: null,
        gatekeeperEnabled: null,
        firewallEnabled: null,
        secureBoot: null,
        xprotectVersion: null,
      },
    },
  }
}

test('the device record tab list is Overview, Inventory, Software, Configuration, Compliance, Activity, Attributes', () => {
  const model = agentDeviceRecordModel(agentRecordWorkspace(), null)
  assert.deepEqual(
    model.tabs.map((tab) => tab.label),
    [
      'Overview',
      'Inventory',
      'Software',
      'Configuration',
      'Compliance',
      'Activity',
      'Attributes',
    ],
  )
  assert.ok(model.tabs.every((tab) => tab.applicability.applicable))
})

test('the agent record leads with a six-item fact strip instead of twelve equal tiles', () => {
  const model = agentDeviceRecordModel(agentRecordWorkspace(), null)
  assert.deepEqual(
    model.facts.map((fact) => fact.label),
    [
      'Liveness',
      'Agent check-in',
      'Homebrew compliance',
      'Agent facts collected',
      'Policy assignment',
      'Authority',
    ],
  )
  assert.equal(model.platformLabel, 'macOS')
  assert.equal(
    agentDeviceRecordModel(agentRecordWorkspace({ platform: 'linux' }), null)
      .platformLabel,
    'Linux',
  )
  assert.equal(
    model.moreFacts.find((fact) => fact.id === 'agent-version').value,
    '1.2.3',
  )
  const overview = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['fleet.read', 'fleet.metadata.manage'],
      },
      DeviceDetailTabContents({
        workspace: agentRecordWorkspace({ logicalName: 'Studio desk' }),
        selectedTab: 'overview',
        hasCapability: () => false,
        onRefresh: async () => {},
      }),
    ),
  )
  assert.match(overview, /Edit name/)
  assert.match(overview, /Logical name: Studio desk/)
  assert.doesNotMatch(overview, /Save logical name/)
  assert.match(overview, /console-fact-list/)
  assert.doesNotMatch(overview, /fleet-summary__item/)
})

test('the endpoint overview requires fresh pair evidence and never retargets a confirmed rename', async (t) => {
  const deviceId = '11111111-1111-4111-8111-111111111111'
  const enrolmentId = '22222222-2222-4222-8222-222222222222'
  const replacement = '33333333-3333-4333-8333-333333333333'
  const workspaceFor = (id) =>
    agentRecordWorkspace({
      id: deviceId,
      mdmEnrolment: { status: 'enrolled', enrolmentId: id, supervised: true },
    })
  const { contexts } = fleetPageFixture(
    t,
    `/devices/${deviceId}`,
    '__Host-brewmdm-csrf=fixture',
  )
  contexts.set(CapabilityContext, {
    hasCapability: (capability) => capability === 'fleet.metadata.manage',
  })
  const onSaved = () => {}
  const editorFor = (workspace) =>
    findElement(
      DeviceDetailTabContents({
        workspace,
        selectedTab: 'overview',
        hasCapability: () => false,
        onNameSaved: onSaved,
      }),
      (node) => node.props?.onSaved === onSaved,
    )
  let workspace = workspaceFor(enrolmentId)
  const editor = createDeviceFactsHookHarness(
    editorFor(workspace).type,
    contexts,
  )
  const editorTree = () => editor.render(editorFor(workspace).props)
  const formFor = () =>
    findElement(
      editorTree(),
      (node) => typeof node.props?.setMessage === 'function',
    )
  clickLabel(editorTree(), 'Edit name')
  const form = createDeviceFactsHookHarness(formFor().type)
  t.after(() => form.unmount())
  const field = (type) =>
    findElement(
      form.render(formFor().props),
      (node) => tagOf(node) === 'input' && (node.props.type ?? 'text') === type,
    )
  const name = (value) => field('text').props.onChange({ target: { value } })
  const reviewButton = () =>
    findElement(
      form.render(formFor().props),
      (node) => node.props?.children === 'Review device rename',
    )
  const startReview = () => reviewButton().props.onClick()
  const review = () =>
    findElement(
      form.render(formFor().props),
      (node) => node.props?.actionLabel === 'Save and queue rename',
    )
  const confirm = () => review().props.onConfirm()
  const save = () =>
    form.render(formFor().props).props.onSubmit({ preventDefault() {} })
  const feedback = () =>
    findElement(editorTree(), (node) => node.props?.role === 'status')?.props
      .children
  const enrolmentPath = (id) => `/api/v1/mdm/enrolments/${id}`
  const detail = (id) =>
    Response.json({
      ...enrolmentWire,
      enrolment: {
        ...enrolmentWire.enrolment,
        enrolmentId: id,
        platform: 'macos',
        modelFamily: 'Mac',
        correlation: 'verified',
      },
      installedApplications: null,
      settingsCommands: {
        actions: [{ action: 'device-name', available: true, reason: null }],
      },
    })
  const logicalReceipt = () =>
    Response.json({
      action: 'details.set',
      deviceId,
      subjectId: deviceId,
      recordedAt: '2026-11-26T10:00:00Z',
      replayed: false,
    })
  const delayedRead = deferred()
  const delayedSave = deferred()
  let nativeRead = (id) =>
    id === enrolmentId ? delayedRead.promise : detail(id)
  let identity = enrolmentId
  let confidence = 'verified'
  let saveLogical = logicalReceipt
  const endpointReads = []
  const reads = []
  const writes = []
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    if (path === `/api/v1/devices/${deviceId}/mdm` && init.method === 'GET') {
      endpointReads.push(path)
      const mdm = endpointMDMWire.mdm
      return Response.json({
        deviceId,
        agent: null,
        mdm: {
          ...mdm,
          operatingSystem: 'macOS',
          correlation: {
            status: confidence,
            confidence,
            evidence: { basis: 'complete-current-tuple', tuple: 'complete' },
            evaluatedAt: '2026-11-26T10:00:00Z',
          },
          declarative: {
            ...mdm.declarative,
            channels: [
              {
                ...mdm.declarative.channels[0],
                enrolmentId: identity,
                assignedCount: 0,
                declarations: [],
                receipts: [],
                statusFacts: [],
                inventoryFacts: [],
                deviceFacts: enrolmentWire.deviceFacts,
              },
            ],
          },
        },
      })
    }
    if (
      init.method === 'GET' &&
      (path === enrolmentPath(enrolmentId) ||
        path === enrolmentPath(replacement))
    ) {
      reads.push(path)
      return nativeRead(path.split('/').at(-1))
    }
    const body = JSON.parse(init.body)
    writes.push({ path, method: init.method, body })
    if (path === `/api/v1/devices/${deviceId}/details`) return saveLogical()
    return new Response(null, { status: 409 })
  })

  assert.equal(reviewButton(), null)
  await settleRead()
  assert.deepEqual(reads, [enrolmentPath(enrolmentId)])
  // A new endpoint snapshot is missing verified identity. The stale, eligible
  // native reply must not light up the checkbox against that snapshot.
  workspace = workspaceFor(replacement)
  identity = replacement
  confidence = 'high'
  assert.equal(reviewButton(), null)
  delayedRead.resolve(detail(enrolmentId))
  await settleRead()
  assert.equal(reviewButton(), null)
  assert.deepEqual(reads, [enrolmentPath(enrolmentId)])

  workspace = workspaceFor(enrolmentId)
  identity = enrolmentId
  confidence = 'verified'
  nativeRead = detail
  assert.equal(reviewButton(), null)
  await settleRead()
  assert.equal(reviewButton().props.disabled, false)
  assert.equal(review(), null)
  name('Studio desk')
  startReview()
  saveLogical = () => new Response(null, { status: 403 })
  confirm()
  await settleRead()
  assert.match(feedback(), /Could not save.*No rename was sent/)
  assert.equal(writes.length, 1)
  saveLogical = logicalReceipt
  name('')
  save()
  await settleRead()
  assert.match(feedback(), /Logical name cleared/)
  assert.deepEqual(writes[1].body, { logicalName: null })
  assert.equal(writes.length, 2)

  name('Studio desk')
  startReview()
  workspace = workspaceFor(replacement)
  identity = replacement
  confidence = 'high'
  assert.equal(reviewButton(), null)
  assert.equal(review().props.confirmDisabled, true)
  confirm()
  assert.equal(writes.length, 2)
  review().props.onCancel()
  save()
  await settleRead()
  assert.equal(feedback(), 'Logical name saved.')
  assert.deepEqual(writes.slice(2), [
    {
      path: `/api/v1/devices/${deviceId}/details`,
      method: 'POST',
      body: { logicalName: 'Studio desk' },
    },
  ])

  workspace = workspaceFor(enrolmentId)
  identity = enrolmentId
  confidence = 'verified'
  reviewButton()
  await settleRead()
  startReview()
  saveLogical = () => delayedSave.promise
  confirm()
  assert.equal(writes.length, 4)
  workspace = workspaceFor(replacement)
  identity = replacement
  reviewButton()
  await settleRead()
  assert.equal(review().props.confirmDisabled, true)
  delayedSave.resolve(logicalReceipt())
  await settleRead()
  assert.deepEqual(writes.slice(3), [
    {
      path: `/api/v1/devices/${deviceId}/details`,
      method: 'POST',
      body: { logicalName: 'Studio desk' },
    },
    {
      path: `${enrolmentPath(enrolmentId)}/settings-commands`,
      method: 'POST',
      body: {
        command: 'Settings',
        item: 'DeviceName',
        deviceName: 'Studio desk',
        expectedDeviceId: deviceId,
      },
    },
  ])
  assert.match(feedback(), /Logical name saved\. Rename was not queued/)
  assert.equal(reviewButton(), null)

  // Even verified identity is insufficient if it names a different
  // enrolment from the active endpoint record.
  const beforeMismatch = {
    endpointReads: endpointReads.length,
    reads: reads.length,
    writes: writes.length,
  }
  workspace = workspaceFor(enrolmentId)
  identity = replacement
  saveLogical = logicalReceipt
  name('Editing desk')
  await settleRead()
  assert.deepEqual(endpointReads.slice(beforeMismatch.endpointReads), [
    `/api/v1/devices/${deviceId}/mdm`,
  ])
  assert.equal(reads.length, beforeMismatch.reads)
  assert.equal(reviewButton(), null)
  save()
  await settleRead()
  assert.equal(feedback(), 'Logical name saved.')
  assert.deepEqual(writes.slice(beforeMismatch.writes), [
    {
      path: `/api/v1/devices/${deviceId}/details`,
      method: 'POST',
      body: { logicalName: 'Editing desk' },
    },
  ])
})

test('Configuration renders only the effective section addressed by each legacy fragment', async () => {
  const workspace = agentRecordWorkspace()
  const capabilities = ['fleet.read', 'policy.read']
  for (const [fragment, expected, absent] of [
    ['effective-policy', 'effective-policy', 'effective-configuration'],
    ['effective-configuration', 'effective-configuration', 'effective-policy'],
  ]) {
    const stream = await renderToReadableStream(
      createElement(
        MemoryRouter,
        {
          initialEntries: [
            `/devices/${workspace.device.id}?tab=configuration#${fragment}`,
          ],
        },
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities,
          },
          createElement(DeviceRecordFrame, {
            model: agentDeviceRecordModel(workspace, null),
            renderTab: (selectedTab) =>
              createElement(DeviceDetailTabContents, {
                workspace,
                selectedTab,
                hasCapability: (capability) =>
                  capabilities.includes(capability),
                onRefresh: async () => {},
              }),
          }),
        ),
      ),
    )
    // Wait for the tab's lazy import before checking the rendered sections.
    await stream.allReady
    const markup = await new Response(stream).text()
    assert.match(
      markup,
      new RegExp(`<section[^>]*aria-labelledby="${expected}-heading"`),
    )
    assert.doesNotMatch(
      markup,
      new RegExp(`<section[^>]*aria-labelledby="${absent}-heading"`),
    )
  }
})

test('device Activity shows current script readiness from the enrolled agent read', async () => {
  const { ownerDevice } = JSON.parse(
    await readFile(
      new URL(
        '../../../e2e/fixtures/owner-device-fixture.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const changedAt = '2026-11-01T12:00:00Z'
  const readWorkspace = (scriptReadiness, platform = 'macos') => {
    const client = createOwnerApiClient({
      cookies: () => '__Host-brewmdm-csrf=test',
      fetch: async (input) =>
        String(input) === `/api/v1/devices/${ownerDevice.id}`
          ? Response.json({
              ...ownerDevice,
              platform,
              // The fixture's facts are a Mac's, which no Linux read carries.
              facts: platform === 'linux' ? null : ownerDevice.facts,
              scriptReadiness,
              livenessEvaluation: {
                policyRevision: 1,
                evaluatedAt: changedAt,
                staleCutoff: '2026-11-01T11:00:00Z',
              },
            })
          : new Response(null, { status: 404 }),
    })
    return loadDeviceWorkspace(client, ownerDevice.id)
  }
  const render = (workspace, capabilities = ['fleet.read']) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [`/devices/${workspace.device.id}?tab=activity`] },
        createElement(
          CapabilityProvider,
          {
            role: 'admin',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(DeviceRecordFrame, {
            model: agentDeviceRecordModel(workspace, null),
            renderTab: (selectedTab) =>
              createElement(DeviceDetailTabContents, {
                workspace,
                selectedTab,
                hasCapability: (capability) =>
                  capabilities.includes(capability),
                onRefresh: async () => {},
              }),
          }),
        ),
      ),
    )
  const panel = (html) =>
    html.match(/<h2>Script readiness<\/h2>[\s\S]*?<\/section>/u)?.[0] ?? ''

  const ready = {
    state: 'ready',
    reportedAt: changedAt,
    runnerVersion: '0.9.0',
    waitingForRoom: 0,
    waitingForUser: 0,
    clockBehind: false,
    droppedResults: 0,
    lastRefusal: null,
    signingHold: null,
  }
  const current = panel(render(await readWorkspace(ready)))
  assert.match(current, /Ready to run scripts/u)
  assert.match(current, /Reported.*datetime="2026-11-01T12:00:00\.000Z"/iu)
  assert.match(current, /0\.9\.0/u)
  assert.doesNotMatch(current, /Update the agent|on hold|refused|Waiting for/u)
  assert.equal(
    panel(render(await readWorkspace(ready), ['device.approve'])),
    '',
  )

  // An agent with no script runner is named plainly.
  const outdated = panel(
    render(
      await readWorkspace({
        ...ready,
        state: 'agent-update-needed',
        reportedAt: null,
        runnerVersion: null,
      }),
    ),
  )
  assert.match(outdated, /Update the agent to run scripts/u)
  assert.match(outdated, /gets no scripts until it does/u)
  assert.doesNotMatch(outdated, /Ready to run scripts|<time\b/u)

  const held = panel(
    render(
      await readWorkspace({
        ...ready,
        waitingForRoom: 3,
        waitingForUser: 1,
        clockBehind: true,
        lastRefusal: 'expired',
      }),
    ),
  )
  for (const text of [
    /Left out for now: no room, or a value could not be read/u,
    /Waiting for someone to sign in/u,
    /clock is behind/u,
    /The work had expired/u,
  ])
    assert.match(held, text)
  for (const state of [
    'server-address-missing',
    'server-not-trusted',
    'identity-unavailable',
  ])
    assert.match(
      panel(render(await readWorkspace({ ...ready, state }))),
      /Scripts on hold/u,
      state,
    )
  // The runner and the server can each find the key wrong. The Mac says so once,
  // with one remedy, and never says it is ready.
  const oldKey = /Scripts on hold: the Mac still trusts the old server key/gu
  const unknownKey =
    /Scripts on hold: the Mac trusts a key that this server does not have/gu
  const lostKey =
    /Scripts on hold: the Mac trusts a key that this server lost/gu
  for (const [state, signingHold, why] of [
    ['server-not-trusted', null, oldKey],
    ['server-not-trusted', 'key-retired', oldKey],
    ['ready', 'key-retired', oldKey],
    ['server-not-trusted', 'key-unknown', unknownKey],
    ['ready', 'key-unknown', unknownKey],
    ['server-not-trusted', 'key-lost', lostKey],
    ['ready', 'key-lost', lostKey],
  ]) {
    const wrongKey = panel(
      render(
        await readWorkspace({
          ...ready,
          state,
          signingHold,
          lastRefusal: 'signature-invalid',
        }),
      ),
    )
    const what = `${state}, ${signingHold}`
    assert.equal(wrongKey.match(why)?.length, 1, what)
    assert.equal(wrongKey.match(/on hold/gu)?.length, 1, what)
    assert.equal(wrongKey.match(/reset-trust/gu)?.length, 1, what)
    assert.match(wrongKey, /gets the current key by itself/u, what)
    assert.match(wrongKey, /trust profile or pin file/u, what)
    assert.doesNotMatch(wrongKey, /Ready to run|signature did not match/u, what)
  }
  // A runner that knows no server has that to put right first.
  const noAddress = panel(
    render(
      await readWorkspace({
        ...ready,
        state: 'server-address-missing',
        signingHold: 'key-retired',
      }),
    ),
  )
  assert.match(noAddress, /the Mac has no server address/u)
  assert.doesNotMatch(noAddress, /server key|reset-trust/u)
  assert.doesNotMatch(panel(render(await readWorkspace(ready))), /reset-trust/u)

  const absent = render(await readWorkspace(undefined), [
    'fleet.read',
    'scripts.run',
  ])
  assert.equal(panel(absent), '')
  assert.match(absent, /Run script now/u)
  assert.equal(panel(render(await readWorkspace(null, 'linux'))), '')
})

test('endpoint detail tabs use a shareable URL while preserving panel query state', () => {
  assert.equal(
    deviceRecordTabFromSearchParams(new URLSearchParams()),
    'overview',
  )
  assert.equal(
    deviceRecordTabFromSearchParams(new URLSearchParams('tab=software')),
    'software',
  )
  assert.equal(
    deviceRecordTabFromSearchParams(new URLSearchParams('tab=unsupported')),
    'overview',
  )
  assert.equal(
    deviceRecordTabSearch(
      'tab=operations&inventory_page=2&operation_state=queued',
      'software',
    ),
    '?tab=software&inventory_page=2&operation_state=queued',
  )
})

test('the retired tab values open the tab that now holds their panels', () => {
  for (const [legacy, current] of [
    ['security', 'compliance'],
    ['operations', 'activity'],
    ['diagnostics', 'attributes'],
    ['packages', 'software'],
    ['declarations', 'configuration'],
  ])
    assert.equal(
      deviceRecordTabFromSearchParams(new URLSearchParams(`tab=${legacy}`)),
      current,
      legacy,
    )
})

test('every endpoint detail panel is rendered under exactly one record tab', () => {
  const workspace = { device: { id: 'device-1', platform: 'macos' } }
  const props = {
    workspace,
    hasCapability: () => true,
    onRefresh: async () => {},
  }
  const contains = (node, componentName) =>
    findElement(node, (element) => element.type?.name === componentName) !==
    null
  const panelsByTab = {
    overview: ['DeviceSummary'],
    inventory: ['DeviceFactsPanel'],
    software: [
      'InventorySection',
      'InventoryHistorySection',
      'DeviceUpdateStatus',
    ],
    configuration: [
      'MDMConfiguration',
      'DeviceDeclarationsTab',
      'SecurityBaselinePanel',
    ],
    compliance: ['ADEPanel', 'MDMDevicePanel', 'ComplianceSection'],
    activity: ['TimelineSection', 'OperationsSection'],
    attributes: [
      'DeviceMetadataPanel',
      'DiagnosticsLevelsPanel',
      'DeviceLogStreamPanel',
    ],
  }
  // The panels the record rendered across its tabs before the regroup.
  const everyPanel = [
    'DeviceSummary',
    'DeviceFactsPanel',
    'InventorySection',
    'InventoryHistorySection',
    'DeviceUpdateStatus',
    'MDMConfiguration',
    'DeviceDeclarationsTab',
    'SecurityBaselinePanel',
    'DeviceMetadataPanel',
    'ADEPanel',
    'MDMDevicePanel',
    'ComplianceSection',
    'TimelineSection',
    'OperationsSection',
    'DiagnosticsLevelsPanel',
    'DeviceLogStreamPanel',
  ]
  const rendered = {}
  for (const [tab, panels] of Object.entries(panelsByTab)) {
    const contents = DeviceDetailTabContents({ ...props, selectedTab: tab })
    for (const panel of panels)
      assert.ok(contains(contents, panel), `${tab} ${panel}`)
    for (const panel of everyPanel)
      if (contains(contents, panel)) (rendered[panel] ??= []).push(tab)
  }
  for (const panel of everyPanel)
    assert.equal(rendered[panel]?.length, 1, panel)

  const inventory = findElement(
    DeviceDetailTabContents({ ...props, selectedTab: 'software' }),
    (node) => node.type?.name === 'InventorySection',
  )
  assert.equal(inventory?.props.platform, 'macos')
  assert.ok(
    findElement(
      DeviceDetailTabContents({ ...props, selectedTab: 'configuration' }),
      (node) =>
        node.props?.id === 'effective-settings' &&
        node.props.children.props.view === 'settings',
    ),
    'Effective settings have their own configuration section',
  )
})

test('an eligible Mac exposes companion messages on its Activity tab', () => {
  const panelFor = (device, grants) =>
    findElement(
      DeviceDetailTabContents({
        workspace: agentRecordWorkspace(device),
        selectedTab: 'activity',
        hasCapability: (capability) => grants.includes(capability),
        onRefresh: async () => {},
      }),
      (element) => element.type?.name === 'DeviceNoticePanel',
    )
  const mac = panelFor({}, ['operations.read', 'operations.create'])
  assert.equal(mac?.props.deviceId, 'device-1')
  assert.equal(mac.props.canSend, true)
  assert.equal(panelFor({}, ['operations.read'])?.props.canSend, false)
  assert.equal(panelFor({ platform: 'linux' }, ['operations.create']), null)
  assert.equal(panelFor({}, []), null)
})

function agentRecordWorkspace(device = {}) {
  return {
    device: {
      id: 'device-1',
      name: 'Studio Mac',
      placement: 'Studio',
      platform: 'macos',
      liveness: 'current',
      lastSeenAt: '2026-11-22T10:00:00Z',
      authorityStatus: 'active',
      enrollmentApprovalSource: 'preauthorized',
      endpointUpdateVariant: 'standard',
      createdAt: '2026-11-01T10:00:00Z',
      revokedAt: null,
      retiredAt: null,
      retiredByOwnerUserId: null,
      sourceVersions: {
        agentVersion: '1.2.3',
        homebrewVersion: '5.0.0',
        workbrewVersion: null,
      },
      facts: { marketingName: 'Mac Studio' },
      ...device,
    },
    compliance: { status: 'compliant' },
  }
}

test('diagnostics 403 names its capability and offers no retry', async () => {
  const originalWindow = globalThis.window
  globalThis.window = {
    setInterval: () => 1,
    clearInterval: () => {},
  }
  const forbidden = new OwnerApiError(
    403,
    ConsoleAPIError.fromHTTPStatus(403, {
      code: 'forbidden',
      detail: 'This session is not permitted to perform this action.',
      retryable: false,
      requestId: 'diagnostics-request-123',
    }),
  )
  const api = {
    getDeviceDiagnosticsLevels: async () => {
      throw forbidden
    },
    getFleetDiagnosticsLevels: async () => {
      throw forbidden
    },
  }

  try {
    const harness = createDeviceFactsHookHarness(DiagnosticsLevelsPanel)
    harness.render({ deviceId: 'device-1', api, mayManage: false })
    await Promise.resolve()
    await Promise.resolve()

    const markup = renderToStaticMarkup(
      harness.render({ deviceId: 'device-1', api, mayManage: false }),
    )
    assert.match(markup, /endpoint\.update\.read/)
    assert.match(markup, /diagnostics-request-123/)
    assert.doesNotMatch(markup, /Try again/)
    assert.doesNotMatch(markup, /Retry when ready/)
  } finally {
    if (originalWindow === undefined) delete globalThis.window
    else globalThis.window = originalWindow
  }
})

test('device Attributes submit the selected diagnostics scope, levels and expiry', async (t) => {
  const pending = deferred()
  const writes = []
  const levels = { daemon: 'info', containment: 'info', rootHelper: 'info' }
  const configuration = {
    levels,
    source: 'default',
    issuedAt: 1786064400,
    expiresAt: 1786068000,
  }
  const api = {
    getDeviceDiagnosticsLevels: async () => configuration,
    getFleetDiagnosticsLevels: async () => configuration,
    setFleetDiagnosticsLevels: async (request) => {
      writes.push(request)
      await pending.promise
    },
  }
  const panel = (grants) =>
    findElement(
      DeviceDetailTabContents({
        workspace: agentRecordWorkspace(),
        selectedTab: 'attributes',
        hasCapability: (capability) => grants.includes(capability),
      }),
      (node) => node.type === DiagnosticsLevelsPanel,
    )
  const readOnly = panel(['endpoint.update.read'])
  const editable = panel(['endpoint.update.read', 'diagnostics.manage'])
  const harness = createDeviceFactsHookHarness(editable.type)
  // Unmount the interval effect before the fixture restores window.
  t.after(harness.unmount)
  fleetPageFixture(t, '/devices/device-1')
  harness.render({ ...readOnly.props, api })
  await settleRead()
  const readOnlyMarkup = renderToStaticMarkup(
    harness.render({ ...readOnly.props, api }),
  )
  assert.match(readOnlyMarkup, /Effective log levels/u)
  assert.doesNotMatch(readOnlyMarkup, /Raise diagnostics level/u)

  const render = () => harness.render({ ...editable.props, api })
  const control = (tree, id) => {
    const field = findElement(tree, (node) => node.props?.id === id)
    return field.props.children ?? field.type(field.props).props.children
  }
  const form = (tree) => findElement(tree, (node) => node.type === 'form')
  const tree = render()
  assert.equal(control(tree, 'diagnostics-scope').props.value, 'device')
  assert.equal(control(tree, 'diagnostics-expiry').props.value, '3600')
  for (const [name, value] of Object.entries({
    scope: 'fleet',
    daemon: 'debug',
    containment: 'error',
    'root-helper': 'debug',
    expiry: '14400',
  }))
    control(tree, `diagnostics-${name}`).props.onChange({ target: { value } })
  assert.deepEqual(writes, [])

  form(render()).props.onSubmit({ preventDefault() {} })
  assert.deepEqual(writes, [
    {
      levels: { daemon: 'debug', containment: 'error', rootHelper: 'debug' },
      expiresInSeconds: 14400,
    },
  ])
  assert.equal(control(render(), 'diagnostics-scope').props.disabled, true)
  pending.resolve()
  await settleRead()
  const saved = render()
  assert.equal(control(saved, 'diagnostics-scope').props.disabled, false)
  assert.match(renderToStaticMarkup(saved), /Fleet diagnostics levels raised/u)
})

test('a superseded device facts response cannot render after the newer request', async () => {
  const oldInitialRequest = deferred()
  const oldLateRequest = deferred()
  const newRequest = deferred()
  const originalGetDeviceFacts = ownerApi.getDeviceFacts
  let oldRequestCount = 0
  ownerApi.getDeviceFacts = (deviceId) => {
    if (deviceId === 'old') {
      oldRequestCount++
      return (oldRequestCount === 1 ? oldInitialRequest : oldLateRequest)
        .promise
    }
    return newRequest.promise
  }

  try {
    const harness = createDeviceFactsHookHarness(DeviceFactsPanel)
    harness.render({ deviceId: 'old' })
    oldInitialRequest.resolve(deviceFactsFor('old'))
    await Promise.resolve()
    await Promise.resolve()
    assert.match(
      renderToStaticMarkup(harness.render({ deviceId: 'old' })),
      /Model old/,
    )

    const refreshButton = findElement(
      harness.render({ deviceId: 'old' }),
      (node) => node.type?.name === 'Button',
    )
    assert.ok(refreshButton)
    refreshButton.props.onClick()

    harness.render({ deviceId: 'new' })
    const pendingMarkup = renderToStaticMarkup(
      harness.render({ deviceId: 'new' }),
    )
    assert.doesNotMatch(pendingMarkup, /Model old/)

    newRequest.resolve(deviceFactsFor('new'))
    await Promise.resolve()
    await Promise.resolve()

    const newMarkup = renderToStaticMarkup(harness.render({ deviceId: 'new' }))
    assert.match(newMarkup, /Model new/)
    assert.doesNotMatch(newMarkup, /Model old/)

    oldLateRequest.resolve(deviceFactsFor('old'))
    await Promise.resolve()
    await Promise.resolve()

    const lateMarkup = renderToStaticMarkup(harness.render({ deviceId: 'new' }))
    assert.match(lateMarkup, /Model new/)
    assert.doesNotMatch(lateMarkup, /Model old/)
  } finally {
    ownerApi.getDeviceFacts = originalGetDeviceFacts
  }
})

test('Linux inventory shows uptime at collection and last boot independently', async () => {
  const original = ownerApi.getDeviceFacts
  const render = async (uptimeSeconds, lastBootAt) => {
    ownerApi.getDeviceFacts = async (deviceId) => {
      const response = deviceFactsFor(deviceId)
      return {
        ...response,
        facts: {
          ...response.facts,
          hashRevision: 'brewmdm.device-facts/v3',
          platform: 'linux',
          operatingSystem: {
            name: 'Linux',
            distributionId: 'ubuntu',
            version: '24.04',
            kernelRelease: '6.8.0',
          },
          hardware: {
            ...response.facts.hardware,
            marketingName: null,
            serialNumber: null,
          },
          runtime: { ...response.facts.runtime, uptimeSeconds, lastBootAt },
          security: {
            uefiSecureBoot: 'unknown',
            kernelLockdown: 'unknown',
            selinux: 'unknown',
            appArmor: 'unknown',
            rootVolumeEncryption: 'unknown',
          },
        },
      }
    }
    const harness = createDeviceFactsHookHarness(DeviceFactsPanel)
    const props = { deviceId: 'linux-1', platform: 'linux' }
    harness.render(props)
    await Promise.resolve()
    await Promise.resolve()
    return renderToStaticMarkup(harness.render(props))
  }
  try {
    const known = await render(7200, '2026-08-19T22:00:00Z')
    assert.match(known, /2 hours/)
    assert.match(known, /2026-08-19T22:00:00\.000Z/)
    const fresh = await render(0, null)
    assert.match(fresh, /0 seconds/)
    assert.match(fresh, /Last boot<\/dt><dd[^>]*>Not reported/)
    const missing = await render(null, '2026-08-19T22:00:00Z')
    assert.match(missing, /Uptime at collection<\/dt><dd[^>]*>Not reported/)
    assert.match(missing, /2026-08-19T22:00:00\.000Z/)
  } finally {
    ownerApi.getDeviceFacts = original
  }
})

test('a Linux device never draws the macOS record as its facts', async () => {
  const original = ownerApi.getDeviceFacts
  let requests = 0
  ownerApi.getDeviceFacts = async (deviceId) => {
    requests++
    const response = deviceFactsFor(deviceId)
    return {
      ...response,
      facts: {
        ...response.facts,
        hashRevision: 'brewmdm.device-facts/v3',
        platform: 'macos',
        homebrewPrefixObservations: {
          optHomebrew: 'present',
          usrLocal: 'undetermined',
        },
      },
    }
  }
  try {
    const harness = createDeviceFactsHookHarness(DeviceFactsPanel)
    harness.render({ deviceId: 'linux-1', platform: 'linux' })
    await Promise.resolve()
    await Promise.resolve()
    const markup = renderToStaticMarkup(
      harness.render({ deviceId: 'linux-1', platform: 'linux' }),
    )
    assert.match(markup, /not available for this\s+device yet/)
    assert.match(markup, /Not applicable/)
    assert.doesNotMatch(
      markup,
      /Model linux-1|SIP|FileVault|\/opt\/homebrew|Command Line Tools|Loading/,
    )
    assert.equal(requests, 1)

    const mac = createDeviceFactsHookHarness(DeviceFactsPanel)
    mac.render({ deviceId: 'mac-1', platform: 'macos' })
    await Promise.resolve()
    await Promise.resolve()
    const macMarkup = renderToStaticMarkup(
      mac.render({ deviceId: 'mac-1', platform: 'macos' }),
    )
    assert.match(macMarkup, /Model mac-1/)
    assert.match(
      macMarkup,
      /\/opt\/homebrew present · \/usr\/local undetermined/,
    )
    assert.equal(requests, 2)
  } finally {
    ownerApi.getDeviceFacts = original
  }
})

const ruleOptions = [
  { fact: 'ring', operators: ['equals', 'not_equals'] },
  { fact: 'platform', operators: ['equals', 'not_equals'] },
  {
    fact: 'installed_package',
    operators: ['present', 'absent', 'version_equals'],
  },
]
const compositeRule = {
  all: [
    { predicate: { fact: 'ring', op: 'equals', value: 'canary' } },
    {
      any: [
        { predicate: { fact: 'platform', op: 'equals', value: 'macos' } },
        {
          not: {
            predicate: {
              fact: 'installed_package',
              op: 'present',
              value: 'curl',
            },
          },
        },
      ],
    },
  ],
}

test('multi-predicate editor preserves every saved branch and refuses unsupported drafts', () => {
  assert.deepEqual(
    editableDynamicRule(compositeRule, ruleOptions),
    compositeRule,
  )
  assert.equal(editableDynamicRule({ all: [] }, ruleOptions), null)
  assert.equal(
    editableDynamicRule(
      { predicate: { fact: 'future', op: 'equals', value: 'x' } },
      ruleOptions,
    ),
    null,
  )
  assert.equal(
    editableDynamicRule(
      { predicate: { fact: 'ring', op: 'absent', value: 'canary' } },
      ruleOptions,
    ),
    null,
  )
  const markup = renderToStaticMarkup(
    createElement(DynamicRuleEditor, {
      rule: compositeRule,
      options: ruleOptions,
      onChange: () => {},
      disabled: false,
    }),
  )
  assert.match(markup, /Match all/)
  assert.match(markup, /Match any/)
  assert.match(markup, /Negate/)
  assert.match(markup, /canary/)
  assert.match(markup, /curl/)
})

// The server's rule vocabulary (internal/groups PredicateOptions), trimmed to
// the inventory facts the editor must word and type (#1570).
const describedOptions = [
  {
    fact: 'ddm.diskmanagement.filevault.enabled',
    operators: [
      'equals',
      'not_equals',
      'age_less_than',
      'age_greater_than_or_equal',
    ],
    label: 'FileVault on',
    category: 'Security',
    valueKind: 'boolean',
    choices: [
      { value: 'true', label: 'Yes' },
      { value: 'false', label: 'No' },
    ],
    valuelessOperators: [],
    parameter: null,
    unit: '',
    source: 'Declarative status report: diskmanagement.filevault.enabled.',
  },
  {
    fact: 'ddm.mdm.enrollment-type',
    operators: ['equals', 'not_equals'],
    label: 'Enrolment type (supervision)',
    category: 'Management',
    valueKind: 'choice',
    choices: [
      { value: 'supervised', label: 'Supervised' },
      { value: 'user', label: 'User enrolment' },
    ],
    valuelessOperators: [],
    parameter: null,
    unit: '',
    source: 'Declarative status report: mdm.enrollment-type.',
  },
  {
    fact: 'storage_free_gb',
    operators: ['less_than', 'greater_than_or_equal'],
    label: 'Available storage',
    category: 'Hardware',
    valueKind: 'number',
    choices: [],
    valuelessOperators: [],
    parameter: null,
    unit: 'GB',
    source: 'Agent: device facts.',
  },
  {
    fact: 'posture_rule',
    operators: ['equals', 'not_equals'],
    label: 'Posture rule result',
    category: 'Compliance',
    valueKind: 'choice',
    choices: [{ value: 'non-compliant', label: 'Non-compliant' }],
    valuelessOperators: [],
    parameter: {
      label: 'Posture rule',
      operators: ['equals', 'not_equals'],
      choices: [{ value: 'storage-encryption', label: 'storage-encryption' }],
    },
    unit: '',
    source: 'The posture sweep.',
  },
  {
    fact: 'open_vulnerability',
    operators: ['present', 'absent'],
    label: 'Open vulnerability',
    category: 'Software',
    valueKind: 'choice',
    choices: [{ value: 'high', label: 'High or higher' }],
    valuelessOperators: [],
    parameter: null,
    unit: '',
    source: 'The latest advisory refresh.',
  },
  {
    fact: 'custom_attribute.0b7c1e2a-3d4f-4a5b-8c6d-7e8f9a0b1c2d',
    operators: ['less_than', 'greater_than', 'present', 'absent'],
    label: 'Warranty end',
    category: 'Custom attributes',
    valueKind: 'date-time',
    choices: [],
    valuelessOperators: ['present', 'absent'],
    parameter: null,
    unit: '',
    source: 'The value the agent last reported.',
  },
]
const attributeFact = describedOptions[5].fact

test('rule options carry the server labels, categories, choices and units, and refuse a partial option', async () => {
  let body = { options: describedOptions }
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json(body),
  })
  assert.deepEqual(await api.ruleOptions(), describedOptions)
  for (const broken of [
    { fact: 'ring', operators: ['equals'] },
    { ...describedOptions[0], label: '' },
    { ...describedOptions[0], choices: [{ value: 'true' }] },
    {
      ...describedOptions[3],
      parameter: { label: 'Rule', operators: [], choices: [] },
    },
    { ...describedOptions[0], extra: true },
  ]) {
    body = { options: [broken] }
    await assert.rejects(
      api.ruleOptions(),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

test('rule preview posts the draft and reads matching, non-matching and unknown counts', async () => {
  const requests = []
  let body = {
    preview: {
      endpointIds: ['e1'],
      counts: { matching: 2, notMatching: 3, unknown: 1 },
    },
  }
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, init) => {
      requests.push({ path, method: init.method, body: init.body })
      return Response.json(body)
    },
  })
  const rule = {
    predicate: {
      fact: 'ddm.diskmanagement.filevault.enabled',
      op: 'equals',
      value: 'true',
    },
  }
  assert.deepEqual(await api.previewRule(rule), body.preview)
  assert.deepEqual(requests, [
    {
      path: '/api/v1/device-groups/rule/preview',
      method: 'POST',
      body: JSON.stringify(rule),
    },
  ])
  body = {
    preview: {
      endpointIds: ['e1'],
      counts: { matching: 2, notMatching: 3, unknown: 2 },
      unknownReasons: { missingOrInvalid: 1, stale: 1, unsupported: 1 },
    },
  }
  const preview = await api.previewRule(rule)
  assert.deepEqual(preview, body.preview)
  assert.match(
    dynamicPreviewMessage(preview.counts, preview.unknownReasons),
    /1 missing or invalid, 1 stale, 1 unsupported/u,
  )
  body.preview.unknownReasons.stale = 3
  await assert.rejects(api.previewRule(rule))
  for (const counts of [
    { matching: -1, notMatching: 0, unknown: 0 },
    { matching: 0, notMatching: 0, unknown: 0 },
    { matching: 2, notMatching: 3 },
  ]) {
    body = { preview: { endpointIds: ['e1'], counts } }
    await assert.rejects(api.previewRule(rule))
  }
  assert.equal(
    dynamicPreviewMessage({ matching: 1, notMatching: 3, unknown: 2 }),
    'Preview: 1 device match, 3 devices do not match and 2 devices unknown. Unknown means the rule could not be decided: a required fact may be missing, unusable or not applicable. Unknown devices are not counted as matches. Nothing was saved.',
  )
})

test('a custom attribute presence test carries no value and a posture rule result needs its rule', async () => {
  const present = {
    predicate: { fact: attributeFact, op: 'present', value: '' },
  }
  assert.deepEqual(editableDynamicRule(present, describedOptions), present)
  assert.equal(
    editableDynamicRule(
      { predicate: { fact: attributeFact, op: 'present', value: 'x' } },
      describedOptions,
    ),
    null,
  )
  assert.equal(
    editableDynamicRule(
      { predicate: { fact: attributeFact, op: 'less_than', value: '' } },
      describedOptions,
    ),
    null,
  )
  assert.equal(
    editableDynamicRule(
      {
        predicate: {
          fact: 'posture_rule',
          op: 'equals',
          value: 'non-compliant',
        },
      },
      describedOptions,
    ),
    null,
  )
  const rule = {
    predicate: {
      fact: 'posture_rule',
      op: 'equals',
      value: 'non-compliant',
      package: 'storage-encryption',
    },
  }
  assert.deepEqual(editableDynamicRule(rule, describedOptions), rule)
  let saved = present
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ rule: saved }),
  })
  assert.deepEqual(await api.readRule('group'), present)
  saved = { predicate: { fact: 'ring', op: 'equals', value: '' } }
  await assert.rejects(api.readRule('group'))
})

test('device group membership rules use a saved group rather than free text', () => {
  const id = '22222222-2222-4222-8222-222222222222'
  const options = [
    {
      fact: 'device_group',
      label: 'Device group',
      valueKind: 'group',
      operators: ['present', 'absent'],
    },
  ]
  const rule = (value) => ({
    predicate: { fact: 'device_group', op: 'absent', value },
  })
  assert.deepEqual(editableDynamicRule(rule(id), options), rule(id))
  assert.equal(editableDynamicRule(rule('Group by name'), options), null)
  assert.equal(editableDynamicRule(rule(''), options), null)
  const html = renderToStaticMarkup(
    createElement(DynamicRuleEditor, {
      rule: rule(id),
      options,
      onChange: () => {},
      groupPicker: {
        client: { list: async () => ({ items: [], nextCursor: null }) },
        editingID: '11111111-1111-4111-8111-111111111111',
      },
    }),
  )
  assert.match(html, /is not a member of/u)
  assert.match(html, /Search saved groups/u)
  assert.doesNotMatch(html, /Predicate value/u)
})

test('SCIM group rules select a pushed key, never a label or a removed group', () => {
  const fact = 'assigned_directory_group'
  const value = '22222222-2222-4222-8222-222222222222'
  const option = {
    fact,
    valueKind: 'choice',
    label: 'Assigned user’s directory group',
    operators: ['present'],
    choices: [{ label: 'Engineering', value }],
  }
  const rule = (selected) => ({
    predicate: { fact, op: 'present', value: selected },
  })
  assert.deepEqual(editableDynamicRule(rule(value), [option]), rule(value))
  assert.equal(editableDynamicRule(rule('Engineering'), [option]), null)
  const empty = [{ ...option, choices: [] }]
  assert.equal(editableDynamicRule(rule(value), empty), null)
  const editor = (options) =>
    renderToStaticMarkup(
      createElement(DynamicRuleEditor, {
        rule: rule(value),
        options,
        onChange: () => {},
      }),
    )
  assert.match(
    editor([option]),
    /<option[^>]+selected=""[^>]*>Engineering<\/option>/u,
  )
  assert.match(
    editor(empty),
    /<option[^>]+disabled=""[^>]*>Directory group no longer available<\/option>/u,
  )
})

test('the rule editor words FileVault, enrolment type, storage units and posture rules plainly', () => {
  const render = (rule) =>
    renderToStaticMarkup(
      createElement(DynamicRuleEditor, {
        rule,
        options: describedOptions,
        onChange: () => {},
        disabled: false,
      }),
    )
  const fileVault = render({
    predicate: {
      fact: 'ddm.diskmanagement.filevault.enabled',
      op: 'equals',
      value: 'true',
    },
  })
  assert.match(fileVault, /<optgroup\b[^>]* label="Security"[^>]*>/)
  assert.match(fileVault, />FileVault on</)
  assert.match(fileVault, />Enrolment type \(supervision\)</)
  assert.match(
    fileVault,
    /<option\b(?=[^>]* value="true")(?=[^>]* selected="")[^>]*>Yes<\/option>/,
  )
  assert.doesNotMatch(fileVault, />ddm\.diskmanagement/)
  const storage = render({
    predicate: { fact: 'storage_free_gb', op: 'less_than', value: '50' },
  })
  assert.match(storage, /Predicate value \(GB\)/)
  assert.match(storage, /type="number"/)
  assert.match(storage, />is less than</)
  const posture = render({
    predicate: {
      fact: 'posture_rule',
      op: 'equals',
      value: 'non-compliant',
      package: 'storage-encryption',
    },
  })
  assert.match(posture, /Posture rule/)
  assert.match(posture, />FileVault on<\/option>/)
  const vulnerability = render({
    predicate: { fact: 'open_vulnerability', op: 'present', value: 'high' },
  })
  assert.match(vulnerability, />has one at or above</)
  assert.match(vulnerability, /Severity/)
  const attribute = render({
    predicate: { fact: attributeFact, op: 'present', value: '' },
  })
  assert.match(attribute, />has a value</)
  assert.match(attribute, />is before</)
  assert.doesNotMatch(attribute, /Predicate value/)
})

test('rule reads accept bounded server composites and reject malformed or oversized definitions', async () => {
  let rule = compositeRule
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json({ rule }),
  })
  assert.deepEqual(await api.readRule('group'), compositeRule)
  for (const invalid of [
    null,
    {},
    { all: [] },
    { any: [] },
    { all: [compositeRule], not: compositeRule },
    {
      predicate: { fact: 'ring', op: 'equals', value: 'canary', unknown: true },
    },
    { all: Array.from({ length: 33 }, () => compositeRule.all[0]) },
    Array.from({ length: 8 }).reduce(
      (child) => ({ not: child }),
      compositeRule.all[0],
    ),
  ]) {
    rule = invalid
    await assert.rejects(
      api.readRule('group'),
      (error) =>
        error instanceof ConsoleAPIError &&
        error.cause.kind === 'invalid-response',
    )
  }
})

function selectGroupRevision(tree, group) {
  const table = findElement(
    tree,
    (node) => node.props?.caption === 'Saved device groups',
  )
  const cell = table.props.columns
    .find(({ key }) => key === 'diagnostics')
    .render(group)
  findElement(
    cell,
    (node) =>
      node.type?.name === 'Button' &&
      node.props.children?.[0] === 'Revise' &&
      node.props.children?.[1]?.props?.children?.[1] === group.name,
  ).props.onClick()
}

function discardGroupEditorDraft(tree) {
  const dialog = findElement(
    tree,
    (node) => node.props?.title === 'Switch group editor?',
  )
  findElement(
    dialog.props.actions,
    (node) => node.props?.children === 'Discard draft and switch',
  ).props.onClick()
}

test('unavailable rule options remain visible through selection and creation without enabling edits', async () => {
  const groupId = '22222222-2222-4222-8222-222222222222'
  const group = {
    id: groupId,
    name: 'Cohort',
    description: null,
    ownership: null,
    currentRevision: 1,
    kind: 'dynamic',
    memberCount: 0,
    endpointCount: 0,
    createdAt: '2026-10-02T00:00:00Z',
    updatedAt: '2026-10-02T00:00:00Z',
  }
  const result = {
    group,
    revision: {
      groupId,
      revision: 1,
      name: 'Cohort',
      description: null,
      endpointIds: [],
      mdmMembers: [],
    },
    replayed: false,
  }
  let writes = 0
  let readFailure = false
  const props = {
    canManage: true,
    client: {
      list: async () => ({ items: [group], nextCursor: null }),
      ruleOptions: async () => {
        throw ConsoleAPIError.fromHTTPStatus(503)
      },
      read: async () => result,
      readRule: async () => {
        if (readFailure) throw ConsoleAPIError.fromHTTPStatus(503)
        return compositeRule
      },
      create: async () => {
        writes++
        return result
      },
      appRemovals: async () => ({ apps: [], atLeast: false }),
      setRule: async () => {
        writes++
      },
    },
    deviceClient: {
      listDevices: async () => ({ items: [], nextCursor: null }),
    },
  }
  const harness = createDeviceFactsHookHarness(DeviceGroupsPanel)
  let tree = harness.render(props)
  async function settle() {
    for (let index = 0; index < 12; index++) await Promise.resolve()
    tree = harness.render(props)
  }
  const field = (id) =>
    findElement(tree, (node) => node.props?.id === id)?.props.children
  function assertUnavailable() {
    assert.match(
      renderRoutedMarkup(tree),
      /Dynamic predicate options could not be loaded\. Editing is unavailable\./,
    )
    assert.equal(
      findElement(tree, (node) => node.type === DynamicRuleEditor).props
        .disabled,
      true,
    )
    const save = findElement(
      tree,
      (node) =>
        node.type?.name === 'Button' &&
        node.props.children === 'Save dynamic rule',
    )
    if (save) {
      assert.equal(save.props.disabled, true)
      save.props.onClick()
    }
  }
  findElement(
    tree,
    (node) =>
      node.type?.name === 'Button' && node.props.children === 'New group',
  ).props.onClick()
  tree = harness.render(props)
  await settle()
  field('device-group-kind').props.onChange({ target: { value: 'dynamic' } })
  field('device-group-name').props.onChange({ target: { value: 'Cohort' } })
  tree = harness.render(props)
  assertUnavailable()
  const submit = () =>
    findElement(tree, (node) => node.type === 'form').props.onSubmit({
      preventDefault() {},
    })
  submit()
  await settle()
  assert.equal(writes, 0)
  selectGroupRevision(tree, group)
  tree = harness.render(props)
  discardGroupEditorDraft(tree)
  await settle()
  assertUnavailable()
  assert.match(
    renderRoutedMarkup(tree),
    /Loaded the saved dynamic rule for Cohort/,
  )
  readFailure = true
  findElement(
    tree,
    (node) => node.props?.children === 'Reload revision',
  ).props.onClick()
  await settle()
  assertUnavailable()
  assert.match(
    renderRoutedMarkup(tree),
    /The saved dynamic rule could not be loaded\. Reload the revision before editing the rule\./,
  )
  assert.doesNotMatch(
    renderRoutedMarkup(tree),
    /Loaded the saved dynamic rule for Cohort/,
  )
  findElement(
    tree,
    (node) => node.props?.children === 'New group',
  ).props.onClick()
  await settle()
  field('device-group-name').props.onChange({ target: { value: 'Cohort' } })
  tree = harness.render(props)
  submit()
  await settle()
  assert.match(renderRoutedMarkup(tree), /Created Cohort\./)
  assert.equal(writes, 1)
  findElement(
    tree,
    (node) => node.props?.children === 'New group',
  ).props.onClick()
  tree = harness.render(props)
  field('device-group-kind').props.onChange({ target: { value: 'dynamic' } })
  tree = harness.render(props)
  assertUnavailable()
  assert.equal(writes, 1)
})

test('group creation previews the draft, evaluates server membership and refuses failed inspection', async () => {
  const groupId = '22222222-2222-4222-8222-222222222222'
  const endpointId = '11111111-1111-4111-8111-111111111111'
  const dateFact = 'custom_attribute.33333333-3333-4333-8333-333333333333'
  let savedRule = null
  let readFailure = null
  let saveFailure = false
  let evaluations = 0
  const revision = {
    groupId,
    revision: 1,
    name: 'Cohort',
    description: null,
    endpointIds: [],
    mdmMembers: [],
  }
  const result = {
    group: {
      id: groupId,
      name: 'Cohort',
      description: null,
      ownership: null,
      currentRevision: 1,
      kind: 'static',
      memberCount: 0,
      endpointCount: 0,
      createdAt: '2026-10-02T00:00:00Z',
      updatedAt: '2026-10-02T00:00:00Z',
    },
    revision,
    replayed: false,
  }
  const writes = []
  const previews = []
  const client = {
    list: async () => ({
      items: savedRule === null ? [] : [result.group],
      nextCursor: null,
    }),
    ruleOptions: async () => [
      ...ruleOptions,
      {
        fact: dateFact,
        operators: ['greater_than', 'present'],
        valueKind: 'date-time',
        valuelessOperators: ['present'],
      },
    ],
    create: async (input) => {
      writes.push(input)
      return result
    },
    read: async () =>
      evaluations === 0
        ? result
        : {
            ...result,
            group: { ...result.group, kind: 'dynamic', currentRevision: 2 },
            revision: { ...revision, revision: 2, endpointIds: [endpointId] },
          },
    readRule: async () => {
      if (readFailure) throw readFailure
      return savedRule
    },
    appRemovals: async () => ({ apps: [], atLeast: false }),
    setRule: async (id, rule) => {
      assert.equal(id, groupId)
      if (saveFailure) throw ConsoleAPIError.fromHTTPStatus(503)
      savedRule = rule
    },
    previewRule: async (rule) => {
      previews.push(rule)
      return {
        endpointIds: [],
        counts: { matching: 1, notMatching: 2, unknown: 3 },
        unknownReasons: { missingOrInvalid: 2, stale: 1, unsupported: 0 },
      }
    },
    evaluateRule: async () => {
      evaluations++
      return {
        revision: {
          ...revision,
          revision: 2,
          endpointIds: [endpointId],
          mdmMembers: [],
        },
        changed: true,
      }
    },
  }
  const props = {
    canManage: true,
    client,
    deviceClient: {
      listDevices: async () => ({ items: [], nextCursor: null }),
    },
  }
  const harness = createDeviceFactsHookHarness(DeviceGroupsPanel)
  let tree = harness.render(props)
  async function settle() {
    for (let index = 0; index < 12; index++) await Promise.resolve()
    tree = harness.render(props)
  }
  const field = (id) =>
    findElement(tree, (node) => node.props?.id === id)?.props.children
  const button = (label) =>
    findElement(
      tree,
      (node) => node.type?.name === 'Button' && node.props.children === label,
    )
  button('New group').props.onClick()
  await settle()
  field('device-group-name').props.onChange({ target: { value: 'Cohort' } })
  field('device-group-kind').props.onChange({ target: { value: 'dynamic' } })
  tree = harness.render(props)
  const editor = findElement(tree, (node) => node.type === DynamicRuleEditor)
  assert.equal(editor.props.disabled, false)
  editor.props.onChange(compositeRule)
  tree = harness.render(props)
  button('Preview matches').props.onClick()
  await settle()
  assert.deepEqual(previews, [compositeRule])
  assert.equal(savedRule, null)
  assert.match(
    renderRoutedMarkup(tree),
    /Preview: 1 device match, 2 devices do not match and 3 devices unknown\./,
  )
  const previewDate = async (op, value) => {
    const draft = { not: { predicate: { fact: dateFact, op, value } } }
    findElement(tree, (node) => node.type === DynamicRuleEditor).props.onChange(
      draft,
    )
    tree = harness.render(props)
    assert.equal(button('Preview matches').props.disabled, false)
    button('Preview matches').props.onClick()
    await settle()
    return draft
  }
  await previewDate('greater_than', '123')
  assert.deepEqual(previews, [compositeRule])
  assert.match(
    renderRoutedMarkup(tree),
    /Enter a date and time with a time zone/,
  )
  assert.doesNotMatch(renderRoutedMarkup(tree), /3 devices unknown/)
  assert.equal(button('Create group').props.disabled, false)
  const validDate = await previewDate(
    'greater_than',
    '2026-01-01T8:15:00,5+01:00',
  )
  const presence = await previewDate('present', '')
  assert.deepEqual(previews, [compositeRule, validDate, presence])
  assert.match(renderRoutedMarkup(tree), /2 missing or invalid, 1 stale/)
  assert.doesNotMatch(
    renderRoutedMarkup(tree),
    /Enter a date and time with a time zone/,
  )
  findElement(tree, (node) => node.type === DynamicRuleEditor).props.onChange(
    compositeRule,
  )
  tree = harness.render(props)
  assert.deepEqual(writes, [])
  assert.equal(button('Create group').props.disabled, false)
  findElement(tree, (node) => node.type === 'form').props.onSubmit({
    preventDefault() {},
  })
  await settle()
  assert.deepEqual(writes, [{ name: 'Cohort', endpointIds: [] }])
  assert.match(renderRoutedMarkup(tree), /Created Cohort\./)
  assert.deepEqual(savedRule, compositeRule)
  assert.equal(evaluations, 1)
  assert.match(
    renderRoutedMarkup(tree),
    /Published membership revision 2\. Matched 1 device\./,
  )
  selectGroupRevision(tree, result.group)
  await settle()
  saveFailure = true
  findElement(tree, (node) => node.type === DynamicRuleEditor).props.onChange(
    presence,
  )
  tree = harness.render(props)
  button('Save dynamic rule').props.onClick()
  await settle()
  assert.match(
    renderRoutedMarkup(tree),
    /The dynamic rule could not be saved\./,
  )
  assert.doesNotMatch(
    renderRoutedMarkup(tree),
    /Dynamic predicate options could not be loaded/,
  )
  assert.equal(button('Save dynamic rule').props.disabled, false)
  assert.equal(
    findElement(tree, (node) => node.type === DynamicRuleEditor).props.disabled,
    false,
  )
  assert.deepEqual(savedRule, compositeRule)
  assert.equal(evaluations, 1, 'a failed save must not evaluate the old rule')
  assert.deepEqual(
    findElement(tree, (node) => node.props?.id === 'device-group-endpoints')
      .props.selectedIdentifiers,
    [endpointId],
  )
  button('Reload revision').props.onClick()
  tree = harness.render(props)
  discardGroupEditorDraft(tree)
  await settle()
  assert.deepEqual(
    findElement(tree, (node) => node.type === DynamicRuleEditor).props.rule,
    compositeRule,
  )
  readFailure = ConsoleAPIError.fromHTTPStatus(503)
  button('Reload revision').props.onClick()
  await settle()
  assert.equal(button('Save dynamic rule').props.disabled, true)
  assert.equal(
    findElement(tree, (node) => node.type === DynamicRuleEditor).props.disabled,
    true,
  )
  assert.deepEqual(savedRule, compositeRule)
})

test('test endpoint variants are visibly flagged while production stays literal', () => {
  assert.match(
    renderToStaticMarkup(
      createElement(EndpointUpdateVariantBadge, { variant: 'test' }),
    ),
    /ui-badge--outline">Test device<\/span>/,
  )
  assert.match(
    renderToStaticMarkup(
      createElement(EndpointUpdateVariantBadge, { variant: 'production' }),
    ),
    /ui-badge--outline">Production<\/span>/,
  )
})

test('All devices starts with the unified default columns and keeps the rest behind the picker', () => {
  assert.deepEqual(defaultFleetColumnKeys, [
    'name',
    'platform',
    'management',
    'compliance',
    'facts',
    'sourceVersions',
    'lastSeenAt',
    'groups',
  ])
  assert.equal(defaultFleetColumnKeys.includes('updateRing'), false)
  assert.equal(defaultFleetColumnKeys.includes('createdAt'), false)
  assert.equal(defaultFleetColumnKeys.includes('endpointUpdateVariant'), false)
  const withOwner = toggleFleetColumn(
    defaultFleetColumnKeys,
    'approvingOwnerUserId',
  )
  assert.equal(withOwner.includes('approvingOwnerUserId'), true)
  assert.deepEqual(
    toggleFleetColumn(withOwner, 'approvingOwnerUserId'),
    defaultFleetColumnKeys,
  )
})

test('sparse endpoint facts render an explicit absence instead of empty placeholders', () => {
  assert.equal(fleetDeviceFactsLabel('macos', null), 'Not reported')
  assert.equal(fleetDeviceFactsLabel('linux', undefined), 'Not reported')
  assert.equal(
    fleetDeviceFactsLabel('macos', { osVersion: '', osBuild: '' }),
    'Not reported',
  )
  // A Linux report has no build, and may name neither distribution nor version.
  const linuxFacts = { osVersion: '', osBuild: '', distributionId: null }
  assert.equal(fleetDeviceFactsLabel('linux', linuxFacts), 'Linux')
  assert.equal(
    fleetDeviceFactsLabel('linux', { ...linuxFacts, osVersion: '6.12' }),
    'Linux 6.12',
  )
  assert.equal(
    fleetDeviceModelLabel({ marketingName: '', modelIdentifier: '' }),
    'Not reported',
  )
  assert.equal(
    fleetDeviceModelLabel({ marketingName: null, modelIdentifier: 'Mac15,8' }),
    'Mac15,8',
  )
  assert.equal(fleetDeviceFactsStatusLabel('current'), 'Current facts')
  assert.equal(fleetDeviceFactsStatusLabel('stale'), 'Stale facts')
})

test('daemon privacy presentation retains undetermined rather than treating it as absent', () => {
  assert.equal(privacyGrantPresentation('granted'), 'Granted')
  assert.equal(privacyGrantPresentation('denied'), 'Denied')
  assert.equal(privacyGrantPresentation('undetermined'), 'Undetermined')
})

test('platform is an authoritative visible discriminator', () => {
  assert.equal(fleetDevicePlatformLabel('macos'), 'macOS')
  assert.equal(fleetDevicePlatformLabel('linux'), 'Linux')
  assert.equal(
    fleetHasActiveFilters({
      platform: 'linux',
      sort: 'createdAt',
      direction: 'desc',
    }),
    true,
  )
  assert.equal(
    fleetPlatformFilterScopeMessage('ready', null, true),
    'All devices for the current controls are loaded.',
  )
  assert.equal(
    fleetPlatformFilterScopeMessage('ready', 'next', true),
    'Load more devices to extend the loaded set.',
  )
  assert.match(
    fleetPlatformFilterScopeMessage('failed', null, true),
    /incomplete/,
  )
})

test('Linux cask policy terms are visible and explicitly not applicable', () => {
  const state = cataloguePolicyTermState('linux', {
    ...metadata('homebrew/cask/example', 'Example'),
    kind: 'cask',
    availability: {
      platform: 'linux',
      architecture: 'x86_64',
      status: 'hard-refused',
      bottleTag: null,
    },
  })
  assert.deepEqual(state, {
    status: 'not-applicable',
    label: 'Not applicable',
    reason: 'This cask is refused on Linux.',
  })
})

test('outdated inventory actions open the New operation flow for that device', () => {
  assert.equal(
    inventoryUpgradeHref('11111111-1111-4111-8111-111111111111'),
    '/activity?create=1&targetEndpointId=11111111-1111-4111-8111-111111111111',
  )
})

test('diagnostics expiry renders a live remaining duration', () => {
  assert.equal(diagnosticsRemainingDuration(3600, 3_599_100), '1s remaining')
  assert.equal(
    diagnosticsRemainingDuration(4_500, 3_600_000),
    '15m 0s remaining',
  )
})

test('ring assignment reloads the active fleet query after the mutation completes', async () => {
  const calls = []
  let activeQuery = 'ring=canary'
  await completeFleetRingAssignment(
    async () => {
      calls.push('assign')
      activeQuery = 'ring=early'
    },
    async () => {
      calls.push(`reload-${activeQuery}`)
    },
  )
  assert.deepEqual(calls, ['assign', 'reload-ring=early'])
})

test('package requests publish only for the active package query generation', () => {
  assert.equal(fleetListRequestIsCurrent(7, 7), true)
  assert.equal(fleetListRequestIsCurrent(6, 7), false)
  assert.equal(packageRequestIsCurrent(4, 4), true)
  assert.equal(packageRequestIsCurrent(3, 4), false)
})

test('package tables change their sort directions independently', () => {
  const current = new URLSearchParams(
    'packageCurrentDirection=desc&packageEventDirection=desc&packageIdentity=homebrew%2Fcore%2Ftree',
  )
  const next = packageSortToSearchParams(
    'packageCurrentSort',
    'deviceName',
    'packageCurrentDirection',
    'asc',
    current,
  )
  assert.equal(next.get('packageCurrentSort'), 'deviceName')
  assert.equal(next.get('packageCurrentDirection'), 'asc')
  assert.equal(next.get('packageEventSort'), null)
  assert.equal(next.get('packageEventDirection'), 'desc')
  assert.equal(next.get('packageIdentity'), 'homebrew/core/tree')
})

test('package results remain visible only for their canonical URL query', () => {
  assert.equal(
    packageResponseMatchesQuery(
      'formula\u0000homebrew/core/tree',
      'formula\u0000homebrew/core/tree',
    ),
    true,
  )
  assert.equal(
    packageResponseMatchesQuery(
      'formula\u0000homebrew/core/tree',
      'formula\u0000homebrew/core/jq',
    ),
    false,
  )
  assert.equal(
    packageResponseMatchesQuery(null, 'formula\u0000homebrew/core/tree'),
    false,
  )
})

test('fleet refresh retains rows only when their response belongs to the active URL query', () => {
  assert.equal(fleetListResponseMatchesQuery('search=Lab', 'search=Lab'), true)
  assert.equal(
    fleetListResponseMatchesQuery('search=Lab', 'search=Build'),
    false,
  )
  assert.equal(fleetListResponseMatchesQuery(null, 'search=Build'), false)
})

test('list rows are hidden until their response matches the active URL query', () => {
  assert.equal(
    listResponseMatchesQuery('claimSearch=Lab', 'claimSearch=Lab'),
    true,
  )
  assert.equal(
    listResponseMatchesQuery('claimSearch=Lab', 'claimSearch=Build'),
    false,
  )
  assert.equal(listResponseMatchesQuery(null, 'claimSearch=Build'), false)
})

test('current inventory response identity includes the device route', () => {
  const controls = 'inventorySearch=tree&inventorySort=identity'
  assert.notEqual(
    inventoryRequestIdentity('device-a', controls),
    inventoryRequestIdentity('device-b', controls),
  )
  assert.equal(
    inventoryRequestIdentity('device-a', controls),
    inventoryRequestIdentity('device-a', controls),
  )
})

test('fleet controls preserve package, claim, and vulnerability URL state', () => {
  const current = new URLSearchParams(
    'packageIdentity=homebrew%2Fcore%2Ftree&claimSearch=Lab&search=old&cursor=stale&devicePage=3',
  )
  const next = fleetFiltersToSearchParams(
    {
      search: 'new',
      platform: 'linux',
      authorityStatus: 'active',
      liveness: 'stale',
      agentReleaseMismatch: true,
      policyDeviation: true,
      retired: true,
      vulnerabilityKind: 'formula',
      vulnerabilityIdentity: 'homebrew/core/curl',
      vulnerabilityAdvisoryId: 'OSV-TEST',
      sort: 'name',
      direction: 'asc',
    },
    current,
  )
  assert.equal(next.get('packageIdentity'), 'homebrew/core/tree')
  assert.equal(next.get('claimSearch'), 'Lab')
  assert.equal(next.get('search'), 'new')
  assert.equal(next.get('platform'), 'linux')
  assert.equal(next.get('status'), 'active')
  assert.equal(next.get('liveness'), 'stale')
  assert.equal(next.get('agentReleaseMismatch'), 'true')
  assert.equal(next.get('policyDeviation'), 'true')
  assert.equal(next.get('retired'), 'true')
  assert.equal(next.get('vulnerabilityKind'), 'formula')
  assert.equal(next.get('vulnerabilityIdentity'), 'homebrew/core/curl')
  assert.equal(next.get('vulnerabilityAdvisoryId'), 'OSV-TEST')
  assert.equal(next.has('cursor'), false)
  assert.equal(next.has('devicePage'), false)
})

test('fleet vulnerability drill-through accepts the closed formula and cask kinds', () => {
  const cask = fleetFiltersFromSearchParams(
    new URLSearchParams(
      'vulnerabilityKind=cask&vulnerabilityIdentity=example-cask&vulnerabilityAdvisoryId=ADV-1',
    ),
    true,
  )
  assert.equal(cask.vulnerabilityKind, 'cask')
  assert.equal(cask.vulnerabilityIdentity, 'example-cask')
  assert.equal(cask.vulnerabilityAdvisoryId, 'ADV-1')

  const unknown = fleetFiltersFromSearchParams(
    new URLSearchParams(
      'vulnerabilityKind=unknown&vulnerabilityIdentity=example',
    ),
    true,
  )
  assert.equal(unknown.vulnerabilityKind, undefined)
})

test('fleet filters the session may not read are dropped like the ring filter', () => {
  const parameters = new URLSearchParams(
    'ring=canary&agentReleaseMismatch=true&policyDeviation=true&vulnerabilityKind=formula&vulnerabilityIdentity=homebrew%2Fcore%2Fcurl&vulnerabilityAdvisoryId=OSV-TEST',
  )
  const readable = fleetFiltersFromSearchParams(parameters, true, true, true)
  assert.equal(readable.ring, 'canary')
  assert.equal(readable.agentReleaseMismatch, true)
  assert.equal(readable.vulnerabilityAdvisoryId, 'OSV-TEST')

  const restricted = fleetFiltersFromSearchParams(
    parameters,
    false,
    false,
    false,
  )
  assert.equal(restricted.ring, undefined)
  assert.equal(restricted.agentReleaseMismatch, undefined)
  assert.equal(restricted.vulnerabilityKind, undefined)
  assert.equal(restricted.vulnerabilityIdentity, undefined)
  assert.equal(restricted.vulnerabilityAdvisoryId, undefined)
  assert.equal(restricted.policyDeviation, true)
})

test('fleet empty-state recovery appears only when a real filter is active', () => {
  assert.equal(
    fleetHasActiveFilters({ sort: 'createdAt', direction: 'desc' }),
    false,
  )
  assert.equal(
    fleetHasActiveFilters({
      search: 'build',
      sort: 'createdAt',
      direction: 'desc',
    }),
    true,
  )
  assert.equal(
    fleetHasActiveFilters({
      vulnerabilityKind: 'formula',
      vulnerabilityIdentity: 'homebrew/core/curl',
      sort: 'createdAt',
      direction: 'desc',
    }),
    true,
  )
})

test('retirement selection resolves one exact canonical-ID-sorted list', () => {
  const first = { id: '11111111-1111-4111-8111-111111111111', name: 'First' }
  const second = { id: '22222222-2222-4222-8222-222222222222', name: 'Second' }
  assert.deepEqual(
    exactRetirementDevices([second, first, second]).map((device) => device.id),
    [first.id, second.id],
  )
})

test('claim and inventory searches keep a multi-character draft local until apply', () => {
  const claims = { sort: 'createdAt', direction: 'desc' }
  const inventory = { sort: 'identity', direction: 'asc', filters: {} }
  assert.deepEqual(
    enrollmentClaimQueryWithSearchDraft(claims, ' BrewMDM Wave 3 '),
    { ...claims, search: 'BrewMDM Wave 3' },
  )
  assert.deepEqual(
    inventoryQueryWithSearchDraft(inventory, ' homebrew/core/tree '),
    { ...inventory, search: 'homebrew/core/tree' },
  )
})

test('compliance read failures hide raw status and only offer retry for a recoverable failure', () => {
  const render = (status) =>
    renderRoutedMarkup(
      createElement(ComplianceSection, {
        deviceId: 'test-device',
        onRefresh: async () => {},
        workspace: {
          complianceState: 'failed',
          complianceFailureStatus: status,
        },
      }),
    )
  const unavailable = render(503)
  assert.doesNotMatch(unavailable, /HTTP 503/)
  assert.match(unavailable, /temporarily unavailable/i)
  assert.match(unavailable, />Try again</)

  const denied = render(403)
  assert.doesNotMatch(denied, /HTTP 403/)
  assert.match(denied, /not permitted/i)
  assert.doesNotMatch(denied, />Try again</)
})

function fleetPageFixture(t, pathname, cookie = '') {
  const timers = new Set()
  const previousWindow = globalThis.window
  const previousDocument = globalThis.document
  globalThis.document = {
    cookie,
    addEventListener() {},
    removeEventListener() {},
  }
  globalThis.window = {
    setInterval() {},
    clearInterval() {},
    setTimeout(callback) {
      timers.add(callback)
      return callback
    },
    clearTimeout(callback) {
      timers.delete(callback)
    },
  }
  t.after(() => {
    if (previousWindow === undefined) delete globalThis.window
    else globalThis.window = previousWindow
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })
  let key = 0
  const contexts = new Map()
  function navigate(search, navigationType, state = null) {
    contexts.set(UNSAFE_LocationContext, {
      location: {
        pathname,
        search,
        hash: '',
        key: `${++key}`,
        state,
      },
      navigationType,
    })
  }
  const navigator = {
    createHref: ({ search }) => `${pathname}${search}`,
    push: ({ search }, state) => navigate(search, 'PUSH', state),
    replace: ({ search }, state) => navigate(search, 'REPLACE', state),
  }
  contexts.set(UNSAFE_NavigationContext, { basename: '/', navigator })
  navigate('', 'POP')
  return { contexts, navigate, timers }
}

const settleRead = () => new Promise((resolve) => setImmediate(resolve))

function mountReadPage(
  t,
  Component,
  pathname,
  props,
  respond,
  search = '',
  exposeNavigation,
  role = 'auditor',
  capabilities = ['fleet.read'],
  ownerAuthority = false,
  deviceGroupScoped = false,
) {
  const { contexts, navigate } = fleetPageFixture(
    t,
    pathname,
    '__Host-brewmdm-csrf=test',
  )
  navigate(search, 'POP')
  exposeNavigation?.(navigate, contexts.get(UNSAFE_NavigationContext).navigator)
  contexts.set(CapabilityContext, {
    role,
    ownerAuthority,
    administrativeAuthority:
      ownerAuthority || (role === 'admin' && !deviceGroupScoped),
    deviceGroupScoped,
    capabilities,
    hasCapability: (capability) => capabilities.includes(capability),
    hasFleetCapability: (capability) =>
      !deviceGroupScoped && capabilities.includes(capability),
    hasOperation: (...keys) => keys.every((key) => capabilities.includes(key)),
    sessionIdentity: {},
  })
  const baseFetch = pageFetch
  pageFetch = respond
  // The posture reader resolves fetch at call time, unlike the page clients.
  t.mock.method(globalThis, 'fetch', (...args) => pageFetch(...args))
  t.after(() => {
    pageFetch = baseFetch
  })
  const harness = createDeviceFactsHookHarness(Component, contexts)
  const render = () => harness.render(props)
  render()
  return render
}

const { useDeviceSourcePager } = await server.ssrLoadModule(
  '/src/features/fleet/device-source-pager.ts',
)

const sourceRowID = (id) => id
const sourcePage = (id, nextCursor = null) => ({ items: [id], nextCursor })

function sourcePagerHarness() {
  return createDeviceFactsHookHarness(({ identity, refresh, read }) =>
    useDeviceSourcePager(identity, refresh, true, read, sourceRowID, 'Rows'),
  )
}

test('Devices reports a missing expected source as a read failure', async () => {
  const harness = sourcePagerHarness()
  const failure = ConsoleAPIError.fromHTTPStatus(404)
  const scope = {
    identity: {},
    refresh: 0,
    async read() {
      throw failure
    },
  }
  harness.render(scope)
  await settleRead()
  assert.deepEqual(harness.render(scope).state, { status: 'error', failure })
})

test('Devices source state clears data and continuation on source loss', async () => {
  const harness = sourcePagerHarness()
  const cursors = []
  const scope = {
    identity: {},
    refresh: 0,
    async read(cursor) {
      cursors.push(cursor)
      return cursor === undefined
        ? sourcePage('first', 'next')
        : { items: [], nextCursor: null, sourceUnavailable: true }
    },
  }
  harness.render(scope)
  await settleRead()
  const before = harness.render(scope)
  assert.deepEqual(before.data, sourcePage('first', 'next'))
  before.readNext()
  await settleRead()
  const lost = harness.render(scope)
  assert.equal(lost.data, null)
  before.readNext()
  lost.readNext()
  await settleRead()
  assert.deepEqual(cursors, [undefined, 'next'])

  const fresh = { ...scope, refresh: 1 }
  harness.render(fresh)
  await settleRead()
  assert.deepEqual(harness.render(fresh).data, sourcePage('first', 'next'))
  assert.deepEqual(cursors, [undefined, 'next', undefined])
})

for (const status of [401, 403]) {
  test(`Devices source state keeps ${status} unavailable until fresh authority`, async () => {
    const harness = sourcePagerHarness()
    const cursors = []
    const refusal = ConsoleAPIError.fromHTTPStatus(status)
    const original = {
      identity: {},
      refresh: 0,
      async read(cursor) {
        cursors.push(cursor)
        if (cursor !== undefined) throw refusal
        return sourcePage('first', 'next')
      },
    }
    harness.render(original)
    await settleRead()
    const before = harness.render(original)
    before.readNext()
    await settleRead()
    before.readNext()
    await settleRead()
    const denied = harness.render(original)
    assert.equal(denied.data, null)
    assert.deepEqual(denied.state, { status: 'error', failure: refusal })
    assert.deepEqual(cursors, [undefined, 'next'])

    const refresh = { ...original, refresh: 1 }
    harness.render(refresh)
    await settleRead()
    assert.equal(harness.render(refresh).data, null)
    assert.deepEqual(cursors, [undefined, 'next'])

    const fresh = { ...refresh, identity: {} }
    harness.render(fresh)
    await settleRead()
    assert.deepEqual(harness.render(fresh).data, sourcePage('first', 'next'))
    assert.deepEqual(cursors, [undefined, 'next', undefined])
  })
}

test('Devices source state discards a pending page after authority loss', async () => {
  const harness = sourcePagerHarness()
  const decision = deferred()
  const pending = deferred()
  const original = {
    identity: {},
    refresh: 0,
    async read(cursor) {
      if (cursor === undefined) return sourcePage('first', 'next')
      throw await decision.promise
    },
  }
  harness.render(original)
  await settleRead()
  harness.render(original).readNext()
  const refresh = { ...original, refresh: 1, read: () => pending.promise }
  harness.render(refresh)
  await settleRead()

  const refusal = ConsoleAPIError.fromHTTPStatus(403)
  decision.resolve(refusal)
  await settleRead()
  assert.deepEqual(harness.render(refresh).state, {
    status: 'error',
    failure: refusal,
  })
  pending.resolve(sourcePage('superseded', 'another'))
  await settleRead()
  const latest = harness.render(refresh)
  assert.deepEqual(latest.state, { status: 'error', failure: refusal })
  assert.equal(latest.data, null)
})

const claimQueuePath = '/api/v1/device-enrollment/claims'

test('claim queue reports a permission failure without offering an automatic retry', async (t) => {
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/enrolment',
    { canApprove: true },
    async (request) => {
      assert.equal(request.split('?')[0], claimQueuePath)
      return new Response(null, { status: 403 })
    },
  )
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /not permitted/i)
  assert.doesNotMatch(html, /HTTP 403|>Try again<|No enrolment claims yet/)
})

function retryRead(tree, subject) {
  const error = findElement(tree, (node) => node.props?.subject === subject)
  assert.ok(error)
  const renderedError =
    error.props.onRetry === undefined ? error : error.type(error.props)
  const retry = findElement(
    renderedError,
    (node) => node.props?.action !== undefined,
  )?.props.action
  assert.ok(retry)
  retry.props.onClick()
}

test('claim queue keeps loaded rows and retries the same continuation', async (t) => {
  const cursors = []
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/enrolment',
    { canApprove: true },
    async (request) => {
      const cursor = new URLSearchParams(request.split('?')[1]).get('cursor')
      cursors.push(cursor)
      if (cursors.length === 2) return new Response(null, { status: 503 })
      return Response.json({
        items:
          cursor === null
            ? [
                {
                  claimId: '11111111-1111-4111-8111-111111111111',
                  keyFingerprint: 'test-fingerprint',
                  proposedDeviceName: 'Test Mac',
                  proposedPlacement: null,
                  state: 'proof-verified',
                  refusalReason: null,
                  refusedAt: null,
                  createdAt: '2026-01-01T00:00:00Z',
                  expiresAt: '2026-01-02T00:00:00Z',
                },
              ]
            : [],
        nextCursor: cursor === null ? 'next-page' : null,
      })
    },
  )
  await settleRead()
  const loadMore = findElement(
    render(),
    (node) => node.props?.children === 'Load more claims',
  )
  assert.ok(loadMore)
  loadMore.props.onClick()
  await settleRead()
  const tree = render()
  const partial = renderRoutedMarkup(tree)
  assert.match(partial, /Test Mac/)
  assert.match(partial, />Try again</)
  assert.doesNotMatch(partial, /HTTP 503/)
  retryRead(tree, 'enrolment claims')
  await settleRead()
  const recovered = renderRoutedMarkup(render())
  assert.match(recovered, /Test Mac/)
  assert.doesNotMatch(recovered, /More enrolment claims could not be loaded/)
  assert.deepEqual(cursors, [null, 'next-page', 'next-page'])
})

test('fleet read retries a transient failure and then suppresses retry when access is denied', async (t) => {
  let status = 503
  const reads = []
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      if (request.split('?')[0] === '/api/v1/devices') {
        reads.push(request)
        return new Response(null, { status })
      }
      return new Response(null, { status: 404 })
    },
  )
  await settleRead()
  let tree = render()
  const html = renderRoutedMarkup(tree)
  assert.match(html, /temporarily unavailable/i)
  assert.match(html, />Try again</)
  assert.doesNotMatch(html, /HTTP 503/)
  assert.equal(reads.length, 1)

  status = 403
  retryRead(tree, 'fleet')
  await settleRead()
  tree = render()
  assert.deepEqual(reads, [reads[0], reads[0]])
  const denied = renderRoutedMarkup(tree)
  assert.match(denied, /not permitted/i)
  assert.doesNotMatch(denied, /HTTP 403|>Try again</)
})

const packageCurrentPath = '/api/v1/inventory/homebrew/packages'
const packageHistoryPath = `${packageCurrentPath}/history`
const testDeviceId = '11111111-1111-4111-8111-111111111111'
const testTime = '2026-01-01T00:00:00Z'

function defaultFleetPage(items, nextCursor = null) {
  return Response.json({
    items,
    nextCursor,
    livenessEvaluation: {
      policyRevision: 1,
      evaluatedAt: testTime,
      staleCutoff: '2025-12-31T00:00:00Z',
    },
  })
}

function emptyADEPage() {
  return Response.json({
    status: 'observed',
    asOf: testTime,
    sync: { status: 'unknown', startedAt: null, completedAt: null },
    devices: [],
    nextCursor: null,
  })
}

const iPhone = {
  enrolmentId: '44444444-4444-4444-8444-444444444444',
  platform: 'ios',
  modelFamily: 'iPhone',
  osVersion: '26.1',
  state: 'active',
  correlation: 'pending',
  lastSeenAt: '2026-10-01T10:00:00Z',
  createdAt: '2026-10-01T09:00:00Z',
  enrolmentType: 'device',
  supervised: null,
  ade: false,
  bootstrapEscrow: 'absent',
  serialNumber: null,
}

function fleetPhone() {
  return {
    ...iPhone,
    apns: {
      lastOutcome: null,
      lastOutcomeAt: null,
      contactAfterAcceptance: null,
    },
  }
}

for (const populated of [true, false]) {
  test(`Fleet default navigation recovers the count-only read (${populated ? 'MDM-only' : 'empty'})`, async (t) => {
    let assignmentTarget
    const render = mountReadPage(
      t,
      FleetPage,
      '/devices',
      {},
      async (request) => {
        switch (request) {
          case '/api/v1/devices?sort=createdAt&direction=desc&retired=false':
            return defaultFleetPage([])
          case '/api/v1/mdm/enrolments':
            return Response.json({
              enrolments: populated ? [fleetPhone()] : [],
              nextCursor: null,
            })
          case '/api/v1/mdm/ade-devices':
            return emptyADEPage()
          case '/api/v1/policy-assignment-state?':
          case '/api/v1/policy-assignment-state':
            assignmentTarget = request
            return request.endsWith('?')
              ? Response.json(
                  {
                    error: 'invalid-request',
                    cause: 'The request could not be validated.',
                    retryable: false,
                  },
                  { status: 400 },
                )
              : Response.json({ items: [], noPolicyAssignedCount: 0 })
          default:
            return new Response(null, { status: 404 })
        }
      },
    )
    await settleRead()
    const html = renderRoutedMarkup(render())
    assert.doesNotMatch(html, /The fleet could not be loaded/)
    assert.equal(assignmentTarget, '/api/v1/policy-assignment-state')
    assert.match(html, /0 devices with no policy assigned/)
    if (populated) {
      assert.ok(html.includes(`/devices/enrolments/${iPhone.enrolmentId}`))
      assert.doesNotMatch(html, /No devices are enrolled yet/)
    } else assert.match(html, /No devices are enrolled yet/)
  })
}

test('All devices keeps scoped agent and MDM rows without fleet-wide evidence', async (t) => {
  const agent = await fleetAgentFixture()
  const phone = fleetPhone()
  const fleetWideReads = []
  const fleetWideRefusal = deferred()
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([agent])
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [phone], nextCursor: null })
        case '/api/v1/mdm/ade-devices':
        case '/api/v1/posture/devices':
        case '/api/v1/policy-assignment-state':
          fleetWideReads.push(path)
          await fleetWideRefusal.promise
          return new Response(null, { status: 403 })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '',
    undefined,
    'operator',
    ['fleet.read', 'fleet.metadata.read', 'mdm.enrolment-links.manage'],
    false,
    true,
  )
  const agentHref = `/devices/${agent.id}`
  const phoneHref = `/devices/enrolments/${phone.enrolmentId}`
  await settleRead()
  const before = renderRoutedMarkup(render())
  fleetWideRefusal.resolve()
  await settleRead()
  const after = renderRoutedMarkup(render())
  assert.ok(before.includes(agentHref) && before.includes(phoneHref))
  assert.ok(after.includes(agentHref), 'scoped agent row remains visible')
  assert.ok(after.includes(phoneHref), 'scoped MDM-only row remains visible')
  for (const href of [
    '/devices/enrolment/mdm?view=links',
    '/devices/details',
    '/settings/diagnostics',
  ])
    assert.ok(
      !after.includes(`href="${href}"`),
      `unexpected fleet-only link: ${href}`,
    )
  assert.deepEqual(fleetWideReads, [])
})

for (const grants of [
  ['diagnostics.manage'],
  ['endpoint.update.read'],
  ['endpoint.update.read', 'diagnostics.manage'],
  ['fleet.metadata.read', 'diagnostics.manage', 'mdm.enrolment-links.manage'],
]) {
  test(`scoped Devices opens Diagnostics with ${grants.join(' and ')}`, async (t) => {
    const render = mountReadPage(
      t,
      FleetPage,
      '/devices',
      {},
      async (request) => {
        switch (request.split('?')[0]) {
          case '/api/v1/devices':
            return defaultFleetPage([])
          case '/api/v1/mdm/enrolments':
            return Response.json({ enrolments: [], nextCursor: null })
          default:
            return new Response(null, { status: 404 })
        }
      },
      '',
      undefined,
      'custom',
      ['fleet.read', ...grants],
      false,
      true,
    )
    await settleRead()
    const html = renderRoutedMarkup(render())
    assert.match(
      html,
      /href="\/settings\/diagnostics"/u,
      'missing scoped Diagnostics shortcut',
    )
    assert.doesNotMatch(html, /href="\/devices\/(?:details|enrolment\/mdm)/u)
  })
}

test('the All devices toolbar offers a real link-manager destination to enrolment-capable Admins', async (t) => {
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      switch (request.split('?')[0]) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [], nextCursor: null })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        default:
          return new Response(null, { status: 404 })
      }
    },
    '',
    undefined,
    'admin',
    ['fleet.read', 'mdm.enrolment-links.manage'],
  )
  await settleRead()
  const markup = renderRoutedMarkup(render())
  assert.match(
    markup,
    /<a\b[^>]*href="\/devices\/enrolment\/mdm\?view=links"[^>]*>Manage enrolment links<\/a>/,
  )
})

test('Fleet keeps inactive devices reachable and restores a returning MDM enrolment', async (t) => {
  const current = fleetPhone()
  const old = {
    ...current,
    enrolmentId: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  }
  const inactive = { lastSeenAt: old.lastSeenAt, hiddenByDefault: true }
  const mac = {
    ...(await fleetAgentFixture()),
    mdmEnrolment: {
      status: 'enrolled',
      supervised: true,
      inactivity: inactive,
    },
  }
  let contactRenewed = false
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      switch (request.split('?')[0]) {
        case '/api/v1/devices':
          return defaultFleetPage([mac])
        case '/api/v1/mdm/enrolments':
          return Response.json({
            enrolments: [
              current,
              contactRenewed ? old : { ...old, inactivity: inactive },
            ],
            nextCursor: null,
          })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '',
    (next) => {
      navigate = next
    },
  )
  const markup = () => renderRoutedMarkup(render())
  const currentHref = `/devices/enrolments/${current.enrolmentId}`
  const oldHref = `/devices/enrolments/${old.enrolmentId}`
  const macHref = `/devices/${mac.id}`
  await settleRead()
  assert.ok(markup().includes(currentHref))
  assert.ok(!markup().includes(oldHref))
  assert.ok(!markup().includes(macHref))
  assert.match(markup(), /Show hidden \(2 in loaded results\)/)

  navigate('?showHidden=1', 'POP')
  assert.ok(markup().includes(oldHref))
  assert.ok(markup().includes(macHref))
  assert.match(markup(), /MDM inactive/)

  navigate('', 'POP')
  contactRenewed = true
  clickLabel(render().props.toolbarActions, 'Refresh')
  // Commit the refresh state so the MDM pager effect starts before we wait.
  render()
  await settleRead()
  assert.ok(markup().includes(oldHref))
  assert.ok(!markup().includes(macHref))
  assert.match(markup(), /Show hidden \(1 in loaded results\)/)
})

test('Fleet policy assignment failure preserves agent rows and retries only assignments', async (t) => {
  const { ownerResponses } = JSON.parse(
    await readFile(
      new URL(
        '../../../e2e/fixtures/owner-device-fixture.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const [agent] = ownerResponses.listDevices.items
  const pending = deferred()
  let policy = () => pending.promise
  let fleetReads = 0
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path] = request.split('?')
      if (path === '/api/v1/devices') {
        fleetReads++
        return defaultFleetPage([agent])
      }
      if (path === '/api/v1/policy-assignment-state') return policy()
      return new Response(null, { status: 404 })
    },
    '?columns=name,policyAssignmentState',
  )
  const row = (html) =>
    assert.ok(
      html.includes(`/devices/${agent.id}`),
      'loaded row remains visible',
    )
  await settleRead()
  let html = renderRoutedMarkup(render())
  row(html)
  assert.doesNotMatch(html, /devices? with no policy assigned/)

  const refusal = () => new Response(null, { status: 503 })
  pending.resolve(refusal())
  await settleRead()
  html = renderRoutedMarkup(render())
  row(html)
  assert.match(html, /policy assignments could not be loaded/i)
  assert.doesNotMatch(html, /devices? with no policy assigned/)

  policy = () =>
    Response.json({
      items: [{ endpointId: agent.id, state: 'policy-applied' }],
      noPolicyAssignedCount: 2,
    })
  retryRead(render(), 'policy assignments')
  await settleRead()
  html = renderRoutedMarkup(render())
  row(html)
  assert.match(html, /2 devices with no policy assigned/)
  assert.doesNotMatch(html, /policy assignments could not be loaded/i)
  assert.equal(fleetReads, 1)

  policy = refusal
  clickLabel(render().props.toolbarActions, 'Refresh')
  await settleRead()
  html = renderRoutedMarkup(render())
  row(html)
  assert.match(html, /2 devices with no policy assigned.*stale/i)
  assert.match(
    html,
    /data-status="ok"[^>]*><span[^>]*><svg[^>]*data-family="phosphor"[^]*?<\/svg>Policy applied<\/span><\/span> \(stale\)/,
  )
  assert.match(html, /policy assignments could not be loaded/i)

  policy = () => Response.json({ items: [], noPolicyAssignedCount: 0 })
  retryRead(render(), 'policy assignments')
  await settleRead()
  html = renderRoutedMarkup(render())
  row(html)
  assert.match(html, /0 devices with no policy assigned/)
  assert.doesNotMatch(
    html,
    /2 devices with no policy assigned|policy assignments could not be loaded/i,
  )
  assert.equal(fleetReads, 2)
})

async function fleetAgentFixture() {
  const { ownerResponses } = JSON.parse(
    await readFile(
      new URL(
        '../../../e2e/fixtures/owner-device-fixture.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  return ownerResponses.listDevices.items[0]
}

test('All devices requests posture only for visible identities and keeps the policy total', async (t) => {
  const agent = await fleetAgentFixture()
  const phone = fleetPhone()
  const reads = []
  const posture = JSON.parse(
    await readFile(
      new URL('../mdm-posture/fleet.fixture.json', import.meta.url),
      'utf8',
    ),
  )
  const mac = posture.devices.find(
    ({ verdict }) => verdict.state === 'compliant',
  )
  mac.deviceId = agent.id
  const mobile = posture.devices.find(
    ({ verdict }) => verdict.state === 'stale',
  )
  mobile.enrolmentId = phone.enrolmentId
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([agent])
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [phone], nextCursor: null })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 73 })
        case '/api/v1/posture/devices': {
          const params = new URLSearchParams(query)
          reads.push([...params].sort())
          const devices = params.has('deviceId') ? [mac, mobile] : [mobile]
          return Response.json({
            ...posture,
            devices,
            counts: {
              ...posture.counts,
              compliant: devices.length - 1,
              unknown: 0,
              nonCompliant: 0,
            },
          })
        }
        default:
          return new Response(null, { status: 404 })
      }
    },
    '',
    (go) => {
      navigate = go
    },
  )
  const settle = async () => {
    await settleRead()
    render()
    await settleRead()
    return renderRoutedMarkup(render())
  }
  const all = await settle()
  assert.deepEqual(reads, [
    [
      ['deviceId', agent.id],
      ['enrolmentId', phone.enrolmentId],
    ],
  ])
  assert.match(all, /73 devices with no policy assigned/)
  assert.match(all, />Compliant</)
  assert.match(all, />Stale</)
  navigate('?management=mdm', 'POP')
  render()
  const filtered = await settle()
  assert.deepEqual(reads.at(-1), [['enrolmentId', phone.enrolmentId]])
  assert.doesNotMatch(filtered, />Compliant</)
  assert.match(filtered, />Stale</)
})

for (const search of [
  '?sort=compliance',
  '?compliance=posture.firewall:passing',
]) {
  test(`All devices waits for full posture before publishing counts ${search}`, async (t) => {
    const agent = await fleetAgentFixture()
    const next = deferred()
    const calls = []
    const fleet = JSON.parse(
      await readFile(
        new URL('../mdm-posture/fleet.fixture.json', import.meta.url),
        'utf8',
      ),
    )
    fleet.devices[0].deviceId = agent.id
    const render = mountReadPage(
      t,
      FleetPage,
      '/devices',
      {},
      async (request) => {
        switch (request.split('?')[0]) {
          case '/api/v1/devices':
            return defaultFleetPage([agent])
          case '/api/v1/mdm/enrolments':
            return Response.json({ enrolments: [], nextCursor: null })
          case '/api/v1/mdm/ade-devices':
            return emptyADEPage()
          case '/api/v1/posture/devices':
            calls.push(request)
            return calls.length === 1
              ? Response.json({
                  ...fleet,
                  devices: [],
                  nextCursor: 'next',
                  complete: false,
                })
              : next.promise
          default:
            return new Response(null, { status: 404 })
        }
      },
      search,
    )
    await settleRead()
    const pending = renderRoutedMarkup(render())
    assert.deepEqual(calls, [
      '/api/v1/posture/devices',
      '/api/v1/posture/devices?cursor=next',
    ])
    assert.match(
      pending,
      /Compliance verdicts are still loading|Checking every device against this compliance rule/,
    )
    assert.doesNotMatch(pending, /0 in loaded results|No devices match/)
    next.resolve(Response.json({ ...fleet, counts: null }))
    await settleRead()
    const ready = renderRoutedMarkup(render())
    assert.match(ready, />Compliant</)
    assert.match(ready, /0 in loaded results/)
  })
}

for (const denialBeforeReplacement of [true, false]) {
  test(`Fleet assignment refusal survives first-page replacement (${denialBeforeReplacement ? 'before' : 'after'} replacement)`, async (t) => {
    const agent = await fleetAgentFixture()
    const second = {
      ...agent,
      id: '66666666-6666-4666-8666-666666666666',
      name: 'Continuation Mac',
    }
    const replacement = deferred()
    const refusal = deferred()
    const refreshedAssignments = deferred()
    let firstPages = 0
    let firstAssignments = 0
    const assignmentPage = (state, count) =>
      Response.json({
        items: [{ endpointId: agent.id, state }],
        noPolicyAssignedCount: count,
      })
    const render = mountReadPage(
      t,
      FleetPage,
      '/devices',
      {},
      async (request) => {
        const [path, query] = request.split('?')
        const params = new URLSearchParams(query)
        if (path === '/api/v1/devices') {
          if (params.has('cursor')) return defaultFleetPage([second])
          if (++firstPages === 2) return replacement.promise
          return defaultFleetPage([agent], 'next')
        }
        if (path === '/api/v1/policy-assignment-state') {
          if (params.get('endpointId') === second.id) return refusal.promise
          if (++firstAssignments === 2) return refreshedAssignments.promise
          return firstAssignments === 1
            ? assignmentPage('policy-applied', 2)
            : assignmentPage('policy-assigned-not-applied', 1)
        }
        return new Response(null, { status: 404 })
      },
      '?columns=name,policyAssignmentState',
    )
    const markup = () => renderRoutedMarkup(render())
    const refresh = () => clickLabel(render().props.toolbarActions, 'Refresh')
    const assertRedacted = (html) => {
      assert.ok(!html.includes(`/devices/${agent.id}`))
      assert.ok(!html.includes(`/devices/${second.id}`))
      assert.doesNotMatch(
        html,
        /devices? with no policy assigned|Policy applied|Download visible CSV/,
      )
      assert.match(html, /not permitted/i)
    }

    await settleRead()
    assert.match(markup(), /2 devices with no policy assigned/)
    assert.match(markup(), /Policy applied/)
    clickLabel(render(), 'Load more devices')
    await settleRead()
    assert.ok(markup().includes(`/devices/${second.id}`))
    refresh()
    if (!denialBeforeReplacement) {
      replacement.resolve(defaultFleetPage([agent]))
      await settleRead()
      assert.doesNotMatch(markup(), /Continuation Mac/)
      assert.match(markup(), /2 devices with no policy assigned/)
    }
    refusal.resolve(new Response(null, { status: 403 }))
    await settleRead()
    if (denialBeforeReplacement) {
      assertRedacted(markup())
      replacement.resolve(defaultFleetPage([agent]))
      await settleRead()
    }
    assertRedacted(markup())
    refreshedAssignments.resolve(
      assignmentPage('policy-assigned-not-applied', 1),
    )
    await settleRead()
    // Neither a list nor an assignment read started before the refusal
    // can restore rows. Only a new Refresh may reopen the page.
    assertRedacted(markup())
    assert.doesNotMatch(markup(), /Policy assigned, not applied/)
    refresh()
    await settleRead()
    const recovered = markup()
    assert.match(recovered, /1 device with no policy assigned/)
    assert.match(recovered, /Policy assigned, not applied/)
    assert.doesNotMatch(recovered, /policy assignments could not be loaded/i)
  })
}

test('Fleet read refusal hides all channels until fresh authorised reads', async (t) => {
  const agent = await fleetAgentFixture()
  const mdm = fleetPhone()
  const freshMDM = { ...iPad, apns: mdm.apns }
  const record = (serial) =>
    adeRecord(Buffer.from(serial).toString('base64url'), serial, 'Mac mini')
  const ade = record('FLEET-FIXTURE')
  const freshADE = record('FRESH-FIXTURE')
  const mdmPage = (enrolment) =>
    Response.json({ enrolments: [enrolment], nextCursor: null })
  const adePage = (device) =>
    Response.json({
      status: 'observed',
      asOf: testTime,
      sync: { status: 'unknown', startedAt: null, completedAt: null },
      devices: [device],
      nextCursor: null,
    })
  const refusal = deferred()
  const oldMDM = deferred()
  const reauthorisation = deferred()
  let fleet = () => defaultFleetPage([agent])
  let readMDM = () => mdmPage(mdm)
  let readADE = () => adePage(ade)
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      switch (request.split('?')[0]) {
        case '/api/v1/devices':
          return fleet()
        case '/api/v1/mdm/enrolments':
          return readMDM()
        case '/api/v1/mdm/ade-devices':
          return readADE()
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 2 })
        default:
          return new Response(null, { status: 404 })
      }
    },
  )
  const markup = () => renderRoutedMarkup(render())
  const refresh = () => clickLabel(render().props.toolbarActions, 'Refresh')
  const oldLinks = [
    `/devices/${agent.id}`,
    `/devices/enrolments/${mdm.enrolmentId}`,
    `/devices/automated/${ade.id}`,
  ]
  const assertRedacted = () => {
    const html = markup()
    assert.match(html, /not permitted/i)
    assert.deepEqual(
      oldLinks.filter((link) => html.includes(link)),
      [],
    )
    assert.doesNotMatch(html, /devices? with no policy assigned|>Try again</)
  }

  await settleRead()
  for (const link of oldLinks) assert.ok(markup().includes(link), link)
  fleet = () => refusal.promise
  readMDM = () => oldMDM.promise
  readADE = () => new Response(null, { status: 503 })
  refresh()
  // Commit the secondary refresh while the authoritative list is still pending.
  render()
  await settleRead()
  for (const link of oldLinks) assert.ok(markup().includes(link), link)

  refusal.resolve(new Response(null, { status: 403 }))
  await settleRead()
  assertRedacted()
  oldMDM.resolve(mdmPage(freshMDM))
  fleet = () => new Response(null, { status: 503 })
  refresh()
  await settleRead()
  assertRedacted()
  assert.ok(!markup().includes(`/devices/enrolments/${freshMDM.enrolmentId}`))

  fleet = () => reauthorisation.promise
  readMDM = () => mdmPage(freshMDM)
  readADE = () => adePage(freshADE)
  refresh()
  await settleRead()
  assertRedacted()
  reauthorisation.resolve(defaultFleetPage([agent]))
  await settleRead()
  const primary = markup()
  assert.ok(primary.includes(oldLinks[0]))
  assert.ok(!primary.includes(oldLinks[1]))
  assert.ok(!primary.includes(oldLinks[2]))
  await settleRead()
  const recovered = markup()
  assert.ok(recovered.includes(`/devices/enrolments/${freshMDM.enrolmentId}`))
  assert.ok(recovered.includes(`/devices/automated/${freshADE.id}`))
  assert.doesNotMatch(recovered, /not permitted/i)
})

for (const [source, path, status] of [
  ['MDM', '/api/v1/mdm/enrolments', 403],
  ['ADE', '/api/v1/mdm/ade-devices', 401],
  ['posture', '/api/v1/posture/devices', 403],
]) {
  for (const refused of [true, false]) {
    test(`Fleet shared ${source} read distinguishes ${refused ? 'refusal' : 'transport failure'}`, async (t) => {
      const agent = await fleetAgentFixture()
      const mdm = fleetPhone()
      const ade = adeRecord('RklYVFVSRS1BREU', 'FIXTURE-ADE', 'Mac mini')
      const latePrimary = deferred()
      const secondary = deferred()
      const posture = JSON.parse(
        await readFile(
          new URL('../mdm-posture/fleet.fixture.json', import.meta.url),
          'utf8',
        ),
      )
      let refreshing = false
      const render = mountReadPage(
        t,
        FleetPage,
        '/devices',
        {},
        async (request) => {
          const route = request.split('?')[0]
          if (refreshing && route === path) {
            await secondary.promise
            if (!refused) throw new TypeError('Fixture network failure')
            return new Response(null, { status })
          }
          switch (route) {
            case '/api/v1/devices':
              return refreshing
                ? latePrimary.promise
                : defaultFleetPage([agent])
            case '/api/v1/mdm/enrolments':
              return Response.json({ enrolments: [mdm], nextCursor: null })
            case '/api/v1/mdm/ade-devices':
              return Response.json({
                ...(await emptyADEPage().json()),
                devices: [ade],
              })
            case '/api/v1/posture/devices':
              return Response.json(posture)
            case '/api/v1/policy-assignment-state':
              return Response.json({ items: [], noPolicyAssignedCount: 2 })
            default:
              return new Response(null, { status: 404 })
          }
        },
      )
      const downloads = []
      t.mock.method(URL, 'createObjectURL', (blob) => {
        downloads.push(blob)
        return 'blob:fixture'
      })
      globalThis.document.createElement = () => ({
        style: {},
        click() {},
        remove() {},
      })
      globalThis.document.body = { appendChild() {} }
      const snapshot = () => {
        const tree = render()
        const html = renderRoutedMarkup(tree)
        return {
          html,
          links: [
            `/devices/${agent.id}`,
            `/devices/enrolments/${mdm.enrolmentId}`,
            `/devices/automated/${ade.id}`,
          ].filter((link) => html.includes(link)),
          csv: findElement(
            tree.props.toolbarActions,
            (node) => node.props.children === 'Download visible CSV',
          ),
        }
      }
      await settleRead()
      const before = snapshot()
      assert.equal(
        before.links.length,
        3,
        'matching fixture starts with all channels',
      )
      assert.equal(before.csv.props.disabled, false)
      before.csv.props.onClick()
      assert.ok((await downloads[0].text()).includes(agent.name))

      refreshing = true
      clickLabel(render().props.toolbarActions, 'Refresh')
      render()
      await settleRead()
      secondary.resolve()
      await settleRead()
      const after = snapshot()
      assert.deepEqual(
        after.links,
        refused ? [] : before.links,
        'only shared refusal clears all Fleet rows',
      )
      if (refused) {
        assert.equal(after.csv, null)
        assert.doesNotMatch(after.html, /devices? with no policy assigned/)
        before.csv.props.onClick()
        assert.equal(
          downloads.length,
          1,
          'a retired export action cannot download retained rows',
        )
      } else {
        assert.match(after.html, /Browser could not reach server\./)
        assert.doesNotMatch(after.html, /not permitted|sign in again/i)
      }
      latePrimary.resolve(defaultFleetPage([agent]))
      await settleRead()
      assert.deepEqual(
        snapshot().links,
        refused ? [] : before.links,
        'older primary success cannot undo a refusal',
      )
      if (refused) assert.equal(snapshot().csv, null)
    })
  }
}

test('Fleet paging and compliance retry do not wait on policy assignments', async (t) => {
  const { ownerResponses } = JSON.parse(
    await readFile(
      new URL(
        '../../../e2e/fixtures/owner-device-fixture.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const [agent] = ownerResponses.listDevices.items
  const posture = JSON.parse(
    await readFile(
      new URL('../mdm-posture/fleet.fixture.json', import.meta.url),
      'utf8',
    ),
  )
  const second = {
    ...agent,
    id: '66666666-6666-4666-8666-666666666666',
    name: 'Next Mac',
  }
  const held = deferred()
  let assignmentReads = 0
  let postureReads = 0
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return new URLSearchParams(query).has('cursor')
            ? defaultFleetPage([second])
            : defaultFleetPage([agent], 'next')
        case '/api/v1/policy-assignment-state':
          return ++assignmentReads === 1
            ? held.promise
            : Response.json({ items: [], noPolicyAssignedCount: 1 })
        case '/api/v1/posture/devices':
          if (++postureReads === 1) return new Response(null, { status: 503 })
          return Response.json({ ...posture, complete: true })
        default:
          return new Response(null, { status: 404 })
      }
    },
  )
  t.after(() =>
    held.resolve(Response.json({ items: [], noPolicyAssignedCount: 0 })),
  )
  await settleRead()
  // The first render with device rows starts their posture read.
  render()
  await settleRead()
  const initial = render()
  assert.match(renderRoutedMarkup(initial), /temporarily unavailable/i)
  clickLabel(initial, 'Load more devices')
  retryRead(initial, 'compliance results')
  await settleRead()
  assert.equal(postureReads, 2)
  // The continuation now has a second visible endpoint to evaluate.
  render()
  await settleRead()
  const next = renderRoutedMarkup(render())
  assert.ok(next.includes(`/devices/${agent.id}`))
  assert.ok(next.includes(`/devices/${second.id}`))
  assert.doesNotMatch(
    next,
    /compliance results could not be loaded|devices? with no policy assigned/i,
  )
  assert.equal(postureReads, 3)
  assert.equal(assignmentReads, 2)
})

test('Fleet renders retained rows during a failed continuation and retries the active query and cursor', async (t) => {
  const reads = []
  const devices = [
    {
      id: testDeviceId,
      name: 'Retained Mac',
      placement: null,
      platform: 'macos',
      authorityStatus: 'active',
      liveness: 'current',
      lastSeenAt: testTime,
      createdAt: testTime,
      revokedAt: null,
      retiredAt: null,
      retiredByOwnerUserId: null,
      enrollmentApprovalSource: 'preauthorized',
      approvingOwnerUserId: null,
      endpointUpdateVariant: 'test',
      sourceVersions: null,
      facts: null,
      mdmEnrolment: null,
      ddmFacts: null,
      runtimeSurfaceStatus: null,
    },
  ]
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      if (path === '/api/v1/policy-assignment-state')
        return Response.json({ items: [], noPolicyAssignedCount: 0 })
      if (path !== '/api/v1/devices') return new Response(null, { status: 404 })
      reads.push(request)
      const cursor = new URLSearchParams(query).get('cursor')
      if (reads.length === 2) return new Response(null, { status: 503 })
      return Response.json({
        items: cursor === null ? devices : [],
        nextCursor: cursor === null ? 'fleet-next' : null,
        livenessEvaluation: {
          policyRevision: 1,
          evaluatedAt: testTime,
          staleCutoff: '2025-12-31T00:00:00Z',
        },
      })
    },
    '?search=Retained',
  )
  await settleRead()
  assert.match(renderRoutedMarkup(render()), /Retained Mac/)
  clickLabel(render(), 'Load more devices')
  await settleRead()
  const partial = renderRoutedMarkup(render())
  assert.match(partial, /Retained Mac/)
  assert.match(partial, /Refresh is partial/)
  assert.doesNotMatch(partial, /HTTP 503/)
  retryRead(render(), 'fleet')
  await settleRead()
  assert.match(renderRoutedMarkup(render()), /Retained Mac/)
  assert.deepEqual(reads.slice(1), [reads[1], reads[1]])
  const retried = new URLSearchParams(reads[2].split('?')[1])
  assert.equal(retried.get('cursor'), 'fleet-next')
  assert.equal(retried.get('search'), 'Retained')
})

test('Devices advances secondary pages explicitly and keeps only exact record links', async (t) => {
  const { ownerResponses } = JSON.parse(
    await readFile(
      new URL(
        '../../../e2e/fixtures/owner-device-fixture.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const agents = ownerResponses.listDevices
  const [agent] = agents.items
  const serial = agent.facts.serialNumber
  const mdm = (enrolment, serialNumber) => ({
    ...enrolment,
    serialNumber,
    apns: {
      lastOutcome: null,
      lastOutcomeAt: null,
      contactAfterAcceptance: null,
    },
  })
  const firstMDM = mdm(iPhone, 'LAB-FIRST')
  const unmatchedMDM = mdm(iPad, serial)
  const exactMDM = {
    ...mdm(iPhone, 'LAB-EXACT'),
    enrolmentId: agent.ddmFacts.enrolmentId,
  }
  const ade = (serialNumber) =>
    adeRecord(
      Buffer.from(serialNumber).toString('base64url'),
      serialNumber,
      'Mac mini',
    )
  const firstADE = ade('LAB-ADE-ONE')
  const unmatchedADE = ade(serial)
  const historicalADE = {
    ...ade('LAB-HISTORY'),
    enrollment: historyADE(exactMDM.enrolmentId).enrollment,
  }
  const mdmReads = []
  const adeReads = []
  let agentReads = 0
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      const cursor = new URLSearchParams(query).get('cursor')
      switch (path) {
        case '/api/v1/devices':
          agentReads++
          return Response.json(agents)
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          mdmReads.push(cursor)
          if (cursor === null)
            return Response.json({
              enrolments: [firstMDM],
              nextCursor: firstMDM.enrolmentId,
            })
          if (mdmReads.length === 2) return new Response(null, { status: 503 })
          if (cursor === exactMDM.enrolmentId)
            return new Response(null, { status: 403 })
          return Response.json({
            enrolments: [unmatchedMDM, exactMDM],
            nextCursor: exactMDM.enrolmentId,
          })
        case '/api/v1/mdm/ade-devices':
          adeReads.push(cursor)
          return Response.json({
            status: 'observed',
            asOf: testTime,
            sync: { status: 'unknown', startedAt: null, completedAt: null },
            devices:
              cursor === null ? [firstADE] : [historicalADE, unmatchedADE],
            nextCursor: cursor === null ? firstADE.id : null,
          })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?search=LAB',
    (next) => {
      navigate = next
    },
  )
  const links = () =>
    inventoryRecordPaths(renderRoutedMarkup(render()), 'search=LAB').sort()
  const agentHref = `/devices/${agent.id}`
  const firstMDMHref = `/devices/enrolments/${firstMDM.enrolmentId}`
  const firstADEHref = `/devices/automated/${firstADE.id}`
  const unmatchedMDMHref = `/devices/enrolments/${unmatchedMDM.enrolmentId}`
  const unmatchedADEHref = `/devices/automated/${unmatchedADE.id}`
  const firstLinks = [agentHref, firstMDMHref, firstADEHref]

  await settleRead()
  assert.deepEqual(mdmReads, [null], 'MDM waits for an explicit continuation')
  assert.deepEqual(adeReads, [null], 'ADE waits for an explicit continuation')
  assert.deepEqual(links(), [...firstLinks].sort())

  const firstView = render()
  clickLabel(firstView, 'Load more MDM-only devices')
  clickLabel(firstView, 'Load more MDM-only devices')
  await settleRead()
  assert.deepEqual(
    links(),
    [...firstLinks].sort(),
    'failed page keeps prior rows',
  )
  assert.deepEqual(mdmReads, [null, firstMDM.enrolmentId])
  assert.deepEqual(adeReads, [null])

  clickLabel(render(), 'Load more ADE records')
  await settleRead()
  const bothSources = [...firstLinks, unmatchedADEHref]
  assert.deepEqual(links(), [...bothSources].sort())
  assert.deepEqual(adeReads, [null, firstADE.id])
  assert.deepEqual(mdmReads, [null, firstMDM.enrolmentId])

  retryRead(render(), 'MDM-only devices')
  await settleRead()
  assert.deepEqual(mdmReads, [null, firstMDM.enrolmentId, firstMDM.enrolmentId])
  assert.deepEqual(adeReads, [null, firstADE.id])
  assert.equal(agentReads, 1)
  assert.deepEqual(links(), [...bothSources, unmatchedMDMHref].sort())

  navigate('?search=LAB&management=mdm', 'PUSH')
  assert.deepEqual(
    links(),
    [
      firstMDMHref,
      unmatchedMDMHref,
      `/devices/enrolments/${exactMDM.enrolmentId}`,
    ].sort(),
    'the exact MDM link stays if the agent row is filtered out',
  )
  navigate('?search=LAB', 'PUSH')
  const beforeRefusal = render()
  clickLabel(beforeRefusal, 'Load more MDM-only devices')
  await settleRead()
  assert.deepEqual(links(), [], 'MDM refusal clears all Fleet rows')
  assert.doesNotMatch(
    renderRoutedMarkup(render()),
    />Try again<|Download visible CSV/,
  )
  clickLabel(beforeRefusal, 'Load more MDM-only devices')
  await settleRead()
  assert.deepEqual(
    mdmReads,
    [null, firstMDM.enrolmentId, firstMDM.enrolmentId, exactMDM.enrolmentId],
    'the action captured before refusal cannot issue another read',
  )
  assert.deepEqual(adeReads, [null, firstADE.id])
  assert.equal(agentReads, 1)
})

function clickLabel(tree, label) {
  const button = findElement(
    tree,
    (node) =>
      node.props?.children === label &&
      typeof node.props.onClick === 'function',
  )
  assert.ok(button, `Missing ${label}`)
  button.props.onClick()
}

function mountPackageReads(t, respond) {
  const reads = []
  const render = mountReadPage(
    t,
    PackageFleetHistory,
    '/software',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      if (path !== packageCurrentPath && path !== packageHistoryPath)
        return new Response(null, { status: 403 })
      reads.push(request)
      return respond(path, new URLSearchParams(query))
    },
    '?packageIdentity=example/tool&packageSearch=test&packageHistorySort=deviceName',
  )
  return { render, reads }
}

test('two first-load package refusals are shown per stream, never as idle or empty', async (t) => {
  const { render, reads } = mountPackageReads(
    t,
    () => new Response(null, { status: 403 }),
  )
  await settleRead()
  clickLabel(render(), 'Find package')
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /package presence could not be loaded/)
  assert.match(html, /package history could not be loaded/)
  assert.doesNotMatch(
    html,
    /Enter one canonical package|No enrolled device currently|No retained gain|>Try again</,
  )
  assert.equal(reads.length, 2)
})

test('first-load package presence failure shows a retry without claiming retained rows', async (t) => {
  const { render } = mountPackageReads(
    t,
    (path) =>
      new Response(null, {
        status: path === packageCurrentPath ? 503 : 403,
      }),
  )
  await settleRead()
  clickLabel(render(), 'Find package')
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /package presence could not be loaded/u)
  assert.match(html, /The server is temporarily unavailable/u)
  assert.match(html, />Try again</u)
  assert.doesNotMatch(html, /already shown remain|Server returned HTTP 503/u)
})

test('package continuation retains presence and retries only its transient stream and cursor', async (t) => {
  let continuationReads = 0
  const { render, reads } = mountPackageReads(t, (path, query) => {
    if (path === packageHistoryPath) return new Response(null, { status: 403 })
    assert.equal(query.get('search'), 'test')
    const cursor = query.get('cursor')
    if (cursor !== null && ++continuationReads === 1)
      return new Response(null, { status: 503 })
    return Response.json({
      kind: 'formula',
      identity: 'example/tool',
      items:
        cursor === null
          ? [
              {
                deviceId: testDeviceId,
                deviceName: 'Package Mac',
                firstObservedAt: testTime,
              },
            ]
          : [],
      nextCursor: cursor === null ? 'presence-next' : null,
    })
  })
  await settleRead()
  clickLabel(render(), 'Find package')
  await settleRead()
  const first = renderRoutedMarkup(render())
  assert.match(first, /Package Mac/)
  assert.match(first, /package history could not be loaded/)
  assert.doesNotMatch(first, /No retained gain|>Try again</)
  clickLabel(render(), 'Load more package history')
  await settleRead()
  const partial = renderRoutedMarkup(render())
  assert.match(partial, /Package Mac/)
  assert.match(partial, /Refresh is partial/)
  assert.match(partial, /More package presence could not be loaded/u)
  assert.match(partial, /The server is temporarily unavailable/u)
  assert.match(partial, /already shown remain available and are unchanged/u)
  assert.doesNotMatch(partial, /Server returned HTTP 503/u)
  retryRead(render(), 'package presence')
  await settleRead()
  const recovered = renderRoutedMarkup(render())
  assert.match(recovered, /Package Mac/)
  assert.match(recovered, /package history could not be loaded/)
  assert.doesNotMatch(
    recovered,
    /Refresh is partial|No retained gain|>Try again</,
  )
  assert.equal(
    reads.filter((url) => url.startsWith(`${packageHistoryPath}?`)).length,
    1,
  )
  const presence = reads.filter((url) =>
    url.startsWith(`${packageCurrentPath}?`),
  )
  assert.equal(presence.length, 3)
  assert.equal(presence[1], presence[2])
  assert.equal(
    new URLSearchParams(presence[2].split('?')[1]).get('cursor'),
    'presence-next',
  )
})

test('a valid empty package stream is distinct from a failed stream', async (t) => {
  const { render, reads } = mountPackageReads(t, (path) =>
    path === packageCurrentPath
      ? Response.json({
          kind: 'formula',
          identity: 'example/tool',
          items: [],
          nextCursor: null,
        })
      : new Response(null, { status: 503 }),
  )
  await settleRead()
  clickLabel(render(), 'Find package')
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /No enrolled device currently reports this package/)
  assert.doesNotMatch(html, /No retained gain/)
  retryRead(render(), 'package history')
  await settleRead()
  assert.equal(reads.length, 3)
  assert.equal(reads[1], reads[2])
})

test('interactive Mac confirmation is explicit, can change and withdraw, and rejects stale choices', async (t) => {
  const { createAuthClient } = await server.ssrLoadModule('/src/auth-client.ts')
  const claim = {
    claimId: testDeviceId,
    keyFingerprint: 'test-fingerprint',
    proposedDeviceName: 'Lab Mac',
    proposedPlacement: null,
    state: 'proof-verified',
    refusalReason: null,
    refusedAt: null,
    createdAt: testTime,
    expiresAt: testTime,
  }
  const first = {
    selection: 'a'.repeat(64),
    name: 'Lab Mac',
    serial: 'sample',
    enrolment: testDeviceId,
    generation: testDeviceId,
    profile: 'example.test.profile',
    apply: testDeviceId,
  }
  const second = {
    ...first,
    selection: 'b'.repeat(64),
    name: 'Other Mac',
    enrolment: '22222222-2222-4222-8222-222222222222',
  }
  const posts = []
  let page = {
    items: [claim],
    nextCursor: null,
    readerChoices: [first, second],
  }
  const client = createAuthClient({
    fetch: async (path, init) => {
      assert.equal(path, `${claimQueuePath}/${testDeviceId}/approve`)
      posts.push(JSON.parse(init.body))
      page =
        posts.length === 1
          ? {
              items: [],
              nextCursor: null,
              readerConfirmations: [
                {
                  claim: testDeviceId,
                  name: 'Lab Mac',
                  occurrence: testDeviceId,
                  active: false,
                },
              ],
            }
          : { items: [], nextCursor: null }
      return Response.json({ claimId: testDeviceId, status: 'approved' })
    },
  })
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/devices/enrolment',
    { canApprove: true, client },
    async () => Response.json(page),
  )
  await settleRead()
  const table = findElement(
    render(),
    (node) => node.props?.caption === 'Enrolment claims',
  )
  const row = table.props.columns
    .find((column) => column.key === 'proposedDeviceName')
    .render(claim)
  const selection = findElement(
    row,
    (node) => node.props?.choices !== undefined,
  )
  const control = createDeviceFactsHookHarness(selection.type)
  const initial = control.render(selection.props)
  assert.match(renderRoutedMarkup(initial), /Suggested: Lab Mac/)
  assert.equal(
    findElement(initial, (node) => tagOf(node) === 'select').props.value,
    '',
  )
  for (const choice of [first, second])
    findElement(
      control.render(selection.props),
      (node) => tagOf(node) === 'select',
    ).props.onChange({ target: { value: choice.selection } })
  const stale = control.render({ ...selection.props, choices: [first] })
  assert.equal(
    findElement(
      stale,
      (node) => node.props?.children === 'Confirm match and approve',
    ).props.disabled,
    true,
  )
  assert.deepEqual(posts, [])
  clickLabel(control.render(selection.props), 'Confirm match and approve')
  await settleRead()
  assert.deepEqual(posts, [{ readerSelection: second.selection }])
  clickLabel(render(), 'Withdraw match')
  await settleRead()
  assert.deepEqual(posts[1], { withdrawOccurrence: testDeviceId })
  assert.doesNotMatch(renderRoutedMarkup(render()), /Withdraw match/)
})

test('confirmed Mac matches page apart from pending claims', async (t) => {
  const claim = (claimId, proposedDeviceName) => ({
    claimId,
    keyFingerprint: 'test-fingerprint',
    proposedDeviceName,
    proposedPlacement: null,
    state: 'proof-verified',
    refusalReason: null,
    refusedAt: null,
    createdAt: testTime,
    expiresAt: testTime,
  })
  const match = (claimId, name) => ({
    claim: claimId,
    name,
    occurrence: claimId,
    active: false,
  })
  const reads = []
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/devices/enrolment',
    { canApprove: true },
    async (request) => {
      const [path, query] = request.split('?')
      assert.equal(path, claimQueuePath)
      const parameters = new URLSearchParams(query)
      reads.push(Object.fromEntries(parameters))
      if (parameters.has('confirmationCursor'))
        return Response.json({
          items: [],
          nextCursor: null,
          readerConfirmations: [
            match('33333333-3333-4333-8333-333333333333', 'Older Mac'),
          ],
        })
      if (parameters.has('cursor'))
        return Response.json({
          items: [claim('22222222-2222-4222-8222-222222222222', 'Second Mac')],
          nextCursor: null,
        })
      return Response.json({
        items: [claim(testDeviceId, 'First Mac')],
        nextCursor: 'claims-next',
        readerConfirmations: [
          match('44444444-4444-4444-8444-444444444444', 'Newest Mac'),
        ],
        nextConfirmationCursor: 'matches-next',
      })
    },
  )
  await settleRead()
  assert.match(renderRoutedMarkup(render()), /Newest Mac/)
  clickLabel(render(), 'Load more claims')
  await settleRead()
  let html = renderRoutedMarkup(render())
  assert.match(html, /Second Mac/)
  assert.match(html, /Newest Mac/, 'a claim page dropped the confirmed matches')
  clickLabel(render(), 'Load more matches')
  await settleRead()
  html = renderRoutedMarkup(render())
  assert.match(html, /Newest Mac/)
  assert.match(html, /Older Mac/)
  assert.match(html, /Second Mac/)
  assert.doesNotMatch(html, /Load more matches/)
  assert.deepEqual(reads.at(-1), { confirmationCursor: 'matches-next' })
})

test('suggested Macs page apart from claims, and a later match page reads back an uncertain withdrawal', async (t) => {
  const { createAuthClient } = await server.ssrLoadModule('/src/auth-client.ts')
  const older = '33333333-3333-4333-8333-333333333333'
  const choice = (selection, name) => ({
    selection: selection.repeat(64),
    name,
    serial: 'sample',
    enrolment: testDeviceId,
    generation: testDeviceId,
    profile: 'example.test.profile',
    apply: testDeviceId,
  })
  const reads = []
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/devices/enrolment',
    {
      canApprove: true,
      client: createAuthClient({
        fetch: async () => new Response(null, { status: 503 }),
      }),
    },
    async (request) => {
      const parameters = new URLSearchParams(request.split('?')[1])
      reads.push(Object.fromEntries(parameters))
      if (parameters.has('choiceCursor'))
        return Response.json({
          items: [],
          nextCursor: null,
          readerChoices: [choice('b', 'Second suggestion')],
        })
      if (parameters.has('confirmationCursor'))
        return Response.json({
          items: [],
          nextCursor: null,
          readerConfirmations: [
            {
              claim: older,
              name: 'Older Mac',
              occurrence: older,
              active: false,
            },
          ],
        })
      return Response.json({
        items: [
          {
            claimId: testDeviceId,
            keyFingerprint: 'test-fingerprint',
            proposedDeviceName: 'First Mac',
            proposedPlacement: null,
            state: 'proof-verified',
            refusalReason: null,
            refusedAt: null,
            createdAt: testTime,
            expiresAt: testTime,
          },
        ],
        nextCursor: null,
        readerChoices: [choice('a', 'First suggestion')],
        nextChoiceCursor: 'choices-next',
        readerConfirmations: [
          {
            claim: '44444444-4444-4444-8444-444444444444',
            name: 'Newest Mac',
            occurrence: '44444444-4444-4444-8444-444444444444',
            active: false,
          },
        ],
        nextConfirmationCursor: 'matches-next',
      })
    },
  )
  await settleRead()
  clickLabel(render(), 'Load more Macs')
  await settleRead()
  assert.deepEqual(reads.at(-1), { choiceCursor: 'choices-next' })
  assert.doesNotMatch(renderRoutedMarkup(render()), /Load more Macs/)
  const olderWithdraw = () =>
    findElement(
      findElement(
        render(),
        (node) =>
          node.type === 'p' &&
          Array.isArray(node.props?.children) &&
          node.props.children.includes('Older Mac'),
      ),
      (node) => node.props?.children === 'Withdraw match',
    )
  clickLabel(render(), 'Load more matches')
  await settleRead()
  olderWithdraw().props.onClick()
  await settleRead()
  assert.match(renderRoutedMarkup(render()), /Could not confirm the decision/)
  clickLabel(render(), 'Load more matches')
  await settleRead()
  assert.equal(
    olderWithdraw().props.disabled,
    false,
    'a later match page did not read back the uncertain withdrawal',
  )
})

test('claim decisions distinguish an invalid success receipt from a definite refusal', async (t) => {
  const { createAuthClient } = await server.ssrLoadModule('/src/auth-client.ts')
  const requests = []
  const claim = {
    claimId: testDeviceId,
    keyFingerprint: 'test-fingerprint',
    proposedDeviceName: 'Decision Mac',
    proposedPlacement: null,
    state: 'proof-verified',
    refusalReason: null,
    refusedAt: null,
    createdAt: testTime,
    expiresAt: testTime,
  }
  let listResponse = [claim]
  let status = 200
  const auth = createAuthClient({
    fetch: async (path, init) => {
      requests.push(init.method)
      assert.equal(path, `${claimQueuePath}/${testDeviceId}/approve`)
      assert.ok(init.headers.get('Idempotency-Key'))
      if (status === 200) listResponse = []
      return Response.json({}, { status })
    },
  })
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/devices/enrolment',
    { canApprove: true, client: auth },
    async () => {
      requests.push('GET')
      return Response.json({ items: listResponse, nextCursor: null })
    },
  )
  await settleRead()
  const selectClaim = () => {
    const table = findElement(
      render(),
      (node) => node.props?.caption === 'Enrolment claims',
    )
    const select = table.props.columns[0].render(claim)
    select.props.onChange({ target: { checked: true } })
  }
  selectClaim()
  clickLabel(render(), 'Approve claims')
  await settleRead()
  const uncertain = renderRoutedMarkup(render())
  assert.match(uncertain, /could not confirm.*Decision Mac/i)
  assert.match(uncertain, /check the refreshed claim list/i)
  assert.doesNotMatch(uncertain, /not saved|server refused/i)
  assert.deepEqual(requests, ['GET', 'POST', 'GET'])

  status = 403
  listResponse = [claim]
  findElement(
    render(),
    (node) => node.type?.name === 'RefreshButton',
  ).props.onClick()
  await settleRead()
  selectClaim()
  clickLabel(render(), 'Approve claims')
  await settleRead()
  const refused = renderRoutedMarkup(render())
  assert.match(refused, /server refused.*Decision Mac/i)
  assert.doesNotMatch(refused, /could not confirm/i)
  assert.deepEqual(requests, ['GET', 'POST', 'GET', 'GET', 'POST', 'GET'])
})

test('obsolete claim readback neither locks other decisions nor permits a blind repeat', async (t) => {
  const claim = {
    claimId: testDeviceId,
    keyFingerprint: 'test-fingerprint',
    proposedDeviceName: 'Unconfirmed Mac',
    proposedPlacement: null,
    state: 'proof-verified',
    refusalReason: null,
    refusedAt: null,
    createdAt: testTime,
    expiresAt: testTime,
  }
  const other = {
    ...claim,
    claimId: '22222222-2222-4222-8222-222222222222',
    proposedDeviceName: 'Other Mac',
  }
  const hold = deferred()
  let navigate
  let oldReads = 0
  const posts = []
  const render = mountReadPage(
    t,
    EnrollmentClaimQueue,
    '/devices/enrolment',
    {
      canApprove: true,
      client: {
        async decideEnrollmentClaim(id) {
          posts.push(id)
          throw new Error('Unconfirmed receipt')
        },
      },
    },
    async (url) => {
      const search = new URLSearchParams(url.split('?')[1]).get('search')
      if (search === 'old' && ++oldReads === 2) return hold.promise
      return Response.json({
        items: search === 'new' ? [other] : [claim],
        nextCursor: 'next-page',
      })
    },
    '?claimSearch=old',
    (next) => {
      navigate = next
    },
  )
  t.after(() =>
    hold.resolve(Response.json({ items: [claim], nextCursor: null })),
  )
  const checkbox = (tree, item) =>
    findElement(
      tree,
      (node) => node.props?.caption === 'Enrolment claims',
    ).props.columns[0].render(item)
  await settleRead()
  checkbox(render(), claim).props.onChange({ target: { checked: true } })
  const previouslySelected = render()
  clickLabel(previouslySelected, 'Approve claims')
  await settleRead()
  assert.equal(oldReads, 2)
  assert.equal(checkbox(render(), claim).props.disabled, true)
  // The same-query handler from before the first POST has stale selection.
  clickLabel(previouslySelected, 'Approve claims')
  await settleRead()
  assert.deepEqual(posts, [claim.claimId])

  navigate('?claimSearch=new', 'POP')
  let tree = render()
  await settleRead()
  tree = render()
  assert.match(renderRoutedMarkup(tree), /Other Mac/)
  assert.equal(checkbox(tree, other).props.disabled, false)
  // Even a callback from the previously selected row cannot replay the write.
  clickLabel(previouslySelected, 'Approve claims')
  await settleRead()
  assert.deepEqual(posts, [claim.claimId])

  // Only a fresh response that actually includes the affected claim can
  // make it eligible for a new, explicit decision.
  navigate('?claimSearch=old', 'POP')
  render()
  await settleRead()
  tree = render()
  assert.equal(
    checkbox(tree, claim).props.disabled,
    false,
    'a fresh successful read of this claim releases it',
  )
  checkbox(tree, claim).props.onChange({ target: { checked: true } })
  clickLabel(render(), 'Approve claims')
  await settleRead()
  assert.deepEqual(
    posts,
    [claim.claimId, claim.claimId],
    'only the two explicit decisions send a POST',
  )
})

test('claim search preserves its typed draft on apply but adopts external navigation and reset', (t) => {
  const { contexts, navigate, timers } = fleetPageFixture(t, '/enrolment')
  navigate('?claimSearch=old&tab=claims', 'POP')
  const harness = createDeviceFactsHookHarness(EnrollmentClaimQueue, contexts)
  const props = {
    canApprove: true,
    getCurrentLocationKey: () =>
      contexts.get(UNSAFE_LocationContext).location.key,
  }
  function render() {
    // Include updates queued by URL adoption.
    harness.render(props)
    return harness.render(props)
  }
  const search = (tree) =>
    findElement(
      tree,
      (node) => node.props?.id === 'claim-search' && tagOf(node) === 'input',
    )
  const type = (value) => search(render()).props.onChange({ target: { value } })
  function flushTimers() {
    for (const timer of timers) {
      timers.delete(timer)
      timer()
    }
  }
  function settleSearch() {
    render()
    flushTimers()
    return render()
  }

  type('  lab & studio  ')
  let tree = settleSearch()
  const applied = new URLSearchParams(
    contexts.get(UNSAFE_LocationContext).location.search,
  )
  assert.equal(applied.get('claimSearch'), 'lab & studio')
  assert.equal(applied.get('tab'), 'claims')
  assert.equal(search(tree).props.value, '  lab & studio  ')

  const appliedLocation = contexts.get(UNSAFE_LocationContext).location
  navigate(appliedLocation.search, 'POP', appliedLocation.state)
  assert.equal(search(settleSearch()).props.value, 'lab & studio')

  type(' pending ')
  render()
  navigate('?claimSearch=other&tab=claims', 'POP')
  assert.equal(search(settleSearch()).props.value, 'other')

  type('  next ')
  tree = render()
  flushTimers()
  // The address was written, but the input still has its pre-navigation view.
  search(tree).props.onChange({ target: { value: '  next word ' } })
  assert.equal(search(render()).props.value, '  next word ')
  assert.equal(search(settleSearch()).props.value, '  next word ')

  tree = render()
  findElement(
    tree,
    (node) => node.props?.label === 'Enrolment claim list controls',
  ).props.onClear()
  assert.equal(search(settleSearch()).props.value, '')
  assert.equal(
    new URLSearchParams(
      contexts.get(UNSAFE_LocationContext).location.search,
    ).has('claimSearch'),
    false,
  )
})

function mountClaimSearchRouter(t) {
  const pathname = '/devices/enrolment'
  const { contexts, timers } = fleetPageFixture(t, pathname)
  const previousState = { origin: { from: 'devices' } }
  const search = '?claimSearch=old&tab=claims'
  const router = createMemoryRouter(
    [{ id: 'fleet-enrollment', path: pathname }],
    {
      initialEntries: [{ pathname, search, state: previousState }],
    },
  )
  t.after(() => router.dispose())
  contexts.set(UNSAFE_NavigationContext, {
    basename: '/',
    navigator: {
      createHref: router.createHref,
      push: (to, state) => router.navigate(to, { state }),
    },
  })
  const harness = createDeviceFactsHookHarness(EnrollmentClaimQueue, contexts)
  const props = {
    canApprove: true,
    getCurrentLocationKey: () => router.state.location.key,
  }
  function render() {
    const { location, historyAction, matches } = router.state
    contexts.set(UNSAFE_LocationContext, {
      location,
      navigationType: historyAction,
    })
    contexts.set(UNSAFE_RouteContext, { matches })
    harness.render(props)
    return harness.render(props)
  }
  const input = (tree) =>
    findElement(
      tree,
      (node) => tagOf(node) === 'input' && node.props.id === 'claim-search',
    )
  const type = (tree, value) =>
    input(tree).props.onChange({ target: { value } })
  const flush = () => {
    for (const timer of timers) {
      timers.delete(timer)
      timer()
    }
  }

  const applied = () =>
    new URLSearchParams(router.state.location.search).get('claimSearch')
  return {
    router,
    pathname,
    previousState,
    render,
    input,
    type,
    flush,
    applied,
  }
}

test('Clear acknowledgement preserves claim search typed after Clear', async (t) => {
  const { render, type, input, flush, applied } = mountClaimSearchRouter(t)
  const tree = render()
  findElement(
    tree,
    (node) => node.props?.label === 'Enrolment claim list controls',
  ).props.onClear()
  type(tree, '  newer ')
  await settleRead()
  assert.equal(applied(), null)
  assert.equal(input(render()).props.value, '  newer ')
  flush()
  await settleRead()
  assert.equal(applied(), 'newer')
})

test('a claim search write preserves unrelated route state', async (t) => {
  const { render, type, flush, applied, router, previousState } =
    mountClaimSearchRouter(t)
  type(render(), 'new')
  render()
  flush()
  await settleRead()
  assert.equal(applied(), 'new')
  assert.deepEqual(router.state.location.state.origin, previousState.origin)
})

test('same-search PUSH and POP discard a pending claim search write', async (t) => {
  const {
    render,
    type,
    input,
    flush,
    applied,
    router,
    pathname,
    previousState,
  } = mountClaimSearchRouter(t)
  type(render(), 'pending')
  render()
  await router.navigate(`${pathname}${router.state.location.search}`, {
    state: previousState,
  })
  assert.equal(input(render()).props.value, 'old')
  flush()
  await settleRead()
  assert.equal(applied(), 'old')

  type(render(), 'delayed')
  render()
  await router.navigate(-1)
  assert.equal(input(render()).props.value, 'old')
  flush()
  await settleRead()
  assert.equal(applied(), 'old')
})

test('a claim timer cannot write after the router completes Back but before React commits', async (t) => {
  const { router, pathname, render, type, input, flush, applied } =
    mountClaimSearchRouter(t)
  await router.navigate(`${pathname}?claimSearch=other`)
  type(render(), 'pending')
  render()
  await router.navigate(-1)
  assert.equal(router.state.historyAction, 'POP')
  assert.equal(applied(), 'old')
  const backKey = router.state.location.key
  const writes = []
  const unsubscribe = router.subscribe(({ historyAction, location }) => {
    if (location.key !== backKey) writes.push([historyAction, location.search])
  })
  t.after(unsubscribe)
  flush() // No render between Back completing and the old timer firing.
  await settleRead()
  assert.deepEqual(writes, [])
  assert.equal(router.state.historyAction, 'POP')
  assert.equal(input(render()).props.value, 'old')
})

test('the claim placement draft is trimmed and an empty draft clears the filter', () => {
  const query = {
    search: 'other',
    placement: 'old',
    sort: 'createdAt',
    direction: 'desc',
  }
  assert.deepEqual(
    enrollmentClaimQueryWithPlacementDraft(query, ' New Room '),
    { ...query, placement: 'New Room' },
  )
  assert.deepEqual(enrollmentClaimQueryWithPlacementDraft(query, '   '), {
    ...query,
    placement: undefined,
  })
})

test('an address placement that is the trimmed draft leaves the typed draft alone', () => {
  // The debounce commits the trimmed draft; adopting it back would delete a typed space.
  assert.equal(enrollmentClaimPlacementDraftFromAddress('New ', 'New'), 'New ')
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('  New ', 'New'),
    '  New ',
  )
  // A different address value (back button) replaces the draft, and a cleared one empties it.
  assert.equal(enrollmentClaimPlacementDraftFromAddress('New ', 'Old'), 'Old')
  assert.equal(enrollmentClaimPlacementDraftFromAddress('New ', undefined), '')
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('   ', undefined),
    '   ',
  )
})

test('a placement this page wrote to the address never overwrites newer typing', () => {
  // The operator paused on "ab", the debounce wrote it, then "c" was typed
  // before the router acknowledged the write: the draft is "abc" and the
  // address now reads "ab". That echo is ours, so the draft stays.
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('abc', 'ab', { placement: 'ab' }),
    'abc',
  )
  // A cleared write is acknowledged the same way.
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('x', undefined, {
      placement: undefined,
    }),
    'x',
  )
  // A value that differs from what was written came from outside (back,
  // forward, clear) and replaces the draft.
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('abc', 'zz', { placement: 'ab' }),
    'zz',
  )
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('abc', undefined, {
      placement: 'ab',
    }),
    '',
  )
  // With nothing recorded the address always wins, as before.
  assert.equal(
    enrollmentClaimPlacementDraftFromAddress('abc', 'ab', null),
    'ab',
  )
})

test('the claim queue records its placement write and clears it once the address is adopted', async () => {
  const source = await readFile(
    new URL('./EnrollmentClaimQueue.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    source,
    /enrollmentClaimPlacementDraftFromAddress\(\s*placementDraft,\s*query\.placement,\s*writtenPlacement,\s*\)/,
  )
  assert.match(source, /setWrittenPlacement\(\{\s*placement: /)
  assert.match(source, /setWrittenPlacement\(null\)/)
})

test('the claim placement input is never disabled', async () => {
  const source = await readFile(
    new URL('./EnrollmentClaimQueue.tsx', import.meta.url),
    'utf8',
  )
  const input = source.match(/<input\s+id="claim-placement"[\s\S]*?\/>/)
  assert.ok(input)
  assert.doesNotMatch(input[0], /\bdisabled\b/)
})

test('package streams preserve independent fresh and continuation outcomes', () => {
  const existing = { items: [{ deviceId: 'mac-a' }], cursor: 'current-next' }
  const next = { items: [{ deviceId: 'mac-b' }], nextCursor: null }
  assert.deepEqual(
    resolvePackageStream(
      existing,
      { status: 'fulfilled', value: next },
      true,
      true,
    ),
    {
      items: [{ deviceId: 'mac-a' }, { deviceId: 'mac-b' }],
      cursor: null,
      failed: false,
    },
  )
  assert.deepEqual(
    resolvePackageStream(
      existing,
      { status: 'rejected', reason: new Error('private') },
      true,
      true,
    ),
    {
      items: existing.items,
      cursor: 'current-next',
      failed: true,
    },
  )
  assert.deepEqual(
    resolvePackageStream(
      existing,
      { status: 'rejected', reason: new Error('private') },
      false,
      true,
      true,
    ),
    {
      items: existing.items,
      cursor: 'current-next',
      failed: true,
    },
  )
  assert.deepEqual(
    resolvePackageStream(
      existing,
      { status: 'rejected', reason: new Error('private') },
      false,
      true,
      false,
    ),
    {
      items: [],
      cursor: null,
      failed: true,
    },
  )
  assert.deepEqual(
    resolvePackageStream(
      existing,
      { status: 'fulfilled', value: next },
      true,
      false,
    ),
    {
      items: existing.items,
      cursor: 'current-next',
      failed: false,
    },
  )
})

test('device route transitions retain workspace only for the selected device', () => {
  const workspace = { device: { id: '11111111-1111-4111-8111-111111111111' } }
  assert.equal(
    retainDeviceWorkspaceForRoute(workspace, workspace.device.id),
    workspace,
  )
  assert.equal(
    retainDeviceWorkspaceForRoute(
      workspace,
      '22222222-2222-4222-8222-222222222222',
    ),
    null,
  )
  assert.equal(retainDeviceWorkspaceForRoute(null, workspace.device.id), null)
})

test('device refresh failure retains a loaded workspace with a bounded retryable alert', () => {
  assert.equal(
    deviceRefreshFailureMessage(true, 'Server returned HTTP 503.'),
    'Device refresh could not be completed. Server returned HTTP 503. The device already shown remains available; retry when ready.',
  )
})

test('device-detail provenance names every source category without claiming endpoint verification', () => {
  assert.equal(
    deviceProvenanceMessage,
    'Provenance: accepted device reports; server-recorded device, enrolment, authority, and retirement state; server-derived liveness evaluation; and server-recorded operation outcomes. BrewMDM does not claim independently verified execution on the device.',
  )
})

test('device-detail histories retain rows only for the active device and canonical query', () => {
  assert.equal(
    detailListResponseMatchesQuery(
      'device-a\u0000search=tree',
      'device-a\u0000search=tree',
    ),
    true,
  )
  assert.equal(
    detailListResponseMatchesQuery(
      'device-a\u0000search=tree',
      'device-a\u0000search=jq',
    ),
    false,
  )
  assert.equal(
    detailListResponseMatchesQuery(
      'device-a\u0000search=tree',
      'device-b\u0000search=tree',
    ),
    false,
  )
  assert.equal(
    detailHistoryRefreshFailureMessage(
      'Inventory history',
      true,
      'Server returned HTTP 503.',
    ),
    'Inventory history could not be refreshed. Server returned HTTP 503. The results already shown remain available; retry when ready.',
  )
  assert.equal(
    detailHistoryRefreshFailureMessage(
      'Inventory history',
      false,
      'Server returned HTTP 503.',
    ),
    'Inventory history could not be loaded. Server returned HTTP 503. Check the controls and try again.',
  )
})

test('current inventory continuation advances package and catalogue streams without duplicates', () => {
  const first = inventoryPage(false, 'first-cursor')
  const second = {
    ...inventoryPage(true, null),
    catalogueMetadata: [
      first.catalogueMetadata[0],
      metadata('homebrew/core/jq', 'jq'),
    ],
    items: [first.items[0], packageItem('jq')],
  }
  const merged = mergeHomebrewInventoryPages(first, second)
  assert.deepEqual(
    merged.items.map((item) => item.token),
    ['tree', 'jq'],
  )
  assert.deepEqual(
    merged.catalogueMetadata.map((item) => item.identity),
    ['homebrew/core/tree', 'homebrew/core/jq'],
  )
  assert.equal(merged.itemsComplete, true)
  assert.equal(merged.catalogueMetadataComplete, true)
})

test('current inventory continuation rejects a page from a different inventory head', () => {
  const page = inventoryPage(true, null)
  assert.throws(
    () =>
      mergeHomebrewInventoryPages(page, {
        ...page,
        acceptedAt: '2026-08-08T10:01:01Z',
      }),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('current inventory continuation rejects dishonest completeness', () => {
  assert.throws(
    () => mergeHomebrewInventoryPages(null, inventoryPage(false, null)),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
  assert.throws(
    () =>
      mergeHomebrewInventoryPages(
        null,
        inventoryPage(true, 'unexpected-cursor'),
      ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('enrollment claim reads carry recognised setup metadata without losing the queue', async () => {
  for (const [header, mode] of [
    ['pre-authorisation-required', 'pre-authorisation-required'],
    ['interactive', 'interactive'],
    ['pre-authorisation-unavailable', 'pre-authorisation-unavailable'],
    ['interactive, pre-authorisation-required', undefined],
    [undefined, undefined],
  ]) {
    const client = createEnrollmentQueueApi({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      fetch: async () =>
        Response.json(
          { items: [], nextCursor: 'next' },
          {
            headers:
              header === undefined
                ? {}
                : { 'BrewMDM-Agent-Enrolment-Mode': header },
          },
        ),
    })
    const page = await client.list()
    assert.equal(page.agentEnrollmentMode, mode)
    assert.deepEqual(page.items, [])
    assert.equal(page.nextCursor, 'next')
  }
})

test('enrollment claim reads encode every server control and retain bounded failures', async () => {
  const calls = []
  const client = createEnrollmentQueueApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input) => {
      calls.push(String(input))
      return Response.json({
        items: [
          {
            claimId: '11111111-1111-4111-8111-111111111111',
            keyFingerprint: 'fingerprint',
            proposedDeviceName: 'Lab Mac',
            proposedPlacement: 'Lab',
            state: 'proof-verified',
            refusalReason: null,
            refusedAt: null,
            createdAt: '2026-08-08T10:00:00Z',
            expiresAt: '2026-08-08T10:10:00Z',
          },
          {
            claimId: '22222222-2222-4222-8222-222222222222',
            keyFingerprint: 'blocked-fingerprint',
            proposedDeviceName: 'Blocked Mac',
            proposedPlacement: null,
            state: 'blocked',
            refusalReason: 'active-name-conflict',
            refusedAt: '2026-08-08T10:01:00Z',
            createdAt: '2026-08-08T10:00:30Z',
            expiresAt: '2026-08-08T10:10:30Z',
          },
        ],
        nextCursor: 'next',
      })
    },
  })
  const page = await client.list({
    search: 'Lab Mac',
    placement: 'Lab',
    sort: 'expiresAt',
    direction: 'asc',
    cursor: 'cursor value',
  })
  assert.equal(page.nextCursor, 'next')
  assert.equal(page.items[1].state, 'blocked')
  assert.equal(page.items[1].refusalReason, 'active-name-conflict')
  assert.equal(
    calls[0],
    '/api/v1/device-enrollment/claims?search=Lab+Mac&placement=Lab&sort=expiresAt&direction=asc&cursor=cursor+value',
  )

  const denied = createEnrollmentQueueApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => new Response('private body', { status: 503 }),
  })
  await assert.rejects(
    denied.list(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 503 &&
      !JSON.stringify(error).includes('private body'),
  )

  const malformed = createEnrollmentQueueApi({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [],
        nextCursor: null,
        serverDetail: 'private detail',
      }),
  })
  await assert.rejects(
    malformed.list(),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response' &&
      !JSON.stringify(error).includes('private detail'),
  )
})

test('device metadata keeps note search out of URLs and binds mutation receipts to the requested action', async () => {
  const deviceId = '11111111-1111-4111-8111-111111111111'
  const subjectId = '22222222-2222-4222-8222-222222222222'
  const calls = []
  const client = createDeviceMetadataClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push({ path: String(input), init })
      return Response.json({
        action: 'note.create',
        deviceId,
        subjectId,
        recordedAt: '2026-08-08T10:00:00Z',
        replayed: false,
      })
    },
  })

  await client.createNote(deviceId, 'internal context')
  assert.equal(calls[0].path, `/api/v1/devices/${deviceId}/notes`)
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].init.body, JSON.stringify({ body: 'internal context' }))
  assert.ok(new Headers(calls[0].init.headers).has('Idempotency-Key'))

  const searchClient = createDeviceMetadataClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push({ path: String(input), init })
      return Response.json({ deviceId, items: [], nextCursor: null })
    },
  })
  await searchClient.listNotes(deviceId, {
    search: 'private phrase',
    cursor: 'next page',
  })
  assert.equal(calls[1].path, `/api/v1/devices/${deviceId}/notes/search`)
  assert.equal(
    calls[1].init.body,
    JSON.stringify({ search: 'private phrase', cursor: 'next page' }),
  )
  assert.equal(calls[1].path.includes('private'), false)

  const wrongAction = createDeviceMetadataClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        action: 'note.redact',
        deviceId,
        subjectId,
        recordedAt: '2026-08-08T10:00:00Z',
        replayed: false,
      }),
  })
  await assert.rejects(
    wrongAction.createNote(deviceId, 'internal context'),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('saved group mutations use exact routes and reject receipts for another group', async () => {
  const groupId = '11111111-1111-4111-8111-111111111111'
  const otherGroupId = '22222222-2222-4222-8222-222222222222'
  const userId = '33333333-3333-4333-8333-333333333333'
  const endpointId = '44444444-4444-4444-8444-444444444444'
  const result = (id) => ({
    result: {
      group: {
        id,
        name: 'Lab',
        description: null,
        ownership: null,
        currentRevision: 1,
        kind: 'static',
        memberCount: 1,
        endpointCount: 1,
        createdAt: '2026-08-08T10:00:00Z',
        updatedAt: '2026-08-08T10:00:00Z',
      },
      revision: {
        groupId: id,
        revision: 1,
        name: 'Lab',
        description: null,
        membershipDigest: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        endpointIds: [endpointId],
        mdmMembers: [],
        createdByUserId: userId,
        createdAt: '2026-08-08T10:00:00Z',
      },
      replayed: false,
    },
  })
  const calls = []
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (input, init) => {
      calls.push({ path: String(input), init })
      return Response.json(result(groupId))
    },
  })
  await api.revise(
    groupId,
    { name: 'Lab', endpointIds: [endpointId] },
    'idempotency-key',
  )
  assert.equal(calls[0].path, `/api/v1/device-groups/${groupId}/revisions`)
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(
    new Headers(calls[0].init.headers).get('Idempotency-Key'),
    'idempotency-key',
  )

  const dishonest = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () => Response.json(result(otherGroupId)),
  })
  await assert.rejects(
    dishonest.revise(
      groupId,
      { name: 'Lab', endpointIds: [] },
      'idempotency-key',
    ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'invalid-response',
  )
})

test('a group revision sends the revision it was built on', async () => {
  const groupId = '11111111-1111-4111-8111-111111111111'
  const endpointId = '44444444-4444-4444-8444-444444444444'
  const bodies = []
  const api = createDeviceGroupsAPI({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (_input, init) => {
      bodies.push(JSON.parse(init.body))
      return Response.json(
        {
          error: 'stale-group-revision',
          cause:
            'This group changed while you were editing. Reload it and apply your change again. Nothing was saved.',
          retryable: false,
        },
        { status: 409 },
      )
    },
  })
  await assert.rejects(
    api.revise(
      groupId,
      { name: 'Lab', endpointIds: [endpointId], expectedRevision: 4 },
      'idempotency-key',
    ),
    (error) =>
      error instanceof ConsoleAPIError &&
      error.cause.kind === 'http-status' &&
      error.cause.status === 409 &&
      error.cause.code === 'stale-group-revision' &&
      error.cause.retryable === false &&
      consoleAPIErrorMessage(error).includes('Reload it'),
  )
  assert.equal(bodies[0].expectedRevision, 4)
})

test('a stale group revision save says to reload and other failures keep their wording', () => {
  const stale = ConsoleAPIError.fromHTTPStatus(409, {
    code: 'stale-group-revision',
    detail: 'ignored in favour of the console wording',
    retryable: false,
  })
  assert.equal(
    groupRevisionSaveFailureMessage(stale),
    staleGroupRevisionMessage,
  )
  assert.match(
    staleGroupRevisionMessage,
    /Reload it and apply your change again/,
  )
  const otherConflict = ConsoleAPIError.fromHTTPStatus(409, {
    code: 'invalid-state',
    retryable: false,
  })
  assert.notEqual(
    groupRevisionSaveFailureMessage(otherConflict),
    staleGroupRevisionMessage,
  )
  assert.match(
    groupRevisionSaveFailureMessage(ConsoleAPIError.fromHTTPStatus(503)),
    /^The group revision could not be saved\./,
  )
})

const groupWorkbenchFixture = {
  id: '33333333-3333-4333-8333-333333333333',
  name: 'Lab Macs',
  description: 'Synthetic test devices',
  ownership: null,
  currentRevision: 1,
  kind: 'static',
  memberCount: 2,
  endpointCount: 2,
  createdAt: '2026-10-18T16:00:00Z',
  updatedAt: '2026-10-18T16:00:00Z',
}

test('the groups list signals incomplete assignment coverage without putting all the notes above the rows', async () => {
  const result = deferred()
  const client = { list: () => result.promise }
  const assignmentNotes = [
    'The assignment collection is partial. Some assigned items may not be listed.',
    'Brewfiles assigned to groups could not be loaded.',
  ]
  const harness = createDeviceFactsHookHarness(DeviceGroupsPanel)
  const render = (notes) =>
    renderRoutedMarkup(
      harness.render({ client, assignmentNotes: notes, canManage: true }),
    )

  const loading = render([])
  assert.match(loading, /Loading saved device groups/)
  assert.match(loading, /Search groups/)
  assert.doesNotMatch(loading, /Assignment coverage notes/)
  result.resolve({ items: [groupWorkbenchFixture], nextCursor: null })
  await settleRead()

  const populated = render(assignmentNotes)
  assert.match(populated, /<button[^>]*>[^<]*Assignment coverage notes/)
  for (const note of assignmentNotes) assert.ok(!populated.includes(note))
  assert.match(populated, /<caption[^>]*>Saved device groups<\/caption>/)
  assert.match(
    populated,
    /href="\/devices\/groups\/33333333-3333-4333-8333-333333333333"[^>]*>Lab Macs/,
  )
  assert.doesNotMatch(populated, /<h2[^>]*>Saved device groups<\/h2>/)
  assert.doesNotMatch(render([]), /Assignment coverage notes/)
})

test('the groups toolbar stays available when a list is empty, failed or retaining stale rows', async () => {
  const read = async (initial, refresh) => {
    const initialReadFails = initial.length === 0
    const next = Promise.withResolvers()
    const client = {
      list: async () => initial.shift() ?? next.promise,
    }
    const harness = createDeviceFactsHookHarness(DeviceGroupsPanel)
    const render = (refreshToken) =>
      renderRoutedMarkup(
        harness.render({ client, canManage: true, refreshToken }),
      )
    render(0)
    await settleRead()
    if (refresh) {
      // The first render runs the refresh effect after computing its output.
      render(1)
      const stale = render(1)
      const region = stale.match(
        /<div\b[^>]*\saria-label="Saved device groups"[^>]*>/,
      )
      assert.ok(region, 'the saved groups region stays visible during refresh')
      assert.match(region[0], /\srole="region"/)
      assert.match(region[0], /\saria-busy="true"/)
      assert.match(stale, />Lab Macs<\/a>/)
      assert.match(stale, /New group/)
    }
    if (refresh || initialReadFails) next.reject(new Error('fixture outage'))
    await settleRead()
    const settled = render(refresh ? 1 : 0)
    assert.match(settled, /Search groups/)
    assert.match(settled, /New group/)
    assert.doesNotMatch(settled, /<h2[^>]*>Saved device groups<\/h2>/)
    return settled
  }
  assert.match(await read([{ items: [], nextCursor: null }]), /No saved groups/)
  assert.match(await read([]), /Saved groups unavailable/)
  const partial = await read(
    [{ items: [groupWorkbenchFixture], nextCursor: null }],
    true,
  )
  assert.match(partial, /Saved groups are partial/)
  assert.match(partial, />Lab Macs<\/a>/)
})

test('creating a group renders an explicit submit button', () => {
  const markup = renderToStaticMarkup(
    createElement(DeviceGroupsPanel, {
      canManage: true,
      client: {},
      deviceClient: {},
    }),
  )
  const button = markup.match(/<button[^>]*>[^<]*Create group[^<]*<\/button>/)
  assert.ok(button)
  assert.match(button[0], /type="submit"/)
})

test('nested list controls preserve other list scopes and omit paging cursors', () => {
  const current = new URLSearchParams(
    'claimSearch=lab&deviceTimelineKind=check-in',
  )
  const history = scopedQueryToSearchParams(
    'inventoryHistory',
    {
      search: 'agent',
      sort: 'collectedAt',
      direction: 'asc',
      cursor: 'not-shareable',
      filters: { projectionOutcome: 'baseline', changesComplete: 'true' },
    },
    current,
    { sort: 'acceptedAt', direction: 'desc' },
  )
  assert.equal(history.get('claimSearch'), 'lab')
  assert.equal(history.get('deviceTimelineKind'), 'check-in')
  assert.equal(history.get('inventoryHistoryProjectionOutcome'), 'baseline')
  assert.equal(history.get('inventoryHistoryChangesComplete'), 'true')
  assert.equal(history.has('cursor'), false)

  const claims = enrollmentClaimQueryFromSearchParams(
    new URLSearchParams(
      'claimSearch=mac&claimPlacement=Lab&claimSort=expiresAt&claimDirection=asc',
    ),
  )
  assert.deepEqual(claims, {
    search: 'mac',
    placement: 'Lab',
    sort: 'expiresAt',
    direction: 'asc',
  })
  assert.equal(
    enrollmentClaimQueryToSearchParams(
      { ...claims, cursor: 'not-shareable' },
      history,
    ).get('inventoryHistorySearch'),
    'agent',
  )
  assert.equal(
    enrollmentClaimQueryToSearchParams(
      { ...claims, cursor: 'not-shareable' },
      history,
    ).has('cursor'),
    false,
  )
})

test('device operation controls preserve the supported state filter in the shareable URL', () => {
  const current = new URLSearchParams(
    'deviceTimelineKind=check-in&deviceOperationsSearch=tree&deviceOperationsState=terminal&deviceOperationsSort=packageIdentity&deviceOperationsDirection=asc',
  )
  const query = operationQueryFromSearchParams(current)
  assert.deepEqual(query, {
    search: 'tree',
    state: 'terminal',
    sort: 'packageIdentity',
    direction: 'asc',
  })
  const updated = operationQueryToSearchParams(
    { ...query, state: 'active' },
    current,
  )
  assert.equal(updated.get('deviceOperationsState'), 'active')
  assert.equal(updated.get('deviceTimelineKind'), 'check-in')
})

test('device operation detail failures preserve the successfully loaded rows', () => {
  const detail = {
    operation: { operationId: 'operation-1' },
    targets: [{ endpointId: 'device-1' }],
  }
  const results = collectDeviceOperationDetails([
    { status: 'fulfilled', value: detail },
    { status: 'rejected', reason: ConsoleAPIError.fromHTTPStatus(503) },
  ])

  assert.deepEqual(results.operations, [detail])
  assert.equal(results.failure, 'The server is temporarily unavailable.')
})

function inventoryPage(complete, nextCursor) {
  return {
    deviceId: '11111111-1111-4111-8111-111111111111',
    collectedAt: '2026-08-08T10:00:00Z',
    acceptedAt: '2026-08-08T10:00:01Z',
    catalogueMetadata: [metadata('homebrew/core/tree', 'Tree')],
    catalogueMetadataComplete: complete,
    items: [packageItem('tree')],
    itemsComplete: complete,
    nextCursor,
  }
}

function packageItem(token) {
  return {
    kind: 'formula',
    tap: 'homebrew/core',
    token,
    installedVersions: ['1.0'],
    currentVersion: '1.0',
    outdated: false,
  }
}
function metadata(identity, displayName) {
  return {
    kind: 'formula',
    identity,
    displayName,
    description: null,
    homepage: null,
    availableVersion: '1.0',
    availability: {
      platform: 'macos',
      architecture: 'arm64',
      status: 'no-bottle',
      bottleTag: null,
    },
  }
}

// Regression: the fleet list must parse the device projection the server
// ACTUALLY emits, not a fixture assembled from the fields the parser reads.
// Wave 80 added runtimeSurfaceStatus to the owner device projection
// (internal/ownerread/service.go) without a matching key in the console
// parser's allowlist. responseRecord rejects ANY unexpected key, so every
// device-list parse threw invalidResponse and stage rendered "The fleet could
// not be loaded". Nothing caught it, because every existing fixture was built
// from the fields the parser already knew about.
test('the device list parses the owner projection including runtimeSurfaceStatus', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  // Based on GET /api/v1/devices on stage, 2026-08-30. Nullable MDM and
  // ddmFacts fields are constructed adaptations to the current response
  // contract, not newly device-recorded values.
  const wire = {
    items: [
      {
        id: '2efa95c6-9bb3-4a2c-b6fb-e2a9d11be29e',
        name: 'macos27',
        placement: null,
        platform: 'macos',
        authorityStatus: 'active',
        liveness: 'current',
        lastSeenAt: '2026-08-30T08:46:46.5294Z',
        createdAt: '2026-08-30T01:12:26.877776Z',
        revokedAt: null,
        retiredAt: null,
        retiredByOwnerUserId: null,
        enrollmentApprovalSource: 'interactive',
        approvingOwnerUserId: 'e2a33849-4939-4047-9104-5baae528b97b',
        endpointUpdateVariant: 'test',
        sourceVersions: null,
        updateRing: 'broad',
        facts: null,
        mdmEnrolment: null,
        ddmFacts: null,
        runtimeSurfaceStatus: {
          state: 'surfaces-ready',
          reportedAt: '2026-08-30T01:12:28.199Z',
          updatedAt: '2026-08-30T01:12:30.958122Z',
        },
      },
    ],
    nextCursor: null,
    livenessEvaluation: {
      policyRevision: 1,
      evaluatedAt: '2026-08-30T08:50:39.253406Z',
      staleCutoff: '2026-08-23T08:50:39.253406Z',
    },
  }
  const api = createOwnerApiClient({
    fetch: async () =>
      new Response(JSON.stringify(wire), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
  })
  const list = await api.listDevices()
  assert.equal(list.items.length, 1)
  assert.equal(list.items[0].name, 'macos27')
  assert.equal(list.items[0].runtimeSurfaceStatus?.state, 'surfaces-ready')
})

test('the device list still parses when runtimeSurfaceStatus is null', async () => {
  const { createOwnerApiClient } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const wire = {
    items: [
      {
        id: 'ebdcb8c4-dae6-43d9-b85a-d320bb66cf2f',
        name: 'macos26',
        placement: null,
        platform: 'macos',
        authorityStatus: 'active',
        liveness: 'current',
        lastSeenAt: '2026-08-30T08:46:46.5294Z',
        createdAt: '2026-08-30T01:12:26.877776Z',
        revokedAt: null,
        retiredAt: null,
        retiredByOwnerUserId: null,
        enrollmentApprovalSource: 'interactive',
        approvingOwnerUserId: 'e2a33849-4939-4047-9104-5baae528b97b',
        endpointUpdateVariant: 'test',
        sourceVersions: null,
        updateRing: 'broad',
        facts: null,
        mdmEnrolment: null,
        // Constructed nullable extension; no device-recorded DDM claim.
        ddmFacts: null,
        runtimeSurfaceStatus: null,
      },
    ],
    nextCursor: null,
    livenessEvaluation: {
      policyRevision: 1,
      evaluatedAt: '2026-08-30T08:50:39.253406Z',
      staleCutoff: '2026-08-23T08:50:39.253406Z',
    },
  }
  const api = createOwnerApiClient({
    fetch: async () =>
      new Response(JSON.stringify(wire), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
  })
  const list = await api.listDevices()
  assert.equal(list.items[0].runtimeSurfaceStatus, null)
})

test('declarative sync confirms only a well-formed receipt for the requested enrolment', async () => {
  const { createOwnerApiClient, OwnerApiError } =
    await server.ssrLoadModule('/src/admin-api.ts')
  const enrolmentId = '12121212-1212-4212-8212-121212121212'
  const otherEnrolmentId = '13131313-1313-4313-8313-131313131313'
  const receipt = {
    enrolmentId,
    commandUuid: 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    requestedAt: '2026-08-08T10:00:00Z',
    declarationsToken: 'a'.repeat(64),
    state: 'queued',
  }
  const answering = (body) =>
    createOwnerApiClient({
      fetch: async () =>
        new Response(body === undefined ? null : JSON.stringify(body), {
          status: 202,
          headers: { 'Content-Type': 'application/json' },
        }),
      cookies: () => '__Host-brewmdm-csrf=test-csrf-token',
    })
  assert.equal(
    await answering(receipt).syncDeclarativeManagement(enrolmentId),
    receipt.commandUuid,
  )
  const { commandUuid: _commandUuid, ...withoutCommand } = receipt
  for (const body of [
    { ...receipt, enrolmentId: otherEnrolmentId },
    {},
    withoutCommand,
    { ...receipt, state: 'applied' },
    { ...receipt, commandUuid: 'not-a-uuid' },
    { ...receipt, requestedAt: 'yesterday' },
    { ...receipt, declarationsToken: 'A'.repeat(64) },
    { ...receipt, extra: true },
    undefined,
  ])
    await assert.rejects(
      answering(body).syncDeclarativeManagement(enrolmentId),
      (error) =>
        // An unreadable receipt is never an admission refusal: the request may be queued.
        !(error instanceof OwnerApiError) &&
        error?.cause?.kind === 'invalid-response',
      JSON.stringify(body),
    )
})

test('device-channel declarative sync keeps an exact command link after refreshing declarations', async (t) => {
  const fixture = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/httpapi/testdata/device-mdm-read/all-states-200.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  fixture.mdm.correlation = {
    status: 'verified',
    confidence: 'verified',
    evidence: { basis: 'complete-current-tuple', tuple: 'complete' },
    evaluatedAt: '2026-08-08T10:00:00Z',
  }
  // The synthetic Go fixture leaves some reason-code slices nil. The device
  // read service emits [] for those rows, which the strict client requires.
  for (const channel of fixture.mdm.declarative.channels) {
    for (const declaration of channel.declarations) {
      if (declaration.reasonCodes === null) declaration.reasonCodes = []
    }
  }
  const { deviceId } = fixture
  const { enrolmentId } = fixture.mdm.declarative.channels[0]
  const commandUuid = '44444444-4444-4444-8444-444444444444'
  const readPath = `/api/v1/devices/${deviceId}/mdm`
  const syncPath = `/api/v1/mdm/enrolments/${enrolmentId}/declarative-management/sync`
  const requests = []
  const render = mountReadPage(
    t,
    DeviceDeclarationsTab,
    `/devices/${deviceId}`,
    { deviceId },
    async (path, init) => {
      requests.push([init.method, path])
      if (path === readPath) return Response.json(fixture)
      if (path !== syncPath) return new Response(null, { status: 404 })
      return Response.json(
        {
          enrolmentId,
          commandUuid,
          requestedAt: '2026-08-08T10:00:00Z',
          declarationsToken: 'a'.repeat(64),
          state: 'queued',
        },
        { status: 202 },
      )
    },
    '',
    undefined,
    'custom',
    ['fleet.read', 'mdm.remote-operations'],
  )
  await settleRead()
  const channel = findElement(render(), (node) => node.type === ChannelSummary)
  assert.ok(channel, 'the strict device read renders the current channel')
  assert.equal(channel.props.channel.channel, 'device')
  assert.equal(channel.props.channel.enrolmentId, enrolmentId)
  const summary = createDeviceFactsHookHarness(ChannelSummary)
  const sync = findElement(
    summary.render(channel.props),
    (node) => node.props.children === 'Sync current declarations',
  )
  assert.ok(sync, 'the current device channel admits sync')
  sync.props.onClick()
  await settleRead()
  assert.deepEqual(requests, [
    ['GET', readPath],
    ['POST', syncPath],
    ['GET', readPath],
  ])
  const hasReceiptCommand = (node) => node.props.commandUuid === commandUuid
  const link = findElement(render(), hasReceiptCommand)
  assert.deepEqual(queuedReceiptHrefs(link), [
    `/devices/enrolments/${enrolmentId}?tab=activity&amp;command=${commandUuid}`,
  ])

  fixture.mdm.declarative.channels = []
  const refresh = findElement(
    render(),
    (node) => node.props.children === 'Refresh declarations',
  )
  refresh.props.onClick()
  await settleRead()
  assert.deepEqual(requests.slice(3), [['GET', readPath]])
  const withoutChannel = render()
  assert.equal(findElement(withoutChannel, hasReceiptCommand), null)
  assert.equal(
    findElement(withoutChannel, (node) => node.type === ChannelSummary),
    null,
  )
})

test('the device declarations tab explains unresolved Screen Sharing members for the selected channel', async (t) => {
  const fixture = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/httpapi/testdata/device-mdm-read/all-states-200.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  fixture.mdm.correlation = {
    status: 'verified',
    confidence: 'verified',
    evidence: { basis: 'complete-current-tuple', tuple: 'complete' },
    evaluatedAt: '2026-09-21T09:00:00Z',
  }
  const [device, user] = fixture.mdm.declarative.channels
  for (const channel of [device, user]) {
    for (const declaration of channel.declarations)
      declaration.reasonCodes ??= []
  }
  const statusItem = 'screensharing.connection.group.unresolved-connection'
  const group = '77777777-7777-4777-8777-777777777777'
  const member = '66666666-6666-4666-8666-666666666666'
  const userGroup = '88888888-8888-4888-8888-888888888888'
  const fact = (identifier, fields) => ({
    path: `${statusItem}[${identifier}]`,
    value: { identifier, ...fields },
    source: statusItem,
    observedAt: '2026-09-21T08:10:20Z',
  })
  device.statusFacts = [fact(group, { unresolved_connections: [member] })]
  user.statusFacts = [fact(userGroup, {})]
  const { deviceId } = fixture
  const readPath = `/api/v1/devices/${deviceId}/mdm`
  let online = true
  const render = mountReadPage(
    t,
    DeviceDeclarationsTab,
    `/devices/${deviceId}`,
    { deviceId, view: 'facts' },
    async (path, init) => {
      assert.equal(path, readPath)
      assert.equal(init.method, 'GET')
      return online
        ? Response.json(fixture)
        : new Response(null, { status: 503 })
    },
  )
  const markup = () =>
    renderToStaticMarkup(createElement(MemoryRouter, null, render()))
  await settleRead()
  const deviceMarkup = markup()
  assert.match(deviceMarkup, new RegExp(member), 'the device fact is present')
  assert.match(deviceMarkup, /Unresolved member connection UUIDs/)
  assert.match(deviceMarkup, /2026-09-21T08:10:20\.000Z/)
  assert.match(deviceMarkup, /Check the group’s Members/)
  assert.doesNotMatch(deviceMarkup, new RegExp(userGroup))

  const userTab = findElement(
    render(),
    (node) =>
      node.props.role === 'tab' && node.props.children === 'User channel',
  )
  assert.ok(userTab)
  userTab.props.onClick()
  const userMarkup = markup()
  assert.match(userMarkup, new RegExp(userGroup))
  assert.match(userMarkup, /Member UUIDs not reported/)
  assert.doesNotMatch(userMarkup, new RegExp(member))

  // An incremental removal is already omitted by the current-channel read.
  // A malformed sibling and a lookalike from an inventory source both stay raw.
  user.statusFacts = [
    fact(group, { unresolved_connections: 'unexpected-shape' }),
  ]
  user.inventoryFacts = [
    {
      ...fact(group, { unresolved_connections: [member] }),
      source: 'ProfileList',
    },
  ]
  const refresh = async () => {
    const button = findElement(
      render(),
      (node) => node.props.children === 'Refresh declarations',
    )
    assert.ok(button)
    button.props.onClick()
    await settleRead()
    return markup()
  }
  const refreshedMarkup = await refresh()
  assert.match(refreshedMarkup, /unexpected-shape/)
  assert.match(refreshedMarkup, /ProfileList/)
  assert.match(refreshedMarkup, new RegExp(member))
  assert.doesNotMatch(refreshedMarkup, new RegExp(userGroup))
  assert.doesNotMatch(refreshedMarkup, /Unresolved member connection UUIDs/)

  user.statusFacts = []
  user.inventoryFacts = []
  const emptyMarkup = await refresh()
  assert.match(emptyMarkup, /No declarative status or inventory facts/)
  assert.doesNotMatch(
    emptyMarkup,
    /unexpected-shape|Unresolved member connection UUIDs/,
  )

  online = false
  const failedMarkup = await refresh()
  assert.match(failedMarkup, /No stale tables are shown/)
  assert.doesNotMatch(failedMarkup, /Unresolved member connection UUIDs/)
})

test('legacy device facts show a reported v2 prefix pair and never infer absence', () => {
  assert.equal(
    homebrewPrefixText({ hashRevision: 'brewmdm.device-facts/v1' }),
    'Not collected',
  )
  assert.equal(
    homebrewPrefixText({ hashRevision: 'brewmdm.device-facts/v2' }),
    'Not collected',
  )
  assert.equal(
    homebrewPrefixText({
      hashRevision: 'brewmdm.device-facts/v2',
      homebrewPrefixObservations: {
        optHomebrew: 'present',
        usrLocal: 'undetermined',
      },
    }),
    '/opt/homebrew present · /usr/local undetermined',
  )
})

// BMC-0449: a Mac's owner read covers the device channel only, so
// the items Apple scopes to the user channel carry a plain label. The label is
// the Mac view's alone and never changes a state or a value.
test('typed facts explain logging status only when present and label user-channel items only on macOS', () => {
  const unreported = (statusItem, kind) => ({
    statusItem,
    kind,
    state: 'unreported',
    observedAt: null,
    reportId: null,
    value: null,
  })
  const items = [
    unreported('enhanced-logging.status', 'string'),
    unreported('enhanced-logging.timestamp', 'string'),
    unreported('account.list.exchange', 'accounts'),
    unreported('device.operating-system.version', 'string'),
  ]
  const render = (schemaVersion, shownItems = items) =>
    renderToStaticMarkup(
      createElement(TypedDeviceFacts, {
        facts: { schemaVersion, items: shownItems },
      }),
    )
  const mac = render(6)
  const ios = render(5)
  assert.equal(mac.split(macUserChannelLabel).length - 1, 3)
  assert.match(mac, /Report state: <strong>unreported<\/strong>/)
  assert.equal(ios.includes(macUserChannelLabel), false)

  const statusOnly =
    'Log collection is started from Apple support tooling. BrewMDM shows status only.'
  assert.equal(mac.split(statusOnly).length - 1, 1, 'macOS with logging facts')
  assert.equal(ios.split(statusOnly).length - 1, 1, 'iOS with logging facts')
  const noLogging = items.filter(
    (item) => !item.statusItem.startsWith('enhanced-logging.'),
  )
  for (const schemaVersion of [5, 6]) {
    const withoutLogging = render(schemaVersion, noLogging)
    assert.doesNotMatch(withoutLogging, /Enhanced logging/)
    assert.equal(withoutLogging.includes(statusOnly), false)
  }
})

test('beta programme status distinguishes no report from a report of no enrolment', () => {
  const render = (facts) =>
    renderToStaticMarkup(createElement(BetaProgrammeStatus, { facts }))
  const fact = (value) => ({
    path: 'softwareupdate.beta-enrollment',
    source: 'softwareupdate.beta-enrollment',
    observedAt: '2028-02-29T18:30:00Z',
    value,
  })
  assert.equal(render([]), '')
  assert.equal(render([fact(null)]), '')
  assert.equal(render([fact({ Token: 'synthetic-marker' })]), '')
  assert.match(render([fact('')]), /Not enrolled/)
  const reported = render([fact('Example Beta Programme')])
  assert.match(reported, /Example Beta Programme/)
  assert.match(reported, /dateTime="2028-02-29T18:30:00\.000Z"/)
  assert.doesNotMatch(reported, /Not enrolled/)
})

const allDevicesModel = await server.ssrLoadModule(
  '/src/features/fleet/all-devices-model.ts',
)
const allDevicesSources = await server.ssrLoadModule(
  '/src/features/fleet/all-devices-sources.ts',
)
const fleetPage = await server.ssrLoadModule(
  '/src/features/fleet/FleetPage.tsx',
)
const bulkBar = await server.ssrLoadModule(
  '/src/features/fleet/device-bulk-bar.tsx',
)

const unifiedAgent = (overrides = {}) => ({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'Lab Mac',
  placement: 'Lab',
  platform: 'macos',
  authorityStatus: 'active',
  liveness: 'current',
  lastSeenAt: '2026-11-01T10:00:00Z',
  createdAt: '2026-10-01T10:00:00Z',
  revokedAt: null,
  retiredAt: null,
  retiredByOwnerUserId: null,
  enrollmentApprovalSource: 'interactive',
  approvingOwnerUserId: '33333333-3333-4333-8333-333333333333',
  sourceVersions: {
    agentVersion: '1.4.0',
    homebrewVersion: '4.6.0',
    workbrewVersion: null,
  },
  runtimeSurfaceStatus: null,
  endpointUpdateVariant: 'production',
  facts: {
    observationId: 'ff85649c-b384-4ac7-80ef-2c695c50157d',
    collectedAt: '2026-11-01T10:00:00Z',
    acceptedAt: '2026-11-01T10:00:00Z',
    status: 'current',
    osVersion: '26.1',
    osBuild: '25B78',
    modelIdentifier: 'Mac16,1',
    marketingName: 'MacBook Pro',
    architecture: 'arm64',
    serialNumber: 'AGENT-SERIAL',
  },
  ddmFacts: null,
  mdmEnrolment: null,
  ...overrides,
})
function exportedAgentRows(...agents) {
  return allDevicesModel.mergeAllDevices({
    agents,
    mdm: [],
    ade: [],
    compliance: null,
    groups: null,
  })
}

test('All devices encodes the agent identifier in the device record link', () => {
  const [row] = exportedAgentRows(unifiedAgent({ id: 'device/with space' }))
  assert.equal(row.href, '/devices/device%2Fwith%20space')
})

test('fleet approval presentation covers interactive and pre-authorised sources', () => {
  const interactive = unifiedAgent({
    enrollmentApprovalSource: 'interactive',
    approvingOwnerUserId: 'e2a33849-4939-4047-9104-5baae528b97b',
  })
  const preauthorized = unifiedAgent({
    id: '22222222-2222-4222-8222-222222222222',
    enrollmentApprovalSource: 'preauthorized',
    approvingOwnerUserId: null,
  })
  assert.equal(
    fleetPage.allDevicesVisibleCSV(
      exportedAgentRows(interactive, preauthorized),
      ['approvingOwnerUserId'],
    ),
    '"Owner"\r\n"e2a33849-4939-4047-9104-5baae528b97b"\r\n"Pre-authorised enrolment"\r\n',
  )
})

test('MDM enrolment, supervision and reported serial stay behind the picker and in the visible export', () => {
  assert.equal(defaultFleetColumnKeys.includes('mdmEnrolment'), false)
  assert.equal(defaultFleetColumnKeys.includes('supervision'), false)
  assert.equal(defaultFleetColumnKeys.includes('serialNumber'), false)
  assert.equal(
    fleetPage.allDevicesVisibleCSV(
      exportedAgentRows(
        unifiedAgent({
          mdmEnrolment: { status: 'enrolled', supervised: true },
          facts: { serialNumber: 'SERIAL-123' },
        }),
      ),
      ['mdmEnrolment', 'supervision', 'serialNumber'],
    ),
    '"MDM enrolment","Supervision","Serial number"\r\n"Enrolled","Supervised","SERIAL-123"\r\n',
  )
})

const dualAgent = unifiedAgent({
  id: '22222222-2222-4222-8222-222222222222',
  name: 'Dual Mac',
  mdmEnrolment: { status: 'enrolled', supervised: true },
  ddmFacts: {
    enrolmentId: '99999999-9999-4999-8999-999999999999',
    deviceFacts: { schemaVersion: 6, items: [] },
  },
})
const iPad = {
  ...iPhone,
  enrolmentId: '55555555-5555-4555-8555-555555555555',
  modelFamily: 'iPad',
  lastSeenAt: '2026-11-02T10:00:00Z',
  createdAt: '2026-11-01T09:00:00Z',
}
const adeRecord = (
  id,
  serial,
  model,
  active = null,
  assignmentState = 'assigned',
) => ({
  id,
  serial,
  model,
  profileStatus: 'assigned',
  profileUuid: 'profile',
  assignedDate: '2026-10-20T12:00:00Z',
  migrationDeadline: null,
  lastSyncOp: null,
  assignmentState,
  enrollment: { state: 'unknown', active, pending: null, history: [] },
})
const unifiedRows = () =>
  allDevicesModel.mergeAllDevices({
    agents: [unifiedAgent(), dualAgent],
    mdm: [iPhone, iPad],
    ade: [
      adeRecord('UEVORElORw', 'PENDING-SERIAL', 'iPad Air'),
      adeRecord('QUNUSVZF', 'ACTIVE', 'Mac mini', {
        enrolmentId: '99999999-9999-4999-8999-999999999999',
        activatedAt: '2026-10-20T12:00:00Z',
        agent: { status: 'high', deviceId: dualAgent.id },
      }),
      adeRecord('R09ORQ', 'GONE', 'Mac mini', null, 'no-longer-assigned'),
    ],
    compliance: allDevicesSources.complianceIndex({
      devices: [
        {
          enrolmentId: '99999999-9999-4999-8999-999999999999',
          deviceId: dualAgent.id,
          verdict: { state: 'compliant' },
        },
        {
          enrolmentId: iPhone.enrolmentId,
          deviceId: null,
          verdict: { state: 'non-compliant' },
        },
      ],
    }),
    groups: new Map([
      [
        unifiedAgent().id,
        [
          { id: 'engineering', name: 'Engineering' },
          { id: 'lab', name: 'Lab' },
        ],
      ],
    ]),
    mdmGroups: new Map([
      [iPhone.enrolmentId, [{ id: 'phones', name: 'Phones' }]],
    ]),
  })

test('Devices prefer observed names and match logical names without exposing UUIDs as labels', () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [
      { ...dualAgent, deviceName: 'Office Mac', logicalName: 'Station 4' },
    ],
    mdm: [
      { ...iPhone, deviceName: 'Reception', logicalName: 'Desk phone' },
      { ...iPad, logicalName: 'Reading room' },
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  assert.deepEqual(
    rows.map((row) => [row.name, allDevicesModel.rowLogicalName(row)]),
    [
      ['Office Mac', 'Station 4'],
      ['Reception', 'Desk phone'],
      ['Reading room', undefined],
    ],
  )
  for (const search of ['DESK', 'ception'])
    assert.deepEqual(
      allDevicesModel
        .filterDeviceCandidates(
          rows,
          { agentOnly: false, management: 'mdm', search },
          null,
        )
        .map((row) => row.key),
      [`mdm:${iPhone.enrolmentId}`],
    )
  assert.equal(
    allDevicesModel.mdmEnrolmentName({
      ...iPad,
      deviceName: iPad.enrolmentId,
      modelName: 'iPad Air',
      serialNumber: 'LAB',
    }),
    'iPad Air · LAB',
  )
})

test('All devices merges agent, dual-channel, MDM-only and ADE-pending devices into one row set', () => {
  const rows = unifiedRows()
  assert.deepEqual(
    rows.map((row) => [row.name, row.managementValue, row.platformValue]),
    [
      ['Lab Mac', 'agent', 'macos'],
      ['Dual Mac', 'both', 'macos'],
      ['iPhone', 'mdm', 'ios'],
      ['iPad', 'mdm', 'ipados'],
      ['PENDING-SERIAL', 'ade-pending', 'ipados'],
    ],
  )
  const dual = rows.find((row) => row.name === 'Dual Mac')
  // Resolved from the device MDM read at send time, never from DDM hints.
  assert.equal(dual.enrolmentId, null)
  assert.equal(dual.complianceValue, 'compliant')
  assert.equal(
    rows.find((row) => row.mdm?.enrolmentId === iPhone.enrolmentId)
      .complianceValue,
    'non-compliant',
  )
  assert.equal(rows.find((row) => row.ade !== null).selectable, false)
  assert.equal(rows[2].href, `/devices/enrolments/${iPhone.enrolmentId}`)
  assert.equal(rows[4].href, '/devices/automated/UEVORElORw')
})

test('All devices names an Apple TV, Apple Watch and Apple Vision by their own platform', () => {
  for (const [platform, modelFamily, label] of [
    ['tvos', 'Apple TV', 'tvOS'],
    ['watchos', 'Apple Watch', 'watchOS'],
    ['visionos', 'Apple Vision', 'visionOS'],
  ]) {
    const [row] = allDevicesModel.mergeAllDevices({
      agents: [],
      mdm: [{ ...iPhone, platform, modelFamily, osVersion: '27.0' }],
      ade: [],
      compliance: null,
      groups: null,
    })
    assert.equal(row.platformValue, platform)
    assert.equal(row.name, modelFamily)
    assert.equal(fleetPage.allDevicesCellText(row, 'platform'), label)
    assert.equal(fleetPage.allDevicesCellText(row, 'facts'), `${label} 27.0`)
    assert.equal(allDevicesModel.isDeviceListPlatform(platform), true)
    assert.equal(allDevicesModel.adePlatform(`${modelFamily} 4K`), platform)
  }
  for (const value of ['tvOS', 'toString', '', null])
    assert.equal(allDevicesModel.isDeviceListPlatform(value), false)
})

test('All devices cells name each channel and leave agent-only facts explicit for other rows', () => {
  const rows = unifiedRows()
  const text = (row, key) => fleetPage.allDevicesCellText(row, key)
  assert.equal(text(rows[0], 'management'), 'Agent')
  assert.equal(text(rows[1], 'management'), 'Agent and MDM')
  assert.equal(text(rows[2], 'management'), 'MDM only')
  assert.equal(text(rows[4], 'management'), 'ADE pending')
  assert.equal(text(rows[2], 'platform'), 'iOS')
  assert.equal(text(rows[3], 'platform'), 'iPadOS')
  assert.equal(text(rows[0], 'compliance'), 'Not evaluated')
  assert.equal(text(rows[2], 'compliance'), 'Non-compliant')
  assert.equal(text(rows[0], 'facts'), 'macOS 26.1 (25B78)')
  assert.equal(text(rows[2], 'facts'), 'iOS 26.1')
  assert.equal(text(rows[0], 'sourceVersions'), '1.4.0')
  assert.equal(text(rows[2], 'sourceVersions'), 'No agent')
  assert.equal(text(rows[0], 'groups'), 'Engineering; Lab')
  assert.equal(text(rows[1], 'groups'), 'None')
  // An MDM-only device is a group member by its enrolment.
  assert.equal(text(rows[2], 'groups'), 'Phones')
  assert.equal(text(rows[3], 'groups'), 'None')
  assert.equal(text(rows[4], 'groups'), 'Not applicable')
  assert.equal(text({ ...rows[2], groups: null }, 'groups'), 'Not available')
  assert.equal(text(rows[4], 'lastSeenAt'), 'Not enrolled')
  assert.equal(text(rows[4], 'serialNumber'), 'PENDING-SERIAL')
  assert.equal(text(rows[2], 'placement'), 'Not applicable')
})

test('Devices offers matching export only when the whole view can be reproduced', async (t) => {
  const agent = await fleetAgentFixture()
  const requests = []
  let navigate
  const base = '?search=fixture&status=active&sort=name&direction=asc'
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (path) => {
      if (path.split('?')[0] === '/api/v1/devices') {
        requests.push(path)
        const cursor = new URLSearchParams(path.split('?')[1]).get('cursor')
        return cursor === null
          ? defaultFleetPage([agent], 'fixture-next-page')
          : defaultFleetPage([
              {
                ...agent,
                id: '33333333-3333-4333-8333-333333333333',
                name: 'Second fixture',
              },
            ])
      }
      return new Response(null, { status: 404 })
    },
    `${base}&columns=liveness,name`,
    (value) => (navigate = value),
  )
  await settleRead()
  const exportInput = () =>
    findElement(
      render().props.toolbarActions,
      (node) => node.props?.input?.model === 'devices',
    )?.props.input
  assert.deepEqual(exportInput()?.columns, ['name', 'liveness'])
  // Explicit display-name ordering reads through the final cursor. The
  // matching export still starts from the original, cursor-free query.
  await settleRead()
  assert.equal(requests.length, 2)
  const parameters = Object.fromEntries(
    new URLSearchParams(exportInput().query),
  )
  assert.deepEqual(parameters, {
    ...Object.fromEntries(new URLSearchParams(base)),
    retired: 'false',
  })
  assert.deepEqual(
    parameters,
    Object.fromEntries(new URLSearchParams(requests[0].split('?')[1])),
  )

  assert.deepEqual(
    Object.fromEntries(new URLSearchParams(requests[1].split('?')[1])),
    { ...parameters, cursor: 'fixture-next-page' },
  )
  navigate(`${base}&columns=liveness,name&showHidden=1`, 'PUSH')
  render()
  await settleRead()
  const revealedExport = exportInput()
  assert.ok(revealedExport, 'the matching action is available with Show hidden')
  assert.deepEqual(revealedExport.columns, ['name', 'liveness'])
  assert.deepEqual(
    Object.fromEntries(new URLSearchParams(revealedExport.query)),
    { ...parameters, showHidden: '1' },
  )
  assert.equal(requests.length, 2, 'Show hidden does not change the JSON read')

  // Placement is server-ordered. Export must also be available without
  // fetching a pending continuation on an incremental view.
  const incremental = base.replace('sort=name', 'sort=placement')
  navigate(`${incremental}&columns=liveness,name`, 'PUSH')
  render()
  await settleRead()
  assert.equal(requests.length, 3, 'the browser did not load the next page')
  assert.deepEqual(
    Object.fromEntries(new URLSearchParams(exportInput().query)),
    { ...parameters, sort: 'placement' },
  )
  navigate(`${incremental}&columns=liveness,name&showHidden=1`, 'PUSH')
  render()
  await settleRead()
  assert.equal(requests.length, 3, 'Show hidden does not change the JSON read')
  assert.deepEqual(
    Object.fromEntries(new URLSearchParams(exportInput().query)),
    { ...parameters, sort: 'placement', showHidden: '1' },
  )

  for (const unsupported of [
    `${base}&columns=name,groups`,
    `${base}&columns=name,groups&showHidden=1`,
    `${base}&columns=name&platform=macos`,
    `${base}&columns=name&management=mdm`,
    '?search=fixture&columns=name',
  ]) {
    navigate(unsupported, 'PUSH')
    assert.equal(exportInput(), undefined, unsupported)
    await settleRead()
    assert.equal(exportInput(), undefined, unsupported)
  }
})

test('Download visible CSV writes exactly the displayed rows and columns in display order', () => {
  const rows = unifiedRows().filter((row) => row.managementValue !== 'agent')
  assert.equal(
    fleetPage.allDevicesVisibleCSV(rows, ['groups', 'name', 'management']),
    [
      '"Name","Management","Groups"',
      '"Dual Mac","Agent and MDM","None"',
      '"iPhone","MDM only","Phones"',
      '"iPad","MDM only","None"',
      '"PENDING-SERIAL","ADE pending","Not applicable"',
      '',
    ].join('\r\n'),
  )
  assert.deepEqual(fleetPage.orderedFleetColumns(['groups', 'name']), [
    'name',
    'groups',
  ])
})

test('visible CSV distinguishes incomplete group coverage from no memberships', () => {
  const [member, unmatched] = unifiedRows().map((row) => ({
    ...row,
    groupMembershipPartial: true,
  }))
  assert.equal(
    fleetPage.allDevicesVisibleCSV([member, unmatched], ['groups']),
    '"Groups"\r\n"Engineering; Lab (partial)"\r\n"Not confirmed (partial)"\r\n',
  )
})

test('Model uses the observation on each row and distinguishes an MDM family from a model', () => {
  const rows = unifiedRows()
  const partialRows = allDevicesModel.mergeAllDevices({
    agents: [
      unifiedAgent({ facts: null }),
      {
        ...dualAgent,
        facts: { ...dualAgent.facts, marketingName: null, status: 'stale' },
      },
    ],
    mdm: [{ ...iPhone, platform: null, modelFamily: null }],
    ade: [adeRecord('Tk9NT0RFTA', 'SYNTHETIC-NO-MODEL', null)],
    compliance: null,
    groups: null,
  })
  const columns = fleetPage.fleetColumnsFromSearchParams(
    new URLSearchParams('columns=model'),
  )
  assert.equal(
    fleetPage.allDevicesVisibleCSV([...rows, ...partialRows], columns),
    [
      '"Model"',
      '"MacBook Pro"',
      '"MacBook Pro"',
      '"iPhone (model family)"',
      '"iPad (model family)"',
      '"iPad Air"',
      '"Not reported"',
      '"Mac16,1 (stale agent facts)"',
      '"Not reported"',
      '"Not reported"',
      '',
    ].join('\r\n'),
  )
})

test('All devices search finds the MDM-only row whose device reported the value', () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [
      {
        ...iPhone,
        inventorySearch: ['02:00:00:00:00:0b', '27%', 'iCloud backup disabled'],
      },
      iPad,
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  for (const search of ['00:00:0B', '27%', 'BACKUP DISABLED']) {
    const matches = allDevicesModel.filterDeviceCandidates(
      rows,
      { agentOnly: false, search },
      null,
    )
    assert.deepEqual(
      matches.map((row) => row.mdm.enrolmentId),
      [iPhone.enrolmentId],
    )
  }
})

test('All devices filters apply to every channel, and agent-only filters drop the other rows', () => {
  const rows = unifiedRows()
  const names = (filters, liveness = null) =>
    allDevicesModel
      .filterDeviceCandidates(rows, { agentOnly: false, ...filters }, liveness)
      .map((row) => row.name)
  assert.deepEqual(names({ platform: 'ipados' }), ['iPad', 'PENDING-SERIAL'])
  assert.deepEqual(names({ management: 'mdm' }), ['iPhone', 'iPad'])
  assert.deepEqual(names({ agentOnly: true }), ['Lab Mac', 'Dual Mac'])
  assert.deepEqual(names({ search: 'pending' }), [
    'Lab Mac',
    'Dual Mac',
    'PENDING-SERIAL',
  ])
  const evaluation = {
    policyRevision: 1,
    evaluatedAt: '2026-11-03T10:00:00Z',
    staleCutoff: '2026-10-15T10:00:00Z',
  }
  // Stale MDM-only devices join the Stale sidebar view by the same cutoff.
  assert.deepEqual(names({ liveness: 'stale' }, evaluation), [
    'Lab Mac',
    'Dual Mac',
    'iPhone',
  ])
  assert.deepEqual(names({ retired: true }), ['Lab Mac', 'Dual Mac'])
  assert.deepEqual(
    allDevicesModel
      .filterDeviceCandidates(
        allDevicesModel.mergeAllDevices({
          agents: [],
          mdm: [{ ...iPhone, state: 'retired' }],
          ade: [],
          compliance: null,
          groups: null,
        }),
        { agentOnly: false, retired: true },
        null,
      )
      .map((row) => row.managementValue),
    ['mdm'],
  )
  assert.equal(
    fleetPage.fleetFiltersAreAgentOnly({
      policyDeviation: true,
      sort: 'createdAt',
      direction: 'desc',
    }),
    true,
  )
  assert.equal(
    fleetPage.fleetFiltersAreAgentOnly({
      liveness: 'stale',
      retired: true,
      sort: 'createdAt',
      direction: 'desc',
    }),
    false,
  )
})

test('All devices reads platform and management from the URL for sidebar and saved views', () => {
  const filters = fleetFiltersFromSearchParams(
    new URLSearchParams('platform=ios&management=ade-pending&liveness=stale'),
    false,
  )
  assert.equal(filters.platform, 'ios')
  assert.equal(filters.management, 'ade-pending')
  assert.equal(
    fleetFiltersToSearchParams(filters).toString(),
    'platform=ios&management=ade-pending&liveness=stale',
  )
  assert.equal(
    fleetFiltersFromSearchParams(new URLSearchParams('management=x'), false)
      .management,
    undefined,
  )
})

test('the device list sort by last seen round-trips through the URL', () => {
  const filters = fleetFiltersFromSearchParams(
    new URLSearchParams('sort=lastSeenAt&direction=asc'),
    false,
  )
  assert.equal(filters.sort, 'lastSeenAt')
  assert.equal(filters.direction, 'asc')
  assert.equal(
    fleetFiltersToSearchParams(filters).toString(),
    'sort=lastSeenAt&direction=asc',
  )
})

test('the device list sorts by platform, OS version and compliance through the URL', () => {
  for (const sort of ['platform', 'osVersion', 'compliance']) {
    const filters = fleetFiltersFromSearchParams(
      new URLSearchParams(`sort=${sort}&direction=asc`),
      false,
    )
    assert.equal(filters.sort, sort)
    assert.equal(
      fleetFiltersToSearchParams(filters).toString(),
      `sort=${sort}&direction=asc`,
    )
  }
  assert.equal(
    fleetFiltersFromSearchParams(new URLSearchParams('sort=bogus'), false).sort,
    'createdAt',
  )
})

test('All devices sorts agent, MDM-only and ADE rows together, with missing values last', () => {
  const sorted = (sort, direction) =>
    allDevicesModel
      .sortAllDevices(unifiedRows(), sort, direction)
      .map((row) => row.name)
  const iPhoneName = 'iPhone'
  const iPadName = 'iPad'
  // Equal platforms keep the server's order.
  assert.deepEqual(sorted('platform', 'asc'), [
    iPhoneName,
    iPadName,
    'PENDING-SERIAL',
    'Lab Mac',
    'Dual Mac',
  ])
  assert.deepEqual(sorted('platform', 'desc'), [
    'Lab Mac',
    'Dual Mac',
    iPadName,
    'PENDING-SERIAL',
    iPhoneName,
  ])
  // Worst verdict first; a row without a verdict is last in both directions.
  assert.deepEqual(sorted('compliance', 'asc'), [
    iPhoneName,
    'Dual Mac',
    'Lab Mac',
    iPadName,
    'PENDING-SERIAL',
  ])
  assert.deepEqual(sorted('compliance', 'desc'), [
    'Dual Mac',
    iPhoneName,
    'Lab Mac',
    iPadName,
    'PENDING-SERIAL',
  ])
  const mdmOrder = (direction) =>
    allDevicesModel
      .sortAllDevices(unifiedRows(), 'lastSeenAt', direction)
      .filter((row) => row.mdm !== null)
      .map((row) => row.name)
  assert.deepEqual(mdmOrder('asc'), [iPhoneName, iPadName])
  assert.deepEqual(mdmOrder('desc'), [iPadName, iPhoneName])

  const versions = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [
      { ...iPhone, osVersion: '15.9' },
      { ...iPad, osVersion: '15.10' },
      {
        ...iPad,
        enrolmentId: '66666666-6666-4666-8666-666666666666',
        osVersion: null,
      },
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  const order = (direction) =>
    allDevicesModel
      .sortAllDevices(versions, 'osVersion', direction)
      .map((row) => row.mdm.osVersion)
  assert.deepEqual(order('asc'), ['15.9', '15.10', null])
  assert.deepEqual(order('desc'), ['15.10', '15.9', null])
  assert.equal(
    allDevicesModel.osVersionSortKey('15.9'),
    '0000000015.0000000009',
  )
})

test('All devices sorts agent, MDM-only and ADE rows by enrolment date, with ADE rows last', () => {
  const mdmOlder = {
    ...iPad,
    createdAt: '2026-10-01T10:00:00Z',
  }
  const mdmNewer = {
    ...iPhone,
    createdAt: '2026-10-03T10:00:00Z',
  }
  const rows = allDevicesModel.mergeAllDevices({
    agents: [
      unifiedAgent({ createdAt: '2026-10-02T10:00:00Z' }),
      unifiedAgent({
        id: dualAgent.id,
        name: 'Dual Mac',
        createdAt: '2026-10-04T10:00:00Z',
      }),
    ],
    mdm: [mdmNewer, mdmOlder],
    ade: [adeRecord('UEVORElORw', 'PENDING-SERIAL', 'iPad Air')],
    compliance: null,
    groups: null,
  })
  const order = (direction) =>
    allDevicesModel
      .sortAllDevices(rows, 'createdAt', direction)
      .map((row) => row.name)
  const mdmOlderName = 'iPad'
  const mdmNewerName = 'iPhone'
  assert.deepEqual(order('asc'), [
    mdmOlderName,
    'Lab Mac',
    mdmNewerName,
    'Dual Mac',
    'PENDING-SERIAL',
  ])
  assert.deepEqual(order('desc'), [
    'Dual Mac',
    mdmNewerName,
    'Lab Mac',
    mdmOlderName,
    'PENDING-SERIAL',
  ])
  assert.equal(
    fleetPage.allDevicesCellText(
      rows.find((row) => row.mdm?.enrolmentId === mdmNewer.enrolmentId),
      'createdAt',
    ),
    '2026-10-03T10:00:00Z',
  )
  assert.equal(
    fleetPage.allDevicesCellText(
      rows.find((row) => row.ade !== null),
      'createdAt',
    ),
    'Not enrolled',
  )
})

test('the device list filters by group through the URL, chips and filter bar', () => {
  const groupId = '11111111-1111-4111-8111-111111111111'
  const filters = fleetFiltersFromSearchParams(
    new URLSearchParams(`group=${groupId}`),
    false,
  )
  assert.equal(filters.group, groupId)
  assert.equal(
    fleetFiltersToSearchParams(filters).toString(),
    `group=${groupId}`,
  )
  assert.equal(fleetPage.fleetHasActiveFilters(filters), true)
  assert.equal(fleetPage.fleetFiltersAreAgentOnly(filters), false)
  assert.deepEqual(
    fleetPage
      .fleetFilterChips(filters, new Map([[groupId, 'Lab Macs']]))
      .map(({ label }) => label),
    ['Group: Lab Macs'],
  )
  // Legacy groupId links normalize to the canonical group filter.
  assert.equal(
    fleetFiltersFromSearchParams(
      new URLSearchParams(`groupId=${groupId}`),
      false,
    ).group,
    groupId,
  )
  // Without device-groups.read the server would refuse the group filter.
  assert.equal(
    fleetFiltersFromSearchParams(
      new URLSearchParams(`group=${groupId}`),
      false,
      true,
      true,
      true,
      false,
    ).group,
    undefined,
  )
})

test('All devices filters MDM-only rows by OS version, supervision and enrolment type, and drops ADE records', () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [
      { ...iPhone, osVersion: '26.1', supervised: true },
      {
        ...iPad,
        osVersion: '26.2',
        supervised: false,
        enrolmentType: 'user-enrollment-device',
      },
    ],
    ade: [adeRecord('UEVORElORw', 'PENDING-SERIAL', 'iPad Air')],
    compliance: null,
    groups: null,
  })
  const names = (filters) =>
    allDevicesModel
      .filterDeviceCandidates(rows, { agentOnly: false, ...filters }, null)
      .map((row) => row.name)
  const iPhoneName = 'iPhone'
  const iPadName = 'iPad'
  assert.deepEqual(names({}), [iPhoneName, iPadName, 'PENDING-SERIAL'])
  assert.deepEqual(names({ osVersion: '26.2' }), [iPadName])
  assert.deepEqual(names({ supervised: 'true' }), [iPhoneName])
  assert.deepEqual(names({ supervised: 'false' }), [iPadName])
  assert.deepEqual(names({ enrolmentType: 'user-enrollment-device' }), [
    iPadName,
  ])
  assert.deepEqual(names({ enrolmentType: 'device' }), [iPhoneName])
  // A device that never reported supervision is neither answer.
  const unreported = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [{ ...iPhone, supervised: null }],
    ade: [],
    compliance: null,
    groups: null,
  })
  for (const supervised of ['true', 'false'])
    assert.deepEqual(
      allDevicesModel.filterDeviceCandidates(
        unreported,
        { agentOnly: false, supervised },
        null,
      ),
      [],
    )
  const nativeRows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [
      {
        ...iPhone,
        assignedUser: 'Ada Example',
        assetTag: 'LAB',
        department: 'Design',
        location: 'South',
      },
      iPad,
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  const matching = allDevicesModel.filterDeviceCandidates(
    nativeRows,
    { agentOnly: false, user: 'ADA' },
    null,
  )
  assert.deepEqual(
    matching.map((row) => row.key),
    [`mdm:${iPhone.enrolmentId}`],
  )
  assert.deepEqual(
    ['assignedUser', 'assetTag', 'department', 'location'].map((key) =>
      fleetPage.allDevicesCellText(matching[0], key),
    ),
    ['Ada Example', 'LAB', 'Design', 'South'],
  )
  assert.equal(
    fleetPage.fleetFiltersAreAgentOnly({
      osVersion: '26.1',
      supervised: 'true',
      enrolmentType: 'device',
      sort: 'createdAt',
      direction: 'desc',
    }),
    false,
  )
  assert.equal(
    fleetPage.fleetFiltersAreAgentOnly({
      user: 'ada',
      sort: 'createdAt',
      direction: 'desc',
    }),
    false,
  )
})

test('the device list filters by OS version, supervision, enrolment type and user through the URL and the API', async (t) => {
  const search =
    'osVersion=15.2&supervised=true&enrolmentType=user-enrollment-device&user=ada'
  const filters = fleetFiltersFromSearchParams(
    new URLSearchParams(search),
    false,
  )
  assert.equal(filters.osVersion, '15.2')
  assert.equal(filters.supervised, 'true')
  assert.equal(filters.enrolmentType, 'user-enrollment-device')
  assert.equal(filters.user, 'ada')
  assert.equal(fleetFiltersToSearchParams(filters).toString(), search)
  assert.equal(fleetPage.fleetHasActiveFilters(filters), true)
  assert.equal(fleetPage.fleetFiltersAreAgentOnly(filters), false)
  const requests = []
  mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      if (path === '/api/v1/devices') {
        requests.push(new URLSearchParams(query))
        return defaultFleetPage([])
      }
      if (path === '/api/v1/mdm/enrolments')
        return Response.json({ enrolments: [], nextCursor: null })
      if (path === '/api/v1/mdm/ade-devices') return emptyADEPage()
      return new Response(null, { status: 404 })
    },
    `?${search}`,
    undefined,
    'admin',
    ['fleet.read', 'fleet.metadata.read'],
  )
  await settleRead()
  assert.equal(requests.length, 1)
  for (const [field, value] of new URLSearchParams(search))
    assert.deepEqual(requests[0].getAll(field), [value])
  assert.deepEqual(
    fleetPage.fleetFilterChips(filters).map(({ label }) => label),
    [
      'OS version: 15.2',
      'Supervised',
      'Enrolment: User Enrollment',
      'User: ada',
    ],
  )
  // Without fleet.metadata.read the server would refuse the user filter.
  assert.equal(
    fleetFiltersFromSearchParams(
      new URLSearchParams('user=ada'),
      false,
      true,
      true,
      false,
    ).user,
    undefined,
  )
  assert.equal(
    fleetFiltersFromSearchParams(
      new URLSearchParams('supervised=maybe&enrolmentType=ade'),
      false,
    ).supervised,
    undefined,
  )
})

test('the device list filters by tag and by warranty or lease expiry window through the URL', () => {
  const search =
    'tag=loan-pool&warrantyEndsWithinDays=30&leaseEndsWithinDays=90'
  const filters = fleetFiltersFromSearchParams(
    new URLSearchParams(search),
    false,
  )
  assert.equal(filters.tag, 'loan-pool')
  assert.equal(filters.warrantyEndsWithinDays, '30')
  assert.equal(filters.leaseEndsWithinDays, '90')
  assert.equal(fleetFiltersToSearchParams(filters).toString(), search)
  assert.equal(fleetPage.fleetHasActiveFilters(filters), true)
  // The details live on an agent device record.
  assert.equal(fleetPage.fleetFiltersAreAgentOnly(filters), true)
  assert.deepEqual(
    fleetPage.fleetFilterChips(filters).map(({ label }) => label),
    [
      'Tag: loan-pool',
      'Warranty ends within 30 days',
      'Lease ends within 90 days',
    ],
  )
  // Without fleet.metadata.read the server would refuse each of them.
  const withheld = fleetFiltersFromSearchParams(
    new URLSearchParams(search),
    false,
    true,
    true,
    false,
  )
  assert.equal(withheld.tag, undefined)
  assert.equal(withheld.warrantyEndsWithinDays, undefined)
  assert.equal(withheld.leaseEndsWithinDays, undefined)
  assert.equal(
    fleetFiltersFromSearchParams(
      new URLSearchParams('warrantyEndsWithinDays=soon&leaseEndsWithinDays=-1'),
      false,
    ).warrantyEndsWithinDays,
    undefined,
  )
})

test('the device list offers assigned user, asset tag, department and location columns', async () => {
  const agent = await fleetAgentFixture()
  const row = {
    ...unifiedRows()[0],
    agent: {
      ...agent,
      assignedUser: 'Ada Lovelace',
      assetTag: 'A-100',
      department: 'Research',
      location: 'London',
    },
  }
  const text = (key) => fleetPage.allDevicesCellText(row, key)
  assert.equal(text('assignedUser'), 'Ada Lovelace')
  assert.equal(text('assetTag'), 'A-100')
  assert.equal(text('department'), 'Research')
  assert.equal(text('location'), 'London')
  assert.equal(
    fleetPage.allDevicesCellText({ ...row, agent: { ...agent } }, 'assetTag'),
    'Not reported',
  )
  // The MDM row did not report an asset tag.
  assert.equal(
    fleetPage.allDevicesCellText(unifiedRows()[2], 'assetTag'),
    'Not reported',
  )
  assert.deepEqual(
    fleetPage.fleetColumnsFromSearchParams(
      new URLSearchParams(
        'columns=name,assignedUser,assetTag,department,location',
      ),
    ),
    ['name', 'assignedUser', 'assetTag', 'department', 'location'],
  )
})

test('Devices shows and exports the correlated model when agent model facts are missing', async (t) => {
  const agent = await fleetAgentFixture()
  const correlated = {
    ...agent,
    name: 'Fixture Mac With MDM',
    facts: null,
    mdmEnrolment: { status: 'enrolled', supervised: null },
    modelName: 'Example Mac Model',
  }
  const ambiguous = {
    ...correlated,
    id: '66666666-6666-4666-8666-666666666666',
    name: 'Fixture Mac Without Model',
    ddmFacts: null,
    mdmEnrolment: { status: 'ambiguous', supervised: null },
    modelName: null,
  }
  const reads = []
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices': {
          const params = new URLSearchParams(query)
          const cursor = params.get('cursor')
          reads.push([params.get('search'), cursor])
          if (cursor === null)
            return defaultFleetPage([correlated], 'model-next')
          if (cursor === 'model-next') return defaultFleetPage([ambiguous])
          return new Response(null, { status: 400 })
        }
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [], nextCursor: null })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?search=Fixture&columns=name,model',
  )
  const downloads = []
  t.mock.method(URL, 'createObjectURL', (blob) => {
    downloads.push(blob)
    return 'blob:fixture'
  })
  globalThis.document.createElement = () => ({
    style: {},
    click() {},
    remove() {},
  })
  globalThis.document.body = { appendChild() {} }
  const deviceRow = (id) =>
    [...renderRoutedMarkup(render()).matchAll(/<tr\b[^>]*>.*?<\/tr>/gu)]
      .map(([row]) => row)
      .find((row) =>
        inventoryRecordPaths(row, 'search=Fixture&columns=name,model').includes(
          `/devices/${id}`,
        ),
      )
  await settleRead()
  assert.match(
    deviceRow(correlated.id) ?? '',
    /Example Mac Model \(MDM model or family\)/u,
  )
  assert.equal(deviceRow(ambiguous.id), undefined)
  assert.deepEqual(reads, [['Fixture', null]])

  clickLabel(render(), 'Load more devices')
  await settleRead()
  assert.match(
    deviceRow(correlated.id) ?? '',
    /Example Mac Model \(MDM model or family\)/u,
  )
  assert.match(deviceRow(ambiguous.id) ?? '', />Not reported</u)
  assert.deepEqual(reads, [
    ['Fixture', null],
    ['Fixture', 'model-next'],
  ])

  clickLabel(render().props.toolbarActions, 'Download visible CSV')
  assert.equal(downloads.length, 1)
  const lines = (await downloads[0].text()).split('\r\n')
  assert.equal(lines[0], '"Name","Model"')
  assert.ok(
    lines.includes(
      '"Fixture Mac With MDM","Example Mac Model (MDM model or family)"',
    ),
  )
  assert.ok(lines.includes('"Fixture Mac Without Model","Not reported"'))
})

test('the column picker falls back to the operator preference, and the URL wins when present', () => {
  const stored = 'name,serialNumber'
  assert.deepEqual(
    fleetPage.fleetColumnsFromSearchParams(new URLSearchParams(), stored),
    ['name', 'serialNumber'],
  )
  // Existing links, saved-view queries and local preferences used id for Model.
  const legacyLink = new URLSearchParams('columns=name,id&cursor=opaque')
  const columns = fleetPage.fleetColumnsFromSearchParams(legacyLink)
  assert.deepEqual(columns, ['name', 'model'])
  assert.deepEqual(
    fleetPage.fleetColumnsFromSearchParams(
      new URLSearchParams('columns=name,id,model'),
    ),
    ['name', 'model'],
  )
  assert.equal(
    fleetPage.fleetColumnsToSearchParams(columns, legacyLink).toString(),
    'columns=name%2Cmodel&cursor=opaque',
  )
  assert.deepEqual(
    fleetPage.fleetColumnsFromSearchParams(new URLSearchParams(), 'id'),
    ['model'],
  )
  assert.deepEqual(
    fleetPage.fleetColumnsFromSearchParams(
      new URLSearchParams('columns=platform'),
      stored,
    ),
    ['platform'],
  )
  assert.deepEqual(
    fleetPage.fleetColumnsFromSearchParams(new URLSearchParams(), 'bogus'),
    fleetPage.defaultFleetColumnKeys,
  )
  assert.equal(
    allDevicesModel.operatorPreferenceKey({ userId: 'owner-1' }),
    'owner-1',
  )
  // No user ID: nothing is persisted under a key another session could share.
  assert.equal(allDevicesModel.operatorPreferenceKey({}), null)
  assert.equal(allDevicesModel.readColumnPreference(null), null)
  assert.deepEqual(allDevicesModel.readSavedViews(null), [])
})

test('deviceViewQuery retains the filters saved by the device views API', async () => {
  const { deviceViewQuery } = await server.ssrLoadModule(
    '/src/features/fleet/device-view-preferences.ts',
  )
  const request = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/httpapi/testdata/device-view-filters.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const parameters = new URLSearchParams({
    osVersion: '26.1',
    supervised: 'false',
    enrolmentType: 'user-enrollment-device',
    user: 'Lab user',
    groupId: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
    tag: 'pilot',
    warrantyEndsWithinDays: '0',
    leaseEndsWithinDays: '30',
    cursor: 'next',
  })
  const filters = fleetFiltersFromSearchParams(parameters, true)
  const query = deviceViewQuery(fleetFiltersToSearchParams(filters), [
    'name',
    'model',
  ])
  assert.equal(query, request.views[0].query)
  assert.equal(
    deviceViewQuery(new URLSearchParams(query), ['name', 'model']),
    query,
  )
})

test('saved views save, replace and delete by name', () => {
  const saved = allDevicesModel.saveView([], ' Stale iPads ', 'platform=ipados')
  assert.deepEqual(saved, [{ name: 'Stale iPads', query: 'platform=ipados' }])
  const replaced = allDevicesModel.saveView(
    saved,
    'Stale iPads',
    'platform=ios',
  )
  assert.deepEqual(replaced, [{ name: 'Stale iPads', query: 'platform=ios' }])
  assert.deepEqual(allDevicesModel.saveView(replaced, '  ', 'x'), replaced)
  assert.deepEqual(allDevicesModel.deleteView(replaced, 'Stale iPads'), [])
})

test('bulk targets take the active agent endpoints from the checked rows', () => {
  const rows = unifiedRows()
  const { agents } = bulkBar.bulkTargets(rows)
  assert.deepEqual(
    agents.map((device) => device.name),
    ['Lab Mac', 'Dual Mac'],
  )
  assert.equal(
    bulkBar.operationTargetHref([dualAgent.id, unifiedAgent().id]),
    `/activity?create=1&targetEndpointId=${unifiedAgent().id}&targetEndpointId=${dualAgent.id}`,
  )
})

test('bulk inventory reports eligible, skipped and submitted targets separately', async () => {
  const mac = { ...iPhone, platform: 'macos', modelFamily: 'Mac' }
  const secondMac = { ...mac, enrolmentId: iPad.enrolmentId }
  const rows = allDevicesModel.mergeAllDevices({
    agents: [unifiedAgent()],
    mdm: [mac, secondMac],
    ade: [],
    compliance: null,
    groups: null,
  })
  const pending = deferred()
  const submitted = []
  const notices = []
  const commandUuid = '44444444-4444-4444-8444-444444444444'
  const deliveryReads = []
  let deliveryState = 'acknowledged'
  const props = {
    rows,
    hasCapability: (capability) => capability === 'operations.create',
    api: {
      async getMDMCommandHistory(id, query) {
        deliveryReads.push({ id, query })
        if (deliveryState === 'unavailable')
          throw new OwnerApiError(503, ConsoleAPIError.fromHTTPStatus(503))
        return {
          commands:
            deliveryState === 'missing'
              ? []
              : [{ commandUuid, state: deliveryState }],
          nextCursor: null,
        }
      },
      async refreshMDMInventory(id) {
        submitted.push(id)
        if (id === secondMac.enrolmentId)
          throw new OwnerApiError(403, ConsoleAPIError.fromHTTPStatus(403))
        return pending.promise
      },
    },
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map(),
    onNotice: (...notice) => notices.push(notice),
  }
  const harness = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const click = (label) =>
    findElement(
      harness.render(props),
      (node) => node.props?.children === label,
    ).props.onClick()
  harness.render(props)
  await settleRead()
  click('Send MDM command')
  click('Request inventory')
  const review = findElement(
    harness.render(props),
    (node) =>
      node.props?.open && node.props?.actionLabel === 'Request inventory',
  )
  assert.match(review.props.blastRadius, /Eligible: 2\. Skipped: 1\./)
  assert.deepEqual(submitted, [])
  review.props.onConfirm()
  await settleRead()
  const sending = findElement(
    harness.render(props),
    (node) =>
      node.props?.role === 'status' &&
      typeof node.props.children === 'string' &&
      node.props.children.includes('Sending MDM commands'),
  )
  assert.match(sending?.props.children ?? '', /1 of 2 devices processed/)
  // A filter can change the checked rows while the reviewed request settles.
  harness.render({ ...props, rows: [rows.find((row) => row.agent !== null)] })
  pending.resolve(commandUuid)
  await settleRead()
  assert.deepEqual(submitted.sort(), [mac.enrolmentId, secondMac.enrolmentId])
  const [notice, links] = notices.at(-1)
  assert.match(notice, /Eligible: 2\. Skipped: 1\. Submitted: 2\./)
  assert.match(notice, /accepted into the queue for 1 of 2/)
  assert.match(notice, /Device acknowledgement is still pending/)
  assert.match(notice, /Refused for 1/)
  assert.deepEqual(queuedReceiptHrefs(links), [
    `/devices/enrolments/${mac.enrolmentId}?tab=activity&amp;command=${commandUuid}`,
  ])
  const delivery = createDeviceFactsHookHarness(links.type)
  const renderDelivery = () => delivery.render(links.props)
  const refresh = async () => {
    clickLabel(renderDelivery(), 'Refresh delivery')
    await settleRead()
  }
  const deliveryText = () => renderRoutedMarkup(renderDelivery())
  const button = findElement(
    renderDelivery(),
    (node) => node.props?.children === 'Refresh delivery',
  )
  assert.ok(
    button,
    'a queued receipt has a delivery status read at the point of work',
  )
  await refresh()
  assert.deepEqual(deliveryReads, [
    { id: mac.enrolmentId, query: { commandUuid } },
  ])
  assert.match(deliveryText(), /Acknowledged/)
  deliveryState = 'unavailable'
  await refresh()
  assert.match(deliveryText(), /Delivery status unavailable/)
  assert.doesNotMatch(deliveryText(), /Acknowledged/)
  deliveryState = 'missing'
  await refresh()
  assert.match(deliveryText(), /Command not in retained history/)
})

function queuedReceiptHrefs(links) {
  const markup = renderToStaticMarkup(createElement(MemoryRouter, null, links))
  return [...markup.matchAll(/href="([^"]+)"/g)].map(([, href]) => href)
}

function bulkOutcomeRows(view) {
  const list = renderRoutedMarkup(view).match(
    /<ul aria-label="Bulk MDM command results">(.*?)<\/ul>/s,
  )
  assert.ok(list, 'renders a bulk results list')
  return [...list[1].matchAll(/<li>(.*?)<\/li>/gs)].map(([, item]) => item)
}

test('bulk command review overlaps a bounded set of reads and stops scheduling when cancelled', async () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: Array.from({ length: 12 }, (_, index) => ({
      ...iPhone,
      enrolmentId: `30303030-3030-4030-8030-${String(index).padStart(12, '0')}`,
    })),
    ade: [],
    compliance: null,
    groups: null,
  })
  const pending = deferred()
  const reads = []
  const props = {
    checkedRows: rows,
    resultRows: [],
    resultLabel: null,
    resultComplete: false,
    permissions: { restart: true, shutdown: false, lostMode: false },
    api: {
      async getMDMEnrolment(id, options) {
        assert.deepEqual(options, { view: 'eligibility' })
        reads.push(id)
        await pending.promise
        return {
          enrolment: { platform: 'ios' },
          actions: [{ action: 'restart', available: true, reason: null }],
        }
      },
    },
    isCurrentSession: () => true,
  }
  const harness = createDeviceFactsHookHarness(bulkBar.FleetMDMBulkActions)
  const render = () => harness.render(props)
  clickLabel(render(), 'Restart')
  await settleRead()
  const started = reads.length
  clickLabel(render(), 'Cancel review')
  pending.resolve()
  await settleRead()
  assert.equal(
    reads.length,
    started,
    'cancelled review schedules no more reads',
  )
  assert.equal(
    findElement(
      render(),
      (node) => node.props?.actionLabel === 'Queue Restart',
    ),
    null,
  )
  assert.ok(
    started > 1 && started <= 6,
    `expected bounded overlap, saw ${started} reads`,
  )
})

test('bulk Lost Mode reviews the complete result and links only queued command rows', async () => {
  const commandUuid = '44444444-4444-4444-8444-444444444444'
  const extraPhones = Array.from({ length: 100 }, (_, index) => ({
    ...iPhone,
    enrolmentId: `30303030-3030-4030-8030-${String(index).padStart(12, '0')}`,
  }))
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [iPhone, iPad, ...extraPhones],
    ade: [],
    compliance: null,
    groups: null,
  })
  const submitted = []
  const props = {
    checkedRows: [],
    resultRows: rows,
    resultLabel: 'group: Kiosks',
    resultComplete: false,
    permissions: { restart: false, shutdown: false, lostMode: true },
    api: {
      async getMDMEnrolment(id, options) {
        assert.deepEqual(options, { view: 'eligibility' })
        if (id === extraPhones[0].enrolmentId)
          return {
            lostMode: {
              actions: [
                { action: 'read-location', available: true, reason: null },
              ],
            },
          }
        const available = id === iPhone.enrolmentId || id === iPad.enrolmentId
        return {
          lostMode: {
            actions: [
              {
                action: 'enable-lost-mode',
                available,
                reason: available
                  ? null
                  : 'Requires a supervised iPhone or iPad.',
              },
            ],
          },
        }
      },
      async queueLostModeCommand(id, request, key) {
        submitted.push({ id, request, key })
        if (id === iPad.enrolmentId)
          throw new OwnerApiError(409, ConsoleAPIError.fromHTTPStatus(409))
        return commandUuid
      },
    },
    isCurrentSession: () => true,
  }
  const harness = createDeviceFactsHookHarness(bulkBar.FleetMDMBulkActions)
  const button = (view, label) =>
    findElement(view, (node) => node.props?.children === label)
  const wholeGroup = 'Review all 102 devices in group: Kiosks'
  assert.equal(
    button(harness.render(props), 'Review full result for group: Kiosks').props
      .disabled,
    true,
  )
  const complete = { ...props, resultComplete: true }
  button(harness.render(complete), wholeGroup).props.onClick()
  button(harness.render(complete), 'Enable Lost Mode').props.onClick()
  await settleRead()
  const input = findElement(
    harness.render(complete),
    (node) => tagOf(node) === 'input',
  )
  input.props.onChange({ target: { value: 'Return to the lab' } })
  const review = findElement(
    harness.render(complete),
    (node) =>
      node.props?.open && node.props?.actionLabel === 'Queue Enable Lost Mode',
  )
  assert.match(review.props.blastRadius, /102 devices/)
  assert.match(review.props.blastRadius, /Eligible: 2\. Skipped: 100\./)
  assert.deepEqual(submitted, [])
  await review.props.onConfirm()
  const request = { command: 'EnableLostMode', message: 'Return to the lab' }
  assert.equal(submitted.length, 2)
  assert.deepEqual(
    new Map(submitted.map(({ id, request }) => [id, request])),
    new Map([
      [iPhone.enrolmentId, request],
      [iPad.enrolmentId, request],
    ]),
  )
  assert.notEqual(submitted[0].key, submitted[1].key)
  const outcome = harness.render(complete)
  assert.match(
    renderRoutedMarkup(outcome),
    /Eligible at review: 2\. Skipped: 100\. Submitted: 2\./,
  )
  const results = bulkOutcomeRows(outcome)
  const outcomeFor = (id) => results.find((item) => item.includes(id))
  assert.match(outcomeFor(iPhone.enrolmentId), /Queued/)
  assert.match(outcomeFor(iPad.enrolmentId), /Refused/)
  assert.match(
    outcomeFor(extraPhones[0].enrolmentId),
    /Skipped: Lost Mode is not available/,
  )
  assert.match(
    outcomeFor(extraPhones[99].enrolmentId),
    /Skipped.*Requires a supervised/,
  )
  assert.deepEqual(queuedReceiptHrefs(outcome), [
    `/devices/enrolments/${iPhone.enrolmentId}?tab=activity&amp;command=${commandUuid}`,
  ])
})

test('bulk power commands keep the role split and stop after declined step-up', async (t) => {
  const mac = { ...iPhone, platform: 'macos', modelFamily: 'Mac' }
  const secondMac = { ...mac, enrolmentId: iPad.enrolmentId }
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [mac, secondMac],
    ade: [],
    compliance: null,
    groups: null,
  })
  const documentBefore = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (documentBefore === undefined) delete globalThis.document
    else globalThis.document = documentBefore
  })
  const sent = []
  const reads = []
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const command = JSON.parse(options.body).command
    sent.push({ url, command })
    assert.deepEqual(
      reads,
      [mac.enrolmentId],
      'only the command being sent is rechecked',
    )
    return Response.json({ error: 'step-up-required' }, { status: 403 })
  })
  const props = {
    checkedRows: rows,
    resultRows: [],
    resultLabel: null,
    resultComplete: false,
    permissions: { restart: true, shutdown: false, lostMode: false },
    api: {
      async getMDMEnrolment(id, options) {
        assert.deepEqual(options, { view: 'eligibility' })
        reads.push(id)
        return {
          enrolment: { platform: 'macos' },
          actions: [{ action: 'shutdown', available: true, reason: null }],
        }
      },
    },
    isCurrentSession: () => true,
  }
  const harness = createDeviceFactsHookHarness(bulkBar.FleetMDMBulkActions)
  const button = (view, label) =>
    findElement(view, (node) => node.props?.children === label)
  assert.ok(button(harness.render(props), 'Restart'))
  assert.equal(button(harness.render(props), 'Shut down'), null)

  const admin = {
    ...props,
    permissions: { ...props.permissions, shutdown: true },
  }
  const review = (view) =>
    findElement(
      view,
      (node) =>
        node.props?.open && node.props?.actionLabel === 'Queue Shut down',
    )
  button(harness.render(admin), 'Shut down').props.onClick()
  await settleRead()
  assert.ok(review(harness.render(admin)))
  assert.equal(
    review(harness.render({ ...admin, checkedRows: [rows[0]] })),
    null,
  )
  assert.equal(review(harness.render(admin)), null)
  assert.deepEqual(sent, [])

  button(harness.render(admin), 'Shut down').props.onClick()
  await settleRead()
  const refreshed = { ...admin, reviewContext: 'refreshed' }
  assert.equal(review(harness.render(refreshed)), null)
  assert.ok(button(harness.render(refreshed), 'Shut down'))
  button(harness.render(refreshed), 'Shut down').props.onClick()
  await settleRead()
  reads.length = 0
  await review(harness.render(refreshed)).props.onConfirm()
  assert.deepEqual(
    reads,
    [mac.enrolmentId],
    'refusal stops further checks and commands',
  )
  assert.deepEqual(sent, [
    {
      url: `/api/v1/mdm/enrolments/${mac.enrolmentId}/remote-operations`,
      command: 'ShutDownDevice',
    },
  ])
  const results = bulkOutcomeRows(harness.render(refreshed))
  assert.match(results[0], /Refused: sign-in confirmation did not complete/)
  assert.match(
    results[1],
    /Not sent after a session or sign-in confirmation refusal/,
  )
})

test('bulk restart rechecks the dual-channel identity and queues only the confirmed enrolments that are still eligible', async (t) => {
  const refused = {
    ...iPhone,
    enrolmentId: '30303030-3030-4030-8030-303030303030',
  }
  const rows = allDevicesModel.mergeAllDevices({
    agents: [dualAgent],
    mdm: [iPhone, iPad, refused],
    ade: [],
    compliance: null,
    groups: null,
  })
  const previousDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })
  const receipts = new Map([
    [iPhone.enrolmentId, '44444444-4444-4444-8444-444444444444'],
    [iPad.enrolmentId, '55555555-5555-4555-8555-555555555555'],
  ])
  const sent = []
  t.mock.method(globalThis, 'fetch', async (url, options) => {
    const enrolmentId = url.split('/').at(-2)
    const body = JSON.parse(options.body)
    sent.push({ enrolmentId, url, method: options.method, body })
    return Response.json(
      {
        enrolmentId,
        command: body.command,
        state: 'queued',
        commandUuid: receipts.get(enrolmentId),
        requestedAt: '2026-11-26T10:00:00Z',
      },
      { status: 202 },
    )
  })
  let refusedNowEligible = false
  const originalMac = '12121212-1212-4212-8212-121212121212'
  const reboundMac = '13131313-1313-4313-8313-131313131313'
  let macEnrolment = originalMac
  const identityRequests = []
  const { getDeviceMDMIdentity } = createOwnerApiClient({
    fetch: async (path, options) => {
      identityRequests.push([options.method, path])
      return Response.json({
        deviceId: dualAgent.id,
        enrolmentId: macEnrolment,
      })
    },
  })
  const identityRequest = [
    'GET',
    `/api/v1/devices/${dualAgent.id}/mdm?view=identity`,
  ]
  const props = {
    checkedRows: [],
    resultRows: rows,
    resultLabel: 'the current filter result',
    resultComplete: true,
    permissions: { restart: true, shutdown: false, lostMode: false },
    api: {
      getDeviceMDMIdentity,
      async getMDMEnrolment(id, options) {
        assert.deepEqual(options, { view: 'eligibility' })
        const mac = id === macEnrolment
        const available = mac || receipts.has(id) || refusedNowEligible
        return {
          enrolment: { platform: mac ? 'macos' : 'ios' },
          actions: [
            {
              action: 'restart',
              available,
              reason: available
                ? null
                : 'Issued access rights do not permit this action.',
            },
          ],
        }
      },
    },
    isCurrentSession: () => true,
  }
  const harness = createDeviceFactsHookHarness(bulkBar.FleetMDMBulkActions)
  clickLabel(
    harness.render(props),
    'Review all 4 devices in the current filter result',
  )
  const restart = findElement(
    harness.render(props),
    (node) => node.props?.children === 'Restart',
  )
  assert.equal(
    restart.props.disabled,
    false,
    'eligible phones and tablets can be reviewed for restart',
  )
  restart.props.onClick()
  await settleRead()
  const review = findElement(
    harness.render(props),
    (node) => node.props?.open && node.props?.actionLabel === 'Queue Restart',
  )
  assert.match(review.props.blastRadius, /4 devices/)
  assert.match(review.props.blastRadius, /Eligible: 3\. Skipped: 1\./)
  assert.deepEqual(identityRequests, [identityRequest])
  assert.deepEqual(sent, [])
  refusedNowEligible = true
  macEnrolment = reboundMac
  await review.props.onConfirm()
  assert.deepEqual(identityRequests, [identityRequest, identityRequest])
  assert.deepEqual(
    sent.sort((a, b) => a.enrolmentId.localeCompare(b.enrolmentId)),
    [...receipts.keys()]
      .sort((a, b) => a.localeCompare(b))
      .map((enrolmentId) => ({
        enrolmentId,
        url: `/api/v1/mdm/enrolments/${enrolmentId}/remote-operations`,
        method: 'POST',
        body: { command: 'RestartDevice' },
      })),
  )
  const outcome = harness.render(props)
  const results = bulkOutcomeRows(outcome)
  assert.equal(results.length, 4)
  assert.match(
    results.find((item) => item.includes(refused.enrolmentId)),
    /Skipped: Issued access rights do not permit this action/,
  )
  assert.deepEqual(
    queuedReceiptHrefs(outcome).sort(),
    [...receipts]
      .map(
        ([id, uuid]) =>
          `/devices/enrolments/${id}?tab=activity&amp;command=${uuid}`,
      )
      .sort(),
  )
})

test('bulk rename excludes cached endpoint channels but sends the unchanged native request', async () => {
  const first = { ...iPhone, platform: 'macos', modelFamily: 'Mac' }
  const second = { ...first, enrolmentId: iPad.enrolmentId }
  const staleId = dualAgent.ddmFacts.enrolmentId
  const rows = allDevicesModel.mergeAllDevices({
    agents: [dualAgent],
    mdm: [first, second],
    ade: [],
    compliance: null,
    groups: null,
  })
  const commandUuid = '30403040-3040-4040-8040-304030403040'
  const sent = []
  const notices = []
  const inventory = []
  const props = {
    rows,
    offerRename: true,
    hasCapability: (capability) => capability === 'operations.create',
    api: {
      ...createOwnerApiClient({
        cookies: () => '__Host-brewmdm-csrf=fixture',
        fetch: async (url, init) => {
          const id = url.split('/').at(-2)
          sent.push({
            url,
            method: init.method,
            request: JSON.parse(init.body),
            key: init.headers.get('Idempotency-Key'),
          })
          if (id === second.enrolmentId)
            return new Response(null, { status: 400 })
          return Response.json(
            {
              enrolmentId: id,
              commandUuid,
              command: 'Settings',
              item: 'DeviceName',
              state: 'queued',
              requestedAt: '2026-11-26T10:00:00Z',
            },
            { status: 202 },
          )
        },
      }),
      async refreshMDMInventory(id) {
        inventory.push(id)
        return commandUuid
      },
    },
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map([[dualAgent.id, staleId]]),
    onNotice: (...notice) => notices.push(notice),
  }
  const harness = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const click = (label) => {
    const button = findElement(
      harness.render(props),
      (node) => node.props?.children === label,
    )
    assert.notEqual(button, null, `${label} is missing`)
    button.props.onClick()
  }
  const review = (current = props) =>
    findElement(
      harness.render(current),
      (node) =>
        node.props?.open && node.props?.actionLabel === 'Set device name',
    )
  harness.render(props)
  await settleRead()
  click('Send MDM command')
  click('Set device name')
  assert.equal(review().props.confirmDisabled, true)
  const input = findElement(review(), (node) => tagOf(node) === 'input')
  input.props.onChange({ target: { value: 'Lab <A> & B' } })
  assert.deepEqual(sent, [])
  assert.match(review().props.blastRadius, /Targeted: 2\. Skipped: 1\./)
  const skipped = findElement(review(), (node) =>
    node.props?.devices?.some(
      ({ reason }) => reason === 'Bulk rename uses native MDM records only.',
    ),
  )
  assert.equal(skipped.props.devices.length, 1)
  assert.equal(
    skipped.props.devices[0].name,
    rows.find(({ agent }) => agent !== null).name,
  )
  review().props.onConfirm()
  await settleRead()
  assert.deepEqual(
    sent.map(({ url, method }) => [url, method]).sort(),
    [first.enrolmentId, second.enrolmentId]
      .map((id) => [`/api/v1/mdm/enrolments/${id}/settings-commands`, 'POST'])
      .sort(),
  )
  assert.ok(sent.every(({ key }) => key))
  assert.equal(new Set(sent.map(({ key }) => key)).size, 2)
  for (const { request } of sent)
    assert.deepEqual(request, {
      command: 'Settings',
      item: 'DeviceName',
      deviceName: 'Lab <A> & B',
    })
  const [notice, links] = notices.at(-1)
  assert.match(notice, /accepted into the queue for 1 of 2/)
  assert.deepEqual(queuedReceiptHrefs(links), [
    `/devices/enrolments/${first.enrolmentId}?tab=activity&amp;command=${commandUuid}`,
  ])
  assert.match(notice, /Refused for 1/)
  assert.ok(notice.includes(second.enrolmentId))

  click('Send MDM command')
  click('Request inventory')
  findElement(
    harness.render(props),
    (node) =>
      node.props?.open && node.props.actionLabel === 'Request inventory',
  ).props.onConfirm()
  await settleRead()
  assert.deepEqual(
    inventory.sort(),
    [staleId, first.enrolmentId, second.enrolmentId].sort(),
  )

  click('Send MDM command')
  click('Set device name')
  const endpointOnly = {
    ...props,
    rows: [rows.find((row) => row.agent !== null)],
  }
  assert.equal(review(endpointOnly), null)
  await settleRead()
  const menu = findElement(
    harness.render(endpointOnly),
    (node) => node.props?.children === 'Send MDM command',
  )
  menu.props.onClick()
  assert.equal(
    findElement(
      harness.render(endpointOnly),
      (node) => node.props?.children === 'Set device name',
    ),
    null,
  )
  assert.equal(sent.length, 2)
})

test('bulk Bluetooth enable and disable reach only the confirmed iPhone and iPad targets', async () => {
  const first = iPhone
  const second = { ...iPhone, enrolmentId: iPad.enrolmentId }
  const merge = (...mdm) =>
    allDevicesModel.mergeAllDevices({
      agents: [],
      mdm,
      ade: [],
      compliance: null,
      groups: null,
    })
  const rows = merge(first, second)
  const sent = []
  const notices = []
  const props = {
    rows,
    hasCapability: (capability) => capability === 'mdm.remote-operations',
    api: {
      async queueSettingsCommand(id, request, key) {
        sent.push({ id, request, key })
        if (id === second.enrolmentId)
          throw new OwnerApiError(409, ConsoleAPIError.fromHTTPStatus(409))
        return '50505050-5050-4050-8050-505050505050'
      },
    },
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map(),
    onNotice: (...notice) => notices.push(notice),
  }
  const harness = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const click = (label, current = props) => {
    const button = findElement(
      harness.render(current),
      (node) => node.props?.children === label,
    )
    assert.notEqual(button, null, `${label} is missing`)
    button.props.onClick()
  }
  const review = (label) =>
    findElement(
      harness.render(props),
      (node) => node.props?.open && node.props?.actionLabel === label,
    )
  harness.render(props)
  await settleRead()
  for (const [label, enabled] of [
    ['Enable Bluetooth', true],
    ['Disable Bluetooth', false],
  ]) {
    sent.length = 0
    click('Send MDM command')
    click(label)
    assert.deepEqual(sent, [])
    assert.match(review(label).props.blastRadius, /Targeted: 2\. Skipped: 0\./)
    review(label).props.onConfirm()
    await settleRead()
    assert.deepEqual(
      sent.map(({ id }) => id).sort(),
      [first.enrolmentId, second.enrolmentId].sort(),
    )
    assert.equal(new Set(sent.map(({ key }) => key)).size, 2)
    for (const { request } of sent)
      assert.deepEqual(request, {
        command: 'Settings',
        item: 'Bluetooth',
        enabled,
      })
    const [notice] = notices.at(-1)
    assert.match(notice, /accepted into the queue for 1 of 2/)
    assert.match(notice, /Refused for 1/)
  }
  // The control follows the capability and the platform, not the row count.
  const without = { ...props, hasCapability: () => false }
  assert.equal(
    findElement(
      harness.render(without),
      (node) => node.props?.children === 'Send MDM command',
    ),
    null,
  )
  const mac = merge({ ...iPhone, platform: 'macos', modelFamily: 'Mac' })
  const macProps = { ...props, rows: mac }
  harness.render(macProps)
  await settleRead()
  assert.equal(
    findElement(
      harness.render(macProps),
      (node) => node.props?.children === 'Enable Bluetooth',
    ),
    null,
  )
})

test('destructive dialogs require the displayed serial and post only to the reviewed enrolment', async () => {
  const { DestructiveCommandDialog } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/destructive-commands.tsx',
  )
  const serial = 'synthetic-confirmation-serial'
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [iPhone],
    ade: [],
    compliance: null,
    groups: null,
  })
  for (const [label, command, verb] of [
    ['Lock', 'DeviceLock', 'LOCK'],
    ['Erase', 'EraseDevice', 'ERASE'],
    ['Clear passcode', 'ClearPasscode', 'CLEAR PASSCODE'],
  ]) {
    const submitted = []
    const notices = []
    const commandUuid = '44444444-4444-4444-8444-444444444444'
    const props = {
      rows,
      hasCapability: (capability) => capability === 'device.destructive',
      api: {
        async getMDMEnrolment(_id, options) {
          assert.deepEqual(options, { view: 'eligibility' })
          return { enrolment: { ...iPhone, serialNumber: serial } }
        },
        async queueDestructiveCommand(id, { confirmationSerial, ...request }) {
          submitted.push({
            id,
            request,
            serialMatched: confirmationSerial === serial,
          })
          return commandUuid
        },
      },
      groupsAPI: {},
      groups: [],
      mdmTargetCache: new Map(),
      onNotice: (...notice) => notices.push(notice),
    }
    const bar = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
    const click = (text) =>
      findElement(
        bar.render(props),
        (node) => node.props?.children === text,
      ).props.onClick()
    bar.render(props)
    await settleRead()
    click(label)
    await settleRead()
    const selected = findElement(
      bar.render(props),
      (node) => node.type === DestructiveCommandDialog && node.props.action,
    )
    assert.ok(selected, `the bulk bar opens the single-device ${label} dialog`)
    const dialog = createDeviceFactsHookHarness(DestructiveCommandDialog)
    const render = (serialNumber = selected.props.serialNumber) =>
      dialog.render({ ...selected.props, serialNumber })
    assert.equal(render().props.confirmDisabled, true)
    assert.ok(
      findElement(
        render(),
        (node) => node.type === 'code' && node.props.children === serial,
      ),
    )
    const input = findElement(
      render(),
      (node) => tagOf(node) === 'input' && node.props.spellCheck === false,
    )
    input.props.onChange({ target: { value: `${verb} ${iPhone.enrolmentId}` } })
    assert.equal(
      render().props.confirmDisabled,
      true,
      'UUID is not confirmation',
    )
    input.props.onChange({ target: { value: serial } })
    assert.equal(render(null).props.confirmDisabled, true, 'no serial')
    assert.equal(
      render('synthetic-changed-serial').props.confirmDisabled,
      true,
      'changed serial',
    )
    const review = render()
    assert.equal(review.props.confirmDisabled, false)
    review.props.onConfirm()
    await settleRead()
    assert.deepEqual(submitted, [
      {
        id: iPhone.enrolmentId,
        request: {
          command,
          confirmation: `${verb} ${iPhone.enrolmentId}`,
        },
        serialMatched: true,
      },
    ])
    assert.deepEqual(queuedReceiptHrefs(notices.at(-1)?.[1]), [
      `/devices/enrolments/${iPhone.enrolmentId}?tab=activity&amp;command=${commandUuid}`,
    ])
  }
})

test('a bulk destructive command takes one confirmation that states the count', async () => {
  const { BulkDestructiveDialog, bulkDestructivePhrase } =
    await server.ssrLoadModule(
      '/src/features/fleet/device-bulk-destructive.tsx',
    )
  const second = {
    ...iPhone,
    platform: 'macos',
    modelFamily: 'Mac',
    enrolmentId: iPad.enrolmentId,
  }
  const rows = allDevicesModel.mergeAllDevices({
    agents: [dualAgent],
    mdm: [second],
    ade: [],
    compliance: null,
    groups: null,
  })
  const serials = new Map([
    [iPhone.enrolmentId, 'SYNTHETIC-A'],
    [second.enrolmentId, 'SYNTHETIC-B'],
  ])
  const submitted = []
  const detailReads = []
  const firstRead = deferred()
  const identityRequests = []
  const { getDeviceMDMIdentity } = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf',
    fetch: async (path, options) => {
      identityRequests.push([options.method, path])
      return Response.json({
        deviceId: dualAgent.id,
        enrolmentId: iPhone.enrolmentId,
      })
    },
  })
  const props = {
    rows,
    hasCapability: (capability) => capability === 'device.destructive',
    api: {
      getDeviceMDMIdentity,
      async getMDMEnrolment(id, options) {
        assert.deepEqual(options, { view: 'eligibility' })
        detailReads.push(id)
        if (id === iPhone.enrolmentId) await firstRead.promise
        return {
          enrolment: {
            ...second,
            enrolmentId: id,
            serialNumber: serials.get(id),
          },
        }
      },
      async queueDestructiveCommand(id, request, key) {
        submitted.push({ id, request, key })
        return '55555555-5555-4555-8555-555555555555'
      },
    },
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map(),
    onNotice: () => {},
  }
  const bar = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const click = (text) =>
    findElement(
      bar.render(props),
      (node) => node.props?.children === text,
    ).props.onClick()
  bar.render(props)
  await settleRead()
  click('Erase')
  await settleRead()
  const started = [...detailReads]
  firstRead.resolve()
  await settleRead()
  assert.deepEqual(
    started,
    [iPhone.enrolmentId, second.enrolmentId],
    'review overlaps enrolment reads',
  )
  const identityRequest = [
    'GET',
    `/api/v1/devices/${dualAgent.id}/mdm?view=identity`,
  ]
  assert.deepEqual(
    identityRequests,
    [identityRequest, identityRequest],
    'destructive review rereads the dual-channel identity after the selection read',
  )
  const selected = findElement(
    bar.render(props),
    (node) => node.type === BulkDestructiveDialog,
  )
  assert.ok(selected, 'two checked devices open one bulk dialog')
  assert.equal(selected.props.targets.length, 2)
  assert.equal(bulkDestructivePhrase('erase', 2), 'ERASE 2 DEVICES')
  assert.equal(
    bulkDestructivePhrase('clear-passcode', 1),
    'CLEAR PASSCODE 1 DEVICE',
  )
  const dialog = createDeviceFactsHookHarness(BulkDestructiveDialog)
  const render = () =>
    dialog.render({
      ...selected.props,
      busy: false,
      setBusy: () => {},
      onClose: () => {},
    })
  assert.equal(render().props.confirmDisabled, true)
  const input = findElement(
    render(),
    (node) => tagOf(node) === 'input' && node.props.spellCheck === false,
  )
  input.props.onChange({ target: { value: 'ERASE 1 DEVICE' } })
  assert.equal(render().props.confirmDisabled, true, 'a wrong count is refused')
  input.props.onChange({ target: { value: 'ERASE 2 DEVICES' } })
  assert.equal(render().props.confirmDisabled, false)
  render().props.onConfirm()
  await settleRead()
  assert.deepEqual(
    submitted.map(({ id, request }) => [id, request]),
    [
      [
        iPhone.enrolmentId,
        {
          command: 'EraseDevice',
          confirmation: `ERASE ${iPhone.enrolmentId}`,
          confirmationSerial: 'SYNTHETIC-A',
        },
      ],
      [
        second.enrolmentId,
        {
          command: 'EraseDevice',
          confirmation: `ERASE ${second.enrolmentId}`,
          confirmationSerial: 'SYNTHETIC-B',
        },
      ],
    ],
  )
  assert.equal(new Set(submitted.map(({ key }) => key)).size, 2)
})

test('bulk erase refuses the whole selection when a fresh serial is invalid', async () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [iPhone, { ...iPhone, enrolmentId: iPad.enrolmentId }],
    ade: [],
    compliance: null,
    groups: null,
  })
  const read = deferred()
  const notices = []
  const props = {
    rows,
    hasCapability: (capability) => capability === 'device.destructive',
    api: {
      async getMDMEnrolment(id, options) {
        assert.deepEqual(options, { view: 'eligibility' })
        if (id === iPad.enrolmentId) await read.promise
        return {
          enrolment: {
            ...iPhone,
            enrolmentId: id,
            serialNumber:
              id === iPad.enrolmentId ? 'INVALID SERIAL' : 'SYNTHETIC',
          },
        }
      },
    },
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map(),
    onNotice: (message) => notices.push(message),
  }
  const harness = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const render = () => harness.render(props)
  const { BulkDestructiveDialog } = await server.ssrLoadModule(
    '/src/features/fleet/device-bulk-destructive.tsx',
  )
  const dialog = () =>
    findElement(render(), (node) => node.type === BulkDestructiveDialog)
  render()
  await settleRead()
  clickLabel(render(), 'Erase')
  await settleRead()
  assert.equal(dialog(), null)
  read.resolve()
  await settleRead()
  assert.equal(dialog(), null)
  assert.match(notices.at(-1), /Could not verify every selected MDM enrolment/)
})

test('leaving the page stops the rest of a bulk destructive batch', async () => {
  const { BulkDestructiveDialog, bulkDestructivePhrase } =
    await server.ssrLoadModule(
      '/src/features/fleet/device-bulk-destructive.tsx',
    )
  const targets = ['A', 'B', 'C'].map((letter, index) => ({
    enrolmentId: `0000000${index}-0000-4000-8000-000000000000`,
    name: `Device ${letter}`,
    platform: 'ios',
    serialNumber: `SYNTHETIC-${letter}`,
  }))
  const sent = []
  const notices = []
  const dialog = createDeviceFactsHookHarness(BulkDestructiveDialog)
  const render = () =>
    dialog.render({
      action: 'erase',
      targets,
      api: {
        async queueDestructiveCommand(id) {
          sent.push(id)
          dialog.unmount()
          return '66666666-6666-4666-8666-666666666666'
        },
      },
      busy: false,
      setBusy: () => {},
      onClose: () => {},
      onNotice: (...notice) => notices.push(notice),
    })
  findElement(
    render(),
    (node) => tagOf(node) === 'input' && node.props.spellCheck === false,
  ).props.onChange({ target: { value: bulkDestructivePhrase('erase', 3) } })
  render().props.onConfirm()
  await settleRead()
  assert.deepEqual(sent, [targets[0].enrolmentId])
  assert.deepEqual(notices, [])
})

test('a declined step-up stops the rest of a bulk destructive batch', async () => {
  const { BulkDestructiveDialog, bulkDestructivePhrase } =
    await server.ssrLoadModule(
      '/src/features/fleet/device-bulk-destructive.tsx',
    )
  const targets = ['A', 'B', 'C'].map((letter, index) => ({
    enrolmentId: `0000000${index}-0000-4000-8000-000000000000`,
    name: `Device ${letter}`,
    platform: 'ios',
    serialNumber: `SYNTHETIC-${letter}`,
  }))
  const sent = []
  const notices = []
  const dialog = createDeviceFactsHookHarness(BulkDestructiveDialog)
  const render = () =>
    dialog.render({
      action: 'erase',
      targets,
      api: {
        async queueDestructiveCommand(id) {
          sent.push(id)
          throw new OwnerApiError(
            403,
            ConsoleAPIError.fromHTTPStatus(403, { code: 'step-up-required' }),
          )
        },
      },
      busy: false,
      setBusy: () => {},
      onClose: () => {},
      onNotice: (...notice) => notices.push(notice),
    })
  findElement(
    render(),
    (node) => tagOf(node) === 'input' && node.props.spellCheck === false,
  ).props.onChange({ target: { value: bulkDestructivePhrase('erase', 3) } })
  render().props.onConfirm()
  await settleRead()
  assert.deepEqual(sent, [targets[0].enrolmentId])
  assert.match(notices[0][0], /Refused for 3/)
})

test('a destructive review is discarded when its selection or permission is withdrawn', async () => {
  const { DestructiveCommandDialog } = await server.ssrLoadModule(
    '/src/features/mdm-enrolments/destructive-commands.tsx',
  )
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [iPhone, { ...iPhone, enrolmentId: iPad.enrolmentId }],
    ade: [],
    compliance: null,
    groups: null,
  })
  const selectedRows = rows.filter(
    (row) => row.enrolmentId === iPhone.enrolmentId,
  )
  const detail = { enrolment: { ...iPhone, serialNumber: 'SYNTHETIC-A' } }
  const pending = deferred()
  const reads = []
  const submitted = []
  let enrolmentRead = Promise.resolve(detail)
  const hasInventory = (capability) => capability === 'operations.create'
  const props = {
    rows: selectedRows,
    hasCapability: (capability) =>
      hasInventory(capability) || capability === 'device.destructive',
    api: {
      getMDMEnrolment: (id, options) => {
        assert.deepEqual(options, { view: 'eligibility' })
        reads.push(id)
        return enrolmentRead
      },
      queueDestructiveCommand: (id) => submitted.push(id),
    },
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map(),
    onNotice: () => {},
  }
  const bar = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const click = (label) =>
    findElement(
      bar.render(props),
      (node) => node.props?.children === label,
    ).props.onClick()
  const review = (current = props) =>
    findElement(
      bar.render(current),
      (node) => node.type === DestructiveCommandDialog,
    )

  bar.render(props)
  await settleRead()
  click('Erase')
  await settleRead()
  assert.equal(review().props.enrolmentId, iPhone.enrolmentId)
  assert.equal(review({ ...props, rows }), null)
  assert.equal(
    review(),
    null,
    'returning to the original selection needs a new review',
  )

  await settleRead()
  enrolmentRead = pending.promise
  click('Erase')
  await settleRead()
  assert.equal(review({ ...props, hasCapability: hasInventory }), null)
  assert.equal(review(), null)
  pending.resolve(detail)
  await settleRead()
  assert.equal(review(), null, 'a late read cannot revive the withdrawn review')
  assert.deepEqual(reads, [iPhone.enrolmentId, iPhone.enrolmentId])
  assert.deepEqual(submitted, [])
})

test('the static group editor can replace an MDM-only member without losing endpoints', async () => {
  const group = {
    id: '22222222-2222-4222-8222-222222222222',
    name: 'Pilot',
    kind: 'static',
    description: null,
    ownership: null,
  }
  const endpoint = unifiedAgent()
  const revision = {
    groupId: group.id,
    revision: 1,
    name: group.name,
    description: null,
    endpointIds: [endpoint.id],
    mdmMembers: [{ enrolmentId: iPhone.enrolmentId, source: 'mdm' }],
  }
  const writes = []
  const props = {
    canManage: true,
    client: {
      list: async () => ({ items: [group], nextCursor: null }),
      read: async () => ({ group, revision }),
      readRule: async () => {
        throw ConsoleAPIError.fromHTTPStatus(404)
      },
      ruleOptions: async () => [],
      appRemovals: async () => ({ apps: [], atLeast: false }),
      revise: async (_groupId, input) => {
        writes.push(input)
        return { group, revision }
      },
    },
    deviceClient: {
      listDevices: async () => ({ items: [endpoint], nextCursor: null }),
      getMDMEnrolments: async () => ({
        enrolments: [iPhone, iPad],
        nextCursor: null,
      }),
    },
  }
  const harness = createDeviceFactsHookHarness(DeviceGroupsPanel)
  const get = (predicate) => findElement(harness.render(props), predicate)
  harness.render(props)
  await settleRead()
  selectGroupRevision(harness.render(props), group)
  await settleRead()
  const picker = get((node) => node.props?.id === 'device-group-endpoints')
  // The shared picker reads its options from the server through its source.
  const { options } = await picker.props.source.read('')
  const phone = options.find(
    (option) => option.identifier === `mdm:${iPhone.enrolmentId}`,
  )
  const tablet = options.find(
    (option) => option.identifier === `mdm:${iPad.enrolmentId}`,
  )
  assert.ok(phone && tablet, 'the editor does not offer both MDM-only devices')
  assert.equal(phone.name, 'iPhone')
  assert.equal(tablet.name, 'iPad')
  assert.deepEqual(picker.props.selectedIdentifiers, [
    endpoint.id,
    phone.identifier,
  ])
  picker.props.onChange([endpoint.id, tablet.identifier])
  get((node) => node.type === 'form').props.onSubmit({ preventDefault() {} })
  await settleRead()
  assert.deepEqual(writes, [
    {
      name: group.name,
      endpointIds: [endpoint.id],
      enrolmentIds: [iPad.enrolmentId],
      expectedRevision: 1,
    },
  ])
})

test('fleet group actions add and remove the exact checked iPad', async () => {
  const [row] = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [iPad],
    ade: [],
    compliance: null,
    groups: null,
  })
  const group = {
    id: 'group',
    name: 'Pilot',
    description: null,
    kind: 'static',
  }
  const endpointIds = [unifiedAgent().id]
  let revision = { revision: 1, endpointIds, mdmMembers: [] }
  const writes = []
  const notices = []
  const asked = []
  const props = {
    rows: [row],
    hasCapability: (capability) => capability === 'device-groups.manage',
    api: {},
    groupsAPI: {
      read: async () => ({ group, revision }),
      appRemovals: async (id, edit) => {
        asked.push({ id, edit })
        return {
          atLeast: false,
          apps: [
            {
              bundleIdentifier: 'com.example.notes',
              setInGit: false,
              deviceCount: 1,
              devices: [],
            },
          ],
        }
      },
      revise: async (id, input) => {
        assert.equal(id, group.id)
        writes.push(input)
        revision = {
          ...revision,
          revision: revision.revision + 1,
          mdmMembers: input.enrolmentIds.map((enrolmentId) => ({
            enrolmentId,
            source: 'mdm',
          })),
        }
      },
    },
    groups: [group],
    mdmTargetCache: new Map(),
    onChanged: async () => {},
    onNotice: (notice) => notices.push(notice),
  }
  const harness = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  for (const [label, save] of [
    ['Add to group'],
    ['Remove from group', false],
    ['Remove from group', true],
  ]) {
    const action = findElement(
      harness.render(props),
      (node) => node.props?.children === label,
    )
    assert.ok(action, `${label} is unavailable for an active iPad`)
    action.props.onClick()
    const choose = findElement(
      harness.render(props),
      (node) =>
        node.props?.id === 'devices-bulk-group' && tagOf(node) === 'select',
    )
    choose.props.onChange({ target: { value: group.id } })
    const review = findElement(
      harness.render(props),
      (node) => node.props?.open && node.props?.actionLabel === label,
    )
    assert.doesNotMatch(review.props.blastRadius, /agent/i)
    review.props.onConfirm()
    await settleRead()
    if (save !== undefined) {
      const saved = writes.length
      const open = harness.render(props)
      assert.equal(
        findElement(
          open,
          (node) => node.props?.open && node.props?.actionLabel === label,
        ),
        null,
        'two confirmations are open at once',
      )
      const removal = findElement(open, (node) => node.props?.result?.apps)
      assert.equal(removal.props.groupName, group.name)
      removal.props.answer(save)
      await settleRead()
      assert.equal(writes.length, save ? saved + 1 : saved)
      if (!save) continue
    }
    const notice = notices.at(-1)
    assert.ok(notice.includes(row.name))
    assert.doesNotMatch(notice, /agent/i)
  }
  assert.deepEqual(writes, [
    {
      name: 'Pilot',
      endpointIds,
      enrolmentIds: [iPad.enrolmentId],
      expectedRevision: 1,
    },
    { name: 'Pilot', endpointIds, enrolmentIds: [], expectedRevision: 2 },
  ])
  const removal = { id: group.id, edit: { endpointIds, enrolmentIds: [] } }
  assert.deepEqual(asked, [removal, removal])
})

test('a mixed Mac selection never leaves out an unresolved group member', () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [unifiedAgent()],
    mdm: [
      {
        ...iPad,
        platform: 'macos',
        modelFamily: 'Mac',
        correlation: 'conflict',
      },
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  const harness = createDeviceFactsHookHarness(bulkBar.DevicesBulkBar)
  const tree = harness.render({
    rows,
    hasCapability: (capability) => capability === 'device-groups.manage',
    api: {},
    groupsAPI: {},
    groups: [],
    mdmTargetCache: new Map(),
  })
  const button = findElement(
    tree,
    (node) => node.props?.children === 'Add to group',
  )
  assert.equal(button.props.disabled, true)
})

test('bulk Retire takes the 100 devices that the list lets one select, and no more', () => {
  const [model] = unifiedRows().filter(
    (row) => row.agent?.authorityStatus === 'active',
  )
  const agents = Array.from({ length: 101 }, (_, index) => {
    const id = `30303030-3030-4030-8030-${String(index).padStart(12, '0')}`
    return { ...model, key: id, agent: { ...model.agent, id } }
  })
  const render = (count, mayRetire = true) =>
    renderToStaticMarkup(
      createElement(bulkBar.DevicesBulkBar, {
        rows: agents.slice(0, count),
        hasCapability: (capability) =>
          capability === 'device.revoke' && mayRetire,
        api: {},
        groupsAPI: {},
        groups: [],
        mdmTargetCache: new Map(),
      }),
    )
  assert.match(render(100), /Retry the exact selection before retiring/)
  assert.doesNotMatch(render(100), /Retire supports at most/)
  assert.match(render(101), /101 devices checked/)
  assert.doesNotMatch(render(101), /\bRetire\b/)
  assert.doesNotMatch(render(100, false), /\bRetire\b/)
})

test('bulk bar offers tag changes to those who manage fleet metadata', async () => {
  const tags = await server.ssrLoadModule(
    '/src/features/fleet/device-bulk-tags.tsx',
  )
  const [model] = unifiedRows().filter(
    (row) => row.agent?.authorityStatus === 'active',
  )
  const mdmOnly = { ...model, key: 'mdm-only', agent: null }
  assert.deepEqual(tags.bulkTagTargets([model, model, mdmOnly]), {
    ids: [model.agent.id],
    skipped: 1,
  })
  const render = (capability, tagsLocked = false) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(bulkBar.DevicesBulkBar, {
          rows: [model],
          tagsLocked,
          hasCapability: (value) => value === capability,
          api: {},
          groupsAPI: {},
          groups: [],
          mdmTargetCache: new Map(),
        }),
      ),
    )
  const locked = render('fleet.metadata.manage', true)
  assert.doesNotMatch(locked, /Add tag|Remove tag/)
  assert.match(locked, /Tags are read-only.*fleet-wide access/)
  const allowed = render('fleet.metadata.manage')
  assert.match(allowed, /Add tag/)
  assert.match(allowed, /Remove tag/)
  assert.doesNotMatch(render('fleet.metadata.read'), /Add tag|Remove tag/)
})

test('bulk bar offers Run script now for active Macs to fleet and scoped script runners', async () => {
  const bulkScripts = await server.ssrLoadModule(
    '/src/features/fleet/device-bulk-run-script.tsx',
  )
  const [macRow] = unifiedRows().filter(
    (row) =>
      row.agent?.authorityStatus === 'active' && row.platformValue === 'macos',
  )
  const linuxRow = {
    ...macRow,
    key: 'linux-agent',
    platformValue: 'linux',
    agent: { ...macRow.agent, id: '88888888-8888-4888-8888-888888888888' },
  }
  const mdmOnly = { ...macRow, key: 'mdm-only', agent: null }
  assert.deepEqual(
    bulkScripts.bulkRunScriptTargets([macRow, macRow, linuxRow, mdmOnly]),
    {
      devices: [{ id: macRow.agent.id, name: macRow.name }],
      skipped: 2,
    },
  )
  const render = (capability, deviceGroupScoped = false) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(bulkBar.DevicesBulkBar, {
          rows: [macRow],
          hasCapability: (value) => [capability].flat().includes(value),
          deviceGroupScoped,
          api: {},
          groupsAPI: {},
          groups: [],
          mdmTargetCache: new Map(),
        }),
      ),
    )
  assert.match(render('scripts.run'), /Run script now/)
  assert.match(render(['scripts.run', 'fleet.read'], true), /Run script now/)
  assert.doesNotMatch(render('scripts.run', true), /Run script now/)
  assert.doesNotMatch(render('fleet.read'), /Run script now/)
})

test('bulk actions are withheld beyond 100 devices or across platforms', () => {
  const [model] = unifiedRows().filter(
    (row) => row.agent?.authorityStatus === 'active',
  )
  const make = (count, platformFor = () => model.platformValue) =>
    Array.from({ length: count }, (_, index) => {
      const id = `30303030-3030-4030-8030-${String(index).padStart(12, '0')}`
      return {
        ...model,
        key: id,
        platformValue: platformFor(index),
        agent: { ...model.agent, id },
      }
    })
  const render = (rows) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(bulkBar.DevicesBulkBar, {
          rows,
          hasCapability: () => true,
          api: {},
          groupsAPI: {},
          groups: [],
          mdmTargetCache: new Map(),
        }),
      ),
    )
  assert.doesNotMatch(render(make(50)), /one platform only/)
  assert.match(render(make(50)), /Add to group/)
  const over = render(make(bulkBar.fleetBulkSelectionLimit + 1))
  assert.match(over, /Select devices from one platform for other actions/)
  assert.doesNotMatch(over, /Add to group|Retire|Run operation/)
  const mixed = render(make(2, (index) => (index === 0 ? 'macos' : 'ios')))
  assert.match(mixed, /Select devices from one platform for other actions/)
  assert.doesNotMatch(mixed, /Add to group|Retire|Run operation/)
})

test('secondary reads stop at their page bound and say so', async () => {
  let calls = 0
  const result = await allDevicesSources.loadMDMOnlyEnrolments(
    {
      async getMDMEnrolments() {
        calls += 1
        return { enrolments: [iPhone], nextCursor: iPhone.enrolmentId }
      },
    },
    'active',
    3,
  )
  assert.equal(calls, 3)
  assert.equal(result.truncated, true)
  const groups = await allDevicesSources.loadGroupMembership({
    async list() {
      return {
        items: [
          { id: 'g1', name: 'Beta', currentRevision: 1, memberCount: 2 },
          { id: 'g2', name: 'Alpha', currentRevision: 1, memberCount: 2 },
        ],
        nextCursor: null,
      }
    },
    async readRevision() {
      return {
        endpointIds: ['e1'],
        mdmMembers: [{ enrolmentId: 'm1', source: 'mdm' }],
      }
    },
  })
  const expectedGroups = [
    { id: 'g2', name: 'Alpha' },
    { id: 'g1', name: 'Beta' },
  ]
  assert.deepEqual(groups.byEndpoint.get('e1'), expectedGroups)
  assert.deepEqual(groups.byEnrolment.get('m1'), expectedGroups)
  assert.equal(groups.truncated, false)
})

test('group membership starts the bounded revisions before the directory finishes', async () => {
  const calls = []
  const membership = await allDevicesSources.loadGroupMembership(
    {
      async list({ cursor }) {
        const id = cursor ?? 'first'
        calls.push('list ' + id)
        return {
          items: [{ id, name: id, currentRevision: 1, memberCount: 1 }],
          nextCursor: cursor === undefined ? 'second' : null,
        }
      },
      async readRevision(id) {
        calls.push('read ' + id)
        return { endpointIds: ['e1'], mdmMembers: [] }
      },
    },
    undefined,
    2,
    1,
  )
  assert.deepEqual(calls, ['list first', 'read first', 'list second'])
  assert.equal(membership.directoryTruncated, false)
  assert.equal(membership.truncated, true)
  assert.deepEqual(membership.byEndpoint.get('e1'), [
    { id: 'first', name: 'first' },
  ])
})

test('group membership reads the revisions of groups with members, not group details', async () => {
  const revisions = []
  const membership = await allDevicesSources.loadGroupMembership({
    async list() {
      return {
        items: [
          { id: 'g1', name: 'Pilot', currentRevision: 3, memberCount: 2 },
          { id: 'g2', name: 'Empty', currentRevision: 1, memberCount: 0 },
        ],
        nextCursor: null,
      }
    },
    async read() {
      throw new Error('a group detail was read for membership')
    },
    async readRevision(id, revision) {
      revisions.push([id, revision])
      return {
        endpointIds: ['e1'],
        mdmMembers: [{ enrolmentId: 'm1', source: 'mdm' }],
      }
    },
  })
  assert.deepEqual(revisions, [['g1', 3]])
  assert.deepEqual(membership.byEndpoint.get('e1'), [
    { id: 'g1', name: 'Pilot' },
  ])
  assert.equal(membership.groups.length, 2)
  assert.equal(membership.truncated, false)
})

test('Fleet triage shows its rows while group membership is still being read', async (t) => {
  const agent = await fleetAgentFixture()
  const pending = deferred()
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      switch (request.split('?')[0]) {
        case '/api/v1/devices':
          return defaultFleetPage([agent])
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [], nextCursor: null })
        case '/api/v1/device-groups':
          return pending.promise
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?view=triage',
    undefined,
    'admin',
    ['fleet.read', 'device-groups.read'],
  )
  await settleRead()
  const loading = renderRoutedMarkup(render())
  assert.ok(
    loading.includes(`/devices/${agent.id}`),
    'Triage must show rows before group membership completes',
  )
  assert.match(loading, /Compliance and group membership are still loading/u)
  pending.resolve(new Response(null, { status: 503 }))
  await settleRead()
  const failed = renderRoutedMarkup(render())
  assert.match(failed, /The group membership could not be loaded/u)
  assert.ok(failed.includes(`/devices/${agent.id}`))
})

test('repair r1: an ADE record already listed by serial or enrolment adds no ADE-pending row', () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [unifiedAgent()],
    mdm: [iPhone],
    ade: [
      adeRecord('QUdFTlQ', 'agent-serial', 'MacBook Pro'),
      {
        ...adeRecord('SElTVE9SWQ', 'HISTORY', 'iPhone 15'),
        enrollment: {
          state: 'history',
          active: null,
          pending: null,
          history: [
            {
              state: 'checked-out',
              at: '2026-10-01T10:00:00Z',
              enrolmentId: iPhone.enrolmentId,
            },
          ],
        },
      },
      adeRecord('TkVX', 'NEW-SERIAL', 'iPad Air'),
    ],
    compliance: null,
    groups: null,
  })
  // Serial duplicates drop at merge. Reconciliation hides linked ADE history
  // only once the filtered list contains the matching enrolment.
  assert.deepEqual(
    allDevicesModel
      .reconcileDeviceListRows(
        allDevicesModel.filterDeviceCandidates(
          rows,
          { agentOnly: false },
          null,
        ),
      )
      .filter((row) => row.ade !== null)
      .map((row) => row.name),
    ['NEW-SERIAL'],
  )
})

test('repair r1: an ambiguous posture link gives no compliance verdict', () => {
  const index = allDevicesSources.complianceIndex({
    devices: [
      { enrolmentId: 'e1', deviceId: 'd1', verdict: { state: 'compliant' } },
      {
        enrolmentId: 'e2',
        deviceId: 'd1',
        verdict: { state: 'non-compliant' },
      },
    ],
  })
  assert.equal(index.byDeviceId.has('d1'), false)
  assert.equal(index.byEnrolmentId.get('e2').state, 'non-compliant')
})

test('MDM targets come from the identity view for dual rows, never from DDM or posture hints', async () => {
  const rows = unifiedRows()
  const reads = []
  let enrolmentId = '12121212-1212-4212-8212-121212121212'
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf',
    fetch: async (path) => {
      reads.push(path)
      return Response.json({ deviceId: dualAgent.id, enrolmentId })
    },
  })
  const result = await allDevicesSources.resolveMDMTargets(api, rows)
  assert.deepEqual(reads, [`/api/v1/devices/${dualAgent.id}/mdm?view=identity`])
  assert.deepEqual(
    result.targets.map((item) => item.enrolmentId),
    [
      '12121212-1212-4212-8212-121212121212',
      iPhone.enrolmentId,
      iPad.enrolmentId,
    ],
  )
  assert.equal(result.unresolved, 0)
  enrolmentId = null
  const missing = await allDevicesSources.resolveMDMTargets(
    api,
    rows.filter((row) => row.managementValue === 'both'),
  )
  assert.deepEqual(missing, { targets: [], unresolved: 1 })
})

test('repair r1: secondary data is withheld at once when its capability is gone', () => {
  const secondary = {
    mdm: [iPhone],
    ade: [],
    compliance: null,
    groups: new Map([['e1', [{ id: 'g1', name: 'A' }]]]),
    mdmGroups: new Map([['m1', [{ id: 'g1', name: 'A' }]]]),
    groupList: [{ id: 'g1', name: 'A' }],
    notes: ['note'],
  }
  const noGroups = fleetPage.visibleSecondarySources(secondary, true, false)
  assert.equal(noGroups.groups, null)
  assert.equal(noGroups.mdmGroups, null)
  assert.deepEqual(noGroups.groupList, [])
  assert.deepEqual(noGroups.mdm, [iPhone])
  const noFleet = fleetPage.visibleSecondarySources(secondary, false, true)
  assert.deepEqual(noFleet.mdm, [])
  assert.deepEqual(noFleet.notes, [])
})

const historyADE = (enrolmentId) => ({
  ...adeRecord('SElTVE9SWQ', 'HISTORY', 'iPhone 15'),
  enrollment: {
    state: 'history',
    active: null,
    pending: null,
    history: [
      { state: 'checked-out', at: '2026-10-01T10:00:00Z', enrolmentId },
    ],
  },
})

test('repair r2: a history enrolment that will not render does not hide the pending ADE row', () => {
  const rows = (mdm) =>
    allDevicesModel.mergeAllDevices({
      agents: [],
      mdm,
      ade: [historyADE(iPhone.enrolmentId)],
      compliance: null,
      groups: null,
    })
  const names = (input, filters) =>
    allDevicesModel
      .reconcileDeviceListRows(
        allDevicesModel.filterDeviceCandidates(
          input,
          { agentOnly: false, ...filters },
          null,
        ),
      )
      .map((row) => row.name)
  // Retired under the default filter: the MDM row is not shown, so ADE stays.
  assert.deepEqual(names(rows([{ ...iPhone, state: 'retired' }]), {}), [
    'HISTORY',
  ])
  // Filtered out by search: the ADE row that matches stays.
  assert.deepEqual(names(rows([iPhone]), { search: 'history' }), ['HISTORY'])
  // Shown together: the enrolment row stands for the device.
  assert.deepEqual(names(rows([iPhone]), {}), ['iPhone'])
})

test('Devices shows the active enrolment, not a checked-out or disabled snapshot', () => {
  const rows = allDevicesModel.mergeAllDevices({
    agents: [],
    mdm: [
      { ...iPhone, state: 'checked-out' },
      { ...iPad, state: 'disabled' },
      { ...iPhone, enrolmentId: dualAgent.ddmFacts.enrolmentId },
    ],
    ade: [],
    compliance: null,
    groups: null,
  })
  assert.deepEqual(
    allDevicesModel
      .filterDeviceCandidates(rows, { agentOnly: false }, null)
      .map(({ enrolmentId, href }) => [enrolmentId, href]),
    [
      [
        dualAgent.ddmFacts.enrolmentId,
        `/devices/enrolments/${dualAgent.ddmFacts.enrolmentId}`,
      ],
    ],
  )
})

test('Devices keeps ADE rows with conflicting or distinct enrolment evidence', () => {
  const exact = historyADE(iPhone.enrolmentId)
  const distinct = historyADE(iPad.enrolmentId)
  const conflicts = [
    {
      ...exact.enrollment,
      history: [...exact.enrollment.history, ...distinct.enrollment.history],
    },
    { ...exact.enrollment, state: 'conflict' },
  ]
  const fleet = (enrolment, extra = []) =>
    allDevicesModel.reconcileDeviceListRows(
      allDevicesModel.filterDeviceCandidates(
        allDevicesModel.mergeAllDevices({
          agents: [],
          mdm: [{ ...iPhone, serialNumber: exact.serial }],
          ade: [{ ...exact, enrollment: enrolment }, ...extra],
          adeIdentity: 'enrolment-only',
          compliance: null,
          groups: null,
        }),
        { agentOnly: false },
        null,
      ),
    )
  const mdmHref = `/devices/enrolments/${iPhone.enrolmentId}`
  assert.deepEqual(
    fleet(exact.enrollment).map((row) => row.href),
    [mdmHref],
  )
  for (const evidence of [...conflicts, distinct.enrollment]) {
    assert.deepEqual(
      fleet(evidence).map((row) => row.href),
      [mdmHref, `/devices/automated/${exact.id}`],
    )
  }
  const other = { ...exact, id: 'T1RIRVI', serial: 'OTHER-SERIAL' }
  assert.deepEqual(
    fleet(exact.enrollment, [other]).map((row) => row.href),
    [
      mdmHref,
      `/devices/automated/${exact.id}`,
      `/devices/automated/${other.id}`,
    ],
  )
})

test('MDM target resolution caches a settled identity but retries a refused or mismatched read', async () => {
  const rows = unifiedRows().filter((row) => row.managementValue === 'both')
  const enrolmentId = '12121212-1212-4212-8212-121212121212'
  let reads = 0
  let response = () => Response.json({ deviceId: dualAgent.id, enrolmentId })
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=test-csrf',
    fetch: async () => {
      reads += 1
      return response()
    },
  })
  const cache = new Map()
  await allDevicesSources.resolveMDMTargets(api, rows, cache)
  await allDevicesSources.resolveMDMTargets(api, rows, cache)
  assert.equal(reads, 1)
  cache.clear()
  const again = await allDevicesSources.resolveMDMTargets(api, rows, cache)
  assert.equal(reads, 2)
  assert.equal(again.targets[0].enrolmentId, enrolmentId)

  cache.clear()
  const unresolved = { targets: [], unresolved: 1 }
  response = () => Response.json({ deviceId: unifiedAgent().id, enrolmentId })
  assert.deepEqual(
    await allDevicesSources.resolveMDMTargets(api, rows, cache),
    unresolved,
  )
  response = () => new Response(null, { status: 403 })
  assert.deepEqual(
    await allDevicesSources.resolveMDMTargets(api, rows, cache),
    unresolved,
  )
  assert.equal(reads, 4, 'failed reads are retried')
  response = () => new Response(null, { status: 404 })
  assert.deepEqual(
    await allDevicesSources.resolveMDMTargets(api, rows, cache),
    unresolved,
  )
  assert.deepEqual(
    await allDevicesSources.resolveMDMTargets(api, rows, cache),
    unresolved,
  )
  assert.equal(reads, 5, 'HTTP 404 is cached as missing')
})

const { MDMDevicePanel } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-facts-panels.tsx',
)
const detailShared = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-shared.tsx',
)
const activityPanels = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-activity-panels.tsx',
)
const inventoryPanels = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-inventory-panels.tsx',
)
const retirementControl = await server.ssrLoadModule(
  '/src/features/fleet/device-retirement-control.tsx',
)
const { DeviceMetadataPanel } = await server.ssrLoadModule(
  '/src/features/fleet/device-metadata-panel.tsx',
)
const { DeviceDetailsPanel } = await server.ssrLoadModule(
  '/src/features/fleet/device-details-panel.tsx',
)

async function readFileVaultDeviceFixture() {
  const snapshot = JSON.parse(
    await readFile(
      new URL(
        '../mdm-declarations/device-evidence.fixture.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  const { mdm } = snapshot
  mdm.osVersion = '27.0'
  mdm.supportFlags = []
  mdm.fileVault = {
    ...mdm.fileVault,
    state: 'escrowed_verified',
    recoverable: true,
  }
  return snapshot
}

test('device detail shows an unusable FileVault escrow as not verified recoverable', async (t) => {
  const snapshot = await readFileVaultDeviceFixture()
  const { deviceId, mdm } = snapshot
  const readPath = `/api/v1/devices/${deviceId}/mdm`
  const requests = []
  const fixtureClient = createOwnerApiClient({
    fetch: (...args) => pageFetch(...args),
  })
  t.mock.method(ownerApi, 'getDeviceMDM', fixtureClient.getDeviceMDM)
  const render = mountReadPage(
    t,
    MDMDevicePanel,
    `/devices/${deviceId}`,
    { deviceId, mayRevealFileVault: false },
    async (path, init) => {
      requests.push([init.method, path])
      return Response.json(snapshot)
    },
    '?tab=compliance',
  )
  await settleRead()
  const confirmed = /Recovery key confirmed on the current enrolment/iu
  assert.match(renderRoutedMarkup(render()), confirmed)

  mdm.fileVault = {
    ...mdm.fileVault,
    state: 'escrow_unusable',
    recoverable: false,
    anomalyOpen: true,
    lastRejectionReason: 'escrow_capacity_exceeded',
  }
  const refresh = findElement(
    render(),
    (node) => node.props?.children === 'Refresh MDM',
  )
  assert.ok(refresh)
  refresh.props.onClick()
  await settleRead()

  const markup = renderRoutedMarkup(render())
  assert.match(
    markup,
    /Escrow anomaly unresolved: this Mac reported a key that was not stored/u,
  )
  assert.match(markup, /Not verified recoverable/u)
  assert.doesNotMatch(markup, confirmed)
  assert.doesNotMatch(markup, /escrowed verified|escrow_capacity_exceeded/iu)
  assert.deepEqual(requests, [
    ['GET', readPath],
    ['GET', readPath],
  ])
})

for (const scenario of [
  'same enrolment',
  'different receipt enrolment',
  'unresolved current enrolment',
  'rebound during refresh',
  'failed refresh',
  'no fleet read',
  'invalid command identity',
  'rotation refused',
])
  test(`FileVault rotation receipt: ${scenario}`, async (t) => {
    const snapshot = await readFileVaultDeviceFixture()
    const { deviceId, mdm } = snapshot
    const channel = mdm.declarative.channels[0]
    const { enrolmentId } = channel
    const otherEnrolmentId = '22222222-2222-4222-8222-222222222222'
    const commandUuid = '33333333-3333-4333-8333-333333333333'
    const deviceChannelId = 'synthetic-mac-channel'
    const requestedAt = '2026-11-18T10:00:00Z'
    mdm.correlation = {
      ...mdm.correlation,
      status: 'verified',
      confidence: 'verified',
    }
    mdm.fileVaultRotation = {
      deviceChannelId,
      available: true,
      reason: null,
      state: null,
    }
    if (scenario === 'unresolved current enrolment')
      mdm.declarative.channels = []
    const receipt = {
      rotationId: '44444444-4444-4444-8444-444444444444',
      deviceChannelId,
      enrolmentId:
        scenario === 'different receipt enrolment'
          ? otherEnrolmentId
          : enrolmentId,
      commandUuid:
        scenario === 'invalid command identity' ? 'not-a-uuid' : commandUuid,
      fromGeneration: 1,
      state: 'queued',
      requestedAt,
      expiresAt: '2026-11-18T11:00:00Z',
    }
    const requests = []
    const readPath = `/api/v1/devices/${deviceId}/mdm`
    const rotationPath = `/api/v1/mdm/filevault/devices/${deviceChannelId}/recovery-key/rotations`
    const json = (body, status = 200) =>
      new Response(JSON.stringify(body), {
        status,
        headers: { 'Content-Type': 'application/json' },
      })
    // The shared client was instantiated before the harness installed its fetch.
    const fixtureClient = createOwnerApiClient({
      fetch: (...args) => pageFetch(...args),
    })
    t.mock.method(ownerApi, 'getDeviceMDM', fixtureClient.getDeviceMDM)
    t.mock.method(
      ownerApi,
      'rotateFileVaultKey',
      fixtureClient.rotateFileVaultKey,
    )
    const renderPanel = mountReadPage(
      t,
      MDMDevicePanel,
      `/devices/${deviceId}`,
      { deviceId, mayRevealFileVault: false },
      async (path, init) => {
        requests.push([init.method, path])
        if (path === readPath) {
          if (requests.length > 1 && scenario === 'failed refresh')
            return new Response(null, { status: 503 })
          return json(snapshot)
        }
        assert.equal(path, rotationPath)
        if (scenario === 'rotation refused')
          return new Response(null, { status: 409 })
        if (scenario === 'rebound during refresh')
          channel.enrolmentId = otherEnrolmentId
        mdm.fileVaultRotation = {
          deviceChannelId,
          available: false,
          reason: 'Rotation pending.',
          state: 'queued',
        }
        return json(receipt, 202)
      },
      '?tab=compliance',
      undefined,
      'owner',
      scenario === 'no fleet read' ? [] : ['fleet.read'],
      true,
    )
    const action = createDeviceFactsHookHarness(FileVaultRotationAction)
    const renderAction = () => {
      const panelAction = findElement(
        renderPanel(),
        (node) => node.type === FileVaultRotationAction,
      )
      assert.ok(
        panelAction,
        'the mounted FileVault custody panel exposes the rotation action',
      )
      return action.render(panelAction.props)
    }
    await settleRead()
    assert.doesNotMatch(renderRoutedMarkup(renderAction()), /href=/)
    findElement(
      renderAction(),
      (node) => node.props?.children === 'Rotate recovery key',
    ).props.onClick()
    const dialog = findElement(
      renderAction(),
      (node) => node.props?.open === true,
    )
    findElement(
      dialog.props.actions,
      (node) => node.props?.children === 'Queue rotation',
    ).props.onClick()
    await settleRead()
    assert.deepEqual(requests, [
      ['GET', readPath],
      ['POST', rotationPath],
      ['GET', readPath],
    ])
    const hrefs = [
      ...renderRoutedMarkup(renderAction()).matchAll(/href="([^"]+)"/g),
    ].map(([, href]) => href)
    if (scenario !== 'same enrolment') {
      assert.deepEqual(hrefs, [])
      return
    }
    assert.deepEqual(hrefs, [
      `/devices/enrolments/${enrolmentId}?tab=activity&amp;command=${commandUuid}`,
    ])
    const { consoleRoutes } = await server.ssrLoadModule(
      '/src/app/route-manifest.ts',
    )
    const router = createMemoryRouter(
      consoleRoutes.map(({ id, path }) => ({ id, path })),
      {
        initialEntries: [hrefs[0].replaceAll('&amp;', '&')],
      },
    )
    try {
      assert.equal(
        router.state.matches.at(-1)?.route.id,
        'mdm-enrolment-detail',
      )
      assert.equal(router.state.matches.at(-1)?.params.enrolmentId, enrolmentId)
      const search = new URLSearchParams(router.state.location.search)
      assert.equal(search.get('tab'), 'activity')
      assert.equal(search.get('command'), commandUuid)
    } finally {
      router.dispose()
    }
  })

const unavailableRead = async () => {
  throw new OwnerApiError(503, ConsoleAPIError.fromHTTPStatus(503))
}

function mountRecordPanel(t, Component, props) {
  return mountReadPage(
    t,
    Component,
    '/devices/device-1',
    props,
    async () => new Response(null, { status: 503 }),
  )
}

for (const [name, Section, stub, expected] of [
  [
    'device timeline',
    activityPanels.TimelineSection,
    (t) => t.mock.method(ownerApi, 'getDeviceTimeline', unavailableRead),
    /Timeline unavailable/,
  ],
  [
    'device operations',
    activityPanels.OperationsSection,
    (t) =>
      t.mock.method(detailShared.operationsApi, 'listOperations', async () => {
        throw ConsoleAPIError.fromHTTPStatus(503)
      }),
    /Operations unavailable/,
  ],
  [
    'inventory history',
    inventoryPanels.InventoryHistorySection,
    (t) =>
      t.mock.method(ownerApi, 'getHomebrewInventoryHistory', unavailableRead),
    /Inventory history unavailable/,
  ],
])
  test(`a failed first ${name} read is an error with a retry, never an empty panel`, async (t) => {
    stub(t)
    const render = mountRecordPanel(t, Section, { deviceId: testDeviceId })
    await settleRead()
    const html = renderRoutedMarkup(render())
    assert.match(html, expected)
    assert.match(html, />Try again</)
  })

test('device Software compares the selected inventory points in order', async (t) => {
  const panel = findElement(
    DeviceDetailTabContents({
      workspace: agentRecordWorkspace({ id: testDeviceId }),
      selectedTab: 'software',
      hasCapability: () => true,
    }),
    (node) => node.type === inventoryPanels.InventoryHistorySection,
  )
  const points = [4, 3, 2, 1].map((day) => {
    const time = `2026-08-0${day}T10:00:00Z`
    return {
      observationId: `point-${day}`,
      collectedAt: time,
      acceptedAt: time,
      lastSeenCollectedAt: time,
      lastSeenAcceptedAt: time,
      projectionOutcome: day === 1 ? 'baseline' : 'advanced-changed',
      changesComplete: day > 2,
    }
  })
  const comparisons = []
  t.mock.method(ownerApi, 'getHomebrewInventoryHistory', async (deviceId) => ({
    deviceId,
    items: points,
    nextCursor: null,
  }))
  t.mock.method(
    ownerApi,
    'getHomebrewInventoryHistoryDiff',
    async (deviceId, fromObservationId, toObservationId) => {
      comparisons.push([deviceId, fromObservationId, toObservationId])
      return { changesComplete: false, changes: [], nextCursor: null }
    },
  )
  const render = mountReadPage(
    t,
    panel.type,
    `/devices/${testDeviceId}`,
    panel.props,
    unavailableRead,
    '?tab=software',
  )
  await settleRead()
  const tree = render()
  const control = (label) =>
    findElement(
      tree,
      (node) => node.type === 'label' && node.props.children[0] === label,
    ).props.children.at(-1)
  assert.equal(control('From').props.value, 'point-1')
  assert.equal(control('To').props.value, 'point-4')
  control('From').props.onChange({ target: { value: 'point-2' } })
  control('To').props.onChange({ target: { value: 'point-3' } })
  assert.deepEqual(comparisons, [])

  clickLabel(render(), 'Compare points')
  await settleRead()
  assert.deepEqual(comparisons, [[testDeviceId, 'point-2', 'point-3']])
  assert.match(
    renderRoutedMarkup(render()),
    /outside the complete retained package-diff window/u,
  )
})

test('an operation on the device record opens its own record', async (t) => {
  const operationId = '22222222-2222-4222-8222-222222222222'
  t.mock.method(detailShared.operationsApi, 'listOperations', async () => ({
    items: [{ operationId }],
    nextCursor: null,
  }))
  t.mock.method(detailShared.operationsApi, 'getOperation', async () => ({
    operationId,
    operation: {
      kind: 'homebrew-upgrade',
      target: { kind: 'formula', identity: 'homebrew/core/tree' },
    },
    createdAt: 1786064400,
    state: 'terminal',
    targetCounts: { failed: 0 },
    targets: [
      {
        endpointId: testDeviceId,
        state: 'succeeded',
        attemptCount: 1,
        terminalDisposition: 'succeeded',
        acceptanceEvidence: { at: 200, source: 'agent-acknowledgement' },
        terminalEvidence: { at: 400, source: 'terminal-record' },
      },
    ],
    nextCursor: null,
  }))
  const render = mountRecordPanel(t, activityPanels.OperationsSection, {
    deviceId: testDeviceId,
  })
  await settleRead()
  const markup = renderRoutedMarkup(render())
  assert.match(markup, new RegExp(`href="/activity/operations/${operationId}"`))
  assert.match(markup, /Target: Completed/)
  assert.match(
    markup,
    /Device agent acknowledgement received by the server.*00:03:20 UTC/,
  )
  assert.match(
    markup,
    /Target outcome recorded by the operation service.*00:06:40 UTC/,
  )
})

test('record filter chips use the words of their controls', () => {
  const chip = detailShared.detailFilterChipLabel
  assert.equal(
    chip('projectionOutcome', 'advanced-changed'),
    'Point type: Changed inventories',
  )
  assert.equal(
    chip('changesComplete', 'false'),
    'Diff retention: Diff aged out',
  )
  assert.equal(chip('kind', 'cask'), 'Kind: Casks')
  assert.equal(chip('changeKind', 'added'), 'Change: Added')
  assert.equal(chip('status', 'non-compliant'), 'Status: Non-compliant')
})

test('inventory comparison points are told apart by time, not by identifier', () => {
  const point = {
    observationId: '22222222-2222-4222-8222-222222222222',
    acceptedAt: '2026-08-08T10:00:00Z',
    projectionOutcome: 'baseline',
  }
  const label = detailShared.inventoryPointLabel(point)
  assert.match(label, /2026.* · Initial inventory$/)
  assert.doesNotMatch(label, /22222222/)
  assert.equal(
    detailShared.inventoryPointLabel({ ...point, acceptedAt: 'unknown' }),
    point.observationId,
  )
})

test('retirement counts Linux devices as devices, and Macs as Macs', () => {
  const message = retirementControl.retiredDevicesMessage
  assert.equal(message(1, [{ platform: 'macos' }]), '1 Mac was retired.')
  assert.equal(message(1, [{ platform: 'linux' }]), '1 device was retired.')
  assert.equal(
    message(2, [{ platform: 'linux' }, { platform: 'linux' }]),
    '2 devices were retired.',
  )
})

test('device list chips use UK spelling and the labels of their controls', () => {
  const labels = (query) =>
    fleetPage
      .fleetFilterChips(
        fleetPage.fleetFiltersFromSearchParams(
          new URLSearchParams(query),
          true,
        ),
      )
      .map((chip) => chip.label)
  assert.deepEqual(labels('ring=canary&liveness=never-seen'), [
    'Liveness: Never seen',
    'Update ring: Canary',
  ])
  assert.deepEqual(labels('licenseUnknown=true'), ['Unknown licence'])
  assert.deepEqual(labels('license=MIT'), ['Licence: MIT'])
})

test('a filter draft keeps what is being typed unless the URL says something else', () => {
  assert.equal(fleetPage.filterDraft('lab mac ', 'lab mac'), 'lab mac ')
  assert.equal(fleetPage.filterDraft('lab', undefined), '')
  assert.equal(fleetPage.filterDraft('', 'lab'), 'lab')
})

test('Devices links recorded memberships to group rosters without claiming complete coverage', async (t) => {
  const agent = await fleetAgentFixture()
  const at = '2026-11-02T10:00:00Z'
  const group = {
    id: '22222222-2222-4222-8222-222222222222',
    name: 'Pilot group',
    kind: 'static',
    description: null,
    ownership: null,
    currentRevision: 1,
    memberCount: 2,
    endpointCount: 1,
    createdAt: at,
    updatedAt: at,
  }
  const pending = deferred()
  let listing = 'partial'
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([agent])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          return Response.json({
            enrolments: [fleetPhone(), { ...fleetPhone(), ...iPad }],
            nextCursor: null,
          })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case '/api/v1/device-groups': {
          if (listing === 'refresh') return pending.promise
          const cursor = new URLSearchParams(query).get('cursor')
          return Response.json({
            items: cursor === null ? [group] : [],
            nextCursor: `fixture-${cursor ?? 'first'}`,
          })
        }
        case `/api/v1/device-groups/${group.id}/revisions/1`:
          return Response.json({
            revision: {
              groupId: group.id,
              revision: 1,
              name: group.name,
              description: null,
              membershipDigest: 'A'.repeat(43),
              endpointIds: [agent.id],
              mdmMembers: [{ enrolmentId: iPhone.enrolmentId, source: 'mdm' }],
              createdByUserId: '33333333-3333-4333-8333-333333333333',
              createdAt: at,
            },
          })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?columns=name,groups',
    undefined,
    'admin',
    ['fleet.read', 'device-groups.read'],
  )
  await settleRead()
  const href = `/devices/groups/${group.id}`
  const showing = renderRoutedMarkup(render())
  const rows = [...showing.matchAll(/<tr\b[^>]*>.*?<\/tr>/gu)].map(
    ([row]) => row,
  )
  const findRow = (path) =>
    rows.find((row) =>
      inventoryRecordPaths(row, 'columns=name,groups').includes(path),
    )
  for (const path of [
    `/devices/${agent.id}`,
    `/devices/enrolments/${iPhone.enrolmentId}`,
  ]) {
    const member = findRow(path)
    assert.ok(member?.includes(`href="${href}"`), path)
    assert.match(member, /\(partial\)/u)
  }
  const withoutMatch = findRow(`/devices/enrolments/${iPad.enrolmentId}`)
  assert.match(withoutMatch, /Not confirmed \(partial\)/u)
  assert.match(showing, /href="\/devices\/groups"[^>]*>Browse device groups/u)

  listing = 'refresh'
  clickLabel(render().props.toolbarActions, 'Refresh')
  const refreshing = renderRoutedMarkup(render())
  assert.ok(!refreshing.includes(href), 'no link from stale membership')
  pending.resolve(new Response(null, { status: 503 }))
  await settleRead()
  const failed = renderRoutedMarkup(render())
  assert.ok(!failed.includes(href), 'no link from a failed membership read')
  assert.match(failed, /Not available/u)
})

test('Devices renders the group filter control, forwards group to the devices API and shows MDM enrolment dates', async (t) => {
  const agent = await fleetAgentFixture()
  const at = '2026-11-02T10:00:00Z'
  const group = {
    id: '22222222-2222-4222-8222-222222222222',
    name: 'Pilot group',
    kind: 'static',
    description: null,
    ownership: null,
    currentRevision: 1,
    memberCount: 2,
    endpointCount: 1,
    createdAt: at,
    updatedAt: at,
  }
  const revision = {
    groupId: group.id,
    revision: 1,
    name: group.name,
    description: null,
    membershipDigest: 'A'.repeat(43),
    endpointIds: [agent.id],
    mdmMembers: [{ enrolmentId: iPhone.enrolmentId, source: 'mdm' }],
    createdByUserId: '33333333-3333-4333-8333-333333333333',
    createdAt: at,
  }
  const deviceRequests = []
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          deviceRequests.push(new URLSearchParams(query))
          return defaultFleetPage([agent])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          return Response.json({
            enrolments: [
              fleetPhone(),
              { ...fleetPhone(), ...iPad, createdAt: '2026-11-01T09:00:00Z' },
            ],
            nextCursor: null,
          })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case '/api/v1/device-groups':
          return Response.json({ items: [group], nextCursor: null })
        case `/api/v1/device-groups/${group.id}/revisions/1`:
          return Response.json({ revision })
        // The group filter in the URL still reads the group's detail.
        case `/api/v1/device-groups/${group.id}`:
          return Response.json({
            result: { group, revision, replayed: false },
          })
        default:
          return new Response(null, { status: 404 })
      }
    },
    `?group=${group.id}&columns=name,createdAt`,
    undefined,
    'admin',
    ['fleet.read', 'device-groups.read', 'fleet.metadata.read'],
  )
  await settleRead()
  assert.equal(deviceRequests.at(-1)?.get('group'), group.id)
  const html = renderRoutedMarkup(render())
  assert.match(html, /id="fleet-os-version"/u)
  assert.match(html, /id="fleet-supervised"/u)
  assert.match(html, /id="fleet-enrolment-type"/u)
  assert.match(html, /id="fleet-user"/u)
  assert.match(html, /id="fleet-group"/u)
  assert.match(
    html,
    /<option\b[^>]*\svalue="22222222-2222-4222-8222-222222222222"[^>]*>Pilot group<\/option>/u,
  )
  assert.match(html, /Group: Pilot group/u)
  assert.ok(html.includes(`/devices/${agent.id}`))
  assert.ok(html.includes(`/devices/enrolments/${iPhone.enrolmentId}`))
  assert.ok(!html.includes(`/devices/enrolments/${iPad.enrolmentId}`))
  assert.match(html, /dateTime="2026-10-01T09:00:00\.000Z"/u)
})

test('an empty agent list is not called an empty fleet while the other channels load', async (t) => {
  const mdm = deferred()
  const ade = deferred()
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      switch (request.split('?')[0]) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          return mdm.promise
        case '/api/v1/mdm/ade-devices':
          return ade.promise
        default:
          return new Response(null, { status: 404 })
      }
    },
  )
  await settleRead()
  const pending = renderRoutedMarkup(render())
  assert.match(pending, /are still loading\./)
  assert.doesNotMatch(pending, /No devices are enrolled yet/)

  mdm.resolve(Response.json({ enrolments: [], nextCursor: null }))
  await settleRead()
  const awaitingADE = renderRoutedMarkup(render())
  assert.match(awaitingADE, /are still loading\./)
  assert.doesNotMatch(awaitingADE, /No devices are enrolled yet/)

  ade.resolve(emptyADEPage())
  await settleRead()
  const settled = renderRoutedMarkup(render())
  assert.doesNotMatch(settled, /are still loading\./)
  assert.match(settled, /No devices are enrolled yet/)
})

test('Devices distinguishes an unfinished search from no matches', async (t) => {
  const firstPage = deferred()
  const mdmSearches = []
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments': {
          const params = new URLSearchParams(query)
          mdmSearches.push(params.get('search'))
          return params.has('cursor')
            ? Response.json({
                enrolments: [{ ...fleetPhone(), ...iPad }],
                nextCursor: null,
              })
            : firstPage.promise
        }
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?search=ip&platform=macos',
  )
  await settleRead()
  assert.doesNotMatch(renderRoutedMarkup(render()), /No devices match/u)

  // Both iPhone and iPad match the model search, but the local platform
  // filter excludes them. Only the last page can settle the result.
  firstPage.resolve(
    Response.json({
      enrolments: [fleetPhone()],
      nextCursor: iPhone.enrolmentId,
    }),
  )
  await settleRead()
  const partial = renderRoutedMarkup(render())
  assert.match(partial, /No loaded devices match this search/u)
  assert.doesNotMatch(partial, /No devices match/u)

  clickLabel(render(), 'Load more MDM-only devices')
  await settleRead()
  const complete = renderRoutedMarkup(render())
  assert.match(
    complete,
    /No devices match this search and the current filters/u,
  )
  assert.doesNotMatch(complete, /Load more MDM-only devices/u)
  assert.deepEqual(mdmSearches, ['ip', 'ip'])
})

for (const [sort, order, scoped = false] of [
  [
    'sort=platform&direction=asc',
    ['phone', 'tablet', 'linux', 'mac', 'tv', 'watch'],
  ],
  ['sort=createdAt', ['tablet', 'phone', 'linux', 'mac', 'watch', 'tv']],
  [
    'sort=createdAt&direction=desc',
    ['tablet', 'linux', 'phone', 'mac', 'watch', 'tv'],
  ],
  [
    'sort=lastSeenAt&direction=asc',
    ['linux', 'tablet', 'mac', 'phone', 'watch', 'tv'],
  ],
  [
    'sort=osVersion&direction=desc',
    ['tablet', 'mac', 'phone', 'linux', 'watch', 'tv'],
  ],
  [
    'sort=compliance&direction=asc',
    ['tablet', 'phone', 'mac', 'linux', 'watch', 'tv'],
  ],
  ['sort=platform&direction=desc', null],
  ['sort=platform&direction=asc', ['phone', 'tablet', 'linux', 'mac'], true],
]) {
  test(`Devices ${order === null ? 'clears a sort when a continuation is refused' : 'joins continuation pages into the requested sort'} (${sort}${scoped ? ', restricted fleet' : ''})`, async (t) => {
    const mac = { ...(await fleetAgentFixture()), createdAt: testTime }
    const linux = {
      ...mac,
      id: '77777777-7777-4777-8777-777777777777',
      platform: 'linux',
      facts: null,
      mdmEnrolment: null,
      ddmFacts: null,
      createdAt: '2026-05-01T00:00:00Z',
    }
    const phone = fleetPhone()
    const tablet = { ...fleetPhone(), ...iPad, osVersion: '26.10' }
    // Simultaneous fleet reports can differ by only a database microsecond.
    if (sort === 'sort=createdAt&direction=desc') {
      mac.createdAt = '2026-10-01T09:00:00.123455Z'
      phone.createdAt = '2026-10-01T09:00:00.123456Z'
      linux.createdAt = '2026-10-01T09:00:00.123457Z'
      tablet.createdAt = '2026-10-01T09:00:00.123458Z'
    }
    if (sort === 'sort=lastSeenAt&direction=asc') {
      linux.lastSeenAt = '2026-10-01T10:00:00.123455Z'
      tablet.lastSeenAt = '2026-10-01T10:00:00.123456Z'
      mac.lastSeenAt = '2026-10-01T10:00:00.123457Z'
      phone.lastSeenAt = '2026-10-01T10:00:00.123458Z'
    }
    let posture
    if (sort.startsWith('sort=compliance')) {
      posture = JSON.parse(
        await readFile(
          new URL('../mdm-posture/fleet.fixture.json', import.meta.url),
          'utf8',
        ),
      )
      posture.devices.find(
        ({ verdict }) => verdict.state === 'compliant',
      ).deviceId = mac.id
      posture.devices.find(
        ({ verdict }) => verdict.state === 'stale',
      ).enrolmentId = phone.enrolmentId
      posture.devices.find(
        ({ verdict }) => verdict.state === 'non-compliant',
      ).enrolmentId = tablet.enrolmentId
    }
    const watch = adeRecord('V0FUQ0g', 'WATCH', 'Apple Watch')
    const tv = adeRecord('WlRW', 'ZTV', 'Apple TV')
    // The agent feed is already ordered by the requested sort; the two
    // secondary feeds use their own keys (enrolment UUID and ADE serial).
    const [firstAgent, secondAgent] =
      order === null ||
      sort.startsWith('sort=osVersion') ||
      sort.startsWith('sort=compliance')
        ? [mac, linux]
        : [linux, mac]
    const agentCursor = 'next-agent'
    const fleetWideReads = []
    const page = deferred()
    const hrefs = {
      phone: `/devices/enrolments/${iPhone.enrolmentId}`,
      tablet: `/devices/enrolments/${tablet.enrolmentId}`,
      linux: `/devices/${linux.id}`,
      mac: `/devices/${mac.id}`,
      tv: `/devices/automated/${tv.id}`,
      watch: `/devices/automated/${watch.id}`,
    }
    const render = mountReadPage(
      t,
      FleetPage,
      '/devices',
      {},
      async (request) => {
        const [path, query] = request.split('?')
        const cursor = new URLSearchParams(query).get('cursor')
        if (
          scoped &&
          [
            '/api/v1/policy-assignment-state',
            '/api/v1/posture/devices',
            '/api/v1/mdm/ade-devices',
          ].includes(path)
        ) {
          fleetWideReads.push(path)
          return new Response(null, { status: 403 })
        }
        switch (path) {
          case '/api/v1/devices':
            if (cursor === null)
              return defaultFleetPage([firstAgent], agentCursor)
            if (cursor === agentCursor) return defaultFleetPage([secondAgent])
            return new Response(null, { status: 400 })
          case '/api/v1/posture/devices': {
            if (posture === undefined)
              return new Response(null, { status: 404 })
            return Response.json(posture)
          }
          case '/api/v1/policy-assignment-state':
            return Response.json({ items: [], noPolicyAssignedCount: 0 })
          case '/api/v1/mdm/enrolments':
            if (cursor === null)
              return Response.json({
                enrolments: [phone],
                nextCursor: iPhone.enrolmentId,
              })
            if (cursor === iPhone.enrolmentId) return page.promise
            return new Response(null, { status: 400 })
          case '/api/v1/mdm/ade-devices':
            if (cursor !== null && cursor !== watch.id)
              return new Response(null, { status: 400 })
            return Response.json({
              status: 'observed',
              asOf: testTime,
              sync: { status: 'unknown', startedAt: null, completedAt: null },
              devices: cursor === null ? [watch] : [tv],
              nextCursor: cursor === null ? watch.id : null,
            })
          default:
            return new Response(null, { status: 404 })
        }
      },
      `?${sort}&columns=name,platform,createdAt`,
      undefined,
      scoped ? 'operator' : 'auditor',
      ['fleet.read'],
      false,
      scoped,
    )
    await settleRead()
    render()
    await settleRead()
    const pending = renderRoutedMarkup(render())
    page.resolve(
      order === null
        ? new Response(null, { status: 403 })
        : Response.json({ enrolments: [tablet], nextCursor: null }),
    )
    await settleRead()
    const complete = renderRoutedMarkup(render())
    const expectedQuery = new URLSearchParams(sort)
    if (expectedQuery.get('direction') === 'desc')
      expectedQuery.delete('direction')
    expectedQuery.set('columns', 'name,platform,createdAt')
    const initial = inventoryRecordPaths(pending, expectedQuery)
    const links = inventoryRecordPaths(complete, expectedQuery)
    if (order !== null) {
      assert.ok(initial.includes(hrefs.phone))
      assert.ok(!initial.includes(hrefs.tablet))
    }
    assert.deepEqual(links, order?.map((key) => hrefs[key]) ?? [])
    if (order === null) {
      for (const href of [hrefs.mac, hrefs.phone, hrefs.watch])
        assert.ok(initial.includes(href), href)
      assert.match(complete, /The fleet could not be loaded/u)
      assert.doesNotMatch(complete, /Download visible CSV/u)
    }
    assert.deepEqual(fleetWideReads, [])
    assert.match(pending, /More device pages can change this order/)
    assert.doesNotMatch(complete, /More device pages can change this order/)
  })
}

test('Devices pages a partial combined sort without reading past the automatic cap', async (t) => {
  const agent = await fleetAgentFixture()
  const automaticLimit = 40
  const displaySize = 25
  // Both list clients validate the UUIDs before a row can reach the table.
  const uuid = (prefix, index) =>
    `${prefix}0000000-0000-4000-8000-${String(index).padStart(12, '0')}`
  const seen = (second) =>
    new Date(Date.parse(testTime) + second * 1000).toISOString()
  const feeds = Array.from({ length: automaticLimit + 1 }, (_, index) => {
    const serial = `FIXTURE-ADE-${String(index).padStart(2, '0')}`
    return {
      agent: {
        ...agent,
        id: uuid('a', index),
        name: `Fixture Mac ${index}`,
        lastSeenAt: seen(2 * index),
      },
      mdm: {
        ...fleetPhone(),
        enrolmentId: uuid('b', index),
        // The MDM cursor follows the UUID, not the last-seen order. Even
        // the unread first row beyond the cap would change the first page.
        lastSeenAt: seen(2 * (automaticLimit - index) - 1),
      },
      ade: adeRecord(
        Buffer.from(serial).toString('base64url'),
        serial,
        'iPad Air',
      ),
    }
  })
  const reads = { agent: [], mdm: [], ade: [] }
  const cursorFor = (batch, source) =>
    source === 'mdm' ? batch.mdm.enrolmentId : batch[source].id
  const loaded = feeds.slice(0, automaticLimit)
  const agentHref = ({ agent }) => `/devices/${agent.id}`
  const mdmHref = ({ mdm }) => `/devices/enrolments/${mdm.enrolmentId}`
  const adeHref = ({ ade }) => `/devices/automated/${ade.id}`
  const expected = loaded
    .flatMap((batch, index) => [
      agentHref(batch),
      mdmHref(loaded[automaticLimit - index - 1]),
    ])
    .concat(loaded.map(adeHref))
  const continuations = deferred()
  const query =
    '?search=i&sort=lastSeenAt&direction=asc&columns=name,lastSeenAt'
  const recordLinks = (markup, page = 1) =>
    inventoryRecordPaths(
      markup,
      page === 1 ? query : `${query}&devicePage=${page}`,
    )
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, search] = request.split('?')
      const params = new URLSearchParams(search)
      const cursor = params.get('cursor')
      const source = {
        '/api/v1/devices': 'agent',
        '/api/v1/mdm/enrolments': 'mdm',
        '/api/v1/mdm/ade-devices': 'ade',
      }[path]
      if (path === '/api/v1/policy-assignment-state')
        return Response.json({ items: [], noPolicyAssignedCount: 0 })
      if (source === undefined) return new Response(null, { status: 404 })
      reads[source].push({ cursor, search: params.get('search') })
      const index =
        cursor === null
          ? 0
          : feeds.findIndex((batch) => cursorFor(batch, source) === cursor) + 1
      if (cursor !== null) {
        if (index === 0) return new Response(null, { status: 400 })
        await continuations.promise
      }
      const nextCursor = feeds[index + 1]
        ? cursorFor(feeds[index], source)
        : null
      const row = feeds[index][source]
      if (source === 'agent') return defaultFleetPage([row], nextCursor)
      if (source === 'mdm')
        return Response.json({ enrolments: [row], nextCursor })
      return Response.json({
        status: 'observed',
        asOf: testTime,
        sync: { status: 'unknown', startedAt: null, completedAt: null },
        devices: [row],
        nextCursor,
      })
    },
    query,
    (navigation) => {
      navigate = navigation
    },
  )
  await settleRead()
  const pending = renderRoutedMarkup(render())
  continuations.resolve()
  assert.deepEqual(recordLinks(pending), [
    agentHref(loaded[0]),
    mdmHref(loaded[0]),
    adeHref(loaded[0]),
  ])
  assert.match(pending, /More device pages can change this order/)
  for (let index = 0; index < feeds.length + 1; index++) {
    await settleRead()
    render()
  }

  const first = renderRoutedMarkup(render())
  const actual = recordLinks(first)
  assert.deepEqual(actual, expected.slice(0, displaySize))
  assert.match(first, /More device pages can change this order/)
  assert.match(first, /of 120 loaded devices/)
  assert.match(first, /Load more MDM-only devices/)
  for (let page = 2; page <= Math.ceil(expected.length / displaySize); page++) {
    clickLabel(render(), 'Next page')
    actual.push(...recordLinks(renderRoutedMarkup(render()), page))
  }
  assert.deepEqual(actual, expected)
  clickLabel(render(), 'Previous page')
  assert.deepEqual(
    recordLinks(renderRoutedMarkup(render()), 4),
    expected.slice(3 * displaySize, 4 * displaySize),
  )
  navigate(`${query}&devicePage=2`, 'POP')
  assert.deepEqual(
    recordLinks(renderRoutedMarkup(render()), 2),
    expected.slice(displaySize, 2 * displaySize),
  )
  await settleRead()
  for (const source of Object.keys(reads))
    assert.deepEqual(
      reads[source],
      loaded.map((_, index) => ({
        cursor: index === 0 ? null : cursorFor(loaded[index - 1], source),
        search: 'i',
      })),
      `display navigation keeps the ${source} source within its original budget`,
    )
})

test('Devices labels a compliance sort when the verdict feed is unavailable', async (t) => {
  const phone = fleetPhone()
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      switch (request.split('?')[0]) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [phone], nextCursor: null })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?sort=compliance&columns=name,compliance',
  )
  await settleRead()
  const markup = renderRoutedMarkup(render())
  assert.ok(markup.includes(`/devices/enrolments/${phone.enrolmentId}`))
  assert.match(markup, /Compliance sort is limited to available verdicts/)
  assert.doesNotMatch(markup, /More device pages can change this order/)
})

test('the Fleet filter result is offered for MDM review only after the last page', async (t) => {
  const secondPage = deferred()
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          return new URLSearchParams(query).has('cursor')
            ? secondPage.promise
            : Response.json({
                enrolments: [fleetPhone()],
                nextCursor: iPhone.enrolmentId,
              })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?platform=ios',
    undefined,
    'admin',
    ['fleet.read', 'mdm.lost-mode.manage'],
  )
  await settleRead()
  const partial = renderRoutedMarkup(render())
  assert.match(partial, /Review full result for the current filter result/)
  assert.doesNotMatch(partial, /Review all \d+ devices/)
  clickLabel(render(), 'Load more MDM-only devices')
  secondPage.resolve(Response.json({ enrolments: [], nextCursor: null }))
  await settleRead()
  const complete = renderRoutedMarkup(render())
  assert.match(complete, /Review 1 device in the current filter result/)
  assert.doesNotMatch(complete, /Load or refresh all matching device pages/)
})

test('Devices search lets a checked MDM review span platforms and pages', async (t) => {
  const phone = { ...fleetPhone(), serialNumber: 'LABPHONE' }
  const mac = {
    ...fleetPhone(),
    enrolmentId: iPad.enrolmentId,
    platform: 'macos',
    modelFamily: 'Mac',
    serialNumber: 'LABMAC',
  }
  const pending = adeRecord('TEFC', 'LAB', 'Mac mini')
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      const params = new URLSearchParams(query)
      if (params.get('search') !== 'lab')
        return new Response(null, { status: 404 })
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/mdm/enrolments':
          return Response.json(
            params.has('cursor')
              ? { enrolments: [mac], nextCursor: null }
              : { enrolments: [phone], nextCursor: phone.enrolmentId },
          )
        case '/api/v1/mdm/ade-devices':
          return Response.json({
            ...(await emptyADEPage().json()),
            devices: [pending],
          })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?search=lab',
    (go) => {
      navigate = go
    },
    'admin',
    ['fleet.read', 'mdm.remote-operations', 'device.destructive'],
  )
  await settleRead()
  const checkbox = (href) => {
    const table = findElement(
      render(),
      (node) => typeof node.props?.onSelectionChange === 'function',
    )
    const row = table.props.rows.find((item) => item.href === href)
    assert.ok(row, href)
    const grid = findElement(table.type(table.props), (node) =>
      Array.isArray(node.props?.columns),
    )
    return grid.props.columns
      .find((column) => column.key === 'select')
      .render(row).props
  }
  assert.equal(checkbox(`/devices/automated/${pending.id}`).disabled, true)
  const first = checkbox(`/devices/enrolments/${phone.enrolmentId}`)
  assert.equal(first.disabled, false)
  first.onChange()
  clickLabel(render(), 'Load more MDM-only devices')
  await settleRead()
  const second = checkbox(`/devices/enrolments/${mac.enrolmentId}`)
  assert.equal(
    second.disabled,
    false,
    'the Mac can join the checked phone for MDM review',
  )
  second.onChange()
  const review = createDeviceFactsHookHarness(bulkBar.FleetMDMBulkActions)
  const menu = () => {
    const bulk = findElement(
      render(),
      (node) => node.type === bulkBar.FleetMDMBulkActions,
    )
    return review.render({
      ...bulk.props,
      api: {
        async getMDMEnrolment(id, options) {
          assert.equal(id, mac.enrolmentId)
          assert.deepEqual(options, { view: 'eligibility' })
          return {
            enrolment: mac,
            actions: [{ action: 'shutdown', available: true }],
          }
        },
      },
    })
  }
  clickLabel(menu(), 'Shut down')
  await settleRead()
  const confirmation = () =>
    findElement(menu(), (node) => node.props?.actionLabel === 'Queue Shut down')
  assert.match(confirmation().props.blastRadius, /Eligible: 1\. Skipped: 1\./u)
  navigate('?search=lab&platform=macos', 'PUSH')
  assert.equal(confirmation(), null)
})

const bulkPowerGrants = ['mdm.remote-operations', 'device.destructive']
const bulkPowerControls = ['Restart', 'Shut down']
const lostModeControls = ['Enable Lost Mode', 'Disable Lost Mode']
const allBulkCommandControls = [...bulkPowerControls, ...lostModeControls]

for (const [name, role, isOwner, grants, expectedControls] of [
  [
    'Owner',
    'owner',
    true,
    [...bulkPowerGrants, 'mdm.lost-mode.manage'],
    allBulkCommandControls,
  ],
  [
    'Admin',
    'admin',
    false,
    [...bulkPowerGrants, 'mdm.lost-mode.manage'],
    allBulkCommandControls,
  ],
  ['Operator', 'operator', false, ['mdm.remote-operations'], ['Restart']],
  ['Auditor', 'auditor', false, [], []],
  [
    'custom Lost Mode manager',
    'custom',
    false,
    ['mdm.lost-mode.manage'],
    lostModeControls,
  ],
  [
    'custom location reader with destructive authority',
    'custom',
    false,
    ['mdm.location.read', 'device.destructive'],
    [],
  ],
]) {
  test(`Fleet bulk command controls follow serving grants (${name})`, async (t) => {
    const mac = {
      ...fleetPhone(),
      enrolmentId: iPad.enrolmentId,
      platform: 'macos',
      modelFamily: 'Mac',
    }
    const render = mountReadPage(
      t,
      FleetPage,
      '/devices',
      {},
      async (request) => {
        switch (request.split('?')[0]) {
          case '/api/v1/devices':
            return defaultFleetPage([])
          case '/api/v1/policy-assignment-state':
            return Response.json({ items: [], noPolicyAssignedCount: 0 })
          case '/api/v1/mdm/enrolments':
            return Response.json({
              enrolments: [fleetPhone(), mac],
              nextCursor: null,
            })
          case '/api/v1/mdm/ade-devices':
            return emptyADEPage()
          default:
            return new Response(null, { status: 404 })
        }
      },
      '?management=mdm',
      undefined,
      role,
      ['fleet.read', ...grants],
      isOwner,
    )
    await settleRead()
    const view = render()
    const markup = renderRoutedMarkup(view)
    const paths = inventoryRecordPaths(markup, 'management=mdm')
    for (const { enrolmentId } of [iPhone, mac])
      assert.ok(paths.includes(`/devices/enrolments/${enrolmentId}`))
    const bulk = findElement(
      view,
      (node) => node.type === bulkBar.FleetMDMBulkActions,
    )
    assert.ok(bulk)
    const harness = createDeviceFactsHookHarness(bulk.type)
    const reviewLabel = 'Review all 2 devices in the current filter result'
    if (expectedControls.length > 0) {
      const review = findElement(
        harness.render(bulk.props),
        (node) => node.props?.children === reviewLabel,
      )
      assert.ok(review, 'the loaded result offers bulk review to this session')
      assert.equal(review.props.disabled, false)
      clickLabel(harness.render(bulk.props), reviewLabel)
    } else {
      assert.equal(harness.render(bulk.props), null)
    }
    const controls = harness.render(bulk.props)
    for (const label of allBulkCommandControls) {
      const control = findElement(
        controls,
        (node) => node.props?.children === label,
      )
      if (expectedControls.includes(label)) {
        assert.ok(control, `${label} is offered`)
        assert.equal(control.props.disabled, false)
      } else assert.equal(control, null, `${label} is not offered`)
    }

    // The checked-device MDM menu offers sync on routine authority. That
    // authority alone does not grant rename to Admin or Operator.
    if (grants.some((grant) => bulkPowerGrants.includes(grant))) {
      const table = findElement(
        view,
        (node) => typeof node.props?.onSelectionChange === 'function',
      )
      assert.ok(table?.props.canSelect)
      const macRow = table.props.rows.find(
        (row) => row.enrolmentId === mac.enrolmentId,
      )
      assert.ok(macRow?.selectable)
      table.props.onSelectionChange([macRow.key])
      const checked = findElement(
        render(),
        (node) => node.type === bulkBar.DevicesBulkBar,
      )
      assert.ok(checked)
      const checkedMenu = createDeviceFactsHookHarness(checked.type)
      checkedMenu.render(checked.props)
      await settleRead()
      const trigger = findElement(
        checkedMenu.render(checked.props),
        (node) => node.props?.children === 'Send MDM command',
      )
      const ordinary =
        isOwner ||
        role === 'admin' ||
        grants.includes('operations.create') ||
        grants.includes('mdm.remote-operations')
      assert.equal(trigger !== null, ordinary)
      if (trigger !== null) {
        assert.equal(trigger.props.disabled, false)
        trigger.props.onClick()
      }
      const lock = findElement(
        checkedMenu.render(checked.props),
        (node) => node.props?.children === 'Lock',
      )
      assert.equal(lock !== null, grants.includes('device.destructive'))
      const rename = findElement(
        checkedMenu.render(checked.props),
        (node) => node.props?.children === 'Set device name',
      )
      assert.equal(rename !== null, isOwner || role === 'admin')
      const sync = findElement(
        checkedMenu.render(checked.props),
        (node) => node.props?.children === 'Request declarative sync',
      )
      assert.equal(sync !== null, grants.includes('mdm.remote-operations'))
    }
  })
}

test('FleetPage bulk MDM review requests ?view=eligibility through scopedReadAPI', async (t) => {
  const phone = { ...enrolmentWire.enrolment, enrolmentId: iPhone.enrolmentId }
  const requested = []
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          return Response.json({ enrolments: [phone], nextCursor: null })
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        case `/api/v1/mdm/enrolments/${phone.enrolmentId}`:
          requested.push(request)
          return Response.json({
            enrolment: phone,
            actions: enrolmentWire.actions.map((item) =>
              item.action === 'restart'
                ? { ...item, available: true, reason: null }
                : item,
            ),
            lostMode: enrolmentWire.lostMode,
          })
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?management=mdm',
    undefined,
    'owner',
    ['fleet.read', 'mdm.remote-operations'],
    true,
  )
  await settleRead()
  const bulk = findElement(
    render(),
    (node) => node.type === bulkBar.FleetMDMBulkActions,
  )
  const harness = createDeviceFactsHookHarness(bulk.type)
  clickLabel(
    harness.render(bulk.props),
    'Review 1 device in the current filter result',
  )
  clickLabel(harness.render(bulk.props), 'Restart')
  await settleRead()
  assert.deepEqual(requested, [
    `/api/v1/mdm/enrolments/${phone.enrolmentId}?view=eligibility`,
  ])
  const dialog = findElement(
    harness.render(bulk.props),
    (node) => node.props?.open && node.props?.actionLabel === 'Queue Restart',
  )
  assert.ok(dialog)
  assert.match(dialog.props.blastRadius, /Eligible: 1\. Skipped: 0\./)
})

test('Fleet MDM channel failure retains stale rows and never implies an empty fleet', async (t) => {
  const refuse = () => new Response(null, { status: 503 })
  let mdm = refuse
  const cursors = []
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices':
          return defaultFleetPage([])
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        case '/api/v1/mdm/enrolments':
          cursors.push(new URLSearchParams(query).get('cursor'))
          return mdm()
        case '/api/v1/mdm/ade-devices':
          return emptyADEPage()
        default:
          return new Response(null, { status: 404 })
      }
    },
    '?showHidden=1',
  )
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /MDM-only devices could not be loaded/)
  assert.match(html, /Show hidden \(count unavailable\)/)
  assert.doesNotMatch(html, /No devices are enrolled yet/)
  mdm = () =>
    Response.json({
      enrolments: [
        {
          ...fleetPhone(),
          inactivity: { lastSeenAt: iPhone.lastSeenAt, hiddenByDefault: true },
        },
      ],
      nextCursor: iPhone.enrolmentId,
    })
  retryRead(render(), 'MDM-only devices')
  await settleRead()
  const href = `/devices/enrolments/${iPhone.enrolmentId}`
  const loaded = renderRoutedMarkup(render())
  assert.ok(loaded.includes(href))
  assert.match(loaded, /Show hidden \(1 in loaded results\)/)

  mdm = refuse
  clickLabel(render().props.toolbarActions, 'Refresh')
  render()
  await settleRead()
  const stale = renderRoutedMarkup(render())
  assert.ok(stale.includes(href))
  assert.match(stale, /MDM-only devices \(stale\)/)
  assert.match(stale, /Show hidden \(1 in loaded results, stale\)/)
  assert.doesNotMatch(stale, /No devices are enrolled yet/)

  mdm = () => Response.json({ enrolments: [], nextCursor: null })
  retryRead(render(), 'MDM-only devices')
  await settleRead()
  const recovered = renderRoutedMarkup(render())
  assert.ok(!recovered.includes(href))
  assert.match(recovered, /Show hidden \(0 in loaded results\)/)
  assert.match(recovered, /No devices are enrolled yet/)
  assert.deepEqual(cursors, [null, null, null, null])
})

const emptyMetadataClient = (overrides = {}) => ({
  listCustodians: async () => ({
    deviceId: testDeviceId,
    items: [],
    nextCursor: null,
    directory: null,
  }),
  listNotes: async () => ({
    deviceId: testDeviceId,
    items: [],
    nextCursor: null,
  }),
  listExternalMetadataProviders: async () => [],
  ...overrides,
})

test('a failed custodian or note read does not also claim there are none', async (t) => {
  const refused = async () => {
    throw ConsoleAPIError.fromHTTPStatus(503)
  }
  const render = mountRecordPanel(t, DeviceMetadataPanel, {
    deviceId: testDeviceId,
    canManage: false,
    canRedact: false,
    client: emptyMetadataClient({
      listCustodians: refused,
      listNotes: refused,
    }),
  })
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /Custodian history unavailable/)
  assert.match(html, /Notes unavailable/)
  assert.doesNotMatch(html, /No custodian assignment|No matching notes/)
})

test('a refused custodian save is reported as a save, not as partial history', async (t) => {
  const render = mountRecordPanel(t, DeviceMetadataPanel, {
    deviceId: testDeviceId,
    canManage: true,
    canRedact: false,
    client: emptyMetadataClient({
      assignCustodian: async () => {
        throw ConsoleAPIError.fromHTTPStatus(409)
      },
    }),
  })
  await settleRead()
  const form = findElement(render(), (node) => node.type === 'form')
  form.props.onSubmit({ preventDefault() {} })
  await settleRead()
  const html = renderRoutedMarkup(render())
  assert.match(html, /Custodian assignment could not be saved/)
  assert.match(html, /No custodian assignment/)
  assert.doesNotMatch(html, /Custodian history is partial/)
})

test('the Automated enrolment surface offers Apple Business device actions only to an Owner with a connection', async (t) => {
  const { EnrolmentHubPage } = await server.ssrLoadModule(
    '/src/features/enrolment-hub/EnrolmentHubPage.tsx',
  )
  const { AppleBusinessDeviceLookup } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-action.tsx',
  )
  const { createAppleBusinessActivityAPI } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-api.ts',
  )
  const { contexts } = fleetPageFixture(t, '/devices/enrolment/automated')
  const page = async (owner, connected) => {
    const hasFleetCapability = (capability) =>
      capability === 'fleet.read' || (owner && capability === 'mdm.ade.manage')
    contexts.set(CapabilityContext, {
      hasCapability: hasFleetCapability,
      hasFleetCapability,
    })
    const body = createDeviceFactsHookHarness(
      EnrolmentHubPage,
      contexts,
    ).render({
      tab: 'automated',
      ade: { filteredList: async () => new Promise(() => {}) },
    })
    const tree = createDeviceFactsHookHarness(body.type, contexts).render(
      body.props,
    )
    const lookup = findElement(
      tree.props.toolbarActions,
      (node) => node.type === AppleBusinessDeviceLookup,
    )
    if (!owner) {
      assert.equal(lookup, null)
      return ''
    }
    const calls = []
    const api = createAppleBusinessActivityAPI(
      async (path, init) => {
        calls.push([path, JSON.parse(init.body)])
        return Response.json({ connected })
      },
      () => '__Host-brewmdm-csrf=fixture',
    )
    const harness = createDeviceFactsHookHarness(lookup.type)
    const render = () =>
      renderRoutedMarkup(harness.render({ ...lookup.props, api }))
    assert.doesNotMatch(render(), /Find Apple Business device/)
    await settleRead()
    assert.deepEqual(calls, [
      ['/api/v1/mdm/apple-business/device-activities', { action: 'status' }],
    ])
    return render()
  }
  assert.match(await page(true, true), /Find Apple Business device/)
  assert.doesNotMatch(await page(false, true), /Find Apple Business device/)
  assert.doesNotMatch(await page(true, false), /Find Apple Business device/)
})

test('a migration deadline is sent only after confirmation, for the selected organisation device', async () => {
  const { AppleBusinessDeviceActions } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-action.tsx',
  )
  const { createAppleBusinessActivityAPI } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-api.ts',
  )
  const calls = []
  const api = createAppleBusinessActivityAPI(
    async (path, init) => {
      calls.push({ path, body: JSON.parse(init.body) })
      return Response.json({ outcome: 'submitted' }, { status: 202 })
    },
    () => '__Host-brewmdm-csrf=fixture',
  )
  const harness = createDeviceFactsHookHarness(AppleBusinessDeviceActions)
  const render = () =>
    harness.render({
      api,
      serial: 'SER-B',
      device: {
        orgDeviceId: 'fixture-org-device',
        destinationServerId: 'fixture-destination',
        canAssign: false,
        canUnassign: false,
        canSchedule: true,
        canManage: false,
        deadline: null,
      },
    })
  const localDeadline = '2040-01-01T14:15'
  findElement(render(), (node) => tagOf(node) === 'input').props.onChange({
    target: { value: localDeadline },
  })
  const review = () =>
    findElement(render(), (node) => node.type === 'form').props.onSubmit({
      preventDefault() {},
    })
  const dialog = () =>
    findElement(render(), (node) => node.props?.open === true)
  const dialogButton = (label) =>
    findElement(
      dialog().props.actions,
      (node) => node.props?.children === label,
    )
  review()
  assert.equal(calls.length, 0)
  dialogButton('Go back').props.onClick()
  assert.equal(dialog(), null)
  assert.equal(calls.length, 0)
  review()
  assert.match(
    renderRoutedMarkup(dialog().props.children),
    /Destination service ID:.*fixture-destination/,
  )
  const confirm = dialogButton('Confirm').props.onClick
  confirm()
  confirm()
  await settleRead()
  assert.deepEqual(calls, [
    {
      path: '/api/v1/mdm/apple-business/device-activities',
      body: {
        action: 'schedule',
        deadline: new Date(localDeadline).toISOString(),
        orgDeviceId: 'fixture-org-device',
        destinationServerId: 'fixture-destination',
        confirmed: true,
      },
    },
  ])
  assert.match(
    renderRoutedMarkup(render()),
    /does not confirm that the change is complete/,
  )
})

test('an Apple Business assignment names this service and is sent only after confirmation', async () => {
  const { AppleBusinessDeviceActions } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-action.tsx',
  )
  const { createAppleBusinessActivityAPI } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-api.ts',
  )
  const calls = []
  const api = createAppleBusinessActivityAPI(
    async (path, init) => {
      calls.push({ path, body: JSON.parse(init.body) })
      return Response.json({ outcome: 'submitted' }, { status: 202 })
    },
    () => '__Host-brewmdm-csrf=fixture',
  )
  const harness = createDeviceFactsHookHarness(AppleBusinessDeviceActions)
  const render = () =>
    harness.render({
      api,
      serial: 'SER-TV',
      device: {
        orgDeviceId: 'fixture-org-device',
        destinationServerId: 'fixture-destination',
        canAssign: true,
        canUnassign: false,
        canSchedule: false,
        canManage: false,
        deadline: null,
      },
    })
  // Assignment alone offers no deadline form.
  assert.equal(
    findElement(render(), (node) => node.type === 'form'),
    null,
  )
  const assign = () =>
    findElement(
      render(),
      (node) => node.props?.children === 'Assign to this service',
    ).props.onClick()
  const dialog = () =>
    findElement(render(), (node) => node.props?.open === true)
  const dialogButton = (label) =>
    findElement(
      dialog().props.actions,
      (node) => node.props?.children === label,
    )
  assign()
  assert.equal(calls.length, 0)
  dialogButton('Go back').props.onClick()
  assert.equal(dialog(), null)
  assign()
  assert.match(dialog().props.title, /Assign this device to this service/)
  assert.match(
    renderRoutedMarkup(dialog().props.children),
    /Destination service ID:.*fixture-destination/,
  )
  const confirm = dialogButton('Confirm').props.onClick
  confirm()
  confirm()
  await settleRead()
  assert.deepEqual(calls, [
    {
      path: '/api/v1/mdm/apple-business/device-activities',
      body: {
        action: 'assign',
        orgDeviceId: 'fixture-org-device',
        destinationServerId: 'fixture-destination',
        confirmed: true,
      },
    },
  ])
  assert.match(
    renderRoutedMarkup(render()),
    /does not confirm that the change is complete/,
  )
})

test('an Apple Business unassignment is sent only after confirmation', async () => {
  const { AppleBusinessDeviceActions } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-action.tsx',
  )
  const { createAppleBusinessActivityAPI } = await server.ssrLoadModule(
    '/src/features/fleet/apple-business-activity-api.ts',
  )
  const calls = []
  const api = createAppleBusinessActivityAPI(
    async (path, init) => {
      calls.push({ path, body: JSON.parse(init.body) })
      return Response.json({ outcome: 'submitted' }, { status: 202 })
    },
    () => '__Host-brewmdm-csrf=fixture',
  )
  const harness = createDeviceFactsHookHarness(AppleBusinessDeviceActions)
  const render = () =>
    harness.render({
      api,
      serial: 'SER-A',
      device: {
        orgDeviceId: 'fixture-org-device',
        destinationServerId: 'fixture-destination',
        canAssign: false,
        canUnassign: true,
        canSchedule: false,
        canManage: false,
        deadline: null,
      },
    })
  assert.equal(
    findElement(
      render(),
      (node) => node.props?.children === 'Assign to this service',
    ),
    null,
  )
  findElement(
    render(),
    (node) => node.props?.children === 'Unassign from this service',
  ).props.onClick()
  assert.equal(calls.length, 0)
  const dialog = findElement(render(), (node) => node.props?.open === true)
  assert.match(dialog.props.title, /Unassign this device from this service/)
  findElement(
    dialog.props.actions,
    (node) => node.props?.children === 'Confirm',
  ).props.onClick()
  await settleRead()
  assert.deepEqual(calls, [
    {
      path: '/api/v1/mdm/apple-business/device-activities',
      body: {
        action: 'unassign',
        orgDeviceId: 'fixture-org-device',
        destinationServerId: 'fixture-destination',
        confirmed: true,
      },
    },
  ])
})

test('a refused details save keeps the typed values and offers no retry that drops them', async (t) => {
  let refuse = true
  const sent = []
  const render = mountRecordPanel(t, DeviceDetailsPanel, {
    deviceId: testDeviceId,
    canManage: true,
    client: {
      read: async () => ({
        deviceId: testDeviceId,
        serialNumber: 'SERIALONE',
        details: {
          custodian: null,
          assetTag: refuse ? 'A-1' : 'A-2',
          department: null,
          location: null,
          notes: null,
          purchaseDate: null,
          supplier: null,
          orderNumber: null,
          warrantyEnd: refuse ? '2029-03-01' : null,
          leaseEnd: null,
          price: '9007199254740993.01',
          tags: ['loan pool'],
        },
        updatedAt: null,
        updatedByUserId: null,
        appleBusiness: {
          state: 'correlated',
          orgDeviceId: 'ORG-1',
          productFamily: 'Mac',
          listedAt: null,
          activationLockLocked: null,
          activationLockType: null,
          migrationCapable: null,
          migrationStatus: null,
          migrationDeadline: null,
          detailObservedAt: null,
        },
      }),
      set: async (deviceId, changes) => {
        sent.push({ deviceId, changes })
        if (refuse) throw ConsoleAPIError.fromHTTPStatus(503)
      },
    },
  })
  await settleRead()
  const input = findElement(
    render(),
    (node) => tagOf(node) === 'input' && node.props.value === 'A-1',
  )
  input.props.onChange({ target: { value: 'A-2' } })
  const warranty = findElement(
    render(),
    (node) => tagOf(node) === 'input' && node.props.value === '2029-03-01',
  )
  assert.ok(warranty, 'the stored warranty date is available to edit')
  warranty.props.onChange({ target: { value: '' } })
  const submit = () => {
    const form = findElement(render(), (node) => node.type === 'form')
    form.props.onSubmit({ preventDefault() {} })
  }
  submit()
  await settleRead()
  const refused = renderRoutedMarkup(render())
  assert.match(refused, /Device details could not be saved/)
  assert.match(refused, /value="A-2"/)
  assert.doesNotMatch(refused, />Try again</)
  refuse = false
  submit()
  await settleRead()
  render()
  await settleRead()
  const saved = renderRoutedMarkup(render())
  assert.deepEqual(sent[1], sent[0])
  assert.equal(sent[1].deviceId, testDeviceId)
  assert.equal(sent[1].changes.assetTag, 'A-2')
  assert.equal(sent[1].changes.warrantyEnd, null)
  assert.equal(sent[1].changes.price, '9007199254740993.01')
  assert.match(saved, /Device details saved\./)
  assert.doesNotMatch(saved, /could not be saved/)
})

test('Devices retains record links and selected CSV columns under URL filters without Name', async (t) => {
  const agent = {
    ...(await fleetAgentFixture()),
    assignedUser: 'Fixture Mac Operator',
    assetTag: 'FIXTURE-MAC',
    department: 'Workshop',
    location: 'North room',
  }
  const phone = {
    ...fleetPhone(),
    deviceName: 'Fixture test phone',
    modelName: 'iPhone 16',
    supervised: true,
    assignedUser: 'Fixture Phone Operator',
    assetTag: 'FIXTURE-PHONE',
    department: 'Engineering',
    location: 'South room',
  }
  const personal = {
    ...iPad,
    apns: phone.apns,
    deviceName: 'Fixture personal tablet',
    osVersion: '26.2',
    enrolmentType: 'user-enrollment-device',
    supervised: false,
  }
  const ade = adeRecord('RklYVFVSRS1BREU', 'FIXTURE-ADE', 'Mac mini')
  const columnQuery = '?columns=model,assignedUser,assetTag,department,location'
  const agentRequests = []
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      switch (path) {
        case '/api/v1/devices': {
          const params = new URLSearchParams(query)
          agentRequests.push(params)
          // This route applies the constraints to agent rows on the server.
          const filtered = [
            'osVersion',
            'supervised',
            'enrolmentType',
            'user',
          ].some((key) => params.has(key))
          return defaultFleetPage(filtered ? [] : [agent])
        }
        case '/api/v1/mdm/enrolments':
          return Response.json({
            enrolments: [phone, personal],
            nextCursor: null,
          })
        case '/api/v1/mdm/ade-devices':
          return Response.json({
            status: 'observed',
            asOf: testTime,
            sync: { status: 'unknown', startedAt: null, completedAt: null },
            devices: [ade],
            nextCursor: null,
          })
        case '/api/v1/policy-assignment-state':
          return Response.json({ items: [], noPolicyAssignedCount: 0 })
        default:
          return new Response(null, { status: 404 })
      }
    },
    columnQuery,
    (value) => (navigate = value),
    'admin',
    ['fleet.read', 'fleet.metadata.read'],
  )
  const links = {
    agent: `/devices/${agent.id}`,
    phone: `/devices/enrolments/${phone.enrolmentId}`,
    personal: `/devices/enrolments/${personal.enrolmentId}`,
    ade: `/devices/automated/${ade.id}`,
  }
  const deviceRow = (html, link) =>
    [...html.matchAll(/<tr\b[^>]*>.*?<\/tr>/gu)]
      .map(([row]) => row)
      .find((row) => inventoryRecordPaths(row, columnQuery).includes(link))
  const renderedRows = (html) =>
    Object.entries(links)
      .filter(([, link]) => deviceRow(html, link))
      .map(([key]) => key)

  await settleRead()
  const unfiltered = renderRoutedMarkup(render())
  assert.deepEqual(renderedRows(unfiltered), [
    'agent',
    'phone',
    'personal',
    'ade',
  ])
  for (const header of [
    'Model',
    'Assigned user',
    'Asset tag',
    'Department',
    'Location',
  ])
    assert.ok(unfiltered.includes(`>${header}</th>`), header)
  for (const [link, values] of [
    [
      links.agent,
      [
        'Apple Virtual Machine 1',
        'Fixture Mac Operator',
        'FIXTURE-MAC',
        'Workshop',
        'North room',
      ],
    ],
    [
      links.phone,
      [
        'iPhone 16',
        'Fixture Phone Operator',
        'FIXTURE-PHONE',
        'Engineering',
        'South room',
      ],
    ],
  ]) {
    const row = deviceRow(unfiltered, link)
    assert.ok(row, link)
    const valuesAfterName = [...row.matchAll(/<td\b[^>]*>(.*?)<\/td>/gu)]
      .slice(1)
      .map(([, content]) => content.replace(/<[^>]*>/gu, ''))
    assert.deepEqual(valuesAfterName, ['Checking in', ...values])
  }
  const waiting = deviceRow(unfiltered, links.ade)
  assert.match(waiting, />Mac mini</u)
  assert.equal([...waiting.matchAll(/>Not applicable</gu)].length, 4)

  const downloads = []
  t.mock.method(URL, 'createObjectURL', (blob) => {
    downloads.push(blob)
    return 'blob:fixture'
  })
  globalThis.document.createElement = () => ({
    style: {},
    click() {},
    remove() {},
  })
  globalThis.document.body = { appendChild() {} }
  clickLabel(render().props.toolbarActions, 'Download visible CSV')
  assert.equal(downloads.length, 1)
  const csv = await downloads[0].text()
  assert.equal(
    csv.split('\r\n')[0],
    '"Model","Assigned user","Asset tag","Department","Location"',
  )
  assert.ok(
    csv.includes(
      '"iPhone 16","Fixture Phone Operator","FIXTURE-PHONE","Engineering","South room"',
    ),
  )
  assert.ok(!csv.includes('Fixture test phone'))

  for (const [query, visible] of [
    ['osVersion=26.1', 'phone'],
    ['supervised=false', 'personal'],
    ['enrolmentType=user-enrollment-device', 'personal'],
    ['user=PHONE+operator', 'phone'],
  ]) {
    navigate(`${columnQuery}&${query}`, 'PUSH')
    render()
    await settleRead()
    assert.deepEqual(renderedRows(renderRoutedMarkup(render())), [visible])
    for (const [name, value] of new URLSearchParams(query))
      assert.deepEqual(agentRequests.at(-1)?.getAll(name), [value])
  }
})

// Registered after every top-level load: node runs the after hooks as soon as
// the tests registered so far have finished, which a name pattern that skips
// them makes immediate, and closing the server then fails the next load.
test.after(async () => {
  await server.close()
})

test('each grouped panel keeps its group and the role that may see it', () => {
  const workspace = agentRecordWorkspace({
    scriptReadiness: { state: 'ready' },
    mdmEnrolment: { status: 'enrolled', enrolmentId: 'enrolment-1' },
  })
  const groups = (selectedTab, grants) => {
    const found = {}
    const visit = (node) => {
      if (Array.isArray(node)) return node.forEach(visit)
      if (node === null || typeof node !== 'object') return
      if (node.type?.name !== 'RecordTabGroup')
        return visit(node.props?.children)
      const names = []
      const panels = (child) => {
        if (Array.isArray(child)) return child.forEach(panels)
        if (child === null || typeof child !== 'object') return
        names.push(child.type.name)
      }
      panels(node.props.children)
      found[node.props.id] = names
    }
    visit(
      DeviceDetailTabContents({
        workspace,
        selectedTab,
        hasCapability: (capability) => grants(capability),
        onRefresh: async () => {},
      }),
    )
    return found
  }
  const all = () => true
  const none = () => false

  assert.deepEqual(groups('software', all), {
    installed: ['InventorySection', 'InventoryHistorySection'],
    delivery: [
      'PackageAdoptionSection',
      'DeviceUpdateStatus',
      'DeviceAppAutoPatchPanel',
      'DeviceManagedAppRequests',
    ],
  })
  assert.deepEqual(groups('software', none).delivery, [
    'PackageAdoptionSection',
  ])
  // App Auto-Patch is read by the enrolment, so an unenrolled Mac has none.
  const enrolled = workspace.device.mdmEnrolment
  workspace.device.mdmEnrolment = null
  assert.ok(
    !groups('software', all).delivery.includes('DeviceAppAutoPatchPanel'),
  )
  workspace.device.mdmEnrolment = enrolled
  assert.deepEqual(groups('configuration', all), {
    assignments: ['MDMConfiguration'],
    'effective-policy': ['DeviceEffectiveSections'],
    'effective-settings': ['DeviceEffectiveSections'],
    declarations: ['DeviceDeclarationsTab'],
    'reported-facts': ['DeviceDeclarationsTab'],
    baseline: ['SecurityBaselinePanel'],
  })
  assert.deepEqual(groups('compliance', all), {
    posture: ['ComplianceSection', 'DevicePostureSection'],
    recovery: ['CorrelatedBetaPolicy', 'ADEPanel', 'MDMDevicePanel'],
  })
  assert.deepEqual(groups('activity', all), {
    messages: ['DeviceNoticePanel'],
    commands: ['AgentMDMCommandHistory', 'OperationsSection'],
    scripts: ['DeviceScriptReadiness', 'DeviceScriptRunsSection'],
    timeline: ['TimelineSection'],
  })
  assert.deepEqual(groups('activity', none), {
    commands: ['OperationsSection'],
    timeline: ['TimelineSection'],
  })
  assert.deepEqual(groups('attributes', all), {
    records: [
      'DeviceAttributeObservations',
      'DeviceDetailsPanel',
      'DeviceAttachmentsPanel',
      'DeviceMetadataPanel',
    ],
    logs: ['DiagnosticsLevelsPanel', 'DeviceLogStreamPanel'],
  })
  assert.deepEqual(
    groups('attributes', (capability) => capability === 'endpoint.update.read')
      .logs,
    ['DiagnosticsLevelsPanel'],
  )
  assert.deepEqual(
    groups('attributes', (capability) => capability === 'diagnostics.manage')
      .logs,
    ['DeviceLogStreamPanel'],
  )
  assert.deepEqual(groups('attributes', none), {
    records: ['DeviceAttributeObservations'],
  })

  // A Linux device keeps only its own panels, grouped where a tab has several.
  workspace.device.platform = 'linux'
  assert.deepEqual(groups('software', all), {
    installed: ['InventorySection', 'InventoryHistorySection'],
  })
  assert.deepEqual(groups('configuration', all), {})
  assert.deepEqual(groups('compliance', all), {})
  assert.deepEqual(groups('activity', all), {
    commands: ['OperationsSection'],
    timeline: ['TimelineSection'],
  })
  assert.deepEqual(groups('attributes', all), {
    records: [
      'DeviceDetailsPanel',
      'DeviceAttachmentsPanel',
      'DeviceMetadataPanel',
    ],
  })
})

test('sorting a fleet by name reuses collation across comparisons', (t) => {
  const [row] = unifiedRows()
  const rows = Array.from({ length: 2000 }, (_, i) => ({
    ...row,
    name: i % 2 ? 'alpha' : 'Zulu',
    agent: { logicalName: i % 4 < 2 ? 'West' : 'East' },
  }))
  const compare = t.mock.method(String.prototype, 'localeCompare')
  const sorted = allDevicesModel.sortAllDevices(rows, 'name', 'asc')
  const configured = compare.mock.calls.filter(
    (call) => call.arguments[2] !== undefined,
  ).length
  compare.mock.restore()
  assert.equal(configured, 0)
  assert.equal(sorted[0].name, 'alpha')
  assert.equal(sorted[0].agent.logicalName, 'East')
  assert.equal(sorted.at(-1).name, 'Zulu')
  assert.equal(sorted.at(-1).agent.logicalName, 'West')
})

test('device activity reads one matching target for each of 50 full operations', async (t) => {
  let requests = 0
  let rows = 0
  const targets = Array.from({ length: 255 }, (_, i) => ({
    endpointId: String(i),
  }))
  targets.push({ endpointId: testDeviceId })
  t.mock.method(
    detailShared.operationsApi,
    'getOperation',
    async (_, filters) => {
      requests++
      const matches = targets.filter(
        (item) => !filters.search || item.endpointId === filters.search,
      )
      const offset = Number(filters.cursor ?? 0)
      const page = matches.slice(offset, offset + 50)
      rows += page.length
      return {
        targets: page,
        nextCursor: offset + 50 < matches.length ? String(offset + 50) : null,
      }
    },
  )
  const result = await Promise.all(
    Array.from({ length: 50 }, (_, i) =>
      detailShared.loadOperationForDevice(String(i), testDeviceId),
    ),
  )
  assert.ok(result.every((row) => row.targets[0].endpointId === testDeviceId))
  assert.deepEqual({ requests, rows }, { requests: 50, rows: 50 })
})

test('a field that determines device access is read-only beside an editable field', async (t) => {
  const render = mountRecordPanel(t, DeviceDetailsPanel, {
    deviceId: testDeviceId,
    canManage: true,
    client: {
      read: async () => ({
        deviceId: testDeviceId,
        readOnlyFields: ['department', 'tags'],
        details: { department: 'Office', location: 'Leeds', tags: ['loan'] },
        appleBusiness: { state: 'not_configured' },
      }),
    },
  })
  await settleRead()
  const input = (value) =>
    findElement(
      render(),
      (node) => tagOf(node) === 'input' && node.props.value === value,
    )
  assert.equal(input('Office').props.readOnly, true)
  assert.ok(!input('Leeds').props.readOnly)
  const markup = renderRoutedMarkup(render())
  assert.match(markup, /fleet-wide access/)
  assert.doesNotMatch(markup, /Add a tag/)
})

test('filter edits keep only source depths that still describe the same read', () => {
  const query = 'search=first&agentPages=2&mdmPages=3&adePages=4&devicePage=2'
  const common = { sort: 'createdAt', direction: 'desc' }
  const update = (view, patch) =>
    fleetFiltersToSearchParams(
      { ...common, ...patch },
      new URLSearchParams(view + query),
    )
  const local = update('view=triage&', { search: 'second' })
  assert.equal(local.get('agentPages'), '2')
  assert.equal(local.get('mdmPages'), '3')
  assert.equal(local.has('devicePage'), false)
  const remote = update('', { search: 'second' })
  for (const key of ['agentPages', 'mdmPages', 'adePages', 'devicePage'])
    assert.equal(remote.has(key), false)
  const retired = update('view=triage&', { retired: true })
  assert.equal(retired.has('agentPages'), false)
  assert.equal(retired.has('mdmPages'), false)
})

test('Fleet refresh ignores the previous ADE depth until the router commits its replacement', async (t) => {
  const ade = adeRecord('QUNUSVZF', 'ACTIVE', 'Mac mini')
  const cursors = []
  let navigator
  let navigate
  const render = mountReadPage(
    t,
    FleetPage,
    '/devices',
    {},
    async (request) => {
      const [path, query] = request.split('?')
      if (path === '/api/v1/devices') return defaultFleetPage([])
      if (path === '/api/v1/mdm/enrolments')
        return Response.json({ enrolments: [fleetPhone()], nextCursor: null })
      if (path !== '/api/v1/mdm/ade-devices')
        return new Response(null, { status: 404 })
      const cursor = new URLSearchParams(query).get('cursor')
      cursors.push(cursor)
      return Response.json({
        status: cursor === null ? 'observed' : 'no-token',
        asOf: testTime,
        sync: { status: 'unknown', startedAt: null, completedAt: null },
        devices: cursor === null ? [ade] : [],
        nextCursor: cursor === null ? ade.id : null,
      })
    },
    '',
    (visit, router) => {
      navigate = visit
      navigator = router
    },
  )
  await settleRead()
  clickLabel(render(), 'Load more ADE records')
  await settleRead()
  const unavailable = renderRoutedMarkup(render())
  assert.doesNotMatch(unavailable, /Load more ADE records|QUNUSVZF/)
  assert.match(unavailable, /devices\/enrolments\//)
  assert.deepEqual(cursors, [null, ade.id])

  // The fresh page can arrive before React Router applies the replacement URL.
  let replacement
  navigator.replace = ({ search }) => {
    replacement = search
  }
  clickLabel(render().props.toolbarActions, 'Refresh')
  render()
  assert.ok(replacement !== undefined)
  assert.equal(new URLSearchParams(replacement).has('adePages'), false)
  await settleRead()
  render()
  await settleRead()
  assert.deepEqual(
    cursors,
    [null, ade.id, null],
    'refresh must not replay the lost continuation',
  )
  navigate(replacement, 'REPLACE')
  const refreshed = renderRoutedMarkup(render())
  assert.match(refreshed, /Load more ADE records/)
  assert.match(refreshed, /QUNUSVZF/)
  // Genuine back/forward navigation still restores a deliberately deep view.
  navigate('?adePages=2', 'POP')
  render()
  await settleRead()
  assert.deepEqual(cursors, [null, ade.id, null, ade.id])
  assert.doesNotMatch(
    renderRoutedMarkup(render()),
    /Load more ADE records|QUNUSVZF/,
  )
})
