import assert from 'node:assert/strict'
import { resolveObjectURL } from 'node:buffer'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { setImmediate } from 'node:timers/promises'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import { registerBaselineTests } from './baseline-editor-tests.mjs'
import { registerProfileBaselineTests } from './profile-baseline-editor-tests.mjs'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/mdm-profiles/mdm-profiles-api.ts',
)
const { MDMProfilesPage } = await server.ssrLoadModule(
  '/src/features/mdm-profiles/MDMProfilesPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { PPPCEntryFields } = await server.ssrLoadModule(
  '/src/features/mdm-profiles/PPPCEditor.tsx',
)
const { pppcDefaults, pppcFields, pppcServices, pppcErrors } =
  await server.ssrLoadModule('/src/features/mdm-profiles/pppc-form.ts')
const {
  fileVaultDefaults,
  fileVaultErrors,
  fileVaultPayload,
  fileVaultValues,
} = await server.ssrLoadModule('/src/features/mdm-profiles/filevault-form.ts')
const { FileVaultFields } = await server.ssrLoadModule(
  '/src/features/mdm-profiles/FileVaultFields.tsx',
)

const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const refusal = await server.ssrLoadModule(
  '/src/features/mdm-profiles/profile-refusal.ts',
)

const sysextForm = await server.ssrLoadModule(
  '/src/features/mdm-profiles/sysext-form.ts',
)
const generated = JSON.parse(
  await readFile(
    new URL(
      '../../../e2e/fixtures/pppc-editor-descriptor.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const sysextGenerated = JSON.parse(
  await readFile(
    new URL(
      '../../../e2e/fixtures/sysext-editor-descriptor.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const baselineModules = await Promise.all([
  server.ssrLoadModule('/src/features/mdm-profiles/baseline-form.ts'),
  server.ssrLoadModule('/src/features/mdm-profiles/BaselineFields.tsx'),
  server.ssrLoadModule(
    '/src/features/mdm-profiles/BaselineDeclarationEditor.tsx',
  ),
])
const profileBaselineModules = await Promise.all([
  server.ssrLoadModule('/src/features/mdm-profiles/profile-baseline-form.ts'),
  server.ssrLoadModule('/src/features/mdm-profiles/ProfileBaselineEditor.tsx'),
])
registerProfileBaselineTests(
  profileBaselineModules,
  baselineModules[1],
  api,
  MDMProfilesPage,
  CapabilityProvider,
)
test.after(() => server.close())

// Exercise the page's public child-component callbacks and returned controls.
// This uses the same hook harness approach as the fleet component tests, without
// a browser server or access to the page's private state.
function profilesPageBoundary(component = MDMProfilesPage) {
  const slots = []
  let cursor = 0
  // The latest render's effects; the boundary runs none unless a test asks.
  let effects = []
  const authority = {
    role: 'owner',
    ownerAuthority: true,
    administrativeAuthority: true,
    deviceGroupScoped: false,
    sessionIdentity: {},
    hasCapability: () => true,
  }
  const evidenceMarkup = (node) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            ...authority,
            capabilities: [
              'operations.read',
              'fleet.read',
              'device-groups.read',
            ],
          },
          node,
        ),
      ),
    )
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const render = () => {
    cursor = 0
    effects = []
    const previous = internals.H
    internals.H = {
      useContext: () => authority,
      // The page's effects read the network; run() starts them on request.
      useEffect(effect) {
        effects.push(effect)
      },
      useCallback: (callback) => callback,
      useLayoutEffect(effect) {
        effects.push(effect)
      },
      useRef(initial) {
        const index = cursor++
        slots[index] ??= { current: initial }
        return slots[index]
      },
      useState(initial) {
        const index = cursor++
        if (!(index in slots)) slots[index] = initial
        return [
          slots[index],
          (value) => {
            slots[index] =
              typeof value === 'function' ? value(slots[index]) : value
          },
        ]
      },
    }
    try {
      return component()
    } finally {
      internals.H = previous
    }
  }
  const nodes = (node) =>
    node == null || typeof node !== 'object'
      ? []
      : [
          node,
          ...React.Children.toArray(node.props?.children).flatMap(nodes),
          // ListPage carries its toolbar controls in props, not children.
          ...React.Children.toArray(node.props?.filters).flatMap(nodes),
          ...React.Children.toArray(node.props?.toolbarActions).flatMap(nodes),
        ]
  const find = (predicate) => {
    const result = nodes(render()).find(predicate)
    assert.ok(result, 'public component boundary exists')
    return result
  }
  const history = () =>
    find((node) => node.props?.caption === 'Delivery history').props
  return {
    // Starts the effects of the latest render, as React would after a commit.
    runEffects: () => {
      render()
      return effects.map((effect) => effect())
    },
    deliveryIds: () => history().rows.map((row) => row.delivery.displayName),
    deliveryStates: () => {
      const { columns, rows } = history()
      const state = columns.find((column) => column.key === 'state')
      return rows.map((row) => evidenceMarkup(state.render(row)))
    },
    deliveryActions: () => {
      const { columns, rows } = history()
      const actions = columns.find((column) => column.key === 'actions')
      return rows.map((row) => renderToStaticMarkup(actions.render(row)))
    },
    find,
    editor: (name) => find((node) => node.type?.name === name).props,
    baseline: (kind) =>
      find(
        (node) =>
          node.type?.name === 'BaselineDeclarationEditor' &&
          node.props.kind === kind,
      ).props,
    profileBaseline: (kind) =>
      find(
        (node) =>
          node.type?.name === 'ProfileBaselineEditor' &&
          node.props.kind === kind,
      ).props,
    control: (label) =>
      find(
        (node) =>
          React.Children.toArray(node.props?.children)
            .filter((child) => typeof child === 'string')
            .join('') === label,
      ).props,
    // The delivery history is a Table whose Actions cells render on demand.
    deliveryAction: (label) => {
      const table = find(
        (node) => node.props?.caption === 'Delivery history',
      ).props
      const actions = table.columns.find((column) => column.key === 'actions')
      for (const row of table.rows)
        for (const node of nodes(actions.render(row)))
          if (
            React.Children.toArray(node.props?.children)
              .filter((child) => typeof child === 'string')
              .join('') === label
          )
            return node.props
      assert.fail(`no delivery action ${label}`)
    },
    enrolment: () =>
      find((node) => node.type?.name === 'ProfileImportTarget').props,
    importDialog: () =>
      find((node) => node.props?.title === 'Import profile').props,
    fileInput: () => find((node) => node.props?.type === 'file').props,
    uploadOutcome: () =>
      evidenceMarkup(
        nodes(render()).find((node) => node.props?.role === 'status') ?? null,
      ),
    alert: () => find((node) => node.props?.role === 'alert').props.children,
  }
}

for (const outcome of ['success', 'failure', 'cancellation']) {
  test(
    `overlapping editor ${outcome} keeps shared controls locked until the other editor settles`,
    { timeout: 5000 },
    async () => {
      const page = profilesPageBoundary()
      page
        .enrolment()
        .onChange({ kind: 'device', name: 'Device', enrolmentId: id })
      const privacy = page.editor('PPPCEditor')
      const fileVault = page.editor('FileVaultEditor')
      const systemExtensions = page.editor('SystemExtensionsEditor')
      const controls = [
        'Refresh delivery history',
        'New privacy policy',
        'New FileVault policy',
        'New system extensions policy',
      ]
      const assertLocked = (expected) => {
        assert.equal(page.enrolment().disabled, expected)
        for (const label of controls)
          assert.equal(page.control(label).disabled, expected, label)
        assert.equal(page.editor('SystemExtensionsEditor').disabled, expected)
      }
      assertLocked(false)
      privacy.onBusyChange(true)
      fileVault.onBusyChange(true)
      assertLocked(true)

      // A completion, failed request, or PPPC cleanup reports false at the same
      // public boundary. None is allowed to clear FileVault's pending operation.
      if (outcome === 'success') {
        await respond(
          historyRequest,
          { deliveries: [delivery()] },
          privacy.onSaved,
        )
        assert.ok(page.deliveryAction('Edit privacy policy'))
      } else if (outcome === 'failure') {
        privacy.onError('Privacy request failed; FileVault is still pending.')
        assert.equal(
          page.alert(),
          'Privacy request failed; FileVault is still pending.',
        )
      }
      privacy.onBusyChange(false)
      if (outcome === 'cancellation') privacy.onBusyChange(false)
      assertLocked(true)
      fileVault.onBusyChange(false)
      assertLocked(false)
      if (outcome === 'success')
        assert.ok(page.deliveryAction('Edit privacy policy'))
      if (outcome === 'failure')
        assert.equal(
          page.alert(),
          'Privacy request failed; FileVault is still pending.',
        )

      // The reverse completion order must also preserve privacy's lock.
      privacy.onBusyChange(true)
      fileVault.onBusyChange(true)
      fileVault.onBusyChange(false)
      assertLocked(true)
      privacy.onBusyChange(false)
      assertLocked(false)

      // The third editor has its own operation state and cannot be cleared by
      // an idle sibling cleanup notification.
      systemExtensions.onBusyChange(true)
      privacy.onBusyChange(false)
      fileVault.onBusyChange(false)
      assert.equal(page.enrolment().disabled, true)
      assert.equal(page.editor('PPPCEditor').disabled, true)
      systemExtensions.onBusyChange(false)
      assertLocked(false)
    },
  )
}
test('an older automatic delivery read never replaces a newer explicit refresh', async () => {
  const page = profilesPageBoundary()
  page.enrolment().onChange({ kind: 'device', name: 'Device', enrolmentId: id })
  const pending = []
  const oldFetch = globalThis.fetch
  const oldDocument = globalThis.document
  const oldWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = () => new Promise((resolve) => pending.push(resolve))
  const answer = (index, name) =>
    pending[index](
      new Response(
        JSON.stringify({ deliveries: [{ ...delivery(), displayName: name }] }),
        { status: 200 },
      ),
    )
  try {
    // Selecting the device starts the automatic read; a policy save then
    // runs an explicit refresh before the automatic read has settled.
    page.runEffects()
    const refresh = page.editor('PPPCEditor').onSaved()
    assert.equal(pending.length, 2)
    answer(1, 'Refreshed')
    await refresh
    assert.deepEqual(page.deliveryIds(), ['Refreshed'])
    answer(0, 'Stale')
    await new Promise((resolve) => setTimeout(resolve, 10))
    assert.deepEqual(page.deliveryIds(), ['Refreshed'])
  } finally {
    globalThis.fetch = oldFetch
    globalThis.document = oldDocument
    globalThis.window = oldWindow
  }
})

const sysextSchema = () => ({
  ...sysextGenerated,
  target: {
    OS: 'macOS',
    OSVersion: '15.0',
    Channel: 'device',
    Enrollment: 'device',
    Scope: 'system',
  },
  fields: sysextGenerated.fields.map((field) => ({
    ...field,
    available: true,
  })),
})
test('profile-baseline busy state locks every sibling and shared control independently', () => {
  const page = profilesPageBoundary()
  page.enrolment().onChange({
    kind: 'device',
    name: 'Device',
    enrolmentId: '11111111-1111-4111-8111-111111111111',
  })
  page.profileBaseline('firewall').onBusyChange(true)
  page.profileBaseline('notifications').onBusyChange(true)
  page.profileBaseline('firewall').onBusyChange(false)
  assert.equal(page.enrolment().disabled, true)
  assert.equal(page.control('New firewall profile').disabled, true)
  for (const name of [
    'PPPCEditor',
    'FileVaultEditor',
    'SystemExtensionsEditor',
  ])
    assert.equal(page.editor(name).disabled, true)
  for (const kind of ['passcode', 'diskmanagement', 'background_tasks'])
    assert.equal(page.baseline(kind).disabled, true)
  page.profileBaseline('notifications').onBusyChange(false)
  assert.equal(page.enrolment().disabled, false)
})

const id = '11111111-1111-4111-8111-111111111111'
registerBaselineTests(
  baselineModules,
  profilesPageBoundary,
  respond,
  id,
  MDMProfilesPage,
  CapabilityProvider,
  api,
)
const schema = () => ({
  ...generated,
  target: {
    OS: 'macOS',
    OSVersion: '15.0',
    Channel: 'device',
    Enrollment: 'supervised',
    Scope: 'system',
  },
  fields: generated.fields.map((field) => ({ ...field, available: true })),
})
const delivery = () => ({
  id,
  documentId: id,
  profileId: id,
  profileIdentifier: 'com.example.pppc',
  profileUuid: id,
  displayName: 'Privacy',
  payloadTypes: [generated.payloadType],
  commandUuid: id,
  source: 'editor_pppc',
  requestedAt: '2026-09-22T00:00:00Z',
  assignmentId: id,
  generation: 1,
  selectedRoute: 'imperative',
  transitionState: 'imperative_apply_pending',
})
const saved = () => ({
  document: {
    id,
    revisionId: id,
    profileId: id,
    enrolmentId: id,
    profileIdentifier: 'com.example.pppc',
    profileUuid: id,
    payloadUuid: id,
    displayName: 'Privacy',
    payload: { Services: { AddressBook: [{ Identifier: 'com.example.app' }] } },
  },
  assignment: delivery(),
})

const schemaRequest = {
  url: `/api/v1/mdm/profile-editors/pppc/schema?enrolmentId=${id}`,
  method: 'GET',
}
const saveRequest = { url: '/api/v1/mdm/profile-editors/pppc', method: 'POST' }
const historyRequest = {
  url: `/api/v1/mdm/profiles/enrolments/${id}`,
  method: 'GET',
}
const documentRequest = {
  url: `/api/v1/mdm/profile-editors/pppc/${id}`,
  method: 'GET',
}

async function respond(expected, value, action, status = 200) {
  const oldFetch = globalThis.fetch
  const oldDocument = globalThis.document
  const oldWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = async (url, init) => {
    assert.equal(url, expected.url)
    assert.equal(init.method ?? 'GET', expected.method)
    assert.equal(init.headers['X-CSRF-Token'], 'fixture-csrf')
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.redirect, 'error')
    if (init.method !== 'POST')
      assert.equal(init.headers['Content-Type'], undefined)
    if (expected.body !== undefined) {
      assert.deepEqual(JSON.parse(init.body), expected.body)
      assert.equal(init.headers['Content-Type'], 'application/json')
      if ('failedCommandUuid' in expected.body)
        assert.equal(init.headers['Idempotency-Key'], undefined)
      else if (expected.key === undefined)
        assert.match(init.headers['Idempotency-Key'], /^[a-f\d-]{36}$/)
      else assert.equal(init.headers['Idempotency-Key'], expected.key)
      assert.equal(init.headers.Origin, 'https://console.example')
      assert.equal(init.headers['Sec-Fetch-Site'], 'same-origin')
      assert.equal(init.headers['Sec-Fetch-Mode'], 'cors')
    }
    return new Response(value === null ? null : JSON.stringify(value), {
      status,
    })
  }
  try {
    return await action()
  } finally {
    globalThis.fetch = oldFetch
    globalThis.document = oldDocument
    globalThis.window = oldWindow
  }
}

test('untargeted import opens the saved profile for group assignment', async () => {
  const page = profilesPageBoundary()
  const open = page.control('Import profile')
  assert.equal(open.disabled, false)
  open.onClick()
  assert.equal(page.importDialog().open, true)
  assert.equal(page.importDialog().submitDisabled, true)
  page.fileInput().onChange({
    target: { files: [new File(['profile'], 'fixture.mobileconfig')] },
  })
  assert.equal(page.importDialog().submitDisabled, false)
  await respond(
    {
      ...saveRequest,
      url: '/api/v1/mdm/profiles',
      body: { profile: 'cHJvZmlsZQ==' },
    },
    { profileId: id },
    () => page.importDialog().onSubmit(),
    201,
  )
  assert.equal(page.importDialog().open, false)
  assert.equal(
    page.control('Open profile to assign groups').href,
    `/library/configuration/profile/${id}`,
  )
})

test('group profile import tells the operator when priority is missing', async () => {
  const page = profilesPageBoundary()
  page.control('Import profile').onClick()
  page.enrolment().onChange({ kind: 'group', name: 'Test group', groupId: id })
  page.fileInput().onChange({
    target: { files: [new File(['profile'], 'fixture.mobileconfig')] },
  })
  await respond(
    { url: '/api/v1/mdm/layer-assignments', method: 'POST' },
    { error: 'invalid-state', cause: 'group-priority-unset' },
    () => page.importDialog().onSubmit(),
    409,
  )
  assert.equal(page.importDialog().open, true)
  assert.match(page.importDialog().error, /This group has no layer priority/u)
})

test('group profile import explains a changed-bytes UUID refusal', async () => {
  const page = profilesPageBoundary()
  page.control('Import profile').onClick()
  page.enrolment().onChange({ kind: 'group', name: 'Test group', groupId: id })
  page.fileInput().onChange({
    target: { files: [new File(['profile'], 'fixture.mobileconfig')] },
  })
  await respond(
    { url: '/api/v1/mdm/layer-assignments', method: 'POST' },
    { error: 'invalid-state', cause: 'profile-uuid-reused' },
    () => page.importDialog().onSubmit(),
    409,
  )
  assert.equal(page.importDialog().open, true)
  assert.match(page.importDialog().error, /fresh PayloadUUID/u)
})

test('a group assignment from Git carries its ownership into the console list', async () => {
  const ownership = {
    state: 'code-owned',
    resourceKey: 'office-wifi',
    sourceRevision: 'a'.repeat(40),
    bundleDigest: 'b'.repeat(64),
    receiptId: id,
    tokenId: id,
    lastApply: '2026-12-22T00:00:00Z',
    drift: 'in-sync',
    version: 1,
  }
  const assignment = {
    assignmentId: id,
    groupId: id,
    groupName: 'Office',
    displayName: 'Office Wi-Fi',
    currentRevision: 1,
  }
  const request = { url: '/api/v1/mdm/layer-assignments', method: 'GET' }
  const page = await respond(
    request,
    {
      items: [
        { ...assignment, ownership },
        { ...assignment, ownership: null },
      ],
      nextCursor: null,
    },
    () => api.listGroupAssignments(null),
  )
  assert.deepEqual(
    page.items.map((item) => item.ownership),
    [ownership, null],
  )
  await assert.rejects(
    respond(request, { items: [assignment], nextCursor: null }, () =>
      api.listGroupAssignments(null),
    ),
  )
})

test('group delivery retries the exact failed attempt and keeps its refusal evidence', async () => {
  const actionId = '22222222-2222-4222-8222-222222222222'
  const failedCommandUuid = '33333333-3333-4333-8333-333333333333'
  const issue = {
    actionId,
    failedCommandUuid,
    profileIdentifier: 'app.example.profile',
    action: 'declarative_apply',
    state: 'parked',
    status: 'Error',
    errorCode: 12021,
    observedAt: '2026-09-22T00:00:00Z',
  }
  const page = await respond(
    { url: `/api/v1/mdm/layer-assignments/${id}/members`, method: 'GET' },
    {
      assignmentId: id,
      nextCursor: null,
      items: [
        {
          enrolmentId: id,
          deviceName: null,
          membership: 'member',
          state: 'parked',
          selectedRoute: 'declarative',
          updatedAt: issue.observedAt,
          issue,
        },
      ],
    },
    () => api.listGroupAssignmentMembers(id, null),
  )
  assert.deepEqual(page.items[0].issue, issue)
  await respond(
    {
      url: `/api/v1/mdm/profiles/enrolments/${id}/delivery-actions/${actionId}/retry`,
      method: 'POST',
      body: { failedCommandUuid },
    },
    null,
    () => api.retryProfileDelivery(id, page.items[0].issue),
    202,
  )
  await assert.rejects(
    () => api.retryProfileDelivery(id, { ...issue, state: 'pending' }),
    (error) => error.cause?.kind === 'invalid-response',
  )
})

for (const [reason, advice] of [
  ['profile-uuid-reused', /Rejected.*PayloadUUID/u],
  ['profile-invalid-for-target', /Rejected.*device.*supported/u],
  ['interactive-profile-overlap', /Rejected.*interactive offer.*confirm/u],
]) {
  test(`profile delivery and group members keep the ${reason} rejection reason`, async () => {
    const rejected = {
      state: 'rejected',
      rejectionReason: reason,
    }
    const page = profilesPageBoundary()
    page
      .enrolment()
      .onChange({ kind: 'device', name: 'Device', enrolmentId: id })
    await respond(
      historyRequest,
      {
        deliveries: [
          {
            ...delivery(),
            layerAssignmentId: id,
            layerRevision: 2,
            ...rejected,
          },
        ],
      },
      () => page.editor('PPPCEditor').onSaved(),
    )
    assert.match(page.deliveryStates()[0], advice)

    const member = {
      enrolmentId: id,
      deviceName: null,
      membership: 'member',
      selectedRoute: null,
      updatedAt: null,
      ...rejected,
    }
    const request = {
      url: `/api/v1/mdm/layer-assignments/${id}/members`,
      method: 'GET',
    }
    const read = (item) =>
      respond(
        request,
        { assignmentId: id, nextCursor: null, items: [item] },
        () => api.listGroupAssignmentMembers(id, null),
      )
    assert.deepEqual((await read(member)).items, [member])
    await assert.rejects(
      () => read({ ...member, state: 'evaluation_pending' }),
      (error) => error.cause?.kind === 'invalid-response',
    )
  })
}

test('delivery history keeps other profiles visible and names a withheld PPPC conflict', async () => {
  const first = '22222222-2222-4222-8222-222222222222'
  const second = '33333333-3333-4333-8333-333333333333'
  const claim = (assignmentId, revision) => ({
    assignmentId,
    revision,
    authoringKind: 'profile',
    selectorKind: 'device',
    selectorId: id,
    selectorRevision: null,
    groupPriority: null,
  })
  const key = `pppc/SystemPolicyDownloadsFolder/bundleID/com.example.app/${'a'.repeat(64)}`
  const withheld = {
    id: null,
    profileId: id,
    profileIdentifier: 'com.example.pppc',
    profileUuid: id,
    displayName: 'Privacy upload',
    payloadTypes: [generated.payloadType],
    commandUuid: null,
    source: 'raw_upload',
    requestedAt: '2026-09-22T00:00:00Z',
    state: 'evaluation_withheld',
    layerAssignmentId: id,
    layerRevision: 1,
    layerConflict: { key, claimants: [claim(first, 2), claim(second, 1)] },
  }
  const page = profilesPageBoundary()
  page.enrolment().onChange({ kind: 'device', name: 'Device', enrolmentId: id })
  await respond(historyRequest, { deliveries: [delivery(), withheld] }, () =>
    page.editor('PPPCEditor').onSaved(),
  )
  assert.deepEqual(page.deliveryIds(), ['Privacy', 'Privacy upload'])
  const [ordinaryState, withheldState] = page.deliveryStates()
  assert.ok(!ordinaryState.includes(key))
  assert.match(
    withheldState,
    new RegExp(`href="/devices/enrolments/${id}"[^>]*>Device</a>`, 'u'),
  )
  for (const text of [
    'evaluation_withheld',
    key,
    first,
    'Assignment revision 2',
    second,
    'Assignment revision 1',
  ])
    assert.ok(withheldState.includes(text), `withheld readback shows ${text}`)

  for (const mutate of [
    (row) => {
      row.unexpected = true
    },
    (row) => {
      row.layerConflict = null
    },
    (row) => {
      row.layerConflict.unexpected = true
    },
    (row) => {
      row.layerConflict.claimants[0].unexpected = true
    },
    (row) => {
      row.layerConflict.claimants[0].assignmentId = 'not-a-uuid'
    },
    (row) => {
      row.layerConflict.claimants[0].revision = 0
    },
    (row) => {
      delete row.layerConflict.claimants[0].selectorRevision
    },
  ]) {
    const bad = structuredClone(withheld)
    mutate(bad)
    await assert.rejects(
      () =>
        respond(historyRequest, { deliveries: [delivery(), bad] }, () =>
          api.listMDMProfileDeliveries(id),
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('delivery history offers a download only for the eligible dispatched revision', async () => {
  const dispatchId = '22222222-2222-4222-8222-222222222222'
  const otherProfile = '33333333-3333-4333-8333-333333333333'
  const sent = {
    ...delivery(),
    id: dispatchId,
    sentAt: '2026-09-22T00:00:00Z',
    downloadAvailable: true,
  }
  const pending = { ...delivery(), profileId: otherProfile }
  const page = profilesPageBoundary()
  page.enrolment().onChange({ kind: 'device', name: 'Device', enrolmentId: id })
  await respond(historyRequest, { deliveries: [pending, sent] }, () =>
    page.editor('PPPCEditor').onSaved(),
  )
  const [pendingAction, dispatchedAction] = page.deliveryActions()
  assert.doesNotMatch(pendingAction, /Download \.mobileconfig/)
  assert.match(dispatchedAction, /Download \.mobileconfig/)
  const findInEditor = page.editor('PPPCEditor').downloadForProfile
  assert.equal(findInEditor(otherProfile), undefined)
  assert.equal(findInEditor(sent.profileId), dispatchId)
})

test('library delivery history reads only well-formed assignment downloads for the selected enrolment', async () => {
  const assignment = {
    assignmentId: '22222222-2222-4222-8222-222222222222',
    revision: 2,
    profileId: '33333333-3333-4333-8333-333333333333',
    displayName: 'Fixture assignment retry',
  }
  const otherEnrolment = '44444444-4444-4444-8444-444444444444'
  const page = profilesPageBoundary()
  const assignmentFiles = () =>
    page.find((node) => node.type?.name === 'AssignmentProfileDownloads').props
  const delivered = { ...delivery(), source: 'patcher_publication' }
  const response = {
    deliveries: [delivered],
    assignmentDownloads: [assignment],
  }
  page.enrolment().onChange({ kind: 'device', name: 'Device', enrolmentId: id })
  await respond(historyRequest, response, async () => {
    page.control('Refresh delivery history').onClick()
    await setImmediate()
  })
  assert.deepEqual(page.deliveryIds(), [delivered.displayName])
  assert.deepEqual(assignmentFiles().files, [assignment])
  assert.equal(assignmentFiles().enrolmentId, id)

  page.enrolment().onChange({
    kind: 'device',
    name: 'Other device',
    enrolmentId: otherEnrolment,
  })
  assert.deepEqual(assignmentFiles().files, [])

  for (const invalid of [
    null,
    [{ ...assignment, revision: 0 }],
    [{ ...assignment, profileId: `${assignment.profileId}/mobileconfig` }],
    [{ ...assignment, url: '/elsewhere' }],
  ]) {
    await assert.rejects(
      () =>
        respond(
          historyRequest,
          { ...response, assignmentDownloads: invalid },
          () => api.listMDMProfileDeliveryHistory(id),
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('profile download carries only scoped IDs and saves the received bytes with a safe name', async () => {
  const original = new Uint8Array([0x3c, 0x20, 0x0a, 0x0a])
  const oldFetch = globalThis.fetch
  const oldDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  const filename = 'profile-Fixture-Privacy.mobileconfig'
  let disposition = `attachment; filename="${filename}"`
  let status = 200
  let expected = `/api/v1/mdm/profiles/enrolments/${id}/deliveries/${id}/mobileconfig`
  globalThis.fetch = async (url, options) => {
    assert.equal(url, expected)
    assert.equal(options.credentials, 'same-origin')
    assert.equal(options.redirect, 'error')
    assert.equal(options.headers['X-CSRF-Token'], 'fixture-csrf')
    return new Response(original, {
      status,
      headers: {
        'Content-Type': 'application/x-apple-aspen-config',
        'Content-Disposition': disposition,
      },
    })
  }
  try {
    const profile = await api.downloadMDMProfileDelivery(id, id)
    assert.equal(profile.filename, filename)
    assert.deepEqual(
      new Uint8Array(await profile.bytes.arrayBuffer()),
      original,
    )
    const extended = `attachment; filename="${filename}"; filename*=UTF-8''`
    const localised = 'profile-Impostazioni-Rete-Pubblicà.mobileconfig'
    disposition = extended + encodeURIComponent(localised)
    assert.equal(
      (await api.downloadMDMProfileDelivery(id, id)).filename,
      localised,
    )
    for (const unsafe of [
      'attachment; filename="../fixture.mobileconfig"',
      extended + 'profile-%2Ffixture.mobileconfig',
      extended + 'profile-%0D%0Afixture.mobileconfig',
      extended + 'profile-%FF.mobileconfig',
    ]) {
      disposition = unsafe
      await assert.rejects(
        () => api.downloadMDMProfileDelivery(id, id),
        (error) => error.cause?.kind === 'invalid-response',
      )
    }
    status = 404
    await assert.rejects(() => api.downloadMDMProfileDelivery(id, id))

    expected = `/api/v1/mdm/profiles/revisions/${id}/mobileconfig`
    disposition = `attachment; filename="${filename}"`
    status = 200
    const saved = await api.downloadMDMSavedProfile(id)
    assert.equal(saved.filename, filename)
    assert.deepEqual(new Uint8Array(await saved.bytes.arrayBuffer()), original)
    await assert.rejects(() =>
      api.downloadMDMSavedProfile(`${id}?variant=signed`),
    )
  } finally {
    globalThis.fetch = oldFetch
    globalThis.document = oldDocument
  }
})

test('a device upload shows the outcome of its exact layer revision', async () => {
  const assignment = '22222222-2222-4222-8222-222222222222'
  const conflictingAssignment = '33333333-3333-4333-8333-333333333333'
  const receipt = {
    id: null,
    profileId: id,
    profileIdentifier: 'com.example.fixture',
    profileUuid: id,
    displayName: 'Fixture profile',
    payloadTypes: [generated.payloadType],
    commandUuid: null,
    source: 'raw_upload',
    requestedAt: '2026-09-22T00:00:00Z',
    state: 'evaluation_pending',
    layerAssignmentId: assignment,
    layerRevision: 2,
  }
  const selected = { ...receipt, state: 'evaluation_selected' }
  const older = { ...selected, layerRevision: 1 }
  const other = { ...selected, layerAssignmentId: conflictingAssignment }
  const key = `pppc/AddressBook/bundleID/com.example.app/${'a'.repeat(64)}`
  const claim = (assignmentId, revision) => ({
    assignmentId,
    revision,
    authoringKind: 'profile',
    selectorKind: 'device',
    selectorId: id,
    selectorRevision: null,
    groupPriority: null,
  })
  const withheld = {
    ...receipt,
    state: 'evaluation_withheld',
    layerConflict: {
      key,
      claimants: [claim(assignment, 2), claim(conflictingAssignment, 1)],
    },
  }
  const groups = [
    [id, 'Engineering'],
    [conflictingAssignment, 'Support'],
  ].map(([groupId, name]) => ({
    id: groupId,
    name,
    ownership: null,
    description: null,
    kind: 'static',
    currentRevision: 1,
    memberCount: 1,
    endpointCount: 1,
    createdAt: receipt.requestedAt,
    updatedAt: receipt.requestedAt,
  }))
  const page = profilesPageBoundary()
  page
    .enrolment()
    .onChange({ kind: 'device', name: 'Fixture', enrolmentId: id })
  page.control('Import profile').onClick()
  page.fileInput().onChange({
    target: { files: [new File(['profile'], 'fixture.mobileconfig')] },
  })
  let reads = 0
  let history = [older, other, withheld]
  const oldFetch = globalThis.fetch
  const oldDocument = globalThis.document
  const oldWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = async (url, init) => {
    if (init.method === 'POST') {
      assert.equal(url, '/api/v1/mdm/profiles')
      assert.deepEqual(JSON.parse(init.body), {
        enrolmentId: id,
        profile: 'cHJvZmlsZQ==',
      })
      assert.equal(reads, 0, 'the upload starts before its immediate readback')
      return new Response(JSON.stringify(receipt), { status: 202 })
    }
    if (url === '/api/v1/device-groups')
      return Response.json({ items: groups, nextCursor: null })
    assert.equal(url, historyRequest.url)
    ++reads
    return history === null
      ? new Response(null, { status: 503 })
      : new Response(JSON.stringify({ deliveries: history }), { status: 200 })
  }
  const refresh = async (rows) => {
    history = rows
    page.control('Refresh delivery history').onClick()
    await setImmediate()
    return page.uploadOutcome()
  }
  try {
    await page.importDialog().onSubmit()
    assert.equal(page.importDialog().open, false)
    assert.equal(reads, 1)
    assert.ok(page.deliveryStates().some((state) => state.includes(key)))
    const blocked = page.uploadOutcome()
    assert.match(blocked, /withheld by a layer conflict/i)
    for (const text of [key, 'Assignment revision 2', 'Assignment revision 1'])
      assert.ok(blocked.includes(text), `upload outcome includes ${text}`)
    assert.match(
      blocked,
      new RegExp(`href="/devices/enrolments/${id}"[^>]*>Fixture</a>`, 'u'),
    )
    assert.doesNotMatch(
      blocked.replace(/<[^>]+>/gu, ' '),
      /selected|installed/i,
    )

    await refresh([
      {
        ...withheld,
        layerConflict: {
          key,
          claimants: withheld.layerConflict.claimants.map(
            (claimant, index) => ({
              ...claimant,
              selectorKind: 'group',
              selectorId: groups[index].id,
              selectorRevision: 1,
              groupPriority: 20,
            }),
          ),
        },
      },
    ])
    const cleanups = page.runEffects()
    await setImmediate()
    const groupConflict = page.uploadOutcome()
    for (const group of groups)
      assert.match(
        groupConflict,
        new RegExp(
          `href="/devices/groups/${group.id}"[^>]*>${group.name}</a>`,
          'u',
        ),
      )
    assert.match(groupConflict, /Group priority: 20/u)
    cleanups.forEach((cleanup) => cleanup?.())

    assert.match(await refresh([older]), /no current layer result/i)
    assert.match(await refresh([other]), /no current layer result/i)
    assert.match(await refresh([]), /no current layer result/i)
    assert.match(await refresh([receipt]), /waiting for layer evaluation/i)
    assert.match(
      await refresh([
        older,
        {
          ...receipt,
          state: 'rejected',
          rejectionReason: 'profile-invalid-for-target',
        },
      ]),
      /Rejected.*device.*supported/u,
    )
    const accepted = await refresh([selected])
    assert.match(accepted, /selected for delivery/i)
    assert.match(accepted, /installation is not confirmed/i)
    assert.ok(!accepted.includes(key))

    assert.match(await refresh(null), /last reported/i)
    assert.match(page.alert(), /delivery history could not be loaded/i)
    page.enrolment().onChange({
      kind: 'device',
      name: 'Another fixture',
      enrolmentId: conflictingAssignment,
    })
    assert.equal(page.uploadOutcome(), '')
  } finally {
    globalThis.fetch = oldFetch
    globalThis.document = oldDocument
    globalThis.window = oldWindow
  }
})

const sysextSaved = () => ({
  document: {
    ...saved().document,
    profileIdentifier: 'app.example.sysext',
    displayName: 'System extensions',
    payload: {
      AllowedSystemExtensions: { TEAMFIXTURE: ['app.example.extension'] },
      AllowUserOverrides: false,
    },
  },
  assignment: {
    ...delivery(),
    profileIdentifier: 'app.example.sysext',
    displayName: 'System extensions',
    payloadTypes: [sysextGenerated.payloadType],
    source: 'editor_sysext',
  },
})
const sysextSaveRequest = {
  url: '/api/v1/mdm/profile-editors/sysext',
  method: 'POST',
}
const sysextSchemaRequest = {
  url: `/api/v1/mdm/profile-editors/sysext/schema?enrolmentId=${id}`,
  method: 'GET',
}
const sysextDocumentRequest = {
  url: `/api/v1/mdm/profile-editors/sysext/${id}`,
  method: 'GET',
}

test('sysext history accepts truthful dedicated source and actual nullable layer delivery shape', async () => {
  const entry = {
    ...sysextSaved().assignment,
    id: null,
    commandUuid: null,
    layerAssignmentId: id,
    layerRevision: 1,
    state: 'evaluation_pending',
  }
  delete entry.assignmentId
  delete entry.generation
  delete entry.selectedRoute
  delete entry.transitionState
  const result = await respond(historyRequest, { deliveries: [entry] }, () =>
    api.listMDMProfileDeliveries(id),
  )
  assert.equal(result[0].source, 'editor_sysext')
  assert.equal(result[0].layerAssignmentId, id)
  for (const mutate of [
    (value) => {
      value.layerRevision = 1.5
    },
    (value) => {
      value.layerAssignmentId = 'not-a-uuid'
    },
    (value) => {
      value.source = 'invented_source'
    },
    (value) => {
      value.unexpected = true
    },
  ]) {
    const bad = structuredClone(entry)
    mutate(bad)
    await assert.rejects(
      () =>
        respond(historyRequest, { deliveries: [bad] }, () =>
          api.listMDMProfileDeliveries(id),
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('system-extensions editor is mounted from profiles page for ordinary operations creators', () => {
  const page = (role, ownerAuthority, capabilities) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        { role, ownerAuthority, capabilities },
        createElement(MDMProfilesPage),
      ),
    )
  for (const [role, ownerAuthority] of [
    ['owner', true],
    ['admin', false],
    ['operator', false],
  ]) {
    const markup = page(role, ownerAuthority, [
      'operations.read',
      'operations.create',
    ])
    assert.match(markup, /New system extensions policy/)
    assert.match(markup, /Load system extensions editor/)
    assert.match(markup, /System extensions policy/)
  }
  assert.doesNotMatch(
    page('auditor', false, ['operations.read']),
    /New system extensions policy/,
  )
})

test('the system extensions editor opens saved history and downloads the selected authoring revision', () =>
  assertSavedProfileDownload({
    editorName: 'SystemExtensionsEditor',
    editAction: 'Edit system extensions policy',
    fixture: sysextSaved(),
    schemaFixture: sysextSchema(),
    schemaURL: sysextSchemaRequest.url,
    documentURL: sysextDocumentRequest.url,
  }))

test('the privacy editor downloads the selected saved revision before it is dispatched', () =>
  assertSavedProfileDownload({
    editorName: 'PPPCEditor',
    editAction: 'Edit privacy policy',
    fixture: saved(),
    schemaFixture: schema(),
    schemaURL: schemaRequest.url,
    documentURL: documentRequest.url,
  }))

async function assertSavedProfileDownload({
  editorName,
  editAction,
  fixture,
  schemaFixture,
  schemaURL,
  documentURL,
}) {
  const earlier = '22222222-2222-4222-8222-222222222222'
  fixture.document.revisions = [
    {
      id: earlier,
      profileId: '33333333-3333-4333-8333-333333333333',
      displayName: 'Earlier saved profile',
      createdAt: '2026-09-22T00:00:00Z',
    },
  ]
  const page = profilesPageBoundary()
  page.enrolment().onChange({ kind: 'device', name: 'Device', enrolmentId: id })
  await respond(historyRequest, { deliveries: [fixture.assignment] }, () =>
    page.editor(editorName).onSaved(),
  )
  page.deliveryAction(editAction).onClick()
  const editorProps = page.editor(editorName)
  assert.equal(editorProps.documentId, fixture.document.id)
  const editorModule = await server.ssrLoadModule(
    `/src/features/mdm-profiles/${editorName}.tsx`,
  )
  const editor = profilesPageBoundary(() =>
    editorModule[editorName](editorProps),
  )
  const original = new Uint8Array([0x3c, 0x20, 0x0a, 0x0a])
  const filename = 'profile-Fixture-Saved.mobileconfig'
  const downloadURL = `${documentURL}/revisions/${earlier}/mobileconfig`
  const previous = {
    fetch,
    document: globalThis.document,
    window: globalThis.window,
  }
  const requests = []
  let savedFile
  globalThis.document = {
    cookie: '__Host-brewmdm-csrf=fixture-csrf',
    body: { appendChild() {} },
    createElement() {
      return {
        style: {},
        click() {
          savedFile = { blob: resolveObjectURL(this.href), name: this.download }
        },
        remove() {},
      }
    },
  }
  globalThis.window = { setTimeout: (callback) => callback() }
  globalThis.fetch = async (url, options) => {
    requests.push([url, options.headers['X-CSRF-Token']])
    switch (url) {
      case schemaURL:
        return Response.json(schemaFixture)
      case documentURL:
        return Response.json({ document: fixture.document })
      case downloadURL:
        return new Response(original, {
          headers: {
            'Content-Type': 'application/x-apple-aspen-config',
            'Content-Disposition': `attachment; filename="${filename}"`,
          },
        })
      default:
        return new Response(null, { status: 404 })
    }
  }
  try {
    editor.runEffects()
    await setImmediate()
    const action = editor.find(
      (node) =>
        node.props?.revisionId === earlier &&
        node.props?.documentId === fixture.document.id,
    )
    const download = profilesPageBoundary(() => {
      const attachment = action.type(action.props)
      return attachment.type(attachment.props)
    })
    download.control('Download saved .mobileconfig').onClick()
    await setImmediate()
    assert.deepEqual(requests, [
      [schemaURL, 'fixture-csrf'],
      [documentURL, 'fixture-csrf'],
      [downloadURL, 'fixture-csrf'],
    ])
    assert.equal(savedFile?.name, filename)
    assert.deepEqual(
      new Uint8Array(await savedFile.blob.arrayBuffer()),
      original,
    )
  } finally {
    Object.assign(globalThis, previous)
  }
}

test('sysext descriptor client parses the generated fixture and refuses malformed schema contracts', async () => {
  const good = await respond(sysextSchemaRequest, sysextSchema(), () =>
    api.getSystemExtensionsEditorSchema(id),
  )
  assert.deepEqual(good, sysextSchema())
  for (const mutate of [
    (value) => {
      value.payloadType = generated.payloadType
    },
    (value) => {
      value.fields[0].support[0].DeviceChannel = 'yes'
    },
    (value) => {
      value.fields[0].available = false
      delete value.fields[0].reason
    },
    (value) => {
      value.fields.push(value.fields[0])
    },
    (value) => {
      value.target.unexpected = true
    },
    (value) => {
      value.fields[0].unexpected = true
    },
  ]) {
    const bad = structuredClone(sysextSchema())
    mutate(bad)
    await assert.rejects(
      () =>
        respond(sysextSchemaRequest, bad, () =>
          api.getSystemExtensionsEditorSchema(id),
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('sysext save and get client validate strict envelopes source and immutable identities', async () => {
  const value = sysextSaved()
  const input = {
    enrolmentId: id,
    displayName: value.document.displayName,
    profileIdentifier: value.document.profileIdentifier,
    payload: value.document.payload,
  }
  const result = await respond(
    { ...sysextSaveRequest, body: input, key: 'sysext-fixture-key' },
    value,
    () => api.saveSystemExtensionsEditor(input, 'sysext-fixture-key'),
    202,
  )
  assert.equal(result.assignment.source, 'editor_sysext')
  assert.deepEqual(
    (
      await respond(sysextDocumentRequest, { document: value.document }, () =>
        api.getSystemExtensionsEditorDocument(id),
      )
    ).payload,
    value.document.payload,
  )
  for (const mutate of [
    (value) => {
      value.assignment.source = 'editor_pppc'
    },
    (value) => {
      value.document.enrolmentId = '22222222-2222-4222-8222-222222222222'
    },
    (value) => {
      value.assignment.documentId = '22222222-2222-4222-8222-222222222222'
    },
    (value) => {
      value.document.payload.AllowUserOverrides = 'false'
    },
    (value) => {
      value.document.payload.AllowedSystemExtensions = { TEAMFIXTURE: [true] }
    },
    (value) => {
      value.document.revisions = [{ id }]
    },
    (value) => {
      value.unexpected = true
    },
  ]) {
    const bad = sysextSaved()
    mutate(bad)
    await assert.rejects(
      () =>
        respond(
          sysextSaveRequest,
          bad,
          () => api.saveSystemExtensionsEditor(input, 'sysext-fixture-key'),
          202,
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
  await assert.rejects(
    () =>
      respond(
        sysextDocumentRequest,
        {
          document: {
            ...value.document,
            id: '22222222-2222-4222-8222-222222222222',
          },
        },
        () => api.getSystemExtensionsEditorDocument(id),
      ),
    (error) => error.cause?.kind === 'invalid-response',
  )
})

test('sysext accepted save cannot substitute different payload intent', async () => {
  const value = sysextSaved()
  const input = {
    enrolmentId: id,
    displayName: value.document.displayName,
    profileIdentifier: value.document.profileIdentifier,
    payload: structuredClone(value.document.payload),
  }
  // JSON dictionary order is not policy identity; actual values and array order are.
  const reordered = sysextSaved()
  reordered.document.payload = {
    AllowUserOverrides: false,
    AllowedSystemExtensions: { TEAMFIXTURE: ['app.example.extension'] },
  }
  await respond(
    sysextSaveRequest,
    reordered,
    () => api.saveSystemExtensionsEditor(input, 'sysext-payload-bound'),
    202,
  )
  for (const mutate of [
    (value) => {
      value.document.payload.AllowUserOverrides = true
    },
    (value) => {
      value.document.payload.AllowedSystemExtensions.TEAMFIXTURE = [
        'app.example.other-extension',
      ]
    },
    (value) => {
      delete value.document.payload.AllowedSystemExtensions
    },
  ]) {
    const substituted = sysextSaved()
    mutate(substituted)
    await assert.rejects(
      () =>
        respond(
          sysextSaveRequest,
          substituted,
          () => api.saveSystemExtensionsEditor(input, 'sysext-payload-bound'),
          202,
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('sysext transport forwards schema-shaped intent unchanged and surfaces server refusal', async () => {
  const input = {
    enrolmentId: id,
    displayName: 'Overlap refused by server',
    profileIdentifier: 'app.example.sysext',
    payload: {
      AllowedTeamIdentifiers: ['TEAMFIXTURE'],
      AllowedSystemExtensions: { TEAMFIXTURE: ['app.example.extension'] },
      AllowUserOverrides: false,
    },
  }
  // This conflict is intentionally not validated by the client transport. The
  // server owns semantics and refusal must not be relabelled as a saved policy.
  for (const status of [400, 403, 409, 503]) {
    await assert.rejects(
      () =>
        respond(
          { ...sysextSaveRequest, body: input, key: 'sysext-server-refusal' },
          {
            error:
              status === 400
                ? 'invalid-request'
                : status === 403
                  ? 'forbidden'
                  : status === 409
                    ? 'invalid-state'
                    : 'unavailable',
          },
          () => api.saveSystemExtensionsEditor(input, 'sysext-server-refusal'),
          status,
        ),
      (error) =>
        error.cause?.kind === 'http-status' && error.cause.status === status,
    )
  }
  for (const status of [200, 201]) {
    await assert.rejects(
      () =>
        respond(
          sysextSaveRequest,
          sysextSaved(),
          () => api.saveSystemExtensionsEditor(input, 'sysext-wrong-status'),
          status,
        ),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('sysext durable mapper roundtrips generated nesting and retains unsupported saved fields', () => {
  const descriptor = api.parseSystemExtensionsEditorSchema(sysextSchema())
  assert.equal(sysextForm.sysextDefaults(descriptor).AllowUserOverrides, true)
  const payload = sysextSaved().document.payload
  const form = sysextForm.sysextFromPayload(descriptor, payload)
  assert.deepEqual(sysextForm.sysextMap(descriptor, form, payload), {
    payload,
    errors: [],
  })
  assert.ok(
    sysextForm.sysextMap(descriptor, {
      AllowedSystemExtensionTypes: [
        { team: 'TEAMFIXTURE', values: 'UnexpectedExtension' },
      ],
    }).errors.length,
  )
  assert.ok(
    sysextForm.sysextMap(descriptor, {
      AllowedSystemExtensions: [
        { team: 'TEAMFIXTURE', values: 'one' },
        { team: 'TEAMFIXTURE', values: 'two' },
      ],
    }).errors.length,
  )
  const retained = { Unexpected: ['retained'] }
  const unknown = sysextForm.sysextMap(descriptor, {}, retained)
  assert.deepEqual(unknown.payload, retained)
  assert.ok(unknown.errors.length)
  const special = sysextForm.sysextMap(descriptor, {
    AllowedSystemExtensions: [
      { team: '__proto__', values: 'app.example.extension' },
    ],
  })
  assert.ok(Object.hasOwn(special.payload.AllowedSystemExtensions, '__proto__'))
})

test('generated Support gating metadata survives strict descriptor transport and rejects malformed fields', async () => {
  for (const [fixture, request, load] of [
    [schema, schemaRequest, () => api.getPPPCEditorSchema(id)],
    [
      sysextSchema,
      sysextSchemaRequest,
      () => api.getSystemExtensionsEditorSchema(id),
    ],
  ]) {
    const original = fixture()
    assert.deepEqual(await respond(request, original, load), original)
    // Supervision and ADE are independent, including unknown metadata. Shared
    // iPad scopes distinguish inheritance (null) from an explicit refusal ([]).
    for (const Supervised of [null, false, true]) {
      for (const RequiresADE of [null, false, true]) {
        for (const SharedIPadMode of [
          '',
          'allowed',
          'required',
          'forbidden',
          'ignored',
        ]) {
          for (const SharedIPadAllowedScopes of [
            null,
            [],
            ['system', 'user'],
          ]) {
            const value = structuredClone(fixture())
            const support = value.fields[0].support[0]
            Object.assign(support, {
              Supervised,
              RequiresADE,
              SharedIPadMode,
              SharedIPadDeviceChannel: Supervised,
              SharedIPadUserChannel: RequiresADE,
              SharedIPadAllowedScopes,
            })
            const parsed = await respond(request, value, load)
            assert.deepEqual(parsed.fields[0].support[0], support)
          }
        }
      }
    }
    for (const [key, malformed] of [
      ['Supervised', [undefined, 'true', 1, [], {}]],
      ['RequiresADE', [undefined, 'false', 0, [], {}]],
      ['SharedIPadMode', [undefined, null, true, [], {}]],
      ['SharedIPadDeviceChannel', [undefined, 'true', 1, [], {}]],
      ['SharedIPadUserChannel', [undefined, 'false', 0, [], {}]],
      ['SharedIPadAllowedScopes', [undefined, 'system', true, {}, [null], [1]]],
      ['unexpected', [true]],
    ]) {
      for (const invalid of malformed) {
        const value = structuredClone(fixture())
        if (invalid === undefined) delete value.fields[0].support[0][key]
        else value.fields[0].support[0][key] = invalid
        await assert.rejects(
          () => respond(request, value, load),
          (error) => error.cause?.kind === 'invalid-response',
          `${key} must reject ${JSON.stringify(invalid)}`,
        )
      }
    }
  }
})

test('PPPC schema parses every generated field and rejects malformed nested contracts', async () => {
  const good = await respond(schemaRequest, schema(), () =>
    api.getPPPCEditorSchema(id),
  )
  assert.equal(good.fields.length, generated.fields.length)
  for (const mutate of [
    (value) => {
      value.fields[0].required = 'yes'
    },
    (value) => {
      value.fields[0].support[0].DeviceChannel = 'yes'
    },
    (value) => {
      value.target.Channel = []
    },
    (value) => {
      value.fields.push(value.fields[0])
    },
    (value) => {
      value.unexpected = true
    },
  ]) {
    const value = structuredClone(schema())
    mutate(value)
    await assert.rejects(
      () => respond(schemaRequest, value, () => api.getPPPCEditorSchema(id)),
      (error) => error.cause.kind === 'invalid-response',
    )
  }
})

test('PPPC saves validate document and assignment rather than accepting a 202 cast', async () => {
  const input = {
    enrolmentId: id,
    displayName: 'Privacy',
    profileIdentifier: 'com.example.pppc',
    payload: saved().document.payload,
  }
  const good = await respond(
    saveRequest,
    saved(),
    () => api.savePPPCEditor(input, 'pppc-fixture-key-1'),
    202,
  )
  assert.equal(good.assignment.documentId, id)
  for (const mutate of [
    (value) => {
      value.assignment.id = ''
    },
    (value) => {
      value.assignment.commandUuid = ''
    },
    (value) => {
      value.assignment.assignmentId = 'not-a-uuid'
    },
    (value) => {
      value.document.revisionId = null
    },
    (value) => {
      value.assignment.generation = 1.5
    },
    (value) => {
      value.document.revisions = [{ id }]
    },
    (value) => {
      value.assignment.documentId = '22222222-2222-4222-8222-222222222222'
    },
    (value) => {
      value.unexpected = true
    },
  ]) {
    const value = saved()
    mutate(value)
    await assert.rejects(
      () =>
        respond(
          saveRequest,
          value,
          () => api.savePPPCEditor(input, 'pppc-fixture-key-1'),
          202,
        ),
      (error) => error.cause.kind === 'invalid-response',
    )
  }
})

test('profile history accepts editor document linkage', async () => {
  const result = await respond(
    historyRequest,
    { deliveries: [delivery()] },
    () => api.listMDMProfileDeliveries(id),
  )
  assert.equal(result[0].documentId, id)
})

test('PPPC no-op and predecessor-blocked saves have nullable delivery and command identities', async () => {
  for (const transitionState of ['effective', 'imperative_install_pending']) {
    const value = saved()
    value.assignment.id = null
    value.assignment.commandUuid = null
    value.assignment.transitionState = transitionState
    delete value.assignment.state
    const result = await respond(
      saveRequest,
      value,
      () =>
        api.savePPPCEditor(
          {
            enrolmentId: id,
            displayName: 'Privacy',
            profileIdentifier: 'com.example.pppc',
            payload: value.document.payload,
          },
          'pppc-null-identities',
        ),
      202,
    )
    assert.equal(result.assignment.id, null)
    assert.equal(result.assignment.commandUuid, null)
  }
})

test('settings forms (PPPC, FileVault, system extensions, custom preferences) use operations.create while file import stays Owner/Admin with software.manage (#93 AC1/AC2)', () => {
  const page = (role, ownerAuthority, deviceGroupScoped = false) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          deviceGroupScoped,
          capabilities: [
            'operations.read',
            'operations.create',
            ...(role === 'operator' ? [] : ['software.manage']),
          ],
        },
        createElement(MDMProfilesPage),
      ),
    )
  for (const [role, ownerAuthority] of [
    ['owner', true],
    ['owner', false],
    ['admin', false],
    ['operator', false],
    ['custom', false],
  ]) {
    const markup = page(role, ownerAuthority)
    assert.match(markup, /New policy/, role)
    assert.match(markup, /Load editor/, role)
    assert.match(markup, /New FileVault policy/, role)
    assert.match(markup, /New system extensions policy/, role)
    assert.match(markup, /New custom preference domain/, role)
  }
  // Raw profile import stays reserved to fleet-wide Owners and Admins with
  // software.manage (issue #93 AC2).
  assert.match(page('owner', true), /Import profile/)
  assert.match(page('admin', false), /Import profile/)
  assert.doesNotMatch(page('admin', false, true), /Import profile/)
  assert.doesNotMatch(page('operator', false), /Import profile/)
  assert.doesNotMatch(page('custom', false), /Import profile/)
})

test('FileVault exclusion accepts only absent material and stays bound to its request', async () => {
  const doc = {
    id,
    revisionId: id,
    profileId: null,
    enrolmentId: id,
    displayName: 'Server exclusion',
    profileIdentifier: 'com.example.server-filevault',
    profileUuid: id,
    escrowUuid: id,
    certificateUuid: null,
    escrowEpoch: null,
    payload: { mode: 'exclude', location: 'IT' },
    rotationIntervalMonths: null,
  }
  const assignment = {
    ...delivery(),
    id: null,
    commandUuid: null,
    profileId: null,
    profileUuid: null,
    source: 'editor_filevault',
    payloadTypes: [],
    profileIdentifier: doc.profileIdentifier,
    displayName: doc.displayName,
    layerAssignmentId: id,
    layerRevision: 2,
  }
  const input = {
    enrolmentId: id,
    displayName: doc.displayName,
    profileIdentifier: doc.profileIdentifier,
    payload: doc.payload,
  }
  const saved = await respond(
    { url: '/api/v1/mdm/profile-editors/filevault', method: 'POST' },
    { document: doc, assignment },
    () => api.saveFileVaultEditor(input, 'filevault-exclusion-key'),
    202,
  )
  assert.equal(saved.profileId, null)
  assert.equal(saved.certificateUuid, null)
  assert.equal(saved.escrowEpoch, null)
  for (const document of [
    { ...doc, profileId: id },
    { ...doc, certificateUuid: id },
    { ...doc, payload: { mode: 'escrow_only', location: 'IT' } },
    { ...doc, enrolmentId: '22222222-2222-4222-8222-222222222222' },
  ]) {
    await assert.rejects(
      () =>
        respond(
          { url: '/api/v1/mdm/profile-editors/filevault', method: 'POST' },
          { document, assignment },
          () => api.saveFileVaultEditor(input, 'filevault-exclusion-key'),
          202,
        ),
      (error) => error.cause.kind === 'invalid-response',
    )
  }
})

test('FileVault rotation schedule is a bounded, key-free PUT bound to its document', async () => {
  const oldFetch = globalThis.fetch
  const oldDocument = globalThis.document
  const oldWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  const seen = []
  let reply = null
  globalThis.fetch = async (url, init) => {
    seen.push({ url, init })
    return new Response(JSON.stringify(reply), { status: 200 })
  }
  try {
    assert.deepEqual(api.fileVaultRotationIntervalBounds, {
      minimum: 1,
      maximum: 12,
    })
    reply = { documentId: id, intervalMonths: 3 }
    assert.deepEqual(await api.setFileVaultRotationSchedule(id, 3), reply)
    reply = { documentId: id, intervalMonths: null }
    assert.deepEqual(await api.setFileVaultRotationSchedule(id, null), reply)
    assert.equal(seen.length, 2)
    for (const [index, body] of [{ intervalMonths: 3 }, {}].entries()) {
      const { url, init } = seen[index]
      assert.equal(
        url,
        `/api/v1/mdm/profile-editors/filevault/${id}/rotation-schedule`,
      )
      assert.equal(init.method, 'PUT')
      assert.deepEqual(JSON.parse(init.body), body)
      assert.equal(init.headers['Idempotency-Key'], undefined)
      assert.equal(init.headers['X-CSRF-Token'], 'fixture-csrf')
      assert.equal(init.headers['Content-Type'], 'application/json')
      assert.equal(init.headers.Origin, 'https://console.example')
      assert.equal(init.credentials, 'same-origin')
      assert.equal(init.redirect, 'error')
    }
    // Out-of-bounds intervals never leave the browser.
    for (const months of [0, 13, 1.5]) {
      await assert.rejects(() => api.setFileVaultRotationSchedule(id, months))
    }
    assert.equal(seen.length, 2)
    // The response must echo exactly this document and interval.
    for (const wrong of [
      { documentId: id, intervalMonths: 4 },
      { documentId: '22222222-2222-4222-8222-222222222222', intervalMonths: 3 },
      { documentId: id, intervalMonths: 3, extra: true },
    ]) {
      reply = wrong
      await assert.rejects(
        () => api.setFileVaultRotationSchedule(id, 3),
        (error) => error.cause.kind === 'invalid-response',
      )
    }
  } finally {
    globalThis.fetch = oldFetch
    globalThis.document = oldDocument
    globalThis.window = oldWindow
  }
})

test('FileVault document and anomaly responses bind to custody without accepting secret fields', async () => {
  const doc = {
    id,
    revisionId: id,
    profileId: id,
    enrolmentId: id,
    displayName: 'FileVault',
    profileIdentifier: 'com.example.filevault',
    profileUuid: id,
    escrowUuid: id,
    certificateUuid: id,
    escrowEpoch: 1,
    payload: { mode: 'escrow_only', location: 'IT' },
    rotationIntervalMonths: 6,
  }
  const assignment = {
    ...delivery(),
    source: 'editor_filevault',
    profileIdentifier: doc.profileIdentifier,
  }
  const input = {
    enrolmentId: id,
    displayName: 'FileVault',
    profileIdentifier: doc.profileIdentifier,
    payload: doc.payload,
  }
  const saved = await respond(
    { url: '/api/v1/mdm/profile-editors/filevault', method: 'POST' },
    { document: doc, assignment },
    () => api.saveFileVaultEditor(input, 'filevault-idempotency-key'),
    202,
  )
  assert.equal(saved.certificateUuid, id)
  // r2.3: direct delivery UUID is content-specific, never document identity.
  const direct = await respond(
    { url: '/api/v1/mdm/profile-editors/filevault', method: 'POST' },
    {
      document: doc,
      assignment: {
        ...assignment,
        profileUuid: '33333333-3333-4333-8333-333333333333',
      },
    },
    () => api.saveFileVaultEditor(input, 'filevault-direct-content-identity'),
    202,
  )
  assert.equal(direct.profileUuid, doc.profileUuid)
  assert.equal(direct.rotationIntervalMonths, 6)
  // The interval is always present: null or within the limits file's bounds.
  const read = await respond(
    { url: `/api/v1/mdm/profile-editors/filevault/${id}`, method: 'GET' },
    { document: { ...doc, rotationIntervalMonths: null } },
    () => api.getFileVaultEditorDocument(id),
  )
  assert.equal(read.rotationIntervalMonths, null)
  const { rotationIntervalMonths: _omitted, ...withoutInterval } = doc
  for (const document of [
    withoutInterval,
    { ...doc, rotationIntervalMonths: 0 },
    { ...doc, rotationIntervalMonths: 13 },
    { ...doc, rotationIntervalMonths: 2.5 },
    { ...doc, rotationIntervalMonths: '6' },
  ]) {
    await assert.rejects(
      () =>
        respond(
          { url: `/api/v1/mdm/profile-editors/filevault/${id}`, method: 'GET' },
          { document },
          () => api.getFileVaultEditorDocument(id),
        ),
      (error) => error.cause.kind === 'invalid-response',
    )
  }
  const requested = '22222222-2222-4222-8222-222222222222'
  await assert.rejects(
    () =>
      respond(
        {
          url: `/api/v1/mdm/profile-editors/filevault/${requested}`,
          method: 'GET',
        },
        { document: doc },
        () => api.getFileVaultEditorDocument(requested),
      ),
    (error) => error.cause.kind === 'invalid-response',
  )
  await assert.rejects(
    () =>
      respond(
        { url: '/api/v1/mdm/profile-editors/filevault', method: 'POST' },
        { document: { ...doc, certificate: 'secret' }, assignment },
        () => api.saveFileVaultEditor(input, 'filevault-idempotency-key'),
        202,
      ),
    (error) => error.cause.kind === 'invalid-response',
  )
  const anomalies = await respond(
    { url: `/api/v1/mdm/filevault/enrolments/${id}/anomalies`, method: 'GET' },
    { deviceChannelId: 'device', heldCount: 1, anomalyAuditIds: [id] },
    () => api.getFileVaultAnomalies(id),
  )
  assert.equal(anomalies.heldCount, 1)
  const oldFetch = globalThis.fetch,
    oldDocument = globalThis.document,
    oldWindow = globalThis.window
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = async (url, init) => {
    assert.equal(
      url,
      `/api/v1/mdm/filevault/devices/device/anomalies/${id}/resolve`,
    )
    assert.equal(init.headers['Idempotency-Key'], undefined)
    assert.equal(init.headers['X-CSRF-Token'], 'fixture-csrf')
    assert.deepEqual(JSON.parse(init.body), { heldCount: 1 })
    return Response.json({ heldCount: 1, openCount: 0, shredded: 1 })
  }
  try {
    await api.resolveFileVaultAnomaly('device', id, 1)
  } finally {
    globalThis.fetch = oldFetch
    globalThis.document = oldDocument
    globalThis.window = oldWindow
  }
})

test('PPPC React fields preserve generated labels defaults enums and unavailable reasons', () => {
  const descriptor = api.parsePPPCEditorSchema(schema())
  const services = pppcServices(descriptor)
  assert.ok(services.length > 1)
  for (const service of services) {
    const fields = pppcFields(descriptor, service.wireKey)
    assert.ok(fields.length > 0)
    const defaults = pppcDefaults(descriptor, service.wireKey)
    const markup = renderToStaticMarkup(
      createElement(PPPCEntryFields, {
        fields,
        entry: defaults,
        index: 0,
        disabled: true,
        onChange: () => {},
      }),
    )
    for (const field of fields) {
      assert.ok(
        markup.includes(`for="pppc-0-${field.path.replaceAll('.', '-')}"`),
      )
      assert.ok(
        markup.includes(`id="pppc-0-${field.path.replaceAll('.', '-')}"`),
      )
      for (const option of field.range ?? [])
        assert.ok(markup.includes(`value="${option}"`))
    }
    const unavailable = [
      {
        ...fields[0],
        available: false,
        reason: 'Unavailable for fixture target.',
      },
    ]
    const blocked = renderToStaticMarkup(
      createElement(PPPCEntryFields, {
        fields: unavailable,
        entry: {},
        index: 0,
        disabled: false,
        onChange: () => {},
      }),
    )
    assert.match(blocked, /disabled=""/)
    assert.match(blocked, /Unavailable for fixture target/)
  }
})

test('PPPC feedback rejects conflicting grants receiver misuse and denial-only grants', () => {
  const descriptor = api.parsePPPCEditorSchema(schema())
  const entry = {
    Identifier: 'com.example.app',
    IdentifierType: 'bundleID',
    CodeRequirement: 'identifier com.example.app',
    Authorization: 'Allow',
  }
  assert.deepEqual(
    pppcErrors(descriptor, { Services: { AddressBook: [entry] } }),
    [],
  )
  assert.ok(
    pppcErrors(descriptor, {
      Services: { AddressBook: [{ ...entry, Allowed: false }] },
    }).some((error) => error.includes('exactly one')),
  )
  assert.ok(
    pppcErrors(descriptor, { Services: { AppleEvents: [entry] } }).some(
      (error) => error.includes('Receiver identity'),
    ),
  )
  assert.ok(
    pppcErrors(descriptor, { Services: { Camera: [entry] } }).some((error) =>
      error.includes('only deny'),
    ),
  )
  const denied = { ...entry, Authorization: 'Deny' }
  assert.deepEqual(
    pppcErrors(descriptor, { Services: { Camera: [denied] } }),
    [],
  )
})

test('PPPC required strings reject whitespace without altering valid values', () => {
  const descriptor = api.parsePPPCEditorSchema(schema())
  const entry = {
    Identifier: 'com.example.app',
    IdentifierType: 'bundleID',
    CodeRequirement: 'identifier com.example.app',
    Authorization: 'Allow',
  }
  for (const key of ['Identifier', 'CodeRequirement']) {
    const field = pppcFields(descriptor, 'AddressBook').find(
      (field) => field.wireKey === key,
    )
    assert.ok(field.required)
    const errors = pppcErrors(descriptor, {
      Services: { AddressBook: [{ ...entry, [key]: ' \t\n ' }] },
    })
    assert.ok(
      errors.some((error) => error.includes(`${field.title} is required.`)),
    )
  }
  const padded = { ...entry, Identifier: ' com.example.app ' }
  assert.deepEqual(
    pppcErrors(descriptor, { Services: { AddressBook: [padded] } }),
    [],
  )
  assert.equal(padded.Identifier, ' com.example.app ')
})

test('PPPC document reads reject wrong identities and malformed immutable history', async () => {
  const document = {
    ...saved().document,
    revisions: [
      {
        id,
        profileId: id,
        displayName: 'Privacy',
        createdAt: '2026-09-22T00:00:00Z',
      },
    ],
  }
  assert.equal(
    (
      await respond(documentRequest, { document }, () =>
        api.getPPPCEditorDocument(id),
      )
    ).revisions.length,
    1,
  )
  await assert.rejects(
    () =>
      respond(
        documentRequest,
        {
          document: { ...document, id: '22222222-2222-4222-8222-222222222222' },
        },
        () => api.getPPPCEditorDocument(id),
      ),
    (error) => error.cause?.kind === 'invalid-response',
  )
  await assert.rejects(
    () =>
      respond(
        documentRequest,
        { document: { ...document, revisions: [{ id }] } },
        () => api.getPPPCEditorDocument(id),
      ),
    (error) => error.cause?.kind === 'invalid-response',
  )
})

const fileVaultGenerated = JSON.parse(
  await readFile(
    new URL(
      '../../../e2e/fixtures/filevault-editor-descriptor.json',
      import.meta.url,
    ),
    'utf8',
  ),
)
const fileVaultSchema = () => ({
  ...structuredClone(fileVaultGenerated),
  target: {
    OS: 'macOS',
    OSVersion: '26.0',
    Channel: 'device',
    Enrollment: 'device',
    Scope: 'system',
  },
  payloadTypes: [
    'com.apple.security.pkcs1',
    'com.apple.security.FDERecoveryKeyEscrow',
    'com.apple.MCX.FileVault2',
  ],
  mode: ['enforce', 'escrow_only', 'exclude'],
  fields: fileVaultGenerated.fields.map((field) => ({
    ...field,
    available: true,
  })),
})

test('FileVault schema client consumes generated fields and rejects malformed custody descriptors', async () => {
  const expected = {
    url: `/api/v1/mdm/profile-editors/filevault/schema?enrolmentId=${id}`,
    method: 'GET',
  }
  const descriptor = fileVaultSchema()
  assert.deepEqual(
    await respond(expected, descriptor, () => api.getFileVaultEditorSchema(id)),
    descriptor,
  )
  for (const mutate of [
    (value) => {
      delete value.fields
    },
    (value) => {
      value.fields[1] = value.fields[0]
    },
    (value) => {
      value.fields[0].inputKey = 'certificate'
    },
    (value) => {
      value.fields[0].payloadType = 'com.apple.security.pkcs1'
    },
    (value) => {
      value.fields[1].minimum = 'invalid'
    },
    (value) => {
      value.fields[1].maximum = '-2'
    },
    (value) => {
      value.fields[2].default = 'unexpected'
    },
    (value) => {
      value.fields[3].available = false
    },
    (value) => {
      value.target.Channel = 'user'
    },
  ]) {
    const malformed = fileVaultSchema()
    mutate(malformed)
    await assert.rejects(
      () =>
        respond(expected, malformed, () => api.getFileVaultEditorSchema(id)),
      (error) => error.cause?.kind === 'invalid-response',
    )
  }
})

test('FileVault fields follow descriptor labels and bounds while retaining unavailable saved values', async () => {
  const schema = fileVaultSchema()
  const defaults = fileVaultDefaults(schema)
  assert.equal(
    defaults.showRecoveryKey,
    false,
    'existing custody default must suppress local recovery-key display',
  )
  assert.equal(fileVaultErrors(schema, 'enforce', defaults).length, 0)
  schema.fields[1].title = 'Pinned login limit'
  schema.fields[1].maximum = '2'
  const values = { ...defaults, deferForceAtUserLoginMaxBypassAttempts: 3 }
  assert.ok(
    fileVaultErrors(schema, 'enforce', values).some((error) =>
      error.includes('Pinned login limit'),
    ),
  )
  const markup = renderToStaticMarkup(
    createElement(FileVaultFields, {
      schema,
      mode: 'enforce',
      values,
      disabled: false,
      onChange() {},
    }),
  )
  assert.match(markup, /Pinned login limit/)
  assert.match(markup, /max="2"/)
  schema.fields[3].available = false
  schema.fields[3].reason = 'Unavailable for this target'
  const saved = { mode: 'enforce', location: 'IT', showRecoveryKey: true }
  const retained = fileVaultValues(saved)
  assert.deepEqual(fileVaultPayload('enforce', retained), saved)
  assert.ok(
    fileVaultErrors(schema, 'enforce', retained).some((error) =>
      error.includes('Unavailable for this target'),
    ),
  )
  assert.ok(
    fileVaultErrors(schema, 'exclude', retained).some((error) =>
      error.includes('Unavailable for this target'),
    ),
  )
  const unavailable = renderToStaticMarkup(
    createElement(FileVaultFields, {
      schema,
      mode: 'enforce',
      values: retained,
      disabled: false,
      onChange() {},
    }),
  )
  assert.match(unavailable, /Unavailable for this target/)
  assert.match(unavailable, /disabled=""[^>]*checked=""/)
  assert.deepEqual(fileVaultPayload('exclude', defaults), {
    mode: 'exclude',
    location: defaults.location,
  })
})

async function keyRefusal(body) {
  return ConsoleAPIError.fromHTTPResponse(
    Response.json(
      {
        error: 'invalid-request',
        retryable: false,
        requestId: 'req-key-refusal',
        ...body,
      },
      { status: 400 },
    ),
  )
}

test('each raw-key refusal cause reads as a sentence naming the key', async () => {
  const platform = await keyRefusal({
    cause: 'unavailable-on-platform',
    parameter: 'CaptiveBypass',
    payloadType: 'com.apple.wifi.managed',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(platform),
    "The key CaptiveBypass in com.apple.wifi.managed isn't available on this device's platform. Remove it and try again.",
  )
  const unknown = await keyRefusal({
    cause: 'unknown-key',
    parameter: 'com.apple.EnergySaver.desktop.ACPower-ProfileNumber',
    payloadType: 'com.apple.MCX',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(unknown),
    "The key com.apple.EnergySaver.desktop.ACPower-ProfileNumber in com.apple.MCX isn't defined in Apple's schema. Remove it and try again.",
  )
  const removed = await keyRefusal({
    cause: 'removed-at-os',
    parameter: 'allowRapidSecurityResponseRemoval',
    payloadType: 'com.apple.applicationaccess',
    replacement: 'com.apple.configuration.softwareupdate.settings',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(removed),
    "The key allowRapidSecurityResponseRemoval in com.apple.applicationaccess was removed in this device's OS version. Use com.apple.configuration.softwareupdate.settings instead.",
  )
  const noSuccessor = await keyRefusal({
    cause: 'removed-at-os',
    parameter: 'forceDelayedAppSoftwareUpdates',
    payloadType: 'com.apple.applicationaccess',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(noSuccessor),
    "The key forceDelayedAppSoftwareUpdates in com.apple.applicationaccess was removed in this device's OS version. Remove it and try again.",
  )
})

test('a PayloadEnabled that is not true says what to change', async () => {
  const payload = await keyRefusal({
    cause: 'payload-enabled-not-true',
    parameter: 'PayloadEnabled',
    payloadType: 'com.apple.applicationaccess',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(payload),
    "PayloadEnabled in com.apple.applicationaccess isn't true. Apple documents no such key, so the device could still apply these settings. Remove the key, or remove the settings you don't want to send.",
  )
  const profile = await keyRefusal({
    cause: 'payload-enabled-not-true',
    parameter: 'PayloadEnabled',
  })
  assert.match(
    refusal.profileAPIErrorMessage(profile),
    /^PayloadEnabled in this profile isn't true\./,
  )
})

test('patcher settings in a profile are sent to their own page', async () => {
  const reserved = await keyRefusal({
    cause: 'reserved-patcher-domain',
    parameter: 'PayloadType',
    domain: 'xyz.techitout.appAutoPatch',
    guidance:
      'Use the App Auto-Patch settings in Settings, Third-Party-Patcher instead.',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(reserved),
    "A profile or custom preference can't carry patcher settings. Use the App Auto-Patch settings in Settings, Third-Party-Patcher instead.",
  )
})

test('a refused whole payload is named as the payload', async () => {
  const payload = await keyRefusal({
    cause: 'removed-at-os',
    parameter: 'com.apple.SoftwareUpdate',
    payloadType: 'com.apple.SoftwareUpdate',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(payload),
    "The com.apple.SoftwareUpdate payload was removed in this device's OS version. Remove it and try again.",
  )
})

test('a key name the console cannot read is not reported as a whole payload', async () => {
  const unreadable = await keyRefusal({
    cause: 'unknown-key',
    parameter: 'AAANoSuch Key',
    payloadType: 'com.apple.MCX',
  })
  assert.equal(
    refusal.profileAPIErrorMessage(unreadable),
    "A key in com.apple.MCX isn't defined in Apple's schema. Remove it and try again.",
  )
})

test('a long dotted key keeps its root and its leaf visible', async () => {
  const segments = Array.from({ length: 30 }, (_, i) => `Level${i}`)
  const path = `Root.${segments.join('.')}.LeafKey`
  assert.ok(path.length > 128 && path.length < 1024)
  const long = await keyRefusal({
    cause: 'unknown-key',
    parameter: path,
    payloadType: 'com.apple.MCX',
  })
  // The long path is dropped from `parameter` (the field-targeting value other
  // pages rely on) but kept for display.
  assert.equal(long.cause.parameter, null)
  const message = refusal.profileAPIErrorMessage(long)
  assert.match(message, /^The key Root\.Level0\.Level1/)
  assert.match(message, /Level29\.LeafKey in com\.apple\.MCX isn't defined/)
  assert.ok(message.includes('…'))
  const shown = message.slice(
    'The key '.length,
    message.indexOf(' in com.apple'),
  )
  assert.equal(shown.length, 128)
  assert.equal(refusal.shortenKeyPath('CaptiveBypass'), 'CaptiveBypass')
  assert.equal(refusal.shortenKeyPath('a'.repeat(128)).length, 128)
  assert.equal(refusal.shortenKeyPath('a'.repeat(129)).length, 128)
})

test('other failures keep their existing message', async () => {
  const supervised = await keyRefusal({
    cause: 'requires-supervision',
    parameter: 'allowAppInstallation',
    payloadType: 'com.apple.applicationaccess',
  })
  assert.equal(refusal.profileKeyRefusalMessage(supervised), null)
  assert.equal(
    refusal.profileAPIErrorMessage(supervised),
    'requires-supervision',
  )
  const server = await ConsoleAPIError.fromHTTPResponse(
    new Response('', { status: 503 }),
  )
  assert.equal(
    refusal.profileAPIErrorMessage(server),
    'The server is temporarily unavailable.',
  )
  const wrongStatus = await ConsoleAPIError.fromHTTPResponse(
    Response.json(
      { error: 'invalid-request', cause: 'unknown-key', parameter: 'x' },
      { status: 409 },
    ),
  )
  assert.equal(refusal.profileKeyRefusalMessage(wrongStatus), null)
})

test('the profiles page is table-first: tables for the data, create actions in the toolbar, one subtitle with an About popover', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        capabilities: [
          'operations.read',
          'operations.create',
          'software.manage',
        ],
      },
      createElement(MDMProfilesPage),
    ),
  )
  assert.match(markup, /aria-label="Group assignments"/)
  assert.match(markup, /aria-label="Delivery history"/)
  assert.match(markup, /aria-label="About this page"/)
  assert.match(markup, /Import profile/)
  assert.match(markup, /New policy/)
  // The long explanation sits behind the popover, not in the page body.
  assert.doesNotMatch(
    markup,
    /<p>Signed profiles are refused\. See the profile upload documentation/,
  )
  // Without the capability to create, no create action is offered.
  const readOnly = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        capabilities: ['operations.read'],
      },
      createElement(MDMProfilesPage),
    ),
  )
  assert.doesNotMatch(readOnly, /Import profile|New policy/)
  assert.match(readOnly, /aria-label="Delivery history"/)
})

test('a failed group assignment read names its cause and is never shown as an empty list', async () => {
  const panel = await server.ssrLoadModule(
    '/src/features/mdm-profiles/GroupDeliveryPanel.tsx',
  )
  assert.equal(
    panel.groupAssignmentsProblem(new Error('x')),
    'The group assignments could not be loaded.',
  )
  const specific = panel.groupAssignmentsProblem(
    ConsoleAPIError.fromHTTPStatus(403),
  )
  assert.match(specific, /^The group assignments could not be loaded\. \S/u)
  assert.ok(
    specific.length > 'The group assignments could not be loaded.'.length,
  )
  assert.match(panel.groupAssignmentsEmptyText(''), /^No standing group/u)
  assert.doesNotMatch(
    panel.groupAssignmentsEmptyText(specific),
    /No standing group/u,
  )
})

test('an uploaded profile is not labelled as an import when a custom preference is stored the same way', async () => {
  const page = await server.ssrLoadModule(
    '/src/features/mdm-profiles/MDMProfilesPage.tsx',
  )
  assert.doesNotMatch(page.sourceLabels.raw_upload, /^Imported profile$/u)
  assert.match(page.sourceLabels.raw_upload, /custom preference/u)
})

test('device upload sends an interactive offer only when a visible name is supplied', async () => {
  for (const name of [undefined, 'Optional settings']) {
    const key = 'profile-offer-request-key'
    await respond(
      {
        url: '/api/v1/mdm/profiles',
        method: 'POST',
        key,
        body: {
          enrolmentId: id,
          profile: 'AQI=',
          ...(name ? { presentation: 'interactive', visibleName: name } : {}),
        },
      },
      delivery(),
      () => api.uploadMDMProfile(id, new Uint8Array([1, 2]), key, name),
      202,
    )
  }
})

test('static editor schema clients omit enrolmentId when opened without a visible device (#93 AC6)', async () => {
  const { target: _pppcTarget, ...staticPPPC } = schema()
  await respond(
    {
      url: '/api/v1/mdm/profile-editors/pppc/schema',
      method: 'GET',
    },
    staticPPPC,
    async () => {
      const loaded = await api.getPPPCEditorSchema()
      assert.equal(loaded.target, undefined)
      return loaded
    },
    200,
  )
  const { target: _fvTarget, ...staticFileVault } = fileVaultSchema()
  await respond(
    {
      url: '/api/v1/mdm/profile-editors/filevault/schema',
      method: 'GET',
    },
    staticFileVault,
    async () => {
      const loaded = await api.getFileVaultEditorSchema()
      assert.equal(loaded.target, undefined)
      return loaded
    },
    200,
  )
  const { target: _sysextTarget, ...staticSysext } = sysextSchema()
  await respond(
    {
      url: '/api/v1/mdm/profile-editors/sysext/schema',
      method: 'GET',
    },
    staticSysext,
    async () => {
      const loaded = await api.getSystemExtensionsEditorSchema()
      assert.equal(loaded.target, undefined)
      return loaded
    },
    200,
  )
})
