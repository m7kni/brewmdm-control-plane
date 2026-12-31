import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const presentation = await server.ssrLoadModule(
  '/src/features/fleet/device-directory-presentation.ts',
)
const api = await server.ssrLoadModule(
  '/src/features/fleet/device-metadata-api.ts',
)
const panel = await server.ssrLoadModule(
  '/src/features/fleet/device-directory-panel.tsx',
)
const { renderToStaticMarkup } = await import('react-dom/server')
const { createElement } = await import('react')
const { MemoryRouter } = await import('react-router')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const withAccess = (element, capabilities, deviceGroupScoped = false) =>
  createElement(
    CapabilityProvider,
    {
      role: 'custom',
      ownerAuthority: false,
      sessionIdentity: {},
      capabilities,
      deviceGroupScoped,
    },
    element,
  )
test.after(async () => server.close())

const deviceId = '11111111-1111-4111-8111-111111111111'
const assignment = (overrides = {}) => ({
  id: '22222222-2222-4222-8222-222222222222',
  deviceId,
  kind: 'user',
  provider: 'https://issuer.example.test',
  subjectId: 'alice-subject',
  userName: 'alice@example.test',
  displayName: null,
  directoryUserId: null,
  label: null,
  source: 'enrolment',
  verified: true,
  startedAt: '2026-11-28T10:00:00Z',
  endedAt: null,
  endReason: null,
  ...overrides,
})

test('a verified directory user is named and marked verified', () => {
  const current = assignment()
  const summary = presentation.summariseDirectory({
    holder: 'user',
    current,
    history: [],
  })
  assert.equal(summary.title, 'alice@example.test')
  assert.equal(summary.tone, 'success')
  assert.match(summary.detail, /Verified directory user/)
})

test('shared and unassigned devices are shown as such, never as an empty name', () => {
  const shared = presentation.summariseDirectory({
    holder: 'shared',
    current: assignment({
      kind: 'shared',
      provider: null,
      subjectId: null,
      userName: null,
      verified: false,
    }),
    history: [],
  })
  assert.equal(shared.title, 'Shared device')
  const unassigned = presentation.summariseDirectory({
    holder: 'unassigned',
    current: null,
    history: [],
  })
  assert.equal(unassigned.title, 'Unassigned')
  const blankLabel = presentation.summariseDirectory({
    holder: 'label',
    current: assignment({
      kind: 'label',
      provider: null,
      subjectId: null,
      userName: null,
      label: '',
      verified: false,
      source: 'import',
    }),
    history: [],
  })
  assert.notEqual(blankLabel.title, '')
})

test('a typed label or unmatched import is not presented as verified', () => {
  const label = presentation.summariseDirectory({
    holder: 'label',
    current: assignment({
      kind: 'label',
      provider: null,
      subjectId: null,
      userName: null,
      label: 'Front desk',
      verified: false,
      source: 'import',
    }),
    history: [],
  })
  assert.equal(label.title, 'Front desk')
  assert.equal(label.tone, 'warn')
  const unmatched = presentation.summariseDirectory({
    holder: 'user',
    current: assignment({ userName: null, verified: false, source: 'import' }),
    history: [],
  })
  assert.equal(unmatched.title, 'alice-subject')
  assert.match(unmatched.detail, /Not matched/)
})

test('the device record panel shows the holder and earlier assignments', () => {
  const html = renderToStaticMarkup(
    createElement(panel.DeviceDirectoryPanel, {
      directory: {
        holder: 'user',
        current: assignment({ userName: 'bob@example.test' }),
        history: [
          assignment({
            id: '33333333-3333-4333-8333-333333333333',
            endedAt: '2026-11-28T10:00:00Z',
            endReason: 'reassigned',
            startedAt: '2026-11-27T10:00:00Z',
          }),
        ],
      },
    }),
  )
  assert.match(html, /bob@example\.test/)
  assert.match(html, /Earlier directory assignments/)
  assert.match(html, /Reassigned/)
  assert.match(html, /Enrolment/)
})

test('the client parses the directory section and refuses a page without it', async () => {
  const page = (extra) => ({
    deviceId,
    items: [],
    nextCursor: null,
    ...extra,
  })
  const client = (body) =>
    api.createDeviceMetadataClient({
      cookies: () => '__Host-brewmdm-csrf=token',
      fetch: async () =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
    })
  const ok = await client(
    page({ directory: { holder: 'unassigned', current: null, history: [] } }),
  ).listCustodians(deviceId)
  assert.equal(ok.directory.holder, 'unassigned')
  await assert.rejects(client(page({})).listCustodians(deviceId))
  await assert.rejects(
    client(
      page({ directory: { holder: 'user', current: null, history: [] } }),
    ).listCustodians(deviceId),
  )
})

const view = (holder, current = null) => ({ holder, current, history: [] })
const render = (directory, props = {}) =>
  renderToStaticMarkup(
    createElement(panel.DeviceDirectoryPanel, { directory, ...props }),
  )

test('only the controls that make sense are offered', () => {
  assert.deepEqual(presentation.directoryActions(view('unassigned')), {
    assign: true,
    shared: true,
    clear: false,
  })
  assert.deepEqual(
    presentation.directoryActions(
      view('shared', assignment({ kind: 'shared' })),
    ),
    { assign: true, shared: false, clear: true },
  )
  assert.deepEqual(presentation.directoryActions(view('user', assignment())), {
    assign: true,
    shared: true,
    clear: true,
  })
  assert.equal(presentation.directoryUserNameInput('   '), null)
  assert.equal(
    presentation.directoryUserNameInput('  alice@example.test '),
    'alice@example.test',
  )
})

test('the device record shows the controls only to someone who may manage', () => {
  const noop = async () => {}
  const managed = render(view('user', assignment()), {
    canManage: true,
    onChange: noop,
  })
  assert.match(managed, /Assign to user/)
  assert.match(managed, /Mark as shared/)
  assert.match(managed, /Clear assignment/)
  const readOnly = render(view('user', assignment()))
  assert.doesNotMatch(readOnly, /Assign to user|Clear assignment/)
  const unassigned = render(view('unassigned'), {
    canManage: true,
    onChange: noop,
  })
  assert.doesNotMatch(unassigned, /Clear assignment/)
  const failed = render(view('unassigned'), {
    canManage: true,
    onChange: noop,
    message: 'No single active directory user matches that name.',
  })
  assert.match(failed, /No single active directory user/)
})

test('the client posts each directory change to the directory route', async () => {
  const seen = []
  const client = api.createDeviceMetadataClient({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async (path, init) => {
      const body = JSON.parse(init.body)
      seen.push({
        path,
        method: init.method,
        body,
        key: init.headers.get('Idempotency-Key'),
      })
      return new Response(
        JSON.stringify({
          action:
            body.action === 'clear' ? 'directory.clear' : 'directory.assign',
          deviceId,
          subjectId: '44444444-4444-4444-8444-444444444444',
          recordedAt: '2026-11-28T10:00:00Z',
          replayed: false,
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      )
    },
  })
  await client.setDirectoryAssignment(deviceId, {
    action: 'assign',
    userName: 'alice@example.test',
  })
  await client.setDirectoryAssignment(deviceId, { action: 'shared' })
  await client.setDirectoryAssignment(deviceId, { action: 'clear' })
  assert.deepEqual(
    seen.map((entry) => [entry.path, entry.method, entry.body]),
    [
      [
        `/api/v1/devices/${deviceId}/directory`,
        'POST',
        { action: 'assign', userName: 'alice@example.test' },
      ],
      [`/api/v1/devices/${deviceId}/directory`, 'POST', { action: 'shared' }],
      [`/api/v1/devices/${deviceId}/directory`, 'POST', { action: 'clear' }],
    ],
  )
  assert.ok(seen.every((entry) => (entry.key ?? '').length >= 16))
})

test('a cleared assignment reads as cleared by an admin', () => {
  assert.equal(
    presentation.directoryEndReason(
      assignment({ endedAt: '2026-11-28T11:00:00Z', endReason: 'cleared' }),
    ),
    'Cleared by an admin',
  )
})

test('a holder links to their own devices and is named beside their account', () => {
  const current = assignment({
    displayName: 'Sam Smith',
    userName: 'sam.one@example.test',
    directoryUserId: '55555555-5555-4555-8555-555555555555',
  })
  assert.equal(
    presentation.directoryHolderName(current),
    'Sam Smith (sam.one@example.test)',
  )
  const holderPanel = (scoped) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        withAccess(
          createElement(panel.DeviceDirectoryPanel, {
            directory: {
              holder: 'user',
              current,
              history: [
                assignment({
                  id: '33333333-3333-4333-8333-333333333333',
                  directoryUserId: '66666666-6666-4666-8666-666666666666',
                  endedAt: '2026-11-28T10:00:00Z',
                  endReason: 'reassigned',
                }),
              ],
            },
          }),
          ['fleet.metadata.read'],
          scoped,
        ),
      ),
    )
  const html = holderPanel(false)
  const scoped = holderPanel(true)
  assert.match(scoped, /Sam Smith/u)
  assert.match(scoped, /Earlier directory assignments/u)
  assert.doesNotMatch(scoped, /href="\/devices\/users\//u)
  for (const id of [
    '55555555-5555-4555-8555-555555555555',
    '66666666-6666-4666-8666-666666666666',
  ])
    assert.match(html, new RegExp(`href="/devices/users/${id}"`, 'u'))
})

test('a holder who matches no directory user has no link', () => {
  const html = renderToStaticMarkup(
    createElement(panel.DeviceDirectoryPanel, {
      directory: view('user', assignment({ userName: null, verified: false })),
    }),
  )
  assert.doesNotMatch(html, /devices\/users/u)
})

test('the client reads who a holder is and refuses a malformed address', async () => {
  const client = (current) =>
    api.createDeviceMetadataClient({
      cookies: () => '__Host-brewmdm-csrf=token',
      fetch: async () =>
        new Response(
          JSON.stringify({
            deviceId,
            items: [],
            nextCursor: null,
            directory: { holder: 'user', current, history: [] },
          }),
        ),
    })
  const read = await client(
    assignment({
      displayName: 'Sam Smith',
      directoryUserId: '55555555-5555-4555-8555-555555555555',
    }),
  ).listCustodians(deviceId)
  assert.equal(read.directory.current.displayName, 'Sam Smith')
  await assert.rejects(
    client(assignment({ directoryUserId: 'sam' })).listCustodians(deviceId),
  )
})
