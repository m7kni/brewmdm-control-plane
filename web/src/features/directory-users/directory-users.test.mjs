import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/directory-users/directory-users-api.ts',
)
const presentation = await server.ssrLoadModule(
  '/src/features/directory-users/directory-users-presentation.ts',
)
const userPage = await server.ssrLoadModule(
  '/src/features/directory-users/DirectoryUserPage.tsx',
)
const usersPage = await server.ssrLoadModule(
  '/src/features/directory-users/DirectoryUsersPage.tsx',
)
const manifest = await server.ssrLoadModule('/src/app/route-manifest.ts')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { renderToStaticMarkup } = await import('react-dom/server')
const { createElement } = await import('react')
const { MemoryRouter } = await import('react-router')
test.after(async () => server.close())

const userId = '55555555-5555-4555-8555-555555555555'
const deviceId = '11111111-1111-4111-8111-111111111111'
const user = (values) => ({
  id: userId,
  provider: 'https://issuer.example.test',
  subjectId: 'sam-one',
  userName: 'sam.one@example.test',
  displayName: 'Sam Smith',
  directoryActive: true,
  currentDevices: 1,
  ...values,
})
const device = (values) => ({
  id: '22222222-2222-4222-8222-222222222222',
  deviceId,
  deviceName: 'Finance Mac',
  deviceRetired: false,
  source: 'manual',
  verified: true,
  startedAt: '2026-11-28T10:00:00Z',
  endedAt: null,
  endReason: null,
  ...values,
})
const client = (body, calls = []) =>
  api.createDirectoryUsersClient({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async (path, init) => {
      calls.push({ path, init })
      return new Response(JSON.stringify(body))
    },
  })

test('retired directory reads stop before consulting browser state', async () => {
  const stopped = AbortSignal.abort()
  const unused = () => assert.fail('a retired read consulted browser state')
  const local = api.createDirectoryUsersClient({
    cookies: unused,
    fetch: unused,
  })
  for (const read of [
    () => local.search('', undefined, stopped),
    () => local.devices(userId, undefined, stopped),
  ]) {
    await assert.rejects(read, (error) => error === stopped.reason)
  }
})

test('a directory view belongs to one continuous session grant', async () => {
  const { directoryReadOwner, refuseDirectoryRead } =
    await server.ssrLoadModule(
      '/src/features/directory-users/directory-read-owner.ts',
    )
  const first = {}
  const second = {}
  const start = directoryReadOwner(null, first)
  assert.equal(directoryReadOwner(start, first), start)

  const replacement = directoryReadOwner(start, second)
  assert.notEqual(replacement.key, start.key)
  assert.equal(refuseDirectoryRead(replacement, start), replacement)
  const denied = refuseDirectoryRead(replacement, replacement)
  assert.notEqual(denied.key, replacement.key)
  assert.equal(denied.canRead, false)
  assert.equal(directoryReadOwner(denied, second), denied)

  const withdrawn = directoryReadOwner(denied, null)
  assert.equal(withdrawn.canRead, false)
  const restored = directoryReadOwner(withdrawn, second)
  assert.equal(restored.canRead, true)
  assert.notEqual(restored.key, replacement.key)
  assert.equal(refuseDirectoryRead(restored, replacement), restored)
})

test('a search sends the name in the body, never in the URL', async () => {
  const calls = []
  const page = { items: [user({})], nextCursor: 'next' }
  assert.deepEqual(await client(page, calls).search('sam', 'cursor'), page)
  await client(page, calls).search('')
  assert.deepEqual(
    calls.map(({ path, init }) => [path, init.method, JSON.parse(init.body)]),
    [
      [
        '/api/v1/directory-users/search',
        'POST',
        { search: 'sam', cursor: 'cursor' },
      ],
      ['/api/v1/directory-users/search', 'POST', {}],
    ],
  )
  assert.equal(calls[0].init.headers.get('X-CSRF-Token'), 'token')
  assert.equal(calls[0].init.headers.has('Idempotency-Key'), false)
})

test("a user's devices are read by the user's address", async () => {
  const calls = []
  const page = { user: user({}), items: [device({})], nextCursor: null }
  assert.deepEqual(await client(page, calls).devices(userId, 'a b'), page)
  assert.equal(calls[0].path, `/api/v1/directory-users/${userId}?cursor=a%20b`)
  assert.equal(calls[0].init.method, 'GET')
  assert.equal(calls[0].init.headers.has('Content-Type'), false)
})

test('a response that is not the contract is refused', async () => {
  for (const item of [
    { ...user({}), extra: true },
    user({ id: 'sam' }),
    user({ currentDevices: -1 }),
    user({ directoryActive: 'yes' }),
  ])
    await assert.rejects(client({ items: [item], nextCursor: null }).search(''))
  for (const item of [
    device({ endedAt: '2026-11-29T10:00:00Z' }),
    device({ source: 'other' }),
    device({ deviceRetired: null }),
  ]) {
    const page = { user: user({}), items: [item], nextCursor: null }
    await assert.rejects(client(page).devices(userId))
  }
})

test('a person always has a name, and their account tells equal names apart', () => {
  assert.equal(presentation.directoryUserName(user({})), 'Sam Smith')
  assert.equal(
    presentation.directoryUserName(user({ displayName: null })),
    'sam.one@example.test',
  )
  const unnamed = user({ displayName: null, userName: null })
  assert.equal(presentation.directoryUserName(unnamed), 'sam-one')
  assert.equal(presentation.directoryUserAccount(unnamed), 'sam-one')
  assert.notEqual(
    presentation.directoryUserAccount(user({})),
    presentation.directoryUserAccount(
      user({ userName: 'sam.two@example.test' }),
    ),
  )
  assert.equal(presentation.directoryUserStatus(null).label, 'Not provisioned')
  assert.equal(presentation.directoryUserStatus(false).label, 'Inactive')
})

test('a row that moved between pages is listed once', () => {
  const rows = presentation.appendRows(
    [device({}), device({ id: deviceId })],
    [device({}), device({ id: userId })],
  )
  const ids = rows.map((row) => row.id)
  assert.deepEqual(ids, [device({}).id, deviceId, userId])
})

const renderDevices = (devices, canOpenDevices) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(userPage.DirectoryUserDevices, { devices, canOpenDevices }),
    ),
  )

test('current and earlier devices each link to their record', () => {
  const earlier = '33333333-3333-4333-8333-333333333333'
  const html = renderDevices(
    [
      device({}),
      device({
        id: '44444444-4444-4444-8444-444444444444',
        deviceId: earlier,
        deviceName: 'Old Mac',
        deviceRetired: true,
        endedAt: '2026-11-27T10:00:00Z',
        endReason: 'retired',
      }),
    ],
    true,
  )
  assert.match(
    html,
    /Current devices[\s\S]*Finance Mac[\s\S]*Earlier devices[\s\S]*Old Mac/u,
  )
  for (const id of [deviceId, earlier])
    assert.match(
      html,
      new RegExp(`href="/devices/${id}\\?tab=attributes"`, 'u'),
    )
  assert.match(html, /Device retired/u)
})

test('a native holder opens the enrolment even when its UUID is also an endpoint', async () => {
  const items = [device({ targetKind: 'enrolment' })]
  const page = await client({
    user: user({}),
    items,
    nextCursor: null,
  }).devices(userId)
  const html = renderDevices(page.items, true)
  assert.match(
    html,
    new RegExp(`href="/devices/enrolments/${deviceId}(?:[?"]|$)`, 'u'),
  )
  assert.doesNotMatch(html, new RegExp(`href="/devices/${deviceId}`, 'u'))
})

test('no link is offered to someone who may not open a device record', () => {
  const html = renderDevices([device({})], false)
  assert.match(html, /Finance Mac/u)
  assert.doesNotMatch(html, /href=/u)
})

test('someone with only earlier devices is shown as holding none now', () => {
  const html = renderDevices(
    [device({ endedAt: '2026-11-29T10:00:00Z', endReason: 'cleared' })],
    true,
  )
  assert.match(html, /No current device/u)
  assert.match(html, /Cleared by an admin/u)
})

test('Assigned users is a Devices tab for whoever may read device metadata', () => {
  const route = manifest.consoleRoutes.find(
    ({ id }) => id === 'directory-users',
  )
  assert.equal(route.path, '/devices/users')
  assert.equal(route.section, 'Devices')
  assert.equal(route.navigation, true)
  assert.equal(route.capability, 'fleet.metadata.read')
  assert.equal(
    manifest.consoleRouteForPath('/devices/users')?.id,
    'directory-users',
  )
  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role: 'operator',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(usersPage.DirectoryUsersPage),
      ),
    ),
  )
  assert.match(html, /fleet\.metadata\.read/u)
  assert.doesNotMatch(html, /Search users/u)
})
