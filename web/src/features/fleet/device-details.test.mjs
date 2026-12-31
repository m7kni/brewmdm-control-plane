import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/fleet/device-details-api.ts',
)
const presentation = await server.ssrLoadModule(
  '/src/features/fleet/device-details-presentation.ts',
)
const panel = await server.ssrLoadModule(
  '/src/features/fleet/device-details-panel.tsx',
)
const page = await server.ssrLoadModule(
  '/src/features/fleet/DeviceDetailsImportPage.tsx',
)
const manifest = await server.ssrLoadModule('/src/app/route-manifest.ts')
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
const apple = {
  state: 'correlated',
  orgDeviceId: 'ORG-1',
  productFamily: 'Mac',
  listedAt: '2026-11-01T00:00:00Z',
  activationLockLocked: true,
  activationLockType: 'USER',
  migrationCapable: true,
  migrationStatus: 'STARTED',
  migrationDeadline: null,
  detailObservedAt: '2026-11-02T00:00:00Z',
}
const details = {
  deviceId,
  serialNumber: 'SERIALONE',
  details: {
    custodian: 'Alex',
    assetTag: 'A-1',
    department: null,
    location: 'Leeds',
    notes: null,
    purchaseDate: '2028-02-29',
    supplier: 'Supplier fixture',
    orderNumber: 'PO-TEST-1',
    warrantyEnd: '2029-03-01',
    leaseEnd: null,
    price: '9007199254740993.01',
    tags: ['loan pool', 'kiosk'],
  },
  updatedAt: '2026-11-03T00:00:00Z',
  updatedByUserId: deviceId,
  appleBusiness: apple,
}
const counts = (values) => ({
  changed: 0,
  unchanged: 0,
  unmatched: 0,
  conflict: 0,
  invalid: 0,
  ...values,
})
const row = (values) => ({
  line: 2,
  serialNumber: 'SERIALONE',
  deviceId: null,
  deviceName: null,
  outcome: 'unmatched',
  reason: 'unknown_serial',
  changes: [],
  ...values,
})
const client = (respond, calls = []) =>
  api.createDeviceDetailsClient({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async (path, init) => {
      calls.push({ path, init })
      return respond()
    },
  })
const reply = (value) => () => new Response(JSON.stringify(value))

test('the details read is exact and refuses another device or an unknown state', async () => {
  const calls = []
  const view = await client(reply(details), calls).read(deviceId)
  assert.equal(view.details.assetTag, 'A-1')
  assert.equal(view.details.purchaseDate, '2028-02-29')
  assert.equal(view.details.price, '9007199254740993.01')
  assert.equal(view.details.leaseEnd, null)
  assert.deepEqual(view.details.tags, ['loan pool', 'kiosk'])
  assert.equal(calls[0].path, `/api/v1/devices/${deviceId}/details`)
  assert.equal(calls[0].init.method, 'GET')
  assert.equal(calls[0].init.headers.get('X-CSRF-Token'), 'token')
  const withoutLease = { ...details.details }
  delete withoutLease.leaseEnd
  for (const bad of [
    { ...details, details: withoutLease },
    { ...details, deviceId: '22222222-2222-4222-8222-222222222222' },
    { ...details, appleBusiness: { ...apple, state: 'maybe' } },
    { ...details, extra: true },
    { ...details, details: { ...details.details, tags: undefined } },
    { ...details, details: { ...details.details, tags: [1] } },
  ])
    await assert.rejects(client(reply(bad)).read(deviceId))
})

test('a tag change posts one request for any number of devices, without an idempotency key', async () => {
  const calls = []
  const receipt = {
    changed: 2,
    unchanged: 0,
    recordedAt: '2026-11-03T00:00:00Z',
  }
  assert.deepEqual(
    await client(reply(receipt), calls).changeTags(
      [deviceId, '22222222-2222-4222-8222-222222222222'],
      ['loan pool'],
      ['retired'],
    ),
    receipt,
  )
  assert.equal(calls[0].path, '/api/v1/device-tags')
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].init.headers.has('Idempotency-Key'), false)
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    deviceIds: [deviceId, '22222222-2222-4222-8222-222222222222'],
    add: ['loan pool'],
    remove: ['retired'],
  })
  await assert.rejects(
    client(reply({ ...receipt, extra: true })).changeTags(
      [deviceId],
      ['a'],
      [],
    ),
  )
})

test('an import previews without a key and applies the previewed plan under one', async () => {
  const calls = []
  const preview = {
    problem: null,
    planDigest: 'a'.repeat(64),
    counts: counts({ unmatched: 1 }),
    rows: [row({})],
  }
  assert.deepEqual(
    await client(reply(preview), calls).previewImport('csv'),
    preview,
  )
  assert.equal(calls[0].path, '/api/v1/device-details/import/preview')
  assert.equal(calls[0].init.headers.has('Idempotency-Key'), false)
  const receipt = {
    importId: deviceId,
    appliedAt: '2026-11-03T00:00:00Z',
    counts: counts({ changed: 2 }),
    replayed: false,
  }
  await client(reply(receipt), calls).applyImport(
    'csv',
    preview.planDigest,
    'one-key',
  )
  assert.equal(calls[1].path, '/api/v1/device-details/import')
  assert.equal(calls[1].init.headers.get('Idempotency-Key'), 'one-key')
  assert.deepEqual(JSON.parse(calls[1].init.body), {
    csv: 'csv',
    planDigest: preview.planDigest,
  })
  await assert.rejects(
    client(
      reply({ ...preview, rows: [row({ outcome: 'other' })] }),
    ).previewImport('csv'),
  )
})

test('the preview shows each row with its result and why it is skipped', () => {
  const preview = (grants) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        withAccess(
          createElement(page.ImportPlan, {
            busy: false,
            onApply: async () => {},
            plan: {
              problem: null,
              planDigest: 'a'.repeat(64),
              counts: counts({ changed: 1, unmatched: 1, conflict: 1 }),
              rows: [
                row({
                  outcome: 'change',
                  reason: null,
                  deviceId,
                  deviceName: 'Finance Mac',
                  changes: [
                    { field: 'assetTag', from: null, to: 'A-1' },
                    { field: 'warrantyEnd', from: null, to: '2029-03-01' },
                  ],
                }),
                row({ line: 3 }),
                row({
                  line: 4,
                  outcome: 'conflict',
                  reason: 'duplicate_serial',
                }),
              ],
            },
          }),
          grants,
        ),
      ),
    )
  const markup = preview(['fleet.metadata.read', 'fleet.read'])
  const limited = preview(['fleet.metadata.read'])
  assert.match(limited, /Finance Mac/u)
  assert.doesNotMatch(limited, /href="\/devices\//u)
  assert.match(markup, /Asset tag: not set to A-1/u)
  assert.match(markup, /Warranty end: not set to 2029-03-01/u)
  assert.match(markup, new RegExp(`href="/devices/${deviceId}"`, 'u'))
  assert.match(markup, /No active device has this serial number/u)
  assert.match(markup, /lists this serial number more than once/u)
  assert.match(markup, /Apply to 1 device</u)
  assert.doesNotMatch(markup, /<button[^>]*\sdisabled=""/u)
  const nothing = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      withAccess(
        createElement(page.ImportPlan, {
          busy: false,
          onApply: async () => {},
          plan: {
            problem: null,
            planDigest: '',
            counts: counts({ unmatched: 1 }),
            rows: [row({})],
          },
        }),
        ['fleet.metadata.read'],
      ),
    ),
  )
  assert.match(nothing, /<button[^>]*disabled/u)
})

test('an export follows every part, and refuses parts that do not advance', async () => {
  const second = '22222222-2222-4222-8222-222222222222'
  const parts = (answers, calls) =>
    api.createDeviceDetailsClient({
      cookies: () => '__Host-brewmdm-csrf=token',
      fetch: async (path, init) => {
        calls.push({ path, init })
        const [body, next] = answers[calls.length - 1]
        return new Response(body, {
          status: 200,
          headers:
            next === undefined
              ? {}
              : { 'X-BrewMDM-Device-Details-Next-Part': next },
        })
      },
    })
  const calls = []
  assert.deepEqual(
    await parts(
      [['one', deviceId], ['two', second], ['three']],
      calls,
    ).exportParts(),
    ['one', 'two', 'three'],
  )
  assert.deepEqual(
    calls.map((call) => call.path),
    ['first', deviceId, second].map(
      (part) => `/api/v1/device-details/export?part=${part}`,
    ),
  )
  assert.equal(calls[0].init.method, 'GET')
  assert.equal(calls[0].init.headers.get('X-CSRF-Token'), 'token')
  for (const answers of [
    [['one', deviceId], ['two', deviceId], ['three']],
    [['one', second], ['two', deviceId], ['three']],
    [['one', '../other'], ['two']],
  ])
    await assert.rejects(parts(answers, []).exportParts())
})

test('one file of an export needs no list, and several each have a name and a button', () => {
  const files = (contents) =>
    renderToStaticMarkup(createElement(page.ExportFiles, { files: contents }))
  assert.equal(files(['only']), '')
  const several = files(['one', 'two', 'three'])
  assert.match(several, /too large for one import/u)
  for (const name of ['1 of 3', '2 of 3', '3 of 3'])
    assert.match(several, new RegExp(`Download file ${name}<`, 'u'))
  assert.equal(presentation.exportFileName(0, 1), 'device-details.csv')
  assert.equal(presentation.exportFileName(1, 3), 'device-details-2-of-3.csv')
})

test('an uncorrelated enrolment row says to correlate the enrolment', () => {
  const reason = presentation.importRowReason(
    row({ outcome: 'conflict', reason: 'uncorrelated_enrolment' }),
  )
  assert.match(reason, /not correlated/u)
  assert.match(reason, /Correlate the enrolment/u)
})

test('a refused file names the column at fault', () => {
  assert.match(
    presentation.importProblemMessage({
      code: 'unknown_column',
      column: 'colour',
    }),
    /"colour"/u,
  )
  assert.match(
    presentation.importRowReason(row({ reason: 'department_invalid' })),
    /^Department is too long/u,
  )
})

test('Apple Business facts render beside the details, and an empty state explains itself', () => {
  const shown = renderToStaticMarkup(
    createElement(panel.AppleBusinessPanel, { facts: apple }),
  )
  assert.equal(
    renderToStaticMarkup(
      createElement(panel.AppleBusinessPanel, {
        facts: { ...apple, state: 'not_configured' },
      }),
    ),
    '',
  )
  assert.match(shown, /ORG-1/u)
  assert.match(shown, /On \(USER\)/u)
  const facts = renderToStaticMarkup(
    createElement(panel.DeviceDetailFacts, { view: details }),
  )
  assert.match(facts, /A-1/u)
  assert.match(facts, /9007199254740993\.01/u)
  assert.match(facts, /2028-02-29/u)
  assert.match(facts, /<dt>Lease end<\/dt><dd>Not set<\/dd>/u)
  assert.equal(
    presentation.appleBusinessSummary({ ...apple, state: 'not_configured' }),
    'Apple Business is not connected.',
  )
})

test('a correlated listing is not an Apple Business detail observation', async () => {
  const render = async (appleBusiness) => {
    const view = await client(reply({ ...details, appleBusiness })).read(
      deviceId,
    )
    return renderToStaticMarkup(
      createElement(panel.AppleBusinessPanel, { facts: view.appleBusiness }),
    )
  }
  const listed = {
    ...apple,
    activationLockLocked: null,
    activationLockType: null,
    migrationCapable: null,
    migrationStatus: null,
    detailObservedAt: null,
  }
  const listingOnly = await render(listed)
  assert.match(listingOnly, /ORG-1/u)
  assert.match(listingOnly, /dateTime="2026-11-01T00:00:00\.000Z"/iu)
  assert.doesNotMatch(
    listingOnly,
    /<dt>(Activation Lock|Can migrate|Migration status|Migration deadline)<\/dt>/u,
  )

  const observed = await render({
    ...listed,
    activationLockLocked: false,
    migrationCapable: false,
    detailObservedAt: apple.detailObservedAt,
  })
  assert.match(observed, /<dt>Activation Lock<\/dt><dd>Off<\/dd>/u)
  assert.match(observed, /<dt>Can migrate<\/dt><dd>No<\/dd>/u)
  assert.match(observed, /<dt>Migration status<\/dt><dd>Not reported<\/dd>/u)
  assert.match(observed, /dateTime="2026-11-02T00:00:00\.000Z"/iu)
})

test('the details page has its own route under Devices', () => {
  const route = manifest.consoleRoutes.find(
    (entry) => entry.id === 'device-details',
  )
  assert.equal(route.path, '/devices/details')
  assert.equal(route.capability, 'fleet.metadata.read')
})

test('details identify the fields reserved for fleet-wide access', async () => {
  const readOnlyFields = ['department', 'directory', 'tags']
  const view = await client(reply({ ...details, readOnlyFields })).read(
    deviceId,
  )
  assert.deepEqual(view.readOnlyFields, readOnlyFields)
  for (const invalid of ['department', ['unknown'], [true]]) {
    await assert.rejects(
      client(reply({ ...details, readOnlyFields: invalid })).read(deviceId),
    )
  }
})
