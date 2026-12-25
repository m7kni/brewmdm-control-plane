import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createServer } from 'vite'
const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const { createSelfServiceAPI } = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/self-service-api.ts',
)
const {
  appendSelfServiceRequests,
  selfServiceApproved,
  selfServiceFailure,
  selfServiceReason,
  selfServiceStateText,
  storeRequestReason,
  storeRequestStateText,
} = await server.ssrLoadModule(
  '/src/features/mdm-package-catalogue/self-service-presentation.ts',
)
const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
// The Go integration test holds these fixtures to the live response's shape.
const fixture = async (name) =>
  JSON.parse(
    await readFile(
      new URL(
        `../../../../internal/httpapi/testdata/mdm-package-catalogue/${name}`,
        import.meta.url,
      ),
      'utf8',
    ),
  )
const requests = await fixture('self-service-requests.json')
const offers = await fixture('self-service-offers.json')
const storeRequests = await fixture('self-service-store-requests.json')
const request = requests.items[0]
const offer = offers.items[0]
function client(response) {
  const calls = []
  return {
    calls,
    api: createSelfServiceAPI({
      read: async (path) => (calls.push([path]), response),
      submit: async (path, body) => (calls.push([path, body]), response),
    }),
  }
}

test('reads accept the server shape and call the served paths', async () => {
  const read = client(requests)
  assert.deepEqual(await read.api.readRequests(), requests)
  const list = client(offers)
  assert.deepEqual(await list.api.readOffers(offer.itemId), offers)
  assert.deepEqual(
    [...read.calls, ...list.calls],
    [
      ['/api/v1/mdm/self-service/requests'],
      [
        `/api/v1/mdm/package-catalogue/items/${offer.itemId}/self-service-offers`,
      ],
    ],
  )
})

test('a device record asks only for its own Mac', async () => {
  const device = client(requests)
  await device.api.readRequests(undefined, { deviceId: request.deviceId })
  const enrolment = client(requests)
  await enrolment.api.readRequests('a+1', { enrolmentId: request.enrolmentId })
  assert.deepEqual(
    [...device.calls, ...enrolment.calls],
    [
      [`/api/v1/mdm/self-service/requests?deviceId=${request.deviceId}`],
      [
        `/api/v1/mdm/self-service/requests?enrolmentId=${request.enrolmentId}&cursor=a%2B1`,
      ],
    ],
  )
})

test('a native offer keeps its package receipt separate from fresh app inventory', async () => {
  const native = { ...offer, approval: 'not-required' }
  const systemView = {
    enrolmentId: request.enrolmentId,
    available: true,
    packageState: 'installed',
    packageObservedAt: '2026-01-01T12:00:00Z',
    observedAppVersion: null,
    appObservedAt: null,
  }
  const list = (evidence) => ({
    items: [{ ...native, systemView: evidence }],
    truncated: false,
  })
  for (const evidence of [
    systemView,
    {
      ...systemView,
      observedAppVersion: '1.2.3',
      appObservedAt: '2026-01-01T12:01:00Z',
    },
    {
      ...systemView,
      available: false,
      packageState: null,
      packageObservedAt: null,
    },
  ]) {
    const page = list(evidence)
    assert.deepEqual(await client(page).api.readOffers(offer.itemId), page)
  }
  for (const change of [
    { observedAppVersion: '1.2.3' },
    { packageObservedAt: null },
    { available: false },
    { enrolmentId: null },
  ]) {
    await assert.rejects(
      client(list({ ...systemView, ...change })).api.readOffers(offer.itemId),
    )
  }
})

test('a request whose facts disagree is refused, never shown', async () => {
  const refused = [
    { state: 'installed' },
    { state: 'failed', reason: null },
    { state: 'failed', reason: 'because' },
    { state: 'confirmed', reason: 'not-verified' },
    { state: 'queued', deliveryId: null },
    { state: 'queued', reason: 'awaiting-script' },
    { state: 'queued', reason: 'awaiting-inventory', deliveryId: null },
    { state: 'confirmed', reason: 'awaiting-script' },
    {
      state: 'awaiting-confirmation',
      reason: 'awaiting-script',
      deliveryId: null,
    },
    { state: 'awaiting-approval' },
    { extra: true },
  ]
  for (const change of refused)
    await assert.rejects(
      client({
        items: [{ ...request, ...change }],
        nextCursor: null,
      }).api.readRequests(),
      undefined,
      JSON.stringify(change),
    )
})

test('a request waiting for device inventory is read and says what it waits for', async () => {
  const base = { ...request, deliveryId: null, decidedByUserId: null }
  const waiting = [
    { state: 'awaiting-approval', reason: null },
    { state: 'awaiting-approval', reason: 'awaiting-inventory' },
    {
      state: 'awaiting-inventory',
      approval: 'not-required',
      reason: 'awaiting-inventory',
    },
    {
      state: 'awaiting-inventory',
      approval: 'not-required',
      reason: 'ask-again',
    },
  ].map((change) => ({ ...base, ...change }))
  const page = { items: waiting, nextCursor: null }
  assert.deepEqual(await client(page).api.readRequests(), page)
  const words = waiting.map(selfServiceReason)
  assert.equal(words[0], null)
  assert.match(words[1], /no recent app inventory/)
  assert.equal(words[2], words[1])
  assert.match(words[3], /asks again/)
  // An approval that approved nothing never says the install is queued.
  assert.match(selfServiceApproved(waiting[1]), /^Not approved yet/)
  assert.match(
    selfServiceApproved({ ...request, state: 'queued' }),
    /^Approved\. The install is queued/,
  )
  for (const change of [
    { state: 'awaiting-approval', reason: 'ask-again' },
    { state: 'awaiting-inventory', approval: 'not-required', reason: null },
    { state: 'awaiting-inventory', approval: 'not-required', reason: 'No' },
    {
      state: 'awaiting-inventory',
      approval: 'required',
      reason: 'awaiting-inventory',
    },
    {
      state: 'awaiting-inventory',
      approval: 'not-required',
      reason: 'ask-again',
      deliveryId: request.deliveryId,
    },
  ])
    await assert.rejects(
      client({
        items: [{ ...base, ...change }],
        nextCursor: null,
      }).api.readRequests(),
      undefined,
      JSON.stringify(change),
    )
})

test('an offer without approval that follows promotions is refused', async () => {
  const bad = {
    ...offer,
    approval: 'not-required',
    versionPolicy: 'follow-approved',
    revisionId: null,
  }
  await assert.rejects(
    client({ items: [bad], truncated: false }).api.readOffers(offer.itemId),
  )
})

test('decisions name the request and reject an answer for another', async () => {
  const approve = client(request)
  await approve.api.approve(request.id)
  const reject = client({
    ...request,
    state: 'rejected',
    reason: 'Not licensed',
    deliveryId: null,
  })
  await reject.api.reject(request.id, 'Not licensed')
  assert.deepEqual(
    [...approve.calls, ...reject.calls],
    [
      [`/api/v1/mdm/self-service/requests/${request.id}/approval`, {}],
      [
        `/api/v1/mdm/self-service/requests/${request.id}/rejection`,
        { reason: 'Not licensed' },
      ],
    ],
  )
  await assert.rejects(client(request).api.approve(request.offerId))
})

for (const [response, outcome] of [
  [{ ...request, state: 'queued' }, /^Approved\. The install is queued/],
  [
    { ...request, state: 'awaiting-confirmation' },
    /waiting for a later inventory report/i,
  ],
  [request, /install was confirmed by device inventory/i],
  [
    { ...request, state: 'failed', reason: 'install-refused' },
    /install failed.*the Mac refused the install/i,
  ],
]) {
  test(`approval feedback reports the current ${response.state} outcome`, async () => {
    const approved = await client(response).api.approve(request.id)
    const message = selfServiceApproved(approved)
    assert.match(message, outcome)
    if (response.state !== 'queued') assert.doesNotMatch(message, /is queued/i)
  })
}

test('a refusal for the macOS minimum of the package says what to do', () => {
  for (const [code, outcome] of [
    ['os-below-minimum', /below the minimum.*Update the Mac first/u],
    ['os-inventory-unavailable', /not reported its version.*Refresh/u],
  ])
    assert.match(
      selfServiceFailure(
        new OwnerApiError(409, ConsoleAPIError.fromHTTPStatus(409, { code })),
      ),
      outcome,
    )
})

test('a conflict shows the reason that the server gave, and claims none it did not give', () => {
  const refused = (detail) =>
    selfServiceFailure(
      new OwnerApiError(
        409,
        ConsoleAPIError.fromHTTPStatus(409, { code: 'invalid-state', detail }),
      ),
    )
  assert.equal(
    refused('The offer behind this request was withdrawn.'),
    'The offer behind this request was withdrawn. Nothing changed.',
  )
  assert.match(
    refused('The request conflicts with current state.'),
    /^The state changed/u,
  )
})

test('a withdrawn offer without a delivery does not hide the managed requests page', async () => {
  const withdrawn = {
    ...request,
    id: '10000000-0000-4000-8000-000000000009',
    state: 'failed',
    stateAt: '2026-11-29T10:06:00Z',
    reason: 'offer-withdrawn',
    decidedByUserId: null,
    deliveryId: null,
  }
  const page = { items: [withdrawn, request], nextCursor: null }
  const received = await client(page).api.readRequests()
  assert.deepEqual(received, page)
  assert.match(selfServiceReason(received.items[0]), /withdrawn before.*queued/)

  for (const inconsistent of [
    { ...withdrawn, reason: 'install-refused' },
    { ...withdrawn, deliveryId: request.deliveryId },
  ])
    await assert.rejects(
      client({ ...page, items: [inconsistent, request] }).api.readRequests(),
    )
})

test('a script that stops a request leaves no delivery, and a later script keeps it', async () => {
  const failed = { ...request, state: 'failed', reason: 'not-sent' }
  const read = (change) =>
    client({
      items: [{ ...failed, ...change }],
      nextCursor: null,
    }).api.readRequests()
  const waiting = await read({
    state: 'queued',
    reason: 'awaiting-script',
    deliveryId: null,
  })
  assert.match(selfServiceReason(waiting.items[0]), /sent once the pre-install/)
  assert.match(
    selfServiceApproved(waiting.items[0]),
    /^Approved\. The package is sent once the pre-install/,
  )
  const stopped = await read({
    reason: 'preinstall-script-failed',
    deliveryId: null,
  })
  assert.match(selfServiceReason(stopped.items[0]), /was not sent/)
  const installed = await read({ reason: 'postinstall-script-failed' })
  assert.match(selfServiceReason(installed.items[0]), /is installed, but/)
  await assert.rejects(read({ reason: 'not-sent' }))
  await assert.rejects(
    read({ reason: 'postinstall-script-failed', deliveryId: null }),
  )
})

test('only confirmed reads as installed, and a failure explains itself', () => {
  for (const [state, words] of Object.entries(selfServiceStateText))
    assert.equal(/installed/i.test(words), state === 'confirmed', state)
  assert.match(
    selfServiceReason({ ...request, state: 'failed', reason: 're-enrolled' }),
    /enrolled again/,
  )
  assert.equal(
    selfServiceReason({ ...request, state: 'rejected', reason: 'No' }),
    'No',
  )
})

test('an acknowledged request explains which version still needs inventory confirmation', async () => {
  const {
    items: [acknowledged],
  } = await client({
    items: [{ ...request, state: 'awaiting-confirmation' }],
    nextCursor: null,
  }).api.readRequests()
  assert.ok(
    selfServiceReason(acknowledged)?.includes(acknowledged.targetVersion),
  )
})

test('a later page is asked for by its cursor and a malformed page is refused', async () => {
  const page = { items: [request], nextCursor: 'b/2' }
  const later = client(page)
  assert.deepEqual(await later.api.readRequests('a+1'), page)
  assert.deepEqual(later.calls, [
    ['/api/v1/mdm/self-service/requests?cursor=a%2B1'],
  ])
  for (const bad of [
    { items: [request] },
    { items: [request], nextCursor: '' },
    { items: [request], nextCursor: 2 },
    { items: [request], truncated: false },
    { items: [request], nextCursor: null, truncated: false },
    { items: null, nextCursor: null },
  ])
    await assert.rejects(
      client(bad).api.readRequests(),
      undefined,
      JSON.stringify(bad),
    )
  // A page that continues to itself would never end.
  await assert.rejects(client(page).api.readRequests('b/2'))
})

test('pages join in order and a request decided between them is shown once', () => {
  const at = (n, state = 'awaiting-approval') => ({
    ...request,
    id: `20000000-0000-4000-8000-00000000000${n}`,
    state,
  })
  const joined = appendSelfServiceRequests(
    { items: [at(1), at(2)], nextCursor: 'next' },
    { items: [at(3), at(1, 'rejected')], nextCursor: null },
  )
  assert.deepEqual(joined, {
    items: [at(2), at(3), at(1, 'rejected')],
    nextCursor: null,
  })
})

test('App Store requests read by Mac and page, and refuse facts that disagree', async () => {
  const [asked] = storeRequests.items
  const page = { ...storeRequests, nextCursor: 'b/2' }
  const read = client(page)
  assert.deepEqual(await read.api.readStoreRequests(), page)
  assert.deepEqual(
    await read.api.readStoreRequests('a+1', { deviceId: asked.deviceId }),
    page,
  )
  assert.deepEqual(read.calls, [
    ['/api/v1/mdm/self-service/store-requests'],
    [
      `/api/v1/mdm/self-service/store-requests?deviceId=${asked.deviceId}&cursor=a%2B1`,
    ],
  ])
  for (const bad of [
    { ...asked, state: 'on-hold' },
    { ...asked, state: 'failed' },
    { ...asked, state: 'awaiting-approval' },
    { ...asked, source: 'signed-package' },
    { ...asked, localUid: 0 },
    { ...asked, approval: 'required' },
    { ...asked, deviceDisplayName: '' },
    { ...asked, deviceDisplayName: 42 },
  ])
    await assert.rejects(
      client({ items: [bad], nextCursor: null }).api.readStoreRequests(),
      undefined,
      JSON.stringify(bad),
    )
})

test('request reads pass trimmed search and state filter alongside scope and cursor', async () => {
  const [asked] = storeRequests.items
  const managed = client(requests)
  await managed.api.readRequests(
    'c1',
    { deviceId: request.deviceId },
    undefined,
    {
      search: '  Studio Mac  ',
      state: 'awaiting-approval',
    },
  )
  await managed.api.readRequests(undefined, undefined, undefined, {
    search: '   ',
    state: 'other',
  })
  const store = client(storeRequests)
  await store.api.readStoreRequests(
    'c2',
    { enrolmentId: asked.enrolmentId },
    undefined,
    { search: '  Example  ' },
  )
  const nullable = { ...request, deviceDisplayName: null }
  assert.deepEqual(
    await client({ items: [nullable], nextCursor: null }).api.readRequests(),
    { items: [nullable], nextCursor: null },
  )
  assert.deepEqual(
    [...managed.calls, ...store.calls],
    [
      [
        `/api/v1/mdm/self-service/requests?deviceId=${request.deviceId}&state=awaiting-approval&search=Studio%20Mac&cursor=c1`,
      ],
      ['/api/v1/mdm/self-service/requests?state=other'],
      [
        `/api/v1/mdm/self-service/store-requests?enrolmentId=${asked.enrolmentId}&search=Example&cursor=c2`,
      ],
    ],
  )
})

test('an App Store request reads as installed only when confirmed and explains a hold', () => {
  const [asked] = storeRequests.items
  for (const [state, words] of Object.entries(storeRequestStateText))
    assert.equal(/installed/i.test(words), state === 'confirmed', state)
  assert.match(
    storeRequestReason({
      ...asked,
      state: 'on-hold',
      reason: 'patcher-title-held',
    }),
    /App Auto-Patch/,
  )
  assert.match(
    storeRequestReason({ ...asked, state: 'failed', reason: 're-enrolled' }),
    /enrolled again/,
  )
  assert.equal(
    storeRequestReason({
      ...asked,
      state: 'failed',
      reason: 'Device error code 12.',
    }),
    'Device error code 12.',
  )
})
