import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const api = await server.ssrLoadModule(
  '/src/features/mdm-service-certificates/service-certificates-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/mdm-service-certificates/MDMServiceCertificatesPage.tsx',
)
test.after(async () => {
  await server.close()
})

const canary = 'SCEP-CHALLENGE-CANARY-unit-61f0'

const summary = {
  id: '22222222-2222-4222-8222-222222222222',
  slug: 'lab-network',
  revision: 2,
  profileIdentifier: 'com.brewmdm.service-cert.lab-network',
  channel: 'device',
  settings: {
    displayName: 'Lab network identity',
    issuerOwner: 'Example Lab PKI',
    caUrl: 'https://ca.example.test/scep',
    subject: [
      { type: 'CN', value: 'mac-{{serial_number}}' },
      { type: 'O', value: 'Example Lab' },
    ],
    subjectAltName: { dnsName: '{{enrolment_id}}.devices.example.test' },
    keySize: 2048,
    keyUsage: 5,
    validityDays: 90,
    renewalWindowDays: 14,
    wifi: { ssid: 'ExampleLab', hidden: false, autoJoin: true },
    soleManagementRoute: true,
  },
  challengeConfigured: true,
  recoveryBoundary: 'sole-management-route',
  updatedAt: '2026-10-30T10:00:00Z',
  deliveries: [
    {
      enrolmentId: '33333333-3333-4333-8333-333333333333',
      channel: 'device',
      state: 'renewal-failed',
      generation: 2,
      revision: 2,
      installedRevision: 1,
      installedAt: '2026-08-01T10:00:00Z',
      renewalDueAt: '2026-10-16T10:00:00Z',
      expiresAt: '2026-10-30T10:00:00Z',
    },
  ],
}

async function withFetch(handler, run) {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  const calls = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic-csrf' }
  globalThis.fetch = async (path, init) => {
    calls.push({ path, init })
    return handler(path, init)
  }
  try {
    await run(calls)
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
}

test('built-in SCEP retains its selection without forwarding external inputs', () => {
  const draft = page.draftFrom(
    api.parseSummary({
      ...summary,
      challengeConfigured: false,
      settings: {
        ...summary.settings,
        builtIn: true,
        issuerOwner: 'BrewMDM',
        caUrl: 'https://devices.example.test/mdm/v1/service-ca/scep',
      },
    }),
  )
  const input = page.inputFrom({
    ...draft,
    challenge: 'stale',
    caUrl: 'https://ca.example.test/scep',
  })
  assert.equal(input.builtIn, true)
  assert.equal(input.caUrl, '')
  assert.equal('challenge' in input, false)
})

test('a summary that grows a challenge field is refused', () => {
  assert.equal(api.parseSummary(summary).slug, 'lab-network')
  assert.throws(() => api.parseSummary({ ...summary, challenge: canary }))
  assert.throws(() =>
    api.parseSummary({
      ...summary,
      settings: { ...summary.settings, challenge: canary },
    }),
  )
  assert.throws(() =>
    api.parseSummary({ ...summary, recoveryBoundary: 'something-else' }),
  )
  assert.throws(() =>
    api.parseSummary({
      ...summary,
      deliveries: [{ ...summary.deliveries[0], state: 'unknown' }],
    }),
  )
})

test('fields are masked by key name and the challenge is never prefilled', () => {
  assert.equal(page.inputTypeFor('challenge'), 'password')
  assert.equal(page.inputTypeFor('Challenge'), 'password')
  assert.equal(page.inputTypeFor('caUrl'), 'text')
  assert.equal(page.inputTypeFor('ssid'), 'text')
  const draft = page.draftFrom(api.parseSummary(summary))
  assert.equal(draft.challenge, '')
  assert.equal(draft.recoveryBoundaryAcknowledged, false)
  assert.equal(draft.commonName, 'mac-{{serial_number}}')
  assert.equal(draft.wifiEnabled, true)
  // A blank challenge keeps the stored one: the body omits the key.
  assert.equal('challenge' in page.inputFrom(draft), false)
})

test('the save body carries the challenge once and the response never does', async () => {
  const draft = {
    ...page.emptyDraft(),
    slug: 'lab-network',
    displayName: 'Lab network identity',
    caUrl: 'https://ca.example.test/scep',
    challenge: canary,
    commonName: 'mac-{{serial_number}}',
    validityDays: '90',
    renewalWindowDays: '14',
    wifiEnabled: true,
    ssid: 'ExampleLab',
    soleManagementRoute: true,
    recoveryBoundaryAcknowledged: true,
  }
  const input = page.inputFrom(draft)
  assert.equal(input.challenge, canary)
  assert.equal(input.soleManagementRoute, true)
  assert.equal(input.recoveryBoundaryAcknowledged, true)
  assert.deepEqual(input.subject, [
    { type: 'CN', value: 'mac-{{serial_number}}' },
  ])
  await withFetch(
    async () => Response.json(summary),
    async (calls) => {
      const saved = await api.saveServiceCertificate('lab-network', input)
      assert.equal(
        calls[0].path,
        '/api/v1/mdm/service-certificates/lab-network',
      )
      assert.equal(calls[0].init.method, 'PUT')
      assert.equal(JSON.parse(calls[0].init.body).challenge, canary)
      assert.equal(
        new Headers(calls[0].init.headers).get('X-CSRF-Token'),
        'synthetic-csrf',
      )
      assert.equal(JSON.stringify(saved).includes(canary), false)
    },
  )
  // Turning off Wi-Fi drops the recovery boundary with it.
  const noWifi = page.inputFrom({ ...draft, wifiEnabled: false })
  assert.equal(noWifi.soleManagementRoute, false)
  assert.equal(noWifi.recoveryBoundaryAcknowledged, false)
})

test('a delivery request names only the enrolment', async () => {
  await withFetch(
    async () =>
      Response.json({
        enrolmentId: '33333333-3333-4333-8333-333333333333',
        channel: 'device',
        state: 'install-pending',
        generation: 1,
        revision: 2,
      }),
    async (calls) => {
      const delivery = await api.deliverServiceCertificate(
        'lab-network',
        '33333333-3333-4333-8333-333333333333',
        false,
      )
      assert.equal(delivery.state, 'install-pending')
      assert.equal(
        calls[0].path,
        '/api/v1/mdm/service-certificates/lab-network/deliveries',
      )
      assert.deepEqual(JSON.parse(calls[0].init.body), {
        enrolmentId: '33333333-3333-4333-8333-333333333333',
        recoveryBoundaryAcknowledged: false,
      })
    },
  )
  assert.throws(() => api.configurationPath('../x'))
})

test('every state has a label and the recovery boundary is named', () => {
  for (const state of api.deliveryStates) assert.ok(page.stateLabels[state])
  assert.match(page.recoveryBoundaryName, /Recovery boundary/u)
  assert.match(page.recoveryBoundaryText, /only route to MDM/u)
})

test('an edit keeps subject attributes the form does not manage, in order', () => {
  const stored = {
    ...summary,
    settings: {
      ...summary.settings,
      subject: [
        { type: 'C', value: 'GB' },
        { type: 'CN', value: 'old' },
        { type: 'L', value: 'London' },
        { type: 'OU', value: 'Lab' },
      ],
    },
  }
  const draft = page.draftFrom(api.parseSummary(stored))
  assert.deepEqual(
    page.subjectFrom({
      ...draft,
      commonName: 'new',
      organisationalUnit: '',
      organisation: 'Example',
    }),
    [
      { type: 'C', value: 'GB' },
      { type: 'CN', value: 'new' },
      { type: 'L', value: 'London' },
      { type: 'O', value: 'Example' },
    ],
  )
})

test('a malformed name is refused as a request error before sending', () => {
  assert.throws(
    () => api.configurationPath('Bad Name'),
    (error) => error.cause.kind === 'http-status' && error.cause.status === 400,
  )
})

test('leaving a stored recovery boundary needs an explicit acknowledgement (D289)', () => {
  const stored = page.draftFrom(api.parseSummary(summary))
  assert.equal(page.leavesRecoveryBoundary(stored), false)
  for (const change of [
    { wifiEnabled: false },
    { ssid: 'OtherLab' },
    { soleManagementRoute: false },
  ]) {
    const draft = { ...stored, ...change, recoveryBoundaryAcknowledged: false }
    assert.equal(page.leavesRecoveryBoundary(draft), true)
    assert.equal(page.acknowledgementRequired(draft), true)
    // Unticked, the body never claims an acknowledgement.
    assert.equal(page.inputFrom(draft).recoveryBoundaryAcknowledged, false)
    assert.equal(
      page.inputFrom({ ...draft, recoveryBoundaryAcknowledged: true })
        .recoveryBoundaryAcknowledged,
      true,
    )
  }
  // A new configuration without the boundary needs nothing.
  assert.equal(page.acknowledgementRequired(page.emptyDraft()), false)
  // A delivery that leaves the boundary is flagged by the server.
  const flagged = api.parseDelivery({
    enrolmentId: '33333333-3333-4333-8333-333333333333',
    channel: 'device',
    state: 'installed',
    generation: 1,
    revision: 1,
    acknowledgementRequired: true,
  })
  assert.equal(flagged.acknowledgementRequired, true)
})

// Synthetic base64 bodies: the form only moves them; the server judges DER.
const rootA = 'MIIBroot' + 'A'.repeat(70)
const rootB = 'MIIBroot' + 'B'.repeat(70)

test('trust round-trips through the form: PEM in, base64 DER out, server names split', () => {
  const trusted = {
    ...summary,
    settings: {
      ...summary.settings,
      trustAnchors: [rootA, rootB],
      wifi: {
        ...summary.settings.wifi,
        trustedServerNames: ['radius.example.test', '*.example.test'],
      },
    },
  }
  const parsed = api.parseSummary(trusted)
  assert.deepEqual(parsed.settings.trustAnchors, [rootA, rootB])
  const draft = page.draftFrom(parsed)
  assert.match(draft.trustAnchorsPem, /-----BEGIN CERTIFICATE-----/u)
  assert.equal(draft.trustedServerNames, 'radius.example.test, *.example.test')
  const input = page.inputFrom({ ...draft, recoveryBoundaryAcknowledged: true })
  assert.deepEqual(input.trustAnchors, [rootA, rootB])
  assert.deepEqual(input.wifi.trustedServerNames, [
    'radius.example.test',
    '*.example.test',
  ])
  // Text outside a certificate block is sent for the server to refuse.
  assert.deepEqual(page.trustAnchorsFrom('not a certificate'), [
    'notacertificate',
  ])
  // No trust configured: neither key is sent.
  const plain = page.inputFrom(page.draftFrom(api.parseSummary(summary)))
  assert.equal('trustAnchors' in plain, false)
  assert.equal('trustedServerNames' in plain.wifi, false)
  // The parser refuses a non-base64 anchor and an unknown Wi-Fi key.
  assert.throws(() =>
    api.parseSummary({
      ...trusted,
      settings: { ...trusted.settings, trustAnchors: ['not base64!'] },
    }),
  )
  assert.throws(() =>
    api.parseSummary({
      ...trusted,
      settings: {
        ...trusted.settings,
        wifi: { ...trusted.settings.wifi, password: canary },
      },
    }),
  )
})

test('on the sole management route, narrowing trust needs acknowledgement and staging a new root does not', () => {
  const stored = page.draftFrom(
    api.parseSummary({
      ...summary,
      settings: {
        ...summary.settings,
        trustAnchors: [rootA],
        wifi: {
          ...summary.settings.wifi,
          trustedServerNames: ['radius.example.test'],
        },
      },
    }),
  )
  assert.equal(page.leavesRecoveryBoundary(stored), false)
  const staged = {
    ...stored,
    trustAnchorsPem: [rootA, rootB].map(page.pemFrom).join('\n'),
    trustedServerNames: 'radius.example.test, radius2.example.test',
  }
  assert.equal(page.leavesRecoveryBoundary(staged), false)
  for (const change of [
    { trustAnchorsPem: page.pemFrom(rootB) },
    { trustAnchorsPem: '' },
    { trustedServerNames: 'radius2.example.test' },
  ]) {
    const draft = { ...stored, ...change }
    assert.equal(page.leavesRecoveryBoundary(draft), true)
    assert.equal(page.inputFrom(draft).recoveryBoundaryAcknowledged, false)
  }
})

test('a delivery refused for an unreported template value says why; other refusals keep the generic text', async () => {
  const errors = await server.ssrLoadModule('/src/lib/console-api-error.ts')
  const named = errors.ConsoleAPIError.fromHTTPStatus(400, {
    parameter: api.deviceTemplateParameter,
  })
  assert.equal(page.deliveryErrorMessage(named), page.unreportedTemplateText)
  assert.match(page.unreportedTemplateText, /serial number or hardware UDID/u)
  const other = errors.ConsoleAPIError.fromHTTPStatus(409)
  assert.notEqual(page.deliveryErrorMessage(other), page.unreportedTemplateText)
  assert.equal(
    page.deliveryErrorMessage(new Error('x')),
    'The delivery could not be queued.',
  )
})

// BMC-0206.07 AC1: the configuration states its delivery channel and who
// operates the CA; the form round-trips the issuer owner. A summary for any
// other channel is refused.
test('the chain states its channel and issuer owner', () => {
  const parsed = api.parseSummary(summary)
  assert.equal(parsed.channel, 'device')
  assert.equal(parsed.settings.issuerOwner, 'Example Lab PKI')
  assert.throws(() => api.parseSummary({ ...summary, channel: 'user' }))
  const { channel: _omitted, ...withoutChannel } = summary
  assert.throws(() => api.parseSummary(withoutChannel))
  const draft = page.draftFrom(parsed)
  assert.equal(draft.issuerOwner, 'Example Lab PKI')
  assert.equal(page.inputFrom(draft).issuerOwner, 'Example Lab PKI')
  const { issuerOwner: _legacy, ...legacySettings } = summary.settings
  const legacy = api.parseSummary({ ...summary, settings: legacySettings })
  assert.equal(legacy.settings.issuerOwner, undefined)
  assert.equal(page.draftFrom(legacy).issuerOwner, '')
})

// BMC-0206.07 AC2: issuer unavailability is a state with an action, and a
// failed delivery the sweep retries carries its retry time.
test('issuer unavailability is an actionable state with its retry time', () => {
  const delivery = api.parseDelivery({
    enrolmentId: '33333333-3333-4333-8333-333333333333',
    channel: 'device',
    state: 'issuer-unavailable',
    generation: 3,
    revision: 2,
    installedRevision: 2,
    installedAt: '2026-08-01T10:00:00Z',
    expiresAt: '2026-10-30T10:00:00Z',
    nextRetryAt: '2026-10-20T11:00:00Z',
  })
  assert.equal(delivery.state, 'issuer-unavailable')
  assert.equal(delivery.nextRetryAt, '2026-10-20T11:00:00Z')
  assert.equal(page.stateLabels['issuer-unavailable'], 'Issuer unavailable')
  for (const state of [
    'install-failed',
    'renewal-failed',
    'issuer-unavailable',
    'expired',
  ])
    assert.ok(page.stateActions[state], `${state} has no action`)
})

test('only an outstanding built-in leaf permits revocation before installation', () => {
  for (const state of ['install-pending', 'install-failed']) {
    const pending = {
      enrolmentId: '33333333-3333-4333-8333-333333333333',
      channel: 'device',
      state,
      generation: 2,
      revision: 1,
    }
    assert.deepEqual(page.revocationChoices([api.parseDelivery(pending)]), [])
    const issued = api.parseDelivery({ ...pending, outstandingBuiltIn: true })
    assert.equal(issued.installedAt, undefined)
    assert.equal(page.revocationChoices([issued])[0].id, pending.enrolmentId)
    assert.ok(page.revocable({ ...issued, revokedAt: summary.updatedAt }))
  }
})

// BMC-0206.07 AC2: a recorded revocation is a state with an action and its
// time, sent as a body naming only the enrolment.
test('a revocation is recorded by enrolment and shown as revoked', async () => {
  const delivery = api.parseDelivery({
    enrolmentId: '33333333-3333-4333-8333-333333333333',
    channel: 'device',
    state: 'revoked',
    generation: 1,
    revision: 2,
    installedRevision: 2,
    installedAt: '2026-08-01T10:00:00Z',
    expiresAt: '2026-10-30T10:00:00Z',
    revokedAt: '2026-09-01T10:00:00Z',
  })
  assert.equal(delivery.revokedAt, '2026-09-01T10:00:00Z')
  assert.equal(page.stateLabels.revoked, 'Revoked')
  assert.ok(page.stateActions.revoked)
  assert.equal(page.revocable(delivery), false)
  assert.equal(
    page.revocable({ ...delivery, revokedAt: undefined, state: 'installed' }),
    true,
  )
  const bodies = []
  await withFetch(
    async (url, init) => {
      bodies.push({ url: String(url), body: JSON.parse(init.body) })
      return new Response(JSON.stringify(delivery), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      })
    },
    async () => {
      const recorded = await api.recordServiceCertificateRevocation(
        'lab-network',
        '33333333-3333-4333-8333-333333333333',
      )
      assert.equal(recorded.state, 'revoked')
    },
  )
  assert.deepEqual(bodies, [
    {
      url: '/api/v1/mdm/service-certificates/lab-network/revocations',
      body: { enrolmentId: '33333333-3333-4333-8333-333333333333' },
    },
  ])
})

// After a revocation a failed Owner delivery is not retried: its action line
// says to queue again rather than promising an automatic retry.
test('a failure after a revocation does not promise a retry', () => {
  const failed = {
    enrolmentId: '33333333-3333-4333-8333-333333333333',
    channel: 'device',
    state: 'issuer-unavailable',
    generation: 2,
    revision: 2,
    installedAt: '2026-08-01T10:00:00Z',
    revokedAt: '2026-09-01T10:00:00Z',
  }
  assert.equal(page.stateActionFor(failed), page.revokedIssuerFailureAction)
  assert.ok(!/retried automatically;/u.test(page.stateActionFor(failed)))
  const refused = { ...failed, state: 'install-failed' }
  assert.equal(page.stateActionFor(refused), page.revokedDeviceFailureAction)
  assert.ok(!/CA URL/u.test(page.stateActionFor(refused)))
  assert.ok(/command result/u.test(page.stateActionFor(refused)))
  assert.equal(
    page.stateActionFor({ ...failed, revokedAt: undefined }),
    page.stateActions['issuer-unavailable'],
  )
})

// #1601 AC1: a configuration chooses the device or the Mac user channel. The
// summary states the channel its latest revision names, each delivery states
// its own, and a user-channel delivery names the Mac's device enrolment.
test('the user channel round-trips and every delivery states its channel', () => {
  const userSummary = {
    ...summary,
    channel: 'user',
    recoveryBoundary: undefined,
    settings: {
      ...summary.settings,
      channel: 'user',
      soleManagementRoute: false,
      subject: [{ type: 'CN', value: '{{user_short_name}}' }],
    },
    deliveries: [
      {
        enrolmentId: '66666666-6666-4666-8666-666666666666',
        channel: 'user',
        deviceEnrolmentId: '33333333-3333-4333-8333-333333333333',
        state: 'install-pending',
        generation: 1,
        revision: 2,
      },
    ],
  }
  delete userSummary.recoveryBoundary
  const parsed = api.parseSummary(userSummary)
  assert.equal(parsed.channel, 'user')
  assert.equal(parsed.deliveries[0].channel, 'user')
  assert.equal(
    parsed.deliveries[0].deviceEnrolmentId,
    '33333333-3333-4333-8333-333333333333',
  )
  // The summary channel must agree with the latest revision's choice, and a
  // revision without one is the device channel.
  assert.throws(() => api.parseSummary({ ...userSummary, channel: 'device' }))
  assert.throws(() =>
    api.parseSummary({
      ...userSummary,
      settings: { ...userSummary.settings, channel: 'shared' },
    }),
  )
  const { channel: _dropped, ...noChannel } = userSummary.deliveries[0]
  assert.throws(() =>
    api.parseSummary({ ...userSummary, deliveries: [noChannel] }),
  )
  assert.throws(() =>
    api.parseSummary({
      ...summary,
      deliveries: [
        {
          ...summary.deliveries[0],
          deviceEnrolmentId: '33333333-3333-4333-8333-333333333333',
        },
      ],
    }),
  )
  const draft = page.draftFrom(parsed)
  assert.equal(draft.channel, 'user')
  const input = page.inputFrom({
    ...draft,
    wifiEnabled: true,
    soleManagementRoute: true,
  })
  assert.equal(input.channel, 'user')
  // A user-channel Wi-Fi never carries management, so nothing to acknowledge.
  assert.equal(input.soleManagementRoute, false)
  assert.equal(
    page.acknowledgementRequired({
      ...draft,
      wifiEnabled: true,
      soleManagementRoute: true,
    }),
    false,
  )
  assert.equal(
    page.inputFrom(page.draftFrom(api.parseSummary(summary))).channel,
    'device',
  )
  assert.match(page.channelTextFor('user'), /user’s keychain/u)
  assert.match(page.channelTextFor('device'), /Device channel/u)
})

// #1601 AC1: a user-channel delivery to a Mac with no user channel, or with
// several, says why.
test('a user-channel delivery refusal names the missing or ambiguous user channel', async () => {
  const errors = await server.ssrLoadModule('/src/lib/console-api-error.ts')
  const none = errors.ConsoleAPIError.fromHTTPStatus(400, {
    parameter: api.userChannelParameter,
  })
  assert.equal(page.deliveryErrorMessage(none), page.noUserChannelText)
  assert.match(page.noUserChannelText, /no user channel/u)
  const several = errors.ConsoleAPIError.fromHTTPStatus(400, {
    parameter: api.userChannelEnrolmentParameter,
  })
  assert.equal(
    page.deliveryErrorMessage(several),
    page.ambiguousUserChannelText,
  )
})

// #1599 AC1, AC2: an ACME configuration round-trips through the form: the
// directory URL, key type and size, hardware binding, attestation (never
// without a hardware-bound key) and extended key usage, and the summary
// refuses ACME options on a SCEP revision.
test('an ACME configuration round-trips and attestation needs a hardware-bound key', () => {
  const acmeSummary = {
    ...summary,
    settings: {
      ...summary.settings,
      caUrl: 'https://acme.example.test/directory',
      keySize: 384,
      keyUsage: 1,
      issuer: 'acme',
      acme: {
        keyType: 'ECSECPrimeRandom',
        hardwareBound: true,
        attest: true,
        extendedKeyUsage: ['1.3.6.1.5.5.7.3.2'],
      },
    },
  }
  const parsed = api.parseSummary(acmeSummary)
  assert.equal(parsed.settings.issuer, 'acme')
  assert.equal(parsed.settings.acme.hardwareBound, true)
  assert.throws(() =>
    api.parseSummary({
      ...acmeSummary,
      settings: { ...acmeSummary.settings, issuer: 'scep' },
    }),
  )
  assert.throws(() =>
    api.parseSummary({
      ...acmeSummary,
      settings: { ...acmeSummary.settings, acme: undefined },
    }),
  )
  assert.throws(() =>
    api.parseSummary({
      ...acmeSummary,
      settings: {
        ...acmeSummary.settings,
        acme: { ...acmeSummary.settings.acme, keyType: 'DSA' },
      },
    }),
  )
  const draft = page.draftFrom(parsed)
  assert.equal(draft.issuer, 'acme')
  assert.equal(draft.extendedKeyUsage, '1.3.6.1.5.5.7.3.2')
  const input = page.inputFrom(draft)
  assert.equal(input.issuer, 'acme')
  assert.deepEqual(input.acme, {
    keyType: 'ECSECPrimeRandom',
    hardwareBound: true,
    attest: true,
    extendedKeyUsage: ['1.3.6.1.5.5.7.3.2'],
  })
  assert.equal(input.keySize, 384)
  const unbound = page.inputFrom({
    ...draft,
    hardwareBound: false,
    attest: true,
  })
  assert.equal(unbound.acme.attest, false)
  assert.deepEqual(page.keySizeOptions(draft), ['256', '384'])
  assert.deepEqual(page.keySizeOptions({ ...draft, hardwareBound: false }), [
    '256',
    '384',
    '521',
  ])
  assert.deepEqual(page.keySizeOptions({ ...draft, acmeKeyType: 'RSA' }), [
    '2048',
    '3072',
    '4096',
  ])
  assert.deepEqual(page.keySizeOptions(page.emptyDraft()), ['2048', '4096'])
  assert.match(
    page.acmeKeyText(parsed.settings.acme, 384),
    /P-384 elliptic curve, hardware-bound in the Secure Enclave, attested/u,
  )
  const scep = page.inputFrom(page.draftFrom(api.parseSummary(summary)))
  assert.equal(scep.issuer, 'scep')
  assert.equal('acme' in scep, false)
})

test('published group revision and named devices survive a status refresh', async () => {
  const groupIds = ['44444444-4444-4444-8444-444444444444']
  const nextRetryAt = '2026-10-30T11:00:00Z'
  const mac = summary.deliveries[0]
  const target = {
    enrolmentId: mac.enrolmentId,
    channel: 'device',
    deviceName: 'Reception Mac',
    generation: 1,
    revision: 1,
  }
  await withFetch(
    async () =>
      Response.json({
        format: 'brewmdm.mdm-service-certificates.v1',
        configurations: [
          {
            ...summary,
            groupAssignment: { revision: 1, groupIds },
            deliveries: [
              {
                ...target,
                state: 'install-failed',
                nextRetryAt,
                observedAt: summary.updatedAt,
              },
              {
                ...target,
                enrolmentId: '55555555-5555-4555-8555-555555555555',
                deviceName: 'Lab Mac',
                state: 'awaiting-install',
                generation: 0,
              },
            ],
          },
        ],
      }),
    async () => {
      const [refreshed] = await api.listServiceCertificates()
      assert.deepEqual(refreshed.groupAssignment, { revision: 1, groupIds })
      const [failed, waiting] = refreshed.deliveries
      assert.equal(failed.deviceName, 'Reception Mac')
      assert.equal(failed.observedAt, summary.updatedAt)
      assert.equal(failed.nextRetryAt, nextRetryAt)
      assert.match(page.stateActionFor(failed), /will retry/u)
      assert.equal(waiting.generation, 0)
      assert.equal(waiting.deviceName, 'Lab Mac')
      assert.equal(waiting.nextRetryAt, undefined)
    },
  )
})

test('named revocation selections retain exact enrolments even with duplicate names', async () => {
  const first = { ...summary.deliveries[0], deviceName: 'Lab Mac' }
  const second = {
    ...first,
    enrolmentId: '55555555-5555-4555-8555-555555555555',
    channel: 'user',
  }
  const revoked = {
    ...first,
    enrolmentId: '66666666-6666-4666-8666-666666666666',
    revokedAt: summary.updatedAt,
    state: 'revoked',
  }
  const choices = page.revocationChoices([first, second, revoked])
  assert.deepEqual(
    choices.map(({ id }) => id),
    [first.enrolmentId, second.enrolmentId],
  )
  assert.ok(choices.every(({ label }) => label.startsWith('Lab Mac')))
  assert.notEqual(choices[0].label, choices[1].label)
  await withFetch(
    async () =>
      Response.json({
        ...second,
        revokedAt: summary.updatedAt,
        state: 'revoked',
      }),
    async (calls) => {
      await api.recordServiceCertificateRevocation(summary.slug, choices[1].id)
      assert.deepEqual(JSON.parse(calls[0].init.body), {
        enrolmentId: second.enrolmentId,
      })
    },
  )
  assert.deepEqual(page.revocationChoices([]), [])
})

// The built-in service CA (#2948) carries public material only: a CSR, the
// chain and fingerprints. A status that grows any other field is refused.
// PEM armour is built, never written, so no literal armour line is committed.
const armoured = (label, body = 'MIIB') =>
  `${'-'.repeat(5)}BEGIN ${label}${'-'.repeat(5)}\n${body}\n${'-'.repeat(5)}END ${label}${'-'.repeat(5)}\n`
const issuingCertificate = armoured('CERTIFICATE', 'MIIB')
const rootCertificate = armoured('CERTIFICATE', 'MIIC\nAQ==')
const caPending = {
  id: '8a3c9d4e-1f2b-4c5d-9e6f-7a8b9c0d1e2f',
  requestedAt: '2026-12-12T10:00:00Z',
  csr: armoured('CERTIFICATE REQUEST'),
}
const caActive = {
  id: '9b4d0e5f-2a3c-4d6e-8f70-8b9c0d1e2f3a',
  subject: 'CN=BrewMDM Service Issuing CA',
  notBefore: '2026-12-12T10:00:00Z',
  notAfter: '2029-12-12T10:00:00Z',
  sha256Fingerprint: 'a'.repeat(64),
  rootSubject: 'CN=Example Lab Root',
  rootNotAfter: '2036-12-12T10:00:00Z',
  rootSha256Fingerprint: 'b'.repeat(64),
  activatedAt: '2026-12-12T11:00:00Z',
  chain: issuingCertificate + rootCertificate,
  crlUrl:
    'https://devices.example.test/mdm/v1/service-ca/issuers/9b4d0e5f-2a3c-4d6e-8f70-8b9c0d1e2f3a/crl',
}

test('the built-in CA status reads its state from what it carries', () => {
  assert.deepEqual(api.parseCAStatus({ state: 'unconfigured' }), {
    state: 'unconfigured',
  })
  assert.equal(
    api.parseCAStatus({ state: 'pending', pending: caPending }).pending.id,
    caPending.id,
  )
  const both = api.parseCAStatus({
    state: 'active',
    pending: caPending,
    active: caActive,
  })
  assert.equal(both.active.chain, caActive.chain)
  for (const value of [
    { state: 'active', pending: caPending },
    { state: 'pending', active: caActive },
    { state: 'unconfigured', pending: caPending },
    { state: 'pending', pending: { ...caPending, privateKey: 'x' } },
    { state: 'active', active: { ...caActive, privateKey: 'x' } },
    {
      state: 'active',
      active: { ...caActive, sha256Fingerprint: 'A'.repeat(64) },
    },
    { state: 'pending', pending: { ...caPending, csr: 'not a request' } },
    { state: 'unconfigured', key: 'x' },
  ])
    assert.throws(() => api.parseCAStatus(value))
})

test('the built-in CA readback supplies separate public certificates or refuses the download', async () => {
  let chain = caActive.chain
  await withFetch(
    async () =>
      Response.json({ state: 'active', active: { ...caActive, chain } }),
    async () => {
      const { active } = await api.getServiceCA()
      assert.equal(active.issuingCertificate, issuingCertificate)
      assert.equal(active.rootCertificate, rootCertificate)
      assert.equal(active.chain, issuingCertificate + rootCertificate)

      for (const malformed of [
        issuingCertificate,
        issuingCertificate + rootCertificate + armoured('PRIVATE KEY'),
        issuingCertificate + rootCertificate + issuingCertificate,
        issuingCertificate + armoured('CERTIFICATE', 'not-base64'),
      ]) {
        chain = malformed
        await assert.rejects(() => api.getServiceCA())
      }
    },
  )
})

test('the built-in CA set-up sends an empty begin and the two certificates', async () => {
  await withFetch(
    async () => Response.json({ state: 'pending', pending: caPending }),
    async (calls) => {
      await api.beginServiceCARequest()
      assert.equal(calls[0].path, '/api/v1/mdm/service-ca/issuing-requests')
      assert.equal(calls[0].init.method, 'POST')
      assert.equal(calls[0].init.body, '{}')
    },
  )
  await withFetch(
    async () => Response.json({ state: 'active', active: caActive }),
    async (calls) => {
      const status = await api.activateServiceCA('ISSUER-PEM', 'ROOT-PEM')
      assert.equal(status.state, 'active')
      assert.equal(calls[0].path, '/api/v1/mdm/service-ca/issuing-certificate')
      assert.equal(calls[0].init.method, 'PUT')
      assert.deepEqual(JSON.parse(calls[0].init.body), {
        issuerCertificate: 'ISSUER-PEM',
        rootCertificate: 'ROOT-PEM',
      })
    },
  )
})
