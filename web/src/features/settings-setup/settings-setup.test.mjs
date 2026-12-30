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
const {
  connectorRows: rowsFor,
  registerAppsLocationCapability,
  connectorReadCapabilities,
  readPushStatus,
} = await server.ssrLoadModule(
  '/src/features/settings-setup/connector-status.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { ConnectorStatusTable } = await server.ssrLoadModule(
  '/src/features/settings-setup/SettingsSetupPage.tsx',
)
const { createADEAPI } = await server.ssrLoadModule(
  '/src/features/fleet/ade-api.ts',
)
const { SetupReturnLink } = await server.ssrLoadModule(
  '/src/features/settings-setup/SetupReturnLink.tsx',
)
const { AppleBusinessConnectionForm } = await server.ssrLoadModule(
  '/src/features/settings-setup/AppleBusinessSetup.tsx',
)
const { consoleRoutes } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)

test.after(async () => {
  await server.close()
})

test('Apple Business reads back the service and version but keeps mutations out of a read-only session', () => {
  const view = (writable) =>
    renderToStaticMarkup(
      createElement(AppleBusinessConnectionForm, {
        setting: {
          key: 'mdm.appleBusiness.binding',
          value: 'fixture-service@v2',
          revision: 2,
        },
        canConnect: writable,
        canDisconnect: writable,
      }),
    )
  assert.match(view(false), /value="fixture-service"/)
  assert.match(view(false), /value="v2"/)
  assert.doesNotMatch(view(false), /Disconnect|Save connection/)
  assert.match(view(true), /Disconnect/)
  assert.match(view(true), /Save connection changes/)
  assert.doesNotMatch(view(true), /Confirm disconnect|type="file"/)
})

const activeCertificate = {
  status: 'active',
  topic: 'com.apple.mgmt.External.example',
  expiresAt: '2027-11-01T00:00:00Z',
  accountHint: null,
}

const pushStatus = {
  readAt: '2026-11-01T00:00:00Z',
  certificate: activeCertificate,
  pending: false,
}

const tokenAsOf = '2026-11-01T00:00:00Z'
const adeToken = {
  serverName: 'Fixture ADE server',
  expiresAt: '2027-03-01T00:00:00Z',
  expiryWindow: null,
}

function adeStatus(token) {
  return { adeToken: { kind: 'ready', value: { asOf: tokenAsOf, token } } }
}

const owner = { registerAppsLocation: true }
const connectorRows = (value, session = owner) => rowsFor(value, session)

const registeredLocation = {
  unitId: 'abf603d3-3d1c-4902-aa11-e07852d95653',
  libraryUid: 'fixture-library',
  displayName: 'Fixture Library Display',
  state: 'registered',
  expiresAt: '2027-11-01T00:00:00Z',
}

function locations(...items) {
  return {
    appsLocations: {
      kind: 'ready',
      value: { asOf: '2026-11-01T00:00:00Z', locations: items },
    },
  }
}

const builtInCA = {
  issuerSubject: 'CN=Built-in issuer',
  rootSubject: 'CN=Built-in root',
  rootSha256: 'c'.repeat(64),
  notAfter: '2029-01-01T00:00:00Z',
}

function reads(overrides = {}) {
  return {
    push: {
      kind: 'ready',
      value: pushStatus,
    },
    alarms: {
      kind: 'ready',
      value: { asOf: '2026-11-01T00:00:00Z', alarms: [] },
    },
    serviceCertificates: {
      kind: 'ready',
      value: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          slug: 'wifi',
          deliveries: [
            {
              enrolmentId: '22222222-2222-4222-8222-222222222222',
              state: 'installed',
              generation: 1,
              revision: 1,
              expiresAt: '2027-02-01T00:00:00Z',
            },
            {
              enrolmentId: '33333333-3333-4333-8333-333333333333',
              state: 'installed',
              generation: 1,
              revision: 1,
              expiresAt: '2027-01-01T00:00:00Z',
            },
          ],
        },
      ],
    },
    enrolmentIssuer: { kind: 'ready', value: { builtIn: builtInCA } },
    identityProvider: {
      kind: 'ready',
      value: {
        connection: {
          issuer: 'https://idp.example.test',
          clientId: 'brewmdm',
          redirectUri: 'https://brewmdm.example.test/callback',
          jitEnabled: false,
          revision: 1,
          secretReferenceConfigured: true,
        },
      },
    },
    notificationSinks: {
      kind: 'ready',
      value: [
        {
          id: 'sink-1',
          kind: 'webhook',
          destinationSource: 'sealed',
          destination: 'https://hooks.example.test/brewmdm',
          host: 'hooks.example.test',
          createdAt: '2026-10-01T00:00:00Z',
          lastSuccessAt: '2026-10-02T00:00:00Z',
          lastFailureAt: null,
          pausedAt: null,
          consecutiveFailures: 0,
          droppedWhilePaused: 0,
        },
      ],
    },
    ...locations(registeredLocation),
    ...adeStatus(adeToken),
    ...overrides,
  }
}

const byId = (rows) => Object.fromEntries(rows.map((row) => [row.id, row]))
const holdingConnectors = (rows) =>
  rows.filter(({ holdsSetup }) => holdsSetup).map(({ id }) => id)

test('Setup lists every connector in order with its observed status', () => {
  const rows = connectorRows(reads())
  assert.deepEqual(
    rows.map(({ id, state }) => [id, state]),
    [
      ['push-certificate', 'configured'],
      ['service-certificates', 'configured'],
      ['enrolment-issuer', 'configured'],
      ['identity-provider', 'configured'],
      ['notification-sink', 'configured'],
      ['ade-token', 'configured'],
      ['apps-token', 'configured'],
    ],
  )
  const row = byId(rows)
  assert.equal(row['push-certificate'].expiresAt, '2027-11-01T00:00:00Z')
  // The earliest installed certificate expiry is the one that matters.
  assert.equal(row['service-certificates'].expiresAt, '2027-01-01T00:00:00Z')
  assert.equal(row['identity-provider'].expiresAt, null)
  assert.equal(row['ade-token'].action, null)
  assert.equal(row['apps-token'].expiresAt, '2027-11-01T00:00:00Z')
  assert.deepEqual(holdingConnectors(rows), [])
})

test('Setup says which CA issues enrolment identities and links to its page', () => {
  const issuer = (value) =>
    byId(connectorRows(reads({ enrolmentIssuer: { kind: 'ready', value } })))[
      'enrolment-issuer'
    ]
  const action = {
    label: 'Open enrolment identity issuer',
    href: '/settings/enrolment-identity-issuer',
  }
  const builtIn = issuer({ builtIn: builtInCA })
  assert.equal(builtIn.detail, 'Built-in CA')
  assert.equal(builtIn.expiresAt, builtInCA.notAfter)
  assert.deepEqual(builtIn.action, action)

  const active = {
    displayName: 'Corporate device CA',
    trustNotAfter: '2036-12-12T10:00:00Z',
  }
  const health = { unavailable: false, consecutiveFailures: 0 }
  const external = issuer({ builtIn: builtInCA, active, health })
  assert.equal(external.detail, 'External: Corporate device CA')
  assert.equal(external.state, 'configured')
  assert.equal(external.expiresAt, active.trustNotAfter)
  assert.deepEqual(external.action, action)

  const failing = issuer({
    active,
    health: { unavailable: true, consecutiveFailures: 3 },
  })
  assert.equal(failing.state, 'attention')
  assert.match(
    failing.detail,
    /^External: Corporate device CA\. .*cannot enrol/u,
  )

  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ConnectorStatusTable, { rows: [external] }),
    ),
  )
  assert.match(markup, /External: Corporate device CA/u)
  assert.match(markup, /href="\/settings\/enrolment-identity-issuer"/u)

  const denied = byId(
    connectorRows(reads({ enrolmentIssuer: { kind: 'denied' } })),
  )['enrolment-issuer']
  assert.equal(denied.action, null)
})

test('each available connector has a single action into its existing Settings body', () => {
  const rows = byId(connectorRows(reads()))
  assert.deepEqual(rows['push-certificate'].action, {
    label: 'Open push certificate',
    href: '/settings/mdm-onboarding',
  })
  assert.deepEqual(rows['service-certificates'].action, {
    label: 'Open service certificates',
    href: '/settings/service-certificates',
  })
  assert.deepEqual(rows['identity-provider'].action, {
    label: 'Open identity provider',
    href: '/settings/authentication',
  })
  assert.deepEqual(rows['notification-sink'].action, {
    label: 'Open notification destinations',
    href: '/settings/notifications',
  })
  assert.deepEqual(rows['apps-token'].action, {
    label: 'Open Apps and Books',
    href: '/settings/apps-and-books',
  })
  for (const { action } of Object.values(rows)) {
    if (action === null) continue
    const route = consoleRoutes.find(({ path }) => path === action.href)
    assert.ok(route, `${action.href} must be a mounted console route`)
    assert.equal(route.section, 'Settings')
  }
})

test('absent connectors are not configured and their action is to set them up', () => {
  const rows = byId(
    connectorRows(
      reads({
        push: {
          kind: 'ready',
          value: {
            readAt: '2026-11-01T00:00:00Z',
            certificate: null,
            pending: true,
          },
        },
        serviceCertificates: { kind: 'ready', value: [] },
        identityProvider: { kind: 'ready', value: { connection: null } },
        notificationSinks: { kind: 'ready', value: [] },
      }),
    ),
  )
  for (const id of [
    'push-certificate',
    'service-certificates',
    'identity-provider',
    'notification-sink',
  ]) {
    assert.equal(rows[id].state, 'not-configured', id)
    assert.match(rows[id].action.label, /^Set up /u)
  }
  assert.match(rows['push-certificate'].detail, /signing request is pending/u)
})

test('expiry and delivery failures need attention, using the recorded alarm window', () => {
  const expiresAt = '2026-11-20T00:00:00Z'
  const rows = byId(
    connectorRows(
      reads({
        push: {
          kind: 'ready',
          value: {
            ...pushStatus,
            certificate: { ...activeCertificate, expiresAt },
          },
        },
        alarms: {
          kind: 'ready',
          value: {
            asOf: '2026-11-01T00:00:00Z',
            alarms: [
              {
                kind: 'push-certificate',
                expiresAt,
                window: '30d',
                recordedAt: '2026-10-31T00:00:00Z',
              },
            ],
          },
        },
        serviceCertificates: {
          kind: 'ready',
          value: [
            {
              id: '11111111-1111-4111-8111-111111111111',
              slug: 'wifi',
              deliveries: [
                {
                  enrolmentId: '22222222-2222-4222-8222-222222222222',
                  state: 'renewal-failed',
                  generation: 2,
                  revision: 1,
                  expiresAt: '2026-11-10T00:00:00Z',
                },
              ],
            },
          ],
        },
        notificationSinks: {
          kind: 'ready',
          value: [
            {
              id: 'sink-1',
              kind: 'webhook',
              destinationSource: 'sealed',
              destination: 'https://hooks.example.test/brewmdm',
              host: 'hooks.example.test',
              createdAt: '2026-10-01T00:00:00Z',
              lastSuccessAt: '2026-10-02T00:00:00Z',
              lastFailureAt: '2026-10-03T00:00:00Z',
              pausedAt: null,
              consecutiveFailures: 0,
              droppedWhilePaused: 0,
            },
          ],
        },
      }),
    ),
  )
  assert.equal(rows['push-certificate'].state, 'attention')
  assert.match(rows['push-certificate'].detail, /within 30 days/u)
  assert.equal(rows['push-certificate'].action.label, 'Review push certificate')
  assert.equal(rows['service-certificates'].state, 'attention')
  assert.match(
    rows['service-certificates'].detail,
    /1 delivery needs attention/u,
  )
  assert.equal(rows['notification-sink'].state, 'attention')
  const expired = byId(
    connectorRows(
      reads({
        push: {
          kind: 'ready',
          value: {
            readAt: '2026-11-01T00:00:00Z',
            certificate: {
              ...activeCertificate,
              status: 'expired',
              expiresAt: '2026-10-01T00:00:00Z',
            },
            pending: false,
          },
        },
      }),
    ),
  )
  assert.equal(expired['push-certificate'].state, 'attention')
  assert.match(expired['push-certificate'].detail, /has expired/u)
  assert.deepEqual(holdingConnectors(Object.values(expired)), [
    'push-certificate',
  ])
})

test('a paused notification destination needs review even without a recent delivery failure', () => {
  const sink = reads().notificationSinks.value[0]
  const rows = byId(
    connectorRows(
      reads({
        notificationSinks: {
          kind: 'ready',
          value: [{ ...sink, pausedAt: '2026-10-03T00:00:00Z' }],
        },
      }),
    ),
  )
  assert.equal(rows['notification-sink'].state, 'attention')
  assert.match(rows['notification-sink'].detail, /1 paused/u)
  assert.deepEqual(rows['notification-sink'].action, {
    label: 'Review notification destinations',
    href: '/settings/notifications',
  })
})

test('an unread connector is unknown, a failed read is unavailable with its cause, and neither holds setup open', () => {
  const cause = 'Server returned HTTP 503.'
  const rows = byId(
    connectorRows(
      reads({
        push: { kind: 'denied' },
        serviceCertificates: { kind: 'failed', cause },
        identityProvider: { kind: 'loading' },
      }),
    ),
  )
  assert.equal(rows['push-certificate'].state, 'unknown')
  assert.equal(rows['push-certificate'].action, null)
  assert.match(rows['push-certificate'].detail, /cannot read/u)
  assert.equal(rows['service-certificates'].state, 'unavailable')
  assert.equal(
    rows['service-certificates'].detail,
    `The status could not be read. ${cause}`,
  )
  assert.equal(
    rows['service-certificates'].action.href,
    '/settings/service-certificates',
  )
  assert.equal(rows['identity-provider'].state, 'unknown')
  // Only a known state that needs doing holds setup open: a failed, denied or
  // still-loading read never does.
  assert.deepEqual(holdingConnectors(Object.values(rows)), [])
  for (const id of [
    'push-certificate',
    'service-certificates',
    'identity-provider',
  ])
    assert.equal(rows[id].holdsSetup, false, id)
})

test('an unreadable push status still shows a recorded push certificate alarm', () => {
  const alarms = {
    kind: 'ready',
    value: {
      asOf: '2026-11-01T00:00:00Z',
      alarms: [
        {
          kind: 'push-certificate',
          expiresAt: '2026-11-20T00:00:00Z',
          window: '30d',
          recordedAt: '2026-10-31T00:00:00Z',
        },
      ],
    },
  }
  const failed = byId(
    connectorRows(
      reads({
        push: { kind: 'failed', cause: 'Server returned HTTP 503.' },
        alarms,
      }),
    ),
  )
  assert.equal(failed['push-certificate'].state, 'attention')
  assert.deepEqual(holdingConnectors(Object.values(failed)), [
    'push-certificate',
  ])
  assert.equal(failed['push-certificate'].action, null)
  const expired = byId(
    connectorRows(
      reads({
        push: { kind: 'denied' },
        alarms: {
          kind: 'ready',
          value: {
            ...alarms.value,
            alarms: [{ ...alarms.value.alarms[0], window: 'expired' }],
          },
        },
      }),
    ),
  )
  assert.equal(expired['push-certificate'].state, 'attention')
  assert.match(expired['push-certificate'].detail, /has expired/u)
  assert.equal(expired['push-certificate'].action, null)
  // Without device.approve the alarm is shown but cannot hold setup open.
  assert.deepEqual(holdingConnectors(Object.values(expired)), [])
  assert.equal(failed['push-certificate'].holdsSetup, true)
  assert.equal(expired['push-certificate'].holdsSetup, false)
})

const readyPush = {
  assetOriginConfigured: true,
  scepAuthorityReady: true,
  signingCredentialAvailable: true,
  pushCredentialReady: true,
}

test('active push certificate metadata does not make unavailable custody ready', () => {
  const rows = connectorRows(
    reads({
      push: {
        kind: 'ready',
        value: {
          ...pushStatus,
          readiness: { ...readyPush, pushCredentialReady: false },
        },
      },
    }),
  )
  const push = byId(rows)['push-certificate']
  assert.equal(push.state, 'attention')
  assert.match(push.detail, /push credential is unavailable/i)
  assert.equal(push.expiresAt, activeCertificate.expiresAt)
  assert.equal(push.expiryState, undefined)
  assert.deepEqual(push.evidence, {
    source: 'Push certificate status read',
    at: pushStatus.readAt,
  })
  assert.deepEqual(push.action, {
    label: 'Review push certificate',
    href: '/settings/mdm-onboarding',
  })
  assert.deepEqual(holdingConnectors(rows), ['push-certificate'])
})

test('an installed push certificate still needs attention when deployment prerequisites are missing', () => {
  const push = byId(
    connectorRows(
      reads({
        push: {
          kind: 'ready',
          value: {
            ...pushStatus,
            readiness: { ...readyPush, assetOriginConfigured: false },
          },
        },
      }),
    ),
  )['push-certificate']
  assert.equal(push.state, 'attention')
  assert.equal(push.expiresAt, activeCertificate.expiresAt)
  assert.match(push.recovery.href, /#apple-mdm$/u)
})

test('an alarm for a replaced push certificate does not override the current read', () => {
  const rows = connectorRows(
    reads({
      push: { kind: 'ready', value: { ...pushStatus, readiness: readyPush } },
      alarms: {
        kind: 'ready',
        value: {
          asOf: '2026-10-31T00:00:00Z',
          alarms: [
            {
              kind: 'push-certificate',
              expiresAt: '2026-10-30T00:00:00Z',
              window: 'expired',
              recordedAt: '2026-10-31T00:00:00Z',
            },
          ],
        },
      },
    }),
  )
  const push = byId(rows)['push-certificate']
  assert.equal(push.state, 'configured')
  assert.equal(push.expiryState, undefined)
  assert.equal(push.expiresAt, activeCertificate.expiresAt)
  assert.deepEqual(push.evidence, {
    source: 'Push certificate status read',
    at: pushStatus.readAt,
  })
  assert.deepEqual(holdingConnectors(rows), [])
})

test('Setup shows the newer expiry alarm when the earlier push status names a different certificate', () => {
  const expiresAt = '2026-11-02T00:00:00Z'
  const recordedAt = '2026-11-03T00:00:00Z'
  const rows = connectorRows(
    reads({
      push: { kind: 'ready', value: { ...pushStatus, readiness: readyPush } },
      alarms: {
        kind: 'ready',
        value: {
          asOf: recordedAt,
          alarms: [
            {
              kind: 'push-certificate',
              expiresAt,
              window: 'expired',
              recordedAt,
            },
          ],
        },
      },
    }),
  )
  const push = byId(rows)['push-certificate']
  assert.equal(push.expiryState, 'expired')
  assert.equal(push.expiresAt, expiresAt)
  assert.deepEqual(push.evidence, {
    source: 'Recorded expiry alarm',
    at: recordedAt,
  })
  assert.deepEqual(push.action, {
    label: 'Review push certificate',
    href: '/settings/mdm-onboarding',
  })
  assert.deepEqual(holdingConnectors(rows), ['push-certificate'])
})

// The server's single 403 body for every authorisation refusal: freshness,
// role and scope alike (internal/httpapi ResolveFailure).
function forbidden() {
  return ConsoleAPIError.fromHTTPStatus(403, {
    code: 'forbidden',
    detail: 'This session is not permitted to perform this action.',
    retryable: false,
  })
}

test('a push status read that succeeds is ready', async () => {
  assert.deepEqual(await readPushStatus(async () => pushStatus), {
    kind: 'ready',
    value: pushStatus,
  })
})

test('a refused push status read is unavailable with its cause', async () => {
  assert.deepEqual(
    await readPushStatus(async () => {
      throw forbidden()
    }),
    {
      kind: 'failed',
      cause: 'This session is not permitted to perform this action.',
    },
  )
})

test('any other push status failure is unavailable with its cause', async () => {
  assert.deepEqual(
    await readPushStatus(async () => {
      throw ConsoleAPIError.fromHTTPStatus(503)
    }),
    { kind: 'failed', cause: 'The server is temporarily unavailable.' },
  )
})

test('a shared health read keeps its last value through a later failure', async () => {
  const { settledShellRead } = await server.ssrLoadModule(
    '/src/app/shell-health-reads.tsx',
  )
  const ready = { kind: 'ready', value: [] }
  const failed = { kind: 'failed', cause: 'Server returned HTTP 503.' }
  assert.equal(settledShellRead(ready, failed), ready)
  assert.equal(settledShellRead({ kind: 'loading' }, failed), failed)
  const next = { kind: 'ready', value: [1] }
  assert.equal(settledShellRead(ready, next), next)
})

test('a shared health read from an earlier grant generation is refused', async () => {
  const { shellHealthState, publishShellRead } = await server.ssrLoadModule(
    '/src/app/shell-health-reads.tsx',
  )
  const identity = {}
  const granted = { alarms: true, notificationSinks: true }
  const earlier = shellHealthState(identity, granted)
  // The same session, reset by a grant change: a new generation.
  const current = shellHealthState(identity, granted)
  assert.notEqual(earlier.generation, current.generation)
  const stale = { kind: 'ready', value: [] }
  assert.equal(
    publishShellRead(current, earlier.generation, 'notificationSinks', stale),
    current,
  )
  const fresh = { kind: 'ready', value: [] }
  assert.equal(
    publishShellRead(current, current.generation, 'notificationSinks', fresh)
      .reads.notificationSinks,
    fresh,
  )
  // A read the current grants do not allow is refused too.
  const narrowed = shellHealthState(identity, {
    alarms: true,
    notificationSinks: false,
  })
  assert.equal(
    publishShellRead(narrowed, narrowed.generation, 'notificationSinks', fresh),
    narrowed,
  )
})

test('connector reads are gated by session capabilities, never role names', () => {
  assert.deepEqual(connectorReadCapabilities, {
    push: 'device.approve',
    alarms: 'fleet.read',
    serviceCertificates: 'endpoint-secrets.manage',
    enrolmentIssuer: 'endpoint-secrets.manage',
    identityProvider: 'access.read',
    notificationSinks: 'notifications.manage',
    adeToken: 'fleet.read',
    appsLocations: 'fleet.read',
  })
  // Each read's capability matches the manifest gate of the page its action opens.
  const gate = (path) => consoleRoutes.find((route) => route.path === path)
  assert.equal(gate('/settings/mdm-onboarding').capability, 'device.approve')
  assert.equal(
    gate('/settings/service-certificates').capability,
    'endpoint-secrets.manage',
  )
  assert.equal(
    gate('/settings/enrolment-identity-issuer').capability,
    connectorReadCapabilities.enrolmentIssuer,
  )
  assert.equal(gate('/settings/authentication').capability, 'access.read')
  assert.equal(
    gate('/settings/notifications').capability,
    'notifications.manage',
  )
  // Location status is read by any fleet reader; registering is the Owner's.
  assert.equal(registerAppsLocationCapability, 'device.approve')
  assert.equal(
    gate('/settings/apps-and-books').capability,
    registerAppsLocationCapability,
  )
  assert.equal(
    gate('/library/apps').capability,
    connectorReadCapabilities.appsLocations,
  )
})

test('the Setup table shows status, expiry and the action for every connector', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ConnectorStatusTable, { rows: connectorRows(reads()) }),
    ),
  )
  for (const header of ['Connector', 'Status', 'Expiry', 'Action'])
    assert.match(markup, new RegExp(`>${header}<`, 'u'))
  assert.match(markup, /href="\/settings\/mdm-onboarding"/u)
  const guideLinks = [...markup.matchAll(/href="(https:\/\/[^"]+)"/gu)].map(
    ([, href]) => href,
  )
  const docs = 'https://docs.brewmdm.app/brewmdm-control-plane/'
  assert.deepEqual(
    new Set(guideLinks),
    new Set([
      `${docs}guide/self-hosting/apple/#apple-push-certificate`,
      `${docs}guide/self-hosting/identity-provider/`,
      `${docs}mdm-service-certificates/`,
      `${docs}guide/self-hosting/external-enrolment-ca/`,
      `${docs}operator-guide/#notification-destinations`,
      `${docs}runbooks/ade-token-renewal/`,
      `${docs}guide/self-hosting/apple/#apps-and-books-optional`,
    ]),
  )
  assert.match(markup, /Fixture ADE server/u)
  assert.match(markup, /dateTime="2027-03-01T00:00:00.000Z"/u)
  assert.match(markup, /dateTime="2027-11-01T00:00:00.000Z"/u)
})

test('ADE shows the registered server and expiry or confirmed absence, with the Owner’s console setup and renewal path', () => {
  const row = (overrides) => byId(connectorRows(reads(overrides)))['ade-token']
  const configured = row()
  assert.equal(configured.state, 'configured')
  assert.match(configured.detail, /Fixture ADE server/u)
  assert.equal(configured.expiresAt, adeToken.expiresAt)
  assert.equal(configured.evidence.at, tokenAsOf)

  const absent = row(adeStatus(null))
  assert.equal(absent.state, 'not-configured')
  assert.equal(absent.expiresAt, null)
  assert.match(absent.detail, /Owner.*Manage ADE token/u)
  assert.match(absent.detail, /host administrator/u)
  assert.doesNotMatch(absent.detail, /console cannot/u)
  assert.equal(absent.recovery, undefined)
  assert.equal(absent.related.href, '/devices/enrolment/automated')

  for (const [expiryWindow, expiresAt, state] of [
    ['60d', '2026-12-31T00:00:00Z', 'expiring'],
    ['7d', '2026-11-08T00:00:00Z', 'expiring'],
    ['expired', tokenAsOf, 'expired'],
  ]) {
    const renewal = row(adeStatus({ ...adeToken, expiryWindow, expiresAt }))
    assert.equal(renewal.state, 'attention')
    assert.equal(renewal.expiryState, state)
    assert.equal(renewal.expiresAt, expiresAt)
    assert.match(renewal.detail, /Fixture ADE server/u)
    assert.match(renewal.detail, /Owner.*Manage ADE token/u)
    assert.equal(renewal.action, null)
    assert.equal(
      renewal.recovery.href,
      'https://docs.brewmdm.app/brewmdm-control-plane/runbooks/ade-token-renewal/',
    )
    assert.equal(renewal.related.href, '/devices/enrolment/automated')
    assert.equal(renewal.holdsSetup, false)
  }
  assert.equal(absent.action, null)
  assert.equal(absent.holdsSetup, false)

  const failed = row({
    adeToken: { kind: 'failed', cause: 'Server returned HTTP 503.' },
  })
  assert.equal(failed.state, 'unavailable')
  assert.match(failed.detail, /HTTP 503/u)
  assert.equal(failed.evidence, undefined)
  for (const kind of ['denied', 'loading', 'not-read'])
    assert.equal(row({ adeToken: { kind } }).state, 'unknown')
})

test('ADE Setup distinguishes sync freshness from the read and dates the completed receipt', async () => {
  const render = (adeToken) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(ConnectorStatusTable, {
          rows: [byId(connectorRows(reads({ adeToken })))['ade-token']],
        }),
      ),
    )
  // Same receipt in both cases. A newer uncompleted attempt may stale the
  // server verdict without changing either receipt time.
  for (const status of ['current', 'stale']) {
    const token = {
      ...adeToken,
      sync: {
        status,
        startedAt: '2026-10-31T23:44:00Z',
        completedAt: '2026-10-31T23:45:00Z',
      },
    }
    const value = { asOf: tokenAsOf, token }
    const markup = render({ kind: 'ready', value })
    assert.match(markup, new RegExp(`Local sync: ${status}\\.`, 'u'))
    assert.match(
      markup,
      /Last successful sync: <span[^>]*><time[^>]*dateTime="2026-10-31T23:45:00\.000Z"/u,
    )
    assert.match(markup, />Configured</u)
    const api = createADEAPI(async (path) => {
      assert.equal(path, '/api/v1/mdm/ade/token-status')
      return value
    })
    assert.deepEqual(await api.tokenStatus(), value)
  }
  assert.match(
    render(adeStatus(adeToken).adeToken),
    /Local sync: unknown\. Last successful sync: None recorded/u,
  )
  const unavailableAPI = createADEAPI(async () => ({
    asOf: tokenAsOf,
    token: {
      ...adeToken,
      sync: { status: 'unavailable', startedAt: null, completedAt: null },
    },
  }))
  const syncUnavailable = render({
    kind: 'ready',
    value: await unavailableAPI.tokenStatus(),
  })
  assert.match(syncUnavailable, />Configured</u)
  assert.match(syncUnavailable, /Local sync status could not be read/u)
  assert.doesNotMatch(syncUnavailable, /Last successful sync/u)
  for (const [state, text] of [
    [{ kind: 'loading' }, /Reading ADE token and local sync status/u],
    [
      { kind: 'failed', cause: 'Server unavailable.' },
      /local sync status could not be read/u,
    ],
  ]) {
    const markup = render(state)
    assert.match(markup, text)
    assert.doesNotMatch(markup, /Last successful sync|<time/u)
  }
})

test('the Apps and Books row follows the route, the recorded locations and the session', () => {
  const apps = (overrides, session) =>
    byId(connectorRows(reads(overrides), session))['apps-token']
  const restricted = { registerAppsLocation: false }
  const catalogue = { label: 'Open Apps catalogue', href: '/library/apps' }

  const none = apps(locations())
  assert.equal(none.state, 'not-configured')
  assert.deepEqual(none.action, {
    label: 'Set up Apps and Books',
    href: '/settings/apps-and-books',
  })
  assert.equal(none.related, undefined)
  assert.equal(none.holdsSetup, true)
  const noneRestricted = apps(locations(), restricted)
  assert.equal(noneRestricted.state, 'not-configured')
  assert.equal(noneRestricted.action, null)
  assert.equal(noneRestricted.holdsSetup, false)

  const registered = apps(locations(registeredLocation))
  assert.equal(registered.state, 'configured')
  assert.equal(registered.detail, '1 location registered.')
  assert.deepEqual(registered.related, catalogue)
  const registeredRestricted = apps(locations(registeredLocation), restricted)
  assert.equal(registeredRestricted.state, 'configured')
  assert.equal(registeredRestricted.action, null)
  assert.deepEqual(registeredRestricted.related, catalogue)

  // An incomplete registration is not in the catalogue, so nothing links there.
  const incomplete = apps(
    locations({ ...registeredLocation, state: 'incomplete', expiresAt: null }),
  )
  assert.equal(incomplete.state, 'attention')
  assert.match(
    incomplete.detail,
    /Fixture Library Display \(library fixture-library\): registration is incomplete/u,
  )
  assert.equal(incomplete.action.label, 'Review Apps and Books')
  assert.equal(incomplete.related, undefined)
  for (const [state, text] of [
    ['expired', /token has expired/u],
    ['quarantined', /token was withdrawn from use/u],
  ]) {
    const row = apps(locations({ ...registeredLocation, state }))
    assert.equal(row.state, 'attention', state)
    assert.match(row.detail, text)
    assert.deepEqual(row.related, catalogue)
  }

  // The route is not there: the missing prerequisite is named, with no action.
  const absent = apps({ appsLocations: { kind: 'ready', value: null } })
  assert.equal(absent.state, 'unavailable')
  assert.match(absent.detail, /needs Apple device management/u)
  assert.equal(
    absent.recovery.href,
    'https://docs.brewmdm.app/brewmdm-control-plane/operator-guide/#apple-mdm',
  )
  assert.equal(absent.action, null)
  assert.equal(absent.holdsSetup, false)

  const cause = 'The server is temporarily unavailable.'
  const failed = apps({ appsLocations: { kind: 'failed', cause } })
  assert.equal(failed.state, 'unavailable')
  assert.equal(failed.detail, `The status could not be read. ${cause}`)
  assert.equal(failed.holdsSetup, false)
  const denied = apps({ appsLocations: { kind: 'denied' } }, restricted)
  assert.equal(denied.state, 'unknown')
  assert.equal(denied.action, null)
  // The dashboard never reads it and it never holds the card.
  assert.equal(apps({ appsLocations: { kind: 'not-read' } }).holdsSetup, false)
})

test('Setup names locations needing attention and distinguishes repeated or missing names', () => {
  const fixture = locations(
    { ...registeredLocation, state: 'expired' },
    {
      ...registeredLocation,
      unitId: '11111111-1111-4111-8111-111111111111',
      libraryUid: 'fixture-second-library',
      state: 'quarantined',
    },
    {
      ...registeredLocation,
      unitId: '22222222-2222-4222-8222-222222222222',
      libraryUid: 'fixture-unnamed-library',
      displayName: 'fixture-unnamed-library',
      state: 'incomplete',
      expiresAt: null,
    },
    {
      ...registeredLocation,
      unitId: '33333333-3333-4333-8333-333333333333',
      libraryUid: 'fixture-ready-library',
      displayName: 'Fixture Ready Library',
    },
  )
  const render = (session) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(ConnectorStatusTable, {
          rows: connectorRows(reads(fixture), session),
        }),
      ),
    )
  const markup = render(owner)
  assert.match(
    markup,
    /Fixture Library Display \(library fixture-library\): token has expired/u,
  )
  assert.match(
    markup,
    /Fixture Library Display \(library fixture-second-library\): token was withdrawn from use/u,
  )
  assert.match(
    markup,
    /Library fixture-unnamed-library: registration is incomplete/u,
  )
  assert.match(markup, /1 location registered\./u)
  assert.doesNotMatch(markup, /Fixture Ready Library/u)
  assert.match(
    markup,
    /href="\/settings\/apps-and-books"[^>]*>Review Apps and Books<\/a>/u,
  )
  const readOnly = render({ registerAppsLocation: false })
  assert.match(readOnly, /Fixture Library Display/u)
  assert.doesNotMatch(readOnly, /Review Apps and Books/u)
  assert.match(
    readOnly,
    /href="\/library\/apps"[^>]*>Open Apps catalogue<\/a>/u,
  )
})

test('Setup distinguishes first-run work, recorded expiry and the supported blocked paths', () => {
  const render = (value) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(ConnectorStatusTable, {
          rows: connectorRows(reads(value)),
        }),
      ),
    )
  const firstRun = render({
    push: {
      kind: 'ready',
      value: {
        readAt: '2026-11-01T00:00:00Z',
        certificate: null,
        pending: false,
        readiness: {
          assetOriginConfigured: true,
          scepAuthorityReady: true,
          signingCredentialAvailable: false,
          pushCredentialReady: false,
        },
      },
    },
    ...locations(),
    ...adeStatus(null),
    serviceCertificates: { kind: 'failed', cause: 'Server returned HTTP 503.' },
  })
  assert.match(firstRun, /id="connector-push-certificate"/)
  assert.match(firstRun, /Required for Apple MDM/)
  assert.match(firstRun, /Optional/)
  assert.match(firstRun, /Signing credential is missing or unavailable/i)
  assert.match(firstRun, /href="[^"]+#apple-mdm"/)
  assert.match(firstRun, /Server returned HTTP 503/)
  assert.match(firstRun, /href="\/settings\/service-certificates"/)
  assert.ok(
    firstRun.includes(
      'href="https://docs.brewmdm.app/brewmdm-control-plane/guide/self-hosting/apple/#automated-device-enrolment-the-service-and-its-token"',
    ),
  )
  assert.match(firstRun, /href="\/devices\/enrolment\/automated"/u)
  assert.doesNotMatch(firstRun, /href="[^"]+\/runbooks\/ade-token-renewal\/"/u)
  assert.doesNotMatch(firstRun, /href="\/settings\/[^"]*ade-token/)

  const recorded = render({
    push: { kind: 'failed', cause: 'Server returned HTTP 503.' },
    alarms: {
      kind: 'ready',
      value: {
        asOf: '2026-11-01T00:00:00Z',
        alarms: [
          {
            kind: 'push-certificate',
            expiresAt: '2026-11-20T00:00:00Z',
            window: '30d',
            recordedAt: '2026-10-31T00:00:00Z',
          },
        ],
      },
    },
  })
  assert.match(recorded, />Expiring</)
  assert.match(recorded, /Recorded expiry alarm/)
  assert.match(recorded, /dateTime="2026-10-31T00:00:00.000Z"/)
  assert.match(recorded, /The status could not be read/)
  assert.doesNotMatch(recorded, /href="\/settings\/mdm-onboarding"/)
})

test('a connector opened from Setup returns to the finder query and the source row', () => {
  const render = (state) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        { initialEntries: [{ pathname: '/settings/mdm-onboarding', state }] },
        createElement(SetupReturnLink),
      ),
    )
  assert.match(
    render({
      setupReturn: {
        query: 'push certificate',
        anchor: 'connector-push-certificate',
      },
    }),
    /href="\/settings\?q=push\+certificate#connector-push-certificate"[^>]*>Back to Setup/,
  )
  assert.equal(render(undefined), '')
  assert.equal(
    render({ setupReturn: { query: '', anchor: '//example.test' } }),
    '',
  )
})

test('the Setup table links a registered location to its catalogue', () => {
  const render = (value) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(ConnectorStatusTable, {
          rows: connectorRows(reads(value)),
        }),
      ),
    )
  assert.match(render({}), /href="\/settings\/apps-and-books"/u)
  assert.match(render({}), /href="\/library\/apps"/u)
  assert.doesNotMatch(render(locations()), /href="\/library\/apps"/u)
})

test('the Setup table is a sticky, card-row table led by the connector name', () => {
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(ConnectorStatusTable, { rows: connectorRows(reads()) }),
    ),
  )
  assert.match(markup, /console-table--sticky/u)
  assert.match(markup, /console-table--cards/u)
  assert.match(markup, /console-table__primary/u)
})
