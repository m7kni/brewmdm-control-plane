import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const {
  appBlockFloor,
  appBlockHref,
  appBlockTargetReason,
  appSettingsType,
  blockableBundleId,
  canDraftAppBlock,
  canDraftGroupAppBlock,
} = await server.ssrLoadModule('/src/features/mdm-configuration/app-block.ts')
const { InstalledApplications } = await server.ssrLoadModule(
  '/src/features/mdm-enrolments/installed-applications.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

const enrolmentId = '22222222-2222-4222-8222-222222222222'

test('blockableBundleId accepts single-app bundle IDs and rejects shared web clips and invalid IDs', () => {
  assert.equal(blockableBundleId('com.example.app'), true)
  assert.equal(blockableBundleId('org.example-1.Utility'), true)
  assert.equal(blockableBundleId('com.apple.webapp'), false)
  assert.equal(blockableBundleId('COM.APPLE.WEBAPP'), false)
  assert.equal(blockableBundleId(''), false)
  assert.equal(blockableBundleId('com.example.app with space'), false)
  assert.equal(blockableBundleId('com.example..app'), false)
})

test('appBlockHref encodes the bundle ID with an optional device enrolment', () => {
  assert.equal(
    appBlockHref('com.example.app'),
    '/library/configuration/new?blockApp=com.example.app',
  )
  assert.equal(
    appBlockHref('com.example.app', enrolmentId),
    `/library/configuration/new?blockApp=com.example.app&enrolment=${enrolmentId}`,
  )
})

test('canDraftAppBlock requires both operations.create and fleet.read', () => {
  const can = (granted) =>
    canDraftAppBlock((capability) => granted.includes(capability))
  assert.equal(can(['operations.create', 'fleet.read']), true)
  assert.equal(can(['fleet.read']), false)
  assert.equal(can(['operations.create']), false)
  assert.equal(can([]), false)
})

test('canDraftGroupAppBlock also requires device-groups.read for catalogue shortcuts', () => {
  const can = (granted) =>
    canDraftGroupAppBlock((capability) => granted.includes(capability))
  assert.equal(
    can(['operations.create', 'fleet.read', 'device-groups.read']),
    true,
  )
  assert.equal(can(['operations.create', 'fleet.read']), false)
  assert.equal(can(['fleet.read', 'device-groups.read']), false)
  assert.equal(can(['operations.create', 'device-groups.read']), false)
})

test('appBlockFloor uses the highest iOS introduced version across declaration and DeniedApps fields', () => {
  const support = (introduced, overrides = {}) => [
    {
      OS: 'iOS',
      Introduced: introduced,
      AllowedScopes: ['system'],
      AllowedEnrollments: ['supervised'],
      ...overrides,
    },
  ]
  const type = (fieldOverrides = {}) => ({
    family: 'declaration',
    class: 'configuration',
    schema: 'app.settings',
    payloadType: appSettingsType,
    title: 'App Settings',
    help: '',
    support: support('26.0'),
    fieldCount: 3,
    fields: [
      { path: 'Allowed', support: support('26.2'), ...fieldOverrides.Allowed },
      {
        path: 'Allowed.DeniedApps',
        support: support('27.0'),
        ...fieldOverrides.DeniedApps,
      },
      {
        path: 'Allowed.DeniedApps.AppIdentifier',
        support: support('26.4'),
        ...fieldOverrides.AppIdentifier,
      },
    ],
  })
  assert.equal(appBlockFloor(type()), '27.0')
  assert.equal(
    appBlockFloor(
      type({ DeniedApps: { support: support('27.0', { RequiresADE: true }) } }),
    ),
    undefined,
  )
  assert.equal(
    appBlockFloor(
      type({
        AppIdentifier: {
          support: support('27.0', { AllowedScopes: ['user'] }),
        },
      }),
    ),
    undefined,
  )
  assert.equal(
    appBlockFloor(
      type({
        Allowed: {
          support: support('27.0', { AllowedEnrollments: ['device'] }),
        },
      }),
    ),
    undefined,
  )
})

test('appBlockTargetReason explains every ineligible condition before saving', () => {
  const eligible = {
    enrolmentId,
    platform: 'ios',
    modelFamily: 'iPad',
    osVersion: '27.0',
    state: 'active',
    correlation: 'uncorrelated',
    lastSeenAt: '2026-10-24T09:00:00Z',
    apns: {
      lastOutcome: null,
      lastOutcomeAt: null,
      contactAfterAcceptance: null,
    },
    enrolmentType: 'device',
    supervised: true,
    ade: false,
    bootstrapEscrow: 'absent',
    serialNumber: null,
  }
  assert.equal(appBlockTargetReason(eligible, '27.0'), null)
  assert.equal(
    appBlockTargetReason(undefined, '27.0'),
    'No active enrolment evidence',
  )
  assert.equal(
    appBlockTargetReason({ ...eligible, state: 'checked_out' }, '27.0'),
    'No active enrolment evidence',
  )
  assert.equal(
    appBlockTargetReason(
      { ...eligible, platform: 'macos', modelFamily: 'Mac' },
      '27.0',
    ),
    'Not an iPhone or iPad',
  )
  assert.equal(
    appBlockTargetReason({ ...eligible, enrolmentType: 'user' }, '27.0'),
    'Not a system-scope device enrolment',
  )
  assert.equal(
    appBlockTargetReason({ ...eligible, supervised: false }, '27.0'),
    'Supervision not confirmed',
  )
  assert.equal(
    appBlockTargetReason(eligible, undefined),
    'Apple support could not be confirmed',
  )
  assert.equal(
    appBlockTargetReason({ ...eligible, osVersion: null }, '27.0'),
    'OS version not confirmed',
  )
  assert.equal(
    appBlockTargetReason({ ...eligible, osVersion: '26.9' }, '27.0'),
    'Needs iOS or iPadOS 27.0 or later',
  )
})

test('InstalledApplications offers Block app only for blockable apps on supervised device enrolments when authorised', () => {
  const applications = {
    status: 'observed',
    observedAt: '2026-10-24T09:00:00Z',
    observedCount: 2,
    items: [
      {
        Identifier: 'com.example.blocked',
        Name: 'Example App',
        ShortVersion: '1.2',
        Version: '14',
        IsValidated: true,
      },
      { Identifier: 'com.apple.webapp', Name: 'Web Clip' },
    ],
  }
  const render = (capabilities, personallyOwned = false) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'custom',
            ownerAuthority: false,
            sessionIdentity: {},
            capabilities,
          },
          createElement(InstalledApplications, {
            applications,
            personallyOwned,
            enrolmentId,
          }),
        ),
      ),
    )
  const writer = render(['fleet.read', 'operations.create'])
  assert.match(
    writer,
    /Example App.*1\.2 \(14\).*<details><summary>[^<]+<\/summary>.*IsValidated.*true.*<\/details>/su,
  )
  assert.equal(writer.match(/Block app/gu)?.length, 1)
  assert.match(
    writer,
    new RegExp(
      `href="/library/configuration/new\\?blockApp=com\\.example\\.blocked&amp;enrolment=${enrolmentId}"`,
      'u',
    ),
  )
  assert.doesNotMatch(writer, /blockApp=com\.apple\.webapp/u)
  assert.doesNotMatch(render(['fleet.read']), /Block app/u)
  assert.doesNotMatch(
    render(['fleet.read', 'operations.create'], true),
    /Block app/u,
  )
})
