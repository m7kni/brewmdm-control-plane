import assert from 'node:assert/strict'
import test from 'node:test'
import { readFile } from 'node:fs/promises'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const json = async (path) =>
  JSON.parse(await readFile(new URL(path, import.meta.url), 'utf8'))
const library = await json('./library.fixture.json')
const catalogue = await json(
  '../../../../internal/mdm/schema/builder_catalogue_generated.json',
)
const client = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-client.ts',
)
const presentation = await server.ssrLoadModule(
  '/src/features/mdm-configuration/library-presentation.ts',
)
const facts = await server.ssrLoadModule(
  '/src/features/mdm-configuration/schema-facts.ts',
)
const errors = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-errors.ts',
)
const { ActivationPicker } = await server.ssrLoadModule(
  '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
)

const accountRules = await server.ssrLoadModule(
  '/src/features/mdm-configuration/account-change.tsx',
)

test('account changes distinguish Exchange protocols and the macOS Mail exception without reading credentials', () => {
  const risks = (kind, before, after) =>
    accountRules.accountChangeRisks(
      `com.apple.configuration.account.${kind}`,
      before,
      after,
    )
  assert.deepEqual(risks('exchange', { Port: 443 }, { Port: 444 }), [
    { scope: 'Exchange Web Services', fields: ['Port'] },
  ])
  assert.deepEqual(
    risks(
      'exchange',
      { UserIdentityAssetReference: 'old' },
      { UserIdentityAssetReference: 'new' },
    ),
    [
      { scope: 'Exchange ActiveSync', fields: ['UserIdentityAssetReference'] },
      {
        scope: 'Exchange Web Services',
        fields: ['UserIdentityAssetReference'],
      },
      { scope: 'Graph', fields: ['UserIdentityAssetReference'] },
    ],
  )
  assert.deepEqual(
    risks(
      'mail',
      { OutgoingServer: { Port: 25 } },
      { OutgoingServer: { Port: 26 } },
    ),
    [{ scope: 'Mail outside macOS', fields: ['OutgoingServer.Port'] }],
  )
  for (const [kind, field] of [
    ['caldav', 'HostName'],
    ['carddav', 'Port'],
    ['ldap', 'AuthenticationCredentialsAssetReference'],
    ['google', 'UserIdentityAssetReference'],
    ['subscribed-calendar', 'CalendarURL'],
  ]) {
    assert.deepEqual(risks(kind, { [field]: 'old' }, { [field]: 'new' }), [
      { scope: 'Account', fields: [field] },
    ])
    assert.deepEqual(
      risks(kind, { VisibleName: 'old' }, { VisibleName: 'new' }),
      [],
    )
  }
})

test('the 27.3 editor explains account recreation and profile takeover for all seven account types', () => {
  for (const [kind, after] of [
    ['caldav', { HostName: 'new.example' }],
    ['carddav', { Port: 443 }],
    ['ldap', { AuthenticationCredentialsAssetReference: 'new-reference' }],
    ['google', { UserIdentityAssetReference: 'new-reference' }],
    ['exchange', { 'External Path': '/new' }],
    ['mail', { IncomingServer: { ServerType: 'POP' } }],
    ['subscribed-calendar', { CalendarURL: 'https://new.example/calendar' }],
  ]) {
    const renderNote = (before) =>
      renderToStaticMarkup(
        createElement(accountRules.AccountChangeNote, {
          type: `com.apple.configuration.account.${kind}`,
          before,
          after,
        }),
      )
    const edited = renderNote({})
    assert.match(edited, /27\.3 release/u)
    assert.match(edited, /recreates the account, discards local account data/u)
    assert.match(edited, /exactly one matching account/u)
    assert.match(edited, /no match or more than one match/u)
    assert.match(edited, /Locally created accounts are not eligible/u)
    assert.doesNotMatch(edited, /new-reference/u)
    assert.doesNotMatch(renderNote(after), /discards local account data/u)
    if (kind === 'mail') assert.match(edited, /keeps its original type/u)
    if (kind === 'exchange') {
      assert.match(edited, /Exchange Web Services: External Path/u)
      assert.match(edited, /27\.3 or later, even if Graph comes last/u)
    }
  }
})

const { items } = client.parseLibrary(library)
const base = items.find((entry) => entry.class === 'configuration')
const item = (declarationClass, type, identifier = type) => ({
  ...base,
  id: identifier,
  identifier,
  name: null,
  class: declarationClass,
  type,
})

test('a package and management properties can be edited, under their own class only', () => {
  for (const [declarationClass, type, editable] of [
    ['configuration', 'com.apple.configuration.package', true],
    ['management', 'com.apple.configuration.package', false],
    ['management', 'com.apple.management.properties', true],
    ['configuration', 'com.apple.management.properties', false],
    ['configuration', 'com.apple.management.organization-info', false],
    // The server derives its own capabilities: this document is not served.
    ['management', 'com.apple.management.server-capabilities', false],
    ['activation', 'com.apple.activation.simple', false],
    ['asset', 'com.apple.asset.data', true],
    ['asset', 'com.apple.asset.credential.userpassword', true],
    ['asset', 'com.apple.asset.useridentity', false],
    ['configuration', 'com.apple.asset.data', false],
    ['configuration', 'com.apple.configuration.safari.settings', true],
  ])
    assert.equal(
      presentation.canEdit(item(declarationClass, type)),
      editable,
      `${declarationClass} ${type}`,
    )
  assert.match(errors.editBlockMessage('protected-values'), /protected value/u)
  assert.doesNotMatch(
    errors.notEditableMessage,
    /protected value|secret value/u,
  )
})

for (const [declarationClass, type, identifier] of [
  [
    'management',
    'com.apple.management.organization-info',
    'com.example.organisation-contact',
  ],
  [
    'configuration',
    'com.apple.configuration.softwareupdate.settings',
    'com.example.software-update-settings',
  ],
]) {
  test(`the library links ${type} to its declaration editor`, async () => {
    const { ConfigurationDetail } = await server.ssrLoadModule(
      '/src/features/mdm-configuration/ConfigurationDetailPage.tsx',
    )
    const { CapabilityProvider } = await server.ssrLoadModule(
      '/src/auth/CapabilityContext.tsx',
    )
    const declaration = {
      ...item(declarationClass, type, identifier),
      id: '11111111-1111-4111-8111-111111111111',
      targets: {
        total: 0,
        ok: 0,
        warn: 0,
        fail: 0,
        withdrawing: 0,
        unactivated: 0,
      },
    }
    const html = renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'owner',
            ownerAuthority: true,
            sessionIdentity: {},
            capabilities: [
              'fleet.read',
              'operations.read',
              'operations.create',
              'software.manage',
            ],
          },
          createElement(ConfigurationDetail, {
            item: declaration,
            readAt: library.readAt,
          }),
        ),
      ),
    )
    assert.match(
      html,
      /<a\b[^>]*href="\/library\/configuration\/declaration\/11111111-1111-4111-8111-111111111111\/edit"[^>]*>Edit<\/a>/u,
    )
    assert.equal(presentation.canDuplicateDeclaration(declaration), false)
  })
}

test('the library detail links an Owner or Admin to the hosted credential editor, not an ordinary operator', async () => {
  const { ConfigurationDetail } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationDetailPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const credential = {
    ...item(
      'asset',
      'com.apple.asset.credential.userpassword',
      'com.example.credential-asset',
    ),
    id: '11111111-1111-4111-8111-111111111111',
    targets: {
      total: 1,
      ok: 1,
      warn: 0,
      fail: 0,
      withdrawing: 0,
      unactivated: 0,
    },
  }
  const detail = (role) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role,
            ownerAuthority: role === 'owner',
            sessionIdentity: {},
            capabilities: [
              'fleet.read',
              'operations.read',
              'operations.create',
            ],
          },
          createElement(ConfigurationDetail, {
            item: credential,
            readAt: library.readAt,
          }),
        ),
      ),
    )
  const editor =
    /href="\/library\/configuration\/declaration\/11111111-1111-4111-8111-111111111111\/edit"/u
  assert.match(detail('owner'), editor)
  assert.match(detail('admin'), editor)
  assert.doesNotMatch(detail('operator'), editor)
})

test('library profile detail offers Save as a new item for my groups for form-shaped profiles only (#93 AC5)', async () => {
  const { ConfigurationDetail } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationDetailPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const formProfile = {
    ...base,
    kind: 'profile',
    class: 'configuration',
    identifier: 'com.example.firewall',
    name: 'Firewall baseline',
    payloadTypes: ['com.apple.security.firewall'],
    libraryRevision: 1,
    revisionCount: 1,
  }
  const customProfile = {
    ...formProfile,
    identifier: 'com.example.custom',
    payloadTypes: ['com.apple.ManagedClient.preferences'],
  }
  const renderDetail = (profile, capabilities) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(
          CapabilityProvider,
          {
            role: 'operator',
            ownerAuthority: false,
            deviceGroupScoped: true,
            sessionIdentity: {},
            capabilities,
          },
          createElement(ConfigurationDetail, {
            item: profile,
            readAt: library.readAt,
          }),
        ),
      ),
    )
  assert.match(
    renderDetail(formProfile, [
      'fleet.read',
      'operations.read',
      'operations.create',
      'device-groups.read',
    ]),
    /Save as a new item for my groups/u,
  )
  assert.doesNotMatch(
    renderDetail(customProfile, [
      'fleet.read',
      'operations.read',
      'operations.create',
      'device-groups.read',
    ]),
    /Save as a new item for my groups/u,
  )
  assert.doesNotMatch(
    renderDetail(formProfile, ['fleet.read', 'operations.read']),
    /Save as a new item for my groups/u,
  )
  assert.doesNotMatch(
    renderDetail(formProfile, [
      'fleet.read',
      'operations.read',
      'device-groups.read',
    ]),
    /Save as a new item for my groups/u,
  )
  assert.doesNotMatch(
    renderDetail(formProfile, [
      'fleet.read',
      'operations.create',
      'device-groups.read',
    ]),
    /Save as a new item for my groups/u,
  )
})

test('the activation picker offers configurations only', () => {
  const html = renderToStaticMarkup(
    createElement(ActivationPicker, {
      library: [
        item('configuration', 'com.apple.configuration.package'),
        item('management', 'com.apple.management.properties'),
        item('asset', 'com.apple.asset.data'),
        item('activation', 'com.apple.activation.simple'),
        {
          ...base,
          kind: 'profile',
          class: 'configuration',
          identifier: 'com.example.profile',
        },
      ],
      value: [],
      onChange: () => {},
      predicate: undefined,
      onPredicate: () => {},
    }),
  )
  assert.equal(html.match(/type="checkbox"/gu)?.length, 1)
  assert.match(html, /com\.apple\.configuration\.package/u)
})

test('a documented default outside its own range is no hint', () => {
  const payloadType = 'com.apple.configuration.content-cache.settings'
  const path = 'DeclarativeStatusInterval'
  const cache = catalogue.types.find((type) => type.payloadType === payloadType)
  const interval = cache.fields.find((field) => field.path === path)
  assert.equal(facts.valueKind(interval, []), 'integer 300 to 86400, or 0')
  for (const value of [0, 300, 86400])
    assert.equal(facts.fieldHint(interval, value), null)
  for (const value of [1, 299, 86401])
    assert.equal(
      facts.fieldHint(interval, value),
      'Must be 300 to 86400, or 0. The server checks this again on save.',
    )
})
