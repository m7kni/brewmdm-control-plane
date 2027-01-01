import assert from 'node:assert/strict'
import test from 'node:test'
import { setImmediate } from 'node:timers/promises'
import { readFileSync } from 'node:fs'
import { readFile } from 'node:fs/promises'
import React, { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'
import roleCapabilities from '../../../e2e/fixtures/role-capabilities.json' with { type: 'json' }

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())

const json = async (path) =>
  JSON.parse(await readFile(new URL(path, import.meta.url), 'utf8'))
const library = await json('./library.fixture.json')
const revisions = await json('./revisions.fixture.json')
const diff = await json('./diff.fixture.json')
const dependencies = await json('./dependencies.fixture.json')
const catalogue = await json(
  '../../../../internal/mdm/schema/builder_catalogue_generated.json',
)
const sensitiveRules = await json(
  '../../../../internal/auditexport/sensitive_key_rules.json',
)
const inlineVectors = await json(
  '../../../../internal/auditexport/testdata/inline_declaration_vectors_v1.json',
)
const sensitiveClassification = await json(
  '../../../../internal/mdm/schema/testdata/sensitive_key_classification_v1.json',
)

const declarationId = '11111111-1111-4111-8111-111111111111'

const client = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-client.ts',
)
const presentation = await server.ssrLoadModule(
  '/src/features/mdm-configuration/library-presentation.ts',
)
const facts = await server.ssrLoadModule(
  '/src/features/mdm-configuration/schema-facts.ts',
)
const save = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-save.ts',
)
const errors = await server.ssrLoadModule(
  '/src/features/mdm-configuration/builder-errors.ts',
)
const diffs = await server.ssrLoadModule(
  '/src/features/mdm-configuration/payload-diff.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

function renderAppPicker(Picker, query, role, capabilities) {
  return renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        { role, capabilities, ownerAuthority: false, sessionIdentity: {} },
        createElement(Picker, {
          types: catalogue.types,
          view: { query, family: 'tasks' },
          onViewChange: assert.fail,
          onPick: assert.fail,
          onPPPC: assert.fail,
        }),
      ),
    ),
  )
}

test('the builder picker finds community preference domains without offering an Apple form', async () => {
  const { Picker } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
  )
  const markup = renderAppPicker(Picker, 'com.microsoft.onedrive', 'custom', [
    'fleet.read',
  ])
  assert.match(markup, /App settings<\/caption>/)
  assert.match(markup, /<code>com\.microsoft\.OneDrive<\/code>/)
  assert.match(markup, /<code>com\.microsoft\.OneDrive-mac<\/code>/)
  assert.doesNotMatch(markup, /<button[^>]*>Microsoft OneDrive[^<]*<\/button>/)
  assert.doesNotMatch(markup, /href="\/library\/configuration\/import"/)
  assert.match(
    markup,
    /href="https:\/\/github\.com\/ProfileManifests\/ProfileManifests"/,
  )
})

test('the configuration picker finds the policy to disallow beta enrolment', async () => {
  const { Picker } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
  )
  const picker = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(Picker, {
        types: catalogue.types,
        view: { query: 'disallow beta enrolment', family: 'tasks' },
        onViewChange: assert.fail,
        onPick: assert.fail,
        onPPPC: assert.fail,
      }),
    ),
  )
  assert.match(picker, /Manage automatic updates/u)
})

test('the configuration picker offers software and code types only to an Owner or Admin', async () => {
  const { Picker } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
  )
  const { carriesSoftware } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/declaration-software.ts',
  )
  const software = [
    'com.apple.configuration.services.background-tasks',
    'com.apple.configuration.package',
    'com.apple.asset.data',
    'com.apple.ManagedClient.preferences',
    'com.apple.mcxloginscripts',
  ]
  const render = (canManageSoftware, query) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(Picker, {
          canManageSoftware,
          types: catalogue.types,
          view: { query, family: 'all' },
          onViewChange: assert.fail,
          onPick: assert.fail,
          onPPPC: assert.fail,
        }),
      ),
    )
  for (const type of software) {
    const { title } = catalogue.types.find((t) => t.payloadType === type)
    assert.ok(render(true, type).includes(title), type)
    assert.ok(!render(false, type).includes(title), type)
  }
  assert.match(render(false, 'disallow beta enrolment'), /automatic updates/u)
  const managedApp = 'com.apple.configuration.app.managed'
  assert.equal(carriesSoftware(managedApp, { AppStoreID: '1' }), false)
  assert.equal(
    carriesSoftware(managedApp, { ManifestURL: 'https://example.test/m' }),
    true,
  )
})

test('the software update form can disallow beta enrolment without offering token inputs', async () => {
  const { GeneratedForm, initialPayload } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const type = catalogue.types.find(
    (entry) =>
      entry.payloadType === 'com.apple.configuration.softwareupdate.settings',
  )
  assert.ok(type)
  const draft = initialPayload(type)
  assert.equal(Object.hasOwn(draft, 'Beta'), false)
  const render = (payload) =>
    renderToStaticMarkup(
      createElement(GeneratedForm, {
        type,
        payload,
        onChange: assert.fail,
        serverErrors: {},
      }),
    )
  const form = render(draft)
  for (const value of ['Allowed', 'AlwaysOn', 'AlwaysOff']) {
    assert.ok(form.includes(`<option value="${value}">`))
  }
  assert.doesNotMatch(form, /id="field-Beta-(?:OfferPrograms|RequireProgram)/u)
  assert.match(
    render({ Beta: { ProgramEnrollment: 'AlwaysOff' } }),
    /<option value="AlwaysOff" selected="">/u,
  )
})

test('the app picker links into the existing custom preference authoring route', async () => {
  const { Picker } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
  )
  const renderSearch = (query) =>
    renderAppPicker(Picker, query, 'admin', roleCapabilities.admin)
  const firefox = renderSearch('org.mozilla.firefox')
  assert.match(firefox, /<code>org\.mozilla\.firefox<\/code>/)
  assert.match(firefox, />Firefox<\//)
  const other = renderSearch('com.microsoft.onedrive')
  assert.match(other, /<code>com\.microsoft\.OneDrive<\/code>/)
  const appTable = other
    .match(/<table\b[^>]*>.*?<\/table>/gu)
    ?.find((table) => table.includes('App settings</caption>'))
  assert.ok(appTable)
  assert.doesNotMatch(appTable, /href="\/library\/configuration\/import"/)
  assert.match(
    other,
    /href="\/library\/configuration\/import">\s*open Import a configuration profile\s*<\/a>/,
  )
  assert.match(
    firefox,
    /href="\/library\/configuration\/import">Open Firefox settings/,
  )
})

test('a missing edit document for a listed configuration is not editable, not missing', () => {
  const listed = { items: [{ kind: 'declaration', id: declarationId }] }
  assert.deepEqual(errors.editMissingFailure(listed, declarationId), {
    kind: 'not-editable',
  })
  assert.equal(errors.editMissingFailure(listed, 'unknown'), 'not-found')
  assert.equal(
    errors.editMissingFailure(
      { items: [{ kind: 'profile', id: declarationId }] },
      declarationId,
    ),
    'not-found',
  )
  assert.match(
    errors.editBlockMessage('group-managed'),
    /published through a group/i,
  )
  assert.match(errors.editBlockMessage('protected-values'), /protected value/i)
  assert.match(
    errors.editBlockMessage('unsupported-editor'),
    /does not support editing/i,
  )
})

test('edit diff masks both container sides on list retyping and length changes', () => {
  for (const member of [
    {
      PayloadType: 'com.apple.security.pkcs12',
      PayloadContent: 'fixture-data',
    },
    {
      PayloadType: 'com.apple.declarations',
      Declarations: [
        Buffer.from(
          JSON.stringify({ Payload: { Password: 'fixture-data' } }),
        ).toString('base64'),
      ],
    },
  ]) {
    for (const other of [
      [
        {
          PayloadType: 'com.apple.wifi.managed',
          PayloadContent: 'fixture-data',
          Declarations: ['opaque'],
        },
      ],
      [],
    ]) {
      for (const [before, after] of [
        [[member], other],
        [other, [member]],
      ]) {
        const changes = diffs.payloadChanges({ List: before }, { List: after })
        assert.equal(changes.length, 1)
        assert.equal(changes[0].masked, true)
        assert.equal(diffs.changeText(changes[0], 'before'), facts.maskedValue)
        assert.equal(diffs.changeText(changes[0], 'after'), facts.maskedValue)
      }
    }
  }
  const [visible] = diffs.payloadChanges({ List: ['a'] }, { List: ['b', 'c'] })
  assert.equal(visible.masked, false)
  assert.equal(diffs.changeText(visible, 'after'), '["b","c"]')
  const [literal] = diffs.payloadChanges(
    { List: [] },
    { List: [facts.maskedValue] },
  )
  assert.equal(literal.masked, false)
  assert.equal(
    diffs.changeText(literal, 'after'),
    JSON.stringify([facts.maskedValue]),
  )
  const [inline] = diffs.payloadChanges(
    { Declarations: [] },
    {
      Declarations: [
        Buffer.from('{"Payload":{"Host":"visible.example"}}').toString(
          'base64',
        ),
      ],
    },
    'com.apple.declarations',
  )
  assert.equal(inline.masked, false)
  assert.equal(
    diffs.changeText(inline, 'after'),
    '[{"Payload":{"Host":"visible.example"}}]',
  )
})

function refuses(parse, value, mutate) {
  const copy = structuredClone(value)
  mutate(copy)
  assert.throws(
    () => parse(copy),
    (error) => error instanceof ConsoleAPIError,
  )
}

test('builder library parser is exact-key and keeps the server roll-up', () => {
  const parsed = client.parseLibrary(library)
  assert.equal(parsed.items.length, 5)
  assert.deepEqual(
    parsed.items.map((item) => item.worst),
    ['FAIL', 'WARN', 'OK', 'INFO', 'RETIRED'],
  )
  assert.deepEqual(parsed.items[0].layerAssignments.groupNames, [
    'Design workstations',
  ])
  assert.deepEqual(parsed.items[4].layerAssignments.groupNames, [])
  const layered = structuredClone(library)
  const groupId = '80000000-0000-4000-8000-000000000032'
  layered.items[0].layerAssignments.groupIds = [groupId]
  layered.items[0].standingPlatforms = ['macos']
  layered.items[1].standingPlatforms = ['tvos']
  const layeredItems = client.parseLibrary(layered).items
  const view = layeredItems[0]
  assert.deepEqual(layeredItems[1].standingPlatforms, ['tvos'])
  assert.deepEqual(view.layerAssignments.groupIds, [groupId])
  assert.deepEqual(view.standingPlatforms, ['macos'])
  refuses(client.parseLibrary, layered, (v) => {
    v.items[0].layerAssignments.groupNames = null
  })
  const withheld = structuredClone(library)
  withheld.items[0].layerAssignments.groupNames = null
  withheld.items[4].layerAssignments.groupNames = null
  const restricted = client.parseLibrary(withheld)
  assert.deepEqual(restricted.items[0].layerAssignments, {
    groups: 1,
    devices: 0,
    groupNames: null,
  })
  assert.equal(restricted.items[4].layerAssignments.groupNames, null)
  assert.deepEqual(restricted.items[0].targets, parsed.items[0].targets)
  // The legacy count covers all group selector claims, even if no claim
  // matches the narrower standing-name projection. An admitted [] is not null.
  const noNamedClaims = structuredClone(library)
  noNamedClaims.items[0].layerAssignments.groupNames = []
  assert.deepEqual(
    client.parseLibrary(noNamedClaims).items[0].layerAssignments,
    {
      groups: 1,
      devices: 0,
      groupNames: [],
    },
  )
  for (const mutate of [
    (v) => (v.extra = true),
    (v) => (v.items[0].payload = 'value'),
    (v) => delete v.items[0].layerAssignments.groupNames,
    (v) => (v.items[0].layerAssignments.groupNames = 'Design workstations'),
    (v) => (v.items[0].layerAssignments.groupNames = ['']),
    (v) =>
      (v.items[0].layerAssignments.groupNames = ['Duplicate', 'Duplicate']),
    (v) => (v.items[0].layerAssignments.groupNames = ['First', 'Second']),
    (v) => (v.items[4].layerAssignments.groupNames = ['Unsupported name']),
    (v) => (v.items[0].targets.serverToken = 'x'),
    (v) => (v.items[0].standingPlatforms = ['other']),
    (v) => (v.items[0].standingPlatforms = ['macos', 'macos']),
    (v) => delete v.items[1].layerAssignments,
    (v) =>
      (v.items[1].layerAssignments = {
        groups: 1,
        devices: 0,
        groupNames: ['Not a profile'],
      }),
    (v) => (v.items[0].type = 'com.apple.x'),
    (v) => (v.items[0].worst = 'QUEUED'),
    (v) => (v.items[0].targets.ok = 54),
    (v) => (v.status = 'empty'),
    (v) => (v.items[2].updatedAt = 'yesterday'),
  ])
    refuses(client.parseLibrary, library, mutate)
})

test('revision, diff and dependency parsers bind to the requested ids and refuse values', () => {
  assert.equal(
    client.parseRevisions(revisions, declarationId).revisions.length,
    3,
  )
  const from = diff.from.id
  const to = diff.to.id
  assert.equal(
    client.parseRevisionDiff(diff, declarationId, from, to).changes.length,
    2,
  )
  assert.equal(
    client.parseDependencies(dependencies, declarationId).activatedBy[0]
      .identifier,
    'com.example.act.eng',
  )
  refuses(
    (v) => client.parseRevisions(v, '22222222-2222-4222-8222-222222222222'),
    revisions,
    () => {},
  )
  refuses(
    (v) => client.parseRevisions(v, declarationId),
    revisions,
    (v) => (v.revisions[1].current = true),
  )
  for (const mutate of [
    (v) => (v.changes[0].value = 12),
    (v) => (v.changes[0].fromKind = 'number'),
    (v) => (v.changes[1].toKind = null),
    (v) => (v.changes[1].keys = ['Other']),
    (v) => (v.to.id = from),
  ])
    refuses(
      (v) => client.parseRevisionDiff(v, declarationId, from, to),
      diff,
      mutate,
    )
  refuses(
    (v) => client.parseDependencies(v, declarationId),
    dependencies,
    (v) => (v.activatedBy[0].origin = null),
  )
})

test('library presentation derives every figure from the read', () => {
  const items = client.parseLibrary(library).items
  const stats = presentation.libraryStats(items)
  assert.deepEqual(stats, {
    configurations: 5,
    declarations: 3,
    profiles: 2,
    pending: 1,
    withdrawing: 0,
    failing: 1,
  })
  assert.deepEqual(presentation.statCells(stats)[0], {
    label: 'Configurations',
    value: '5',
    note: '3 declarations, 2 profiles',
  })
  assert.equal(presentation.targetsText(items[0]), '54 assigned targets')
  assert.equal(presentation.targetsText(items[3]), '0 assigned targets')
  assert.equal(presentation.stateNote(items[0]), '1 of 54')
  assert.equal(presentation.stateNote(items[3]), 'not yet assigned')
  assert.deepEqual(presentation.kindText(items[1]), {
    main: 'screensharing.host.settings',
    sub: null,
  })
  assert.deepEqual(presentation.kindText(items[0]), {
    main: 'Profile',
    sub: 'TCC.configuration-profile-policy',
  })
  assert.equal(presentation.revisionText(items[1].revisionId), 'rv 0b8e44d1')
  assert.equal(
    items.filter((i) => presentation.matchesKind(i, 'Activations')).length,
    1,
  )
  assert.equal(
    items.filter((i) => presentation.matchesSearch(i, 'PASSCODE')).length,
    1,
  )
})

test('per-key facts and hints come from the generated catalogue', () => {
  const passcode = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.configuration.passcode.settings',
  )
  const failed = passcode.fields.find((f) => f.path === 'MaximumFailedAttempts')
  const listed = facts.fieldFacts(failed, passcode.fields)
  assert.equal(listed[0], 'MaximumFailedAttempts')
  assert.equal(listed[1], 'integer 2 to 11')
  assert.match(listed[2], /^macOS \d/u)
  assert.equal(
    facts.fieldHint(failed, 14),
    'Must be 2 to 11. The server checks this again on save.',
  )
  assert.equal(facts.fieldHint(failed, 10), null)
  const attention = facts.attentionFields(passcode.fields, {
    MaximumFailedAttempts: 14,
    CustomRegex: {},
  })
  assert.deepEqual(
    attention.map((f) => f.path),
    ['CustomRegex.Regex', 'MaximumFailedAttempts'],
  )
  const activation = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.activation.simple',
  )
  assert.equal(
    facts.valueKind(
      activation.fields.find((f) => f.path === 'StandardConfigurations'),
      activation.fields,
    ),
    'array of strings',
  )
})

test('a typed decimal point survives in a real-number field', async () => {
  const { numericDisplayText } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  assert.equal(numericDisplayText('51.', 51), '51.')
  assert.equal(numericDisplayText('0.', 0), '0.')
  assert.equal(numericDisplayText('51.5', 51.5), '51.5')
})

test('the real-number control renders through numericDisplayText', async () => {
  const source = await readFile(
    new URL('./GeneratedForm.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    source,
    /function NumericTextControl\([\s\S]*?value=\{numericDisplayText\(draft, value\)\}/u,
  )
  assert.match(
    source,
    /field\.valueType === 'real'[\s\S]*?<NumericTextControl/u,
  )
})

test('an outside value change replaces the typed text', async () => {
  const { numericDisplayText } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  assert.equal(numericDisplayText('51.', 7), '7')
  assert.equal(numericDisplayText(null, 51), '51')
  assert.equal(numericDisplayText('', undefined), '')
})

async function renderGeneratedForm(payloadType, payload) {
  const { GeneratedForm, initialPayload } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const type = catalogue.types.find((t) => t.payloadType === payloadType)
  return renderToStaticMarkup(
    createElement(GeneratedForm, {
      type,
      payload: payload ?? initialPayload(type),
      onChange: () => {},
      serverErrors: {},
    }),
  )
}

test('the managed app builder offers exact version pins only for Store sources', async (t) => {
  const { GeneratedForm, fieldDomId } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const type = catalogue.types.find((row) => row.schema === 'app.managed')
  assert.ok(type)
  const version = `id="${fieldDomId('InstallBehavior.Version')}"`
  const store = {
    AppStoreID: '123456',
    InstallBehavior: { Install: 'Optional', License: { Assignment: 'Device' } },
    UpdateBehavior: { AutomaticAppUpdates: 'AlwaysOn' },
  }
  const manifest = { ManifestURL: 'https://downloads.example.test/app.plist' }
  const composed = { AppComposedIdentifier: 'com.example.app (ABCDE12345)' }
  const render = (payload) =>
    renderToStaticMarkup(
      createElement(GeneratedForm, {
        type,
        payload,
        onChange: () => {},
        serverErrors: {},
      }),
    )
  assert.ok(
    !render(manifest).includes(version),
    'manifest must not offer a pin',
  )
  assert.ok(
    !render(composed).includes(version),
    'composed source must not offer a pin',
  )
  assert.ok(!render({}).includes(version))
  assert.ok(!render({ ...store, ...manifest }).includes(version))
  assert.ok(render(store).includes(version))
  assert.ok(render({ BundleID: 'com.example.app' }).includes(version))
  // A retained ignored pin remains visible to clear, not silently deleted.
  assert.ok(
    render({ ...manifest, InstallBehavior: { Version: 123 } }).includes(
      version,
    ),
  )

  const pinned = { ...store.InstallBehavior, Version: 123 }
  for (const [updates, InstallBehavior, noted] of [
    ['AlwaysOn', pinned, true],
    ['StoreSettings', pinned, true],
    ['AlwaysOff', pinned, false],
    ['AlwaysOn', store.InstallBehavior, false],
  ])
    assert.equal(
      render({
        ...store,
        InstallBehavior,
        UpdateBehavior: { AutomaticAppUpdates: updates },
      }).includes('so automatic updates are not. Clear the pin'),
      noted,
      `${updates}, ${JSON.stringify(InstallBehavior)}`,
    )

  const { parseStoreVersionInput } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/managed-app-version.ts',
  )
  const beforeDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic' }
  t.after(() => {
    if (beforeDocument === undefined) delete globalThis.document
    else globalThis.document = beforeDocument
  })
  const writes = []
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    assert.equal(path, '/api/v1/mdm/declarations')
    const body = JSON.parse(init.body)
    assert.equal(body.type, type.payloadType)
    writes.push(
      JSON.parse(Buffer.from(body.payload, 'base64').toString('utf8')),
    )
    return Response.json({ declarationId, state: 'saved' })
  })
  const write = (payload) =>
    save.saveDeclaration(
      {
        class: 'configuration',
        type: type.payloadType,
        identifier: 'com.example.app',
        payload,
        enrolmentIds: [declarationId],
      },
      'store-version-fixture',
    )
  const pin = parseStoreVersionInput('9007199254740991')
  await write({
    ...store,
    InstallBehavior: { ...store.InstallBehavior, Version: pin },
  })
  assert.deepEqual(writes[0], {
    ...store,
    InstallBehavior: { ...store.InstallBehavior, Version: 9007199254740991 },
  })
  for (const text of ['9007199254740993', '123.0000000000000001', '1e2']) {
    await assert.rejects(
      write({
        ...store,
        InstallBehavior: {
          ...store.InstallBehavior,
          Version: parseStoreVersionInput(text),
        },
      }),
    )
  }
  for (const source of [manifest, composed, { AppStoreID: '123456' }]) {
    await assert.rejects(
      write({ ...source, InstallBehavior: { Version: pin } }),
    )
  }
  assert.equal(parseStoreVersionInput(''), undefined)
  for (const payload of [
    { AppStoreID: '123456', InstallBehavior: { Install: 'Optional' } },
    { BundleID: 'com.example.app' },
  ]) {
    await assert.rejects(write(payload))
    assert.match(render(payload), /licence assignment/iu)
  }
  await write(store)
  await write(manifest)
  assert.deepEqual(writes.slice(1), [store, manifest])
})

test('the real generated form shows platform-specific support and sourced deprecation facts', async () => {
  const restrictions = await renderGeneratedForm('com.apple.applicationaccess')
  assert.match(restrictions, /iOS\/iPadOS 4\.0\+; supervised/u)
  assert.match(restrictions, /macOS 10\.11\+/u)
  assert.match(
    restrictions,
    /iOS\/iPadOS 15\.0\+; supervised; deprecated 27\.0/u,
  )
  assert.match(
    restrictions,
    /Replacement: com\.apple\.configuration\.app\.settings/u,
  )
  const passcode = await renderGeneratedForm(
    'com.apple.mobiledevice.passwordpolicy',
  )
  assert.match(passcode, /iOS\/iPadOS 4\.0\+; deprecated 27\.0/u)
  assert.match(passcode, /No replacement specified in pinned metadata/u)
})

test('27.3 forms offer battery shipping and Graph without the beta-only Siri controls', async () => {
  const battery = await renderGeneratedForm(
    'com.apple.configuration.battery.settings',
  )
  assert.match(battery, /iOS\/iPadOS 27\.3\+/u)
  assert.match(battery, /value="shippable"/u)
  assert.match(battery, /unavailable on Shared iPad/u)
  const siri = await renderGeneratedForm(
    'com.apple.configuration.siri.settings',
  )
  assert.doesNotMatch(
    siri,
    /AllowAutomaticNotes|AllowLiveRewind|Allow Automatic Siri Notes|Allow Live Rewind/u,
  )

  for (const protocols of [
    ['EWS', 'EAS'],
    ['Graph', 'EAS', 'EWS'],
  ]) {
    const exchange = await renderGeneratedForm(
      'com.apple.configuration.account.exchange',
      { EnabledProtocolTypes: protocols },
    )
    assert.match(exchange, /<option value="Graph"/u)
    const selected = [
      ...exchange.matchAll(/<option value="(Graph|EAS|EWS)" selected=""/gu),
    ]
    assert.deepEqual(
      selected.map((match) => match[1]),
      protocols,
    )
  }
})

test('the Restrictions builder warns about macOS Screen Sharing before editing', async () => {
  const notice = /turns off Screen Sharing on macOS[^<]*ends active sessions/u
  const restrictions = await renderGeneratedForm('com.apple.applicationaccess')
  assert.match(restrictions, notice)
  for (const label of [
    'Allow remote screen observation',
    'Allow screenshots and screen recording',
  ]) {
    const row = restrictions
      .split('>' + label + '</label>')[1]
      ?.split(/<(?:label|span) class="font-medium"/u)[0]
    assert.ok(row, label)
    assert.match(row, notice, label)
    assert.match(
      row,
      /prevents users from turning Screen Sharing back on in System Settings/u,
    )
    assert.doesNotMatch(row, /27\.3 Seed 2 notes/u)
  }
  assert.doesNotMatch(
    await renderGeneratedForm('com.apple.mobiledevice.passwordpolicy'),
    notice,
  )
})

test('channel facts claim device-only only when the generated rows rule the user channel out', () => {
  const type = (payloadType) =>
    catalogue.types.find((t) => t.payloadType === payloadType)
  const passcode = type('com.apple.configuration.passcode.settings')
  assert.equal(facts.deviceOnly(passcode.support), false)
  assert.equal(
    facts.deviceOnly([
      { OS: 'macOS', Introduced: '14.0', AllowedScopes: ['system'] },
    ]),
    true,
  )
  assert.equal(
    facts.deviceOnly([{ OS: 'macOS', Introduced: '14.0', UserChannel: false }]),
    true,
  )
  assert.equal(facts.deviceOnly([{ OS: 'macOS', Introduced: '14.0' }]), false)
  assert.equal(
    facts.channels([
      { OS: 'macOS', Introduced: '14.0', AllowedScopes: ['system', 'user'] },
    ]),
    'device, user',
  )
  // A null has no plist form: the serialiser refuses it and the page catches it.
  assert.throws(() => save.plistValue(null))
})

test('generated profile plist keeps schema value kinds and the envelope', () => {
  const fields = [
    { path: 'Level', wireKey: 'Level', valueType: 'real' },
    { path: 'Blob', wireKey: 'Blob', valueType: 'data' },
    { path: 'Names', wireKey: 'Names', valueType: 'array' },
    {
      path: 'Names.NamesItems',
      wireKey: 'NamesItems',
      valueType: 'string',
      arrayItem: true,
    },
  ]
  const plist = save.profilePlist(
    'com.example.payload',
    { Level: 2, Blob: 'AAE=', Names: ['a<b'] },
    {
      identifier: 'com.example.profile',
      displayName: 'Example',
      profileUuid: 'p',
      payloadUuid: 'q',
    },
    fields,
  )
  assert.match(plist, /<key>Level<\/key><real>2<\/real>/u)
  assert.match(plist, /<key>Blob<\/key><data>AAE=<\/data>/u)
  assert.match(plist, /<array><string>a&lt;b<\/string><\/array>/u)
  assert.match(
    plist,
    /<key>PayloadType<\/key><string>com.example.payload<\/string>/u,
  )
  assert.match(
    plist,
    /<key>PayloadIdentifier<\/key><string>com.example.profile<\/string>/u,
  )
})

test('the save payload guard refuses values JSON would drop, null or throw on', () => {
  assert.equal(save.safeJSON({ a: [1, 'x', null, { b: true }], c: 1.5 }), true)
  for (const value of [
    { a: undefined },
    { a: [1, undefined] },
    { a: 10n },
    { a: () => 1 },
    { a: Number.NaN },
    { a: Number.MAX_SAFE_INTEGER + 1 },
  ])
    assert.equal(save.safeJSON(value), false)
  assert.equal(
    presentation.utcMinute('2026-10-18T05:12:00Z'),
    '2026-10-18 05:12Z',
  )
})

test('secret-shaped key names are masked by name in the preview, never by value', () => {
  for (const key of [
    'Password',
    'SharedSecret',
    'client_secret',
    'AccessToken',
    'PrivateKey',
    'Authorization',
  ])
    assert.equal(facts.sensitiveKeyName(key), true, key)
  for (const key of ['MinimumLength', 'PortBase', 'Identifier'])
    assert.equal(facts.sensitiveKeyName(key), false, key)
  assert.deepEqual(
    facts.maskSecrets({
      SSID: 'corp',
      Password: 'hunter2',
      EAP: { UserPassword: 'x', Names: ['a'] },
      Note: 'my password is hunter2',
    }),
    {
      SSID: 'corp',
      Password: facts.maskedValue,
      EAP: { UserPassword: facts.maskedValue, Names: ['a'] },
      Note: 'my password is hunter2',
    },
  )
  const wifi = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.wifi.managed',
  )
  assert.ok(
    wifi.fields.some(
      (f) => f.wireKey === 'Password' && facts.sensitiveKeyName(f.wireKey),
    ),
  )
})

test('the web key-name list is the server list: same lists, same answers on the shared fixture', () => {
  // BMC-0414: internal/auditexport/sensitive_key_rules.json is the one list.
  assert.deepEqual([...facts.sensitiveFragments], sensitiveRules.fragments)
  assert.deepEqual([...facts.sensitiveTailWords], sensitiveRules.tailWords)
  assert.deepEqual([...facts.exactSecretKeys], sensitiveRules.exact)
  assert.deepEqual([...facts.nonSecretKeys], sensitiveRules.nonSecret)
  assert.deepEqual(
    Object.fromEntries(
      Object.entries(facts.nonSecretByKind).map(([k, v]) => [k, [...v]]),
    ),
    sensitiveRules.nonSecretByKind,
  )
  assert.deepEqual(
    facts.sensitivePaths.map((rule) => ({ ...rule })),
    sensitiveRules.paths,
  )
  assert.deepEqual(
    facts.inlineDeclarations.map((rule) => ({ ...rule })),
    sensitiveRules.inlineDeclarations,
  )
  for (const key of sensitiveClassification.syntheticMasked)
    assert.equal(facts.sensitiveKeyName(key), true, key)
  for (const key of sensitiveClassification.syntheticNotMasked)
    assert.equal(facts.sensitiveKeyName(key), false, key)
  assert.deepEqual(facts.keyWords('maxPINAgeInDays'), [
    'max',
    'pin',
    'age',
    'in',
    'days',
  ])
  assert.deepEqual(facts.keyWords('SIM_PIN'), ['sim', 'pin'])
  assert.deepEqual(facts.keyWords('WiFiPSK'), ['wi', 'fi', 'psk'])
})

test('every secret-marked catalogue key is masked and the deliberate exclusions are not', () => {
  // The same enumeration the Go proof (builder_sensitive_keys_test.go) runs,
  // over the same catalogue and the same classification fixture.
  const candidateName =
    /secret|token|passw|phrase|credential|privatekey|sharedkey|challenge|cookie|authoriz|additionalhttpheaders/i
  const candidateWord = /(^|[^a-z])(pin|psk|ppk|pwd)([^a-z]|$)/i
  const candidateHelp =
    /secret|pre-?shared|passphrase|private key|pkcs ?#?12|\.p12|\bPIN\b/i
  // A binary field of a PKCS #12 type holds the identity, whatever its help says.
  const candidateTypeHelp = /pkcs ?#?12/i
  const splitCamel = (key) =>
    key
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
  const marked = new Map()
  const all = new Set()
  for (const type of catalogue.types)
    for (const field of type.fields) {
      all.add(field.wireKey)
      const scalar = ['string', 'data', 'any'].includes(field.valueType)
      if (
        candidateName.test(field.wireKey) ||
        candidateWord.test(splitCamel(field.wireKey)) ||
        (scalar && candidateHelp.test(field.help)) ||
        (field.valueType === 'data' && candidateTypeHelp.test(type.help))
      ) {
        if (!marked.has(field.wireKey)) marked.set(field.wireKey, new Set())
        marked.get(field.wireKey).add(field.valueType)
      }
    }
  assert.ok(marked.size >= 60, `only ${marked.size} secret-marked keys`)
  // The masked set over the WHOLE catalogue must equal the marked set minus
  // the deliberate exclusions, in both directions.
  const unmasked = []
  const overMasked = []
  const accidental = []
  for (const key of all) {
    const visible =
      key in sensitiveClassification.notMasked ||
      key in sensitiveClassification.knownGaps ||
      key in sensitiveClassification.maskedByPath
    const masked = facts.sensitiveKeyName(key)
    const isMarked = marked.has(key)
    if (isMarked && visible && masked) overMasked.push(key)
    if (isMarked && !visible && !masked) unmasked.push(key)
    if (!isMarked && masked) accidental.push(key)
  }
  assert.deepEqual(unmasked.sort(), [], 'secret-marked keys left unmasked')
  assert.deepEqual(
    overMasked.sort(),
    [],
    'deliberately visible keys over-masked',
  )
  assert.deepEqual(
    accidental.sort(),
    [],
    'keys masked although nothing marks them secret',
  )
  for (const list of [
    sensitiveClassification.notMasked,
    sensitiveClassification.knownGaps,
    sensitiveClassification.maskedByPath,
  ])
    for (const key of Object.keys(list)) {
      assert.ok(all.has(key), `${key} is not a catalogue key`)
      assert.ok(marked.has(key), `${key} is no longer secret-marked: remove it`)
    }
  for (const key of [
    'Challenge',
    'PPK',
    'SharedSecret',
    'Password',
    'Token',
    'Identity',
  ])
    assert.equal(facts.sensitiveKeyName(key), true, key)
  for (const key of ['AllowPasswordSync', 'TokenRequestURL', 'forcePIN'])
    assert.equal(facts.sensitiveKeyName(key), false, key)
  // The SCEP challenge is the preshared secret R44 found unmasked.
  assert.deepEqual(
    facts.maskSecrets({ Challenge: 'hunter2', Subject: 'cn', KeySize: 2048 }),
    { Challenge: facts.maskedValue, Subject: 'cn', KeySize: 2048 },
  )
})

test('every certificate or key data field of the catalogue is masked by path and payload arrays stay visible', () => {
  // BMC-0431, the same enumeration as the Go proof
  // (TestSensitivePathMasksEveryCatalogueCertificateField).
  const certificateHelp = /pkcs ?#?12|\.p12|private key/i
  const unmasked = []
  const nested = []
  const arrays = []
  let candidates = 0
  for (const type of catalogue.types)
    for (const field of type.fields) {
      if (field.wireKey === 'PayloadContent' && field.valueType !== 'data') {
        if (
          facts.sensitivePath(type.payloadType, field.wireKey) ||
          facts.sensitiveKeyName(field.wireKey)
        )
          arrays.push(`${type.payloadType} ${field.path}`)
        continue
      }
      if (field.valueType !== 'data') continue
      if (
        !field.wireKey.toLowerCase().includes('certificate') &&
        field.wireKey !== 'PayloadContent' &&
        !certificateHelp.test(field.help)
      )
        continue
      candidates += 1
      if (facts.sensitiveKeyName(field.wireKey, 'string')) continue
      if (field.path !== field.wireKey)
        nested.push(`${type.payloadType} ${field.path}`)
      else if (!facts.sensitivePath(type.payloadType, field.wireKey))
        unmasked.push(`${type.payloadType} ${field.path}`)
    }
  assert.ok(candidates >= 7, `only ${candidates} certificate data fields`)
  // A stale or mistyped path rule fails: each names a top-level data field of
  // that catalogue payload type.
  for (const rule of facts.sensitivePaths)
    assert.ok(
      catalogue.types.some(
        (type) =>
          type.payloadType === rule.payloadType &&
          type.fields.some(
            (field) =>
              field.wireKey === rule.key &&
              field.path === rule.key &&
              field.valueType === 'data',
          ),
      ),
      `path rule ${rule.payloadType} ${rule.key} names no catalogue data field`,
    )
  assert.deepEqual(unmasked.sort(), [], 'certificate data left unmasked')
  assert.deepEqual(nested.sort(), [], 'certificate data below the top level')
  assert.deepEqual(arrays.sort(), [], 'payload arrays masked')
  for (const key of Object.keys(sensitiveClassification.maskedByPath)) {
    assert.equal(facts.sensitiveKeyName(key, 'string'), false, key)
    assert.ok(
      catalogue.types.some((type) =>
        facts.sensitivePath(type.payloadType, key),
      ),
      `${key} is maskedByPath but no path rule masks it`,
    )
  }

  // The builder preview: the selected type masks a flat payload, an object's
  // own PayloadType masks below it, and a payload array stays visible.
  assert.deepEqual(
    facts.maskSecrets(
      {
        PayloadContent: 'SYNTHETIC-P12',
        Password: 'p',
        PayloadDisplayName: 'x',
      },
      'com.apple.security.pkcs12',
    ),
    {
      PayloadContent: facts.maskedValue,
      Password: facts.maskedValue,
      PayloadDisplayName: 'x',
    },
  )
  assert.deepEqual(
    facts.maskSecrets(
      { Certificate: 'SYNTHETIC-EAS', Host: 'mail.example.test' },
      'com.apple.eas.account',
    ),
    { Certificate: facts.maskedValue, Host: 'mail.example.test' },
  )
  assert.deepEqual(
    facts.maskSecrets(
      { Certificate: 'pub', Host: 'h' },
      'com.apple.wifi.managed',
    ),
    { Certificate: 'pub', Host: 'h' },
  )
  const profile = {
    PayloadType: 'Configuration',
    PayloadContent: [
      {
        PayloadType: 'com.apple.security.pkcs12',
        PayloadContent: 'SYNTHETIC-P12',
      },
      { PayloadType: 'com.apple.wifi.managed', SSID: 'corp' },
    ],
  }
  assert.deepEqual(
    facts.maskSecrets(profile, 'com.apple.ManagedClient.preferences'),
    {
      PayloadType: 'Configuration',
      PayloadContent: [
        {
          PayloadType: 'com.apple.security.pkcs12',
          PayloadContent: facts.maskedValue,
        },
        { PayloadType: 'com.apple.wifi.managed', SSID: 'corp' },
      ],
    },
  )
  const plist = save.profilePlist(
    'com.apple.security.pkcs12',
    facts.maskSecrets(
      { PayloadContent: 'U1lOVEhFVElD', Password: 'p' },
      'com.apple.security.pkcs12',
    ),
    {
      identifier: 'com.example.identity',
      displayName: 'Identity',
      profileUuid: '00000000-0000-4000-8000-000000000001',
      payloadUuid: '00000000-0000-4000-8000-000000000002',
    },
    catalogue.types.find((t) => t.payloadType === 'com.apple.security.pkcs12')
      .fields,
  )
  assert.ok(!plist.includes('U1lOVEhFVElD'), plist)
  assert.ok(plist.includes(`<data>${facts.maskedValue}</data>`), plist)

  // The edit diff: a change crossing a masked path shows no value on either
  // side, the payload array diff shows its members with the PKCS #12 data
  // masked.
  const shown = diffs
    .payloadChanges(
      { PayloadContent: 'SYNTHETIC-OLD', PayloadDisplayName: 'a' },
      { PayloadContent: 'SYNTHETIC-NEW', PayloadDisplayName: 'b' },
      'com.apple.security.pkcs12',
    )
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  assert.deepEqual(shown, [
    ['PayloadContent', facts.maskedValue, facts.maskedValue],
    ['PayloadDisplayName', 'a', 'b'],
  ])
  const arrayDiff = diffs
    .payloadChanges(profile, {
      ...profile,
      PayloadContent: [
        {
          PayloadType: 'com.apple.security.pkcs12',
          PayloadContent: 'SYNTHETIC-NEW',
        },
      ],
    })
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  assert.ok(
    !JSON.stringify(arrayDiff).includes('SYNTHETIC'),
    JSON.stringify(arrayDiff),
  )
  assert.equal(arrayDiff.length, 1)
  assert.equal(arrayDiff[0][0], 'PayloadContent')
  assert.equal(arrayDiff[0][1], facts.maskedValue)
  assert.equal(arrayDiff[0][2], facts.maskedValue)
  // A type that changes masks when either side is a certificate payload.
  const switched = diffs.payloadChanges(
    {
      P: {
        PayloadType: 'com.apple.security.pkcs12',
        PayloadContent: 'SYNTHETIC-OLD',
      },
    },
    {
      P: {
        PayloadType: 'com.apple.wifi.managed',
        PayloadContent: 'SYNTHETIC-NEW',
      },
    },
  )
  assert.ok(
    !JSON.stringify(
      switched.map((c) => [
        diffs.changeText(c, 'before'),
        diffs.changeText(c, 'after'),
      ]),
    ).includes('SYNTHETIC'),
  )
})

test('an API key or access key is masked in the preview', () => {
  for (const key of ['ApiKey', 'APIKey', 'api_key', 'X-API-Key', 'AccessKey'])
    assert.equal(facts.sensitiveKeyName(key, 'string'), true, key)
  assert.ok(
    !JSON.stringify(
      facts.maskSecrets({
        VendorConfig: {
          Upstream: [{ ApiKey: 'SYNTHETIC' }],
          AccessKey: 'SYNTHETIC',
        },
      }),
    ).includes('SYNTHETIC'),
  )
  // Apple's AccessKey is a dictionary of non-secret wallet configuration.
  const wallet = { AccessKey: { AllowExpressMode: true } }
  assert.deepEqual(facts.maskSecrets(wallet), wallet)
})

test('a boolean-only exemption never lets a string through', () => {
  // R46: a free-form region (app configuration, custom preferences) can hold
  // a string under a name that is a boolean everywhere in the catalogue.
  for (const key of [
    'OneTimeUserPassword',
    'forcePIN',
    'TokenCard',
    'AuthorizationGroups',
  ]) {
    assert.equal(facts.sensitiveKeyName(key), false, key)
    assert.equal(facts.sensitiveKeyName(key, 'string'), true, key)
  }
  // R56: each exemption holds only for the kind the catalogue gives it.
  for (const [key, visible, masked] of [
    ['OneTimeUserPassword', 'boolean', ['string', 'array', 'object', 'number']],
    ['TokenCard', 'number', ['string', 'boolean', 'array', 'object']],
    ['CredentialBundleIDACL', 'array', ['string', 'object']],
    ['SafariPasswordAutoFillDomains', 'array', ['string', 'object']],
    ['AuthorizationGroups', 'object', ['string', 'array']],
    ['TokenToUserMapping', 'object', ['string', 'array']],
    ['passwordContentDescription', 'object', ['string', 'array']],
  ]) {
    assert.equal(facts.sensitiveKeyName(key, visible), false, key)
    for (const kind of masked)
      assert.equal(facts.sensitiveKeyName(key, kind), true, `${key} ${kind}`)
  }
  assert.deepEqual(
    facts.maskSecrets({
      App: { OneTimeUserPassword: ['SYNTHETIC'] },
      Prefs: { OneTimeUserPassword: { v: 'SYNTHETIC' } },
      CredentialBundleIDACL: ['com.example.app'],
      AuthorizationGroups: { r: 'admin' },
    }),
    {
      App: { OneTimeUserPassword: facts.maskedValue },
      Prefs: { OneTimeUserPassword: facts.maskedValue },
      CredentialBundleIDACL: ['com.example.app'],
      AuthorizationGroups: { r: 'admin' },
    },
  )
  const kindDiff = diffs
    .payloadChanges(
      { App: { OneTimeUserPassword: true } },
      { App: { OneTimeUserPassword: { v: 'SYNTHETIC' } } },
    )
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  assert.deepEqual(kindDiff, [
    ['App.OneTimeUserPassword', facts.maskedValue, facts.maskedValue],
  ])
  for (const key of ['TokenRequestURL', 'PasswordEncryption', 'AcceptCookies'])
    assert.equal(facts.sensitiveKeyName(key, 'string'), false, key)
  assert.deepEqual(
    facts.maskSecrets({ OneTimeUserPassword: 'SYNTHETIC', forcePIN: true }),
    { OneTimeUserPassword: facts.maskedValue, forcePIN: true },
  )
  const shown = diffs
    .payloadChanges(
      { App: { OneTimeUserPassword: true } },
      { App: { OneTimeUserPassword: 'SYNTHETIC' } },
    )
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  assert.deepEqual(shown, [
    ['App.OneTimeUserPassword', facts.maskedValue, facts.maskedValue],
  ])
})

test('edit is offered only for types the document read admits, and update policies keep their cohort kind', () => {
  const items = client.parseLibrary(library).items
  assert.deepEqual(
    items.filter(presentation.canEdit).map((i) => i.identifier),
    ['com.example.screenshare.host'],
  )
  assert.equal(
    presentation.cohortKind(
      'declaration',
      'com.apple.configuration.softwareupdate.enforcement.specific',
    ),
    'update-policy',
  )
  assert.equal(
    presentation.cohortKind(
      'declaration',
      'com.apple.configuration.passcode.settings',
    ),
    'declaration',
  )
  assert.equal(presentation.cohortKind('profile', 'com.apple.dock'), 'profile')
})

test('save failures choose the frozen error frame from the server status', () => {
  const items = client.parseLibrary(library).items
  const context = {
    family: 'declaration',
    pppc: false,
    identifier: 'com.example.passcode.eng',
    library: items,
  }
  // A 409 is classified by the server's code only; an unclassified one
  // carries the server's cause and claims no identifier collision.
  assert.deepEqual(
    errors.saveFailure(
      ConsoleAPIError.fromHTTPStatus(409, {
        code: 'invalid-state',
        detail: 'The request conflicts with current state.',
      }),
      context,
    ),
    { kind: 'conflict', cause: 'The request conflicts with current state.' },
  )
  // The named cause is the server's allowlisted token, not message text.
  assert.deepEqual(
    errors.saveFailure(
      ConsoleAPIError.fromHTTPStatus(409, {
        code: 'invalid-state',
        detail: 'display-name-needs-repair',
      }),
      context,
    ),
    { kind: 'name-needs-repair' },
  )
  assert.match(errors.nameNeedsRepairMessage, /Rename or clear the name first/)
  assert.deepEqual(
    errors.saveFailure(
      ConsoleAPIError.fromHTTPStatus(409, {
        code: 'update-deadline-acknowledgement-required',
      }),
      context,
    ),
    { kind: 'deadline', code: 'update-deadline-acknowledgement-required' },
  )
  assert.equal(
    errors.identifierTaken('com.example.passcode.eng', items),
    'Already used by com.example.passcode.eng, a passcode.settings declaration. Identifiers are never reused across types. Choose another.',
  )
  assert.deepEqual(
    errors.editReadFailure(ConsoleAPIError.fromHTTPStatus(403)),
    { kind: 'fresh-owner' },
  )
  assert.equal(
    errors.editReadFailure(ConsoleAPIError.fromHTTPStatus(404)),
    'not-found',
  )
  assert.deepEqual(
    errors.editReadFailure(ConsoleAPIError.fromHTTPStatus(409)),
    { kind: 'not-editable' },
  )
  assert.deepEqual(
    errors.saveFailure(ConsoleAPIError.fromHTTPStatus(403), {
      ...context,
      pppc: true,
    }),
    { kind: 'capability', pppc: true },
  )
  assert.deepEqual(
    errors.saveFailure(ConsoleAPIError.fromHTTPStatus(503), {
      ...context,
      family: 'profile',
    }),
    { kind: 'host-unavailable' },
  )
  assert.deepEqual(
    errors.saveFailure(
      ConsoleAPIError.fromHTTPStatus(400, { parameter: 'RequirePasscode' }),
      context,
    ),
    {
      kind: 'field',
      parameter: 'RequirePasscode',
      message: 'The server refused the save; nothing was saved.',
    },
  )
  assert.equal(
    errors.assetTooLarge('install-bundle.pkg', 3.4 * (1 << 20)).message,
    'install-bundle.pkg is 3.4 MiB. A file of this type can be at most 1 MiB. Nothing was saved.',
  )
  assert.equal(
    errors.assetTooLarge('service.zip', 70 * (1 << 20), 64 << 20).message,
    'service.zip is 70.0 MiB. A file of this type can be at most 64 MiB. Nothing was saved.',
  )
  assert.equal(
    errors.unsavedMessage(2),
    'You have unsaved changes to 2 fields. Leaving discards them.',
  )
})

test('library URL writes preserve unrelated parameters and omit default filters', async () => {
  const libraryURL = await server.ssrLoadModule(
    '/src/features/mdm-configuration/library-view.ts',
  )
  const { libraryViewFromParameters, libraryViewParameters } = libraryURL
  const current = new URLSearchParams('other=one&other=two&kind=unknown')
  const defaults = libraryViewFromParameters(current)
  assert.deepEqual(defaults, {
    search: '',
    kind: 'All',
    state: null,
    sort: { key: 'state', direction: 'ascending' },
  })

  const filtered = libraryViewParameters(current, {
    search: 'example + app',
    kind: 'Profiles',
    state: 'WARN',
    sort: { key: 'updated', direction: 'descending' },
  })
  assert.equal(current.toString(), 'other=one&other=two&kind=unknown')
  assert.deepEqual(filtered.getAll('other'), ['one', 'two'])
  assert.equal(filtered.get('kind'), 'profiles')
  assert.equal(filtered.get('state'), 'warn')
  assert.equal(filtered.get('sort'), 'updated')
  assert.equal(filtered.get('direction'), 'desc')
  assert.deepEqual(
    libraryViewFromParameters(new URLSearchParams(filtered.toString())),
    {
      search: 'example + app',
      kind: 'Profiles',
      state: 'WARN',
      sort: { key: 'updated', direction: 'descending' },
    },
  )
  assert.equal(
    libraryViewParameters(filtered, defaults).toString(),
    'other=one&other=two',
  )
})

test('library view renders the frozen frame copy for loaded, empty and failed reads', async () => {
  const { ConfigurationLibraryView } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationLibraryPage.tsx',
  )
  const render = (state) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(ConfigurationLibraryView, { state, onRetry: () => {} }),
      ),
    )
  const loaded = render({
    kind: 'loaded',
    library: client.parseLibrary(library),
  })
  for (const expected of [
    'Configuration',
    'Import a profile',
    'New configuration',
    'Configurations',
    '3 declarations, 2 profiles',
    '5 of 5, worst first',
    'href="/library/configuration/declaration/11111111-1111-4111-8111-111111111111"',
    'rv 0b8e44d1',
    '1 group layer assignment, 54 assigned targets',
  ])
    assert.ok(loaded.includes(expected), expected)
  assert.ok(!loaded.includes('serverToken'))
  const empty = render({
    kind: 'loaded',
    library: { status: 'empty', readAt: library.readAt, items: [] },
  })
  assert.ok(empty.includes('No configuration yet.'))
  const partial = render({
    kind: 'loaded',
    stale: true,
    library: client.parseLibrary({ ...library, status: 'partial' }),
  })
  assert.ok(partial.includes('Showing the last successful read.'))
  assert.ok(partial.includes('54 assigned targets'))
  assert.ok(partial.includes('partial'))
  const failed = render({ kind: 'failed' })
  assert.ok(failed.includes('The configuration list could not be loaded'))
  assert.ok(failed.includes('Nothing was changed.'))
  assert.match(failed, /role="alert"/)
})

// BMC-0415: a rename is its own PUT. It carries the CSRF token and no
// Idempotency-Key, sends a required displayName where the empty string clears
// the name, and reads back exactly the two members the server returns.
async function withRenameServer(respond, run) {
  const calls = []
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  globalThis.document = { cookie: 'other=1; __Host-brewmdm-csrf=rename-csrf' }
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init })
    return respond(url, init)
  }
  try {
    await run(calls)
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
}
const jsonResponse = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })

test('rename sends one PUT without an idempotency key and reads the exact reply', async () => {
  await withRenameServer(
    (_url, init) => {
      const { displayName } = JSON.parse(init.body)
      return jsonResponse({
        declarationId,
        displayName: displayName === '' ? null : displayName,
      })
    },
    async (calls) => {
      assert.equal(
        await save.renameDeclaration(declarationId, 'Front desk Macs'),
        'Front desk Macs',
      )
      assert.equal(await save.renameDeclaration(declarationId, ''), null)
      assert.equal(calls.length, 2)
      for (const call of calls) {
        assert.equal(
          call.url,
          `/api/v1/mdm/declarations/${declarationId}/display-name`,
        )
        assert.equal(call.init.method, 'PUT')
        assert.equal(call.init.credentials, 'same-origin')
        assert.equal(call.init.redirect, 'error')
        assert.deepEqual(call.init.headers, {
          'Content-Type': 'application/json',
          'X-CSRF-Token': 'rename-csrf',
        })
      }
      assert.equal(calls[0].init.body, '{"displayName":"Front desk Macs"}')
      // An explicit empty name is what clears; it is sent, never omitted.
      assert.equal(calls[1].init.body, '{"displayName":""}')
    },
  )
})

test('rename refuses what it must not send and what it cannot trust', async () => {
  await withRenameServer(
    () => jsonResponse({ declarationId, displayName: 'x' }),
    async (calls) => {
      for (const id of [
        '',
        'not-a-uuid',
        '00000000-0000-0000-0000-000000000000',
      ])
        await assert.rejects(
          save.renameDeclaration(id, 'x'),
          (error) => error instanceof ConsoleAPIError,
        )
      assert.equal(calls.length, 0)
    },
  )
  for (const [label, body] of [
    ['extra member', { declarationId, displayName: 'x', state: 'saved' }],
    ['missing name', { declarationId }],
    [
      'other declaration',
      { declarationId: declarationId.replace('1', '2'), displayName: 'x' },
    ],
    ['name changed by the server', { declarationId, displayName: 'y' }],
    ['empty name echoed', { declarationId, displayName: '' }],
    ['number', { declarationId, displayName: 7 }],
  ])
    await withRenameServer(
      () => jsonResponse(body),
      async () => {
        await assert.rejects(
          save.renameDeclaration(declarationId, 'x'),
          (error) => error instanceof ConsoleAPIError,
          label,
        )
      },
    )
  await withRenameServer(
    () => jsonResponse({ declarationId, displayName: null }),
    async () => {
      await assert.rejects(
        save.renameDeclaration(declarationId, 'x'),
        (error) => error instanceof ConsoleAPIError,
        'a name was sent and the reply says it was cleared',
      )
    },
  )
  await withRenameServer(
    () => jsonResponse({ error: 'invalid-request' }, 400),
    async () => {
      await assert.rejects(
        save.renameDeclaration(declarationId, 'x'),
        (error) =>
          error instanceof ConsoleAPIError &&
          error.cause.kind === 'http-status' &&
          error.cause.status === 400,
      )
    },
  )
})

test('a part-way assignment failure names what was assigned, never that nothing was saved', () => {
  assert.equal(
    errors.assignPartialMessage(1, 1),
    'Saved for 1 device; 1 failed.',
  )
  assert.equal(
    errors.assignPartialMessage(3, 2),
    'Saved for 3 devices; 2 failed.',
  )
  assert.equal(
    errors.assignPartialMessage(0, 1),
    'Saved for 0 devices; 1 failed.',
  )
  assert.ok(!errors.assignPartialMessage(1, 1).includes(errors.failedMessage))
  // The withheld-targets note promises no save.
  assert.ok(!errors.targetsUnknownMessage.includes('Save without assigning'))
})

test('rename failures say nothing was changed', () => {
  const status = (code) => ConsoleAPIError.fromHTTPStatus(code)
  assert.equal(errors.renameFailure(status(400)), errors.renameRefusedMessage)
  assert.ok(
    errors.renameRefusedMessage.endsWith(
      "The name was not changed. Names can't start or end with a space.",
    ),
    errors.renameRefusedMessage,
  )
  assert.equal(
    errors.renameFailure(status(401)),
    errors.renameCapabilityMessage,
  )
  assert.equal(
    errors.renameFailure(status(403)),
    errors.renameCapabilityMessage,
  )
  assert.equal(errors.renameFailure(status(409)), errors.renameConflictMessage)
  assert.equal(errors.renameFailure(status(503)), errors.renameFailedMessage)
  assert.equal(
    errors.renameFailure(new Error('network')),
    errors.renameFailedMessage,
  )
  for (const message of [
    errors.renameRefusedMessage,
    errors.renameCapabilityMessage,
    errors.renameConflictMessage,
    errors.renameFailedMessage,
  ])
    assert.ok(message.includes('not changed'), message)
})

test('the rename section shows the current name and offers rename only once the text differs', async () => {
  const { RenameDeclaration } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/RenameDeclaration.tsx',
  )
  const render = (name) =>
    renderToStaticMarkup(
      createElement(RenameDeclaration, { declarationId, name }),
    )
  const named = render('Front desk Macs')
  assert.ok(named.includes('value="Front desk Macs"'))
  assert.ok(named.includes('>Name</label>'))
  assert.match(named, /<button[^>]*disabled[^>]*>Rename<\/button>/u)
  const unnamed = render(null)
  assert.ok(unnamed.includes('value=""'))
  assert.ok(unnamed.includes('Empty removes the name.'))
})

// Every wire key of the generated catalogue whose name looks secret-bearing,
// each with the decision: the keys that hold a secret mask, the settings that
// only name one do not. A new catalogue key that looks secret-bearing and is in
// neither list fails here until it is decided.
const secretLike =
  /secret|token|pass|credential|private|cipher|wrapped|authoriz|cookie|psk|encrypted/iu

// Keys that hold a secret value. Authorization is kept although every
// catalogue use of it is a policy setting (the PPPC choice, the Platform SSO
// container): a free-form dictionary can carry an Authorization header, and
// the name cannot tell the two apart.
const holdsSecret = [
  'AIMPassword',
  'AuthPassword',
  'Authorization',
  'AutologinPassword',
  'CalDAVPassword',
  'CardDAVPassword',
  'CertificatePassword',
  'HTTPProxyPassword',
  'IdentityToken',
  'IncomingPassword',
  'JabberPassword',
  'LDAPAccountPassword',
  'OutgoingPassword',
  'PIRAuthenticationToken',
  'Password',
  'Passwords',
  'ProxyPassword',
  'RegistrationToken',
  'RemovalPassword',
  'SharedSecret',
  'SubCalAccountPassword',
  'Token',
  'UserPassword',
  'XAuthPassword',
  'password',
  'sharedSecret',
]

// Settings, references, URLs, choices and policies whose names contain a
// secret-like word but whose values are not secrets.
const onlyNamesASecret = [
  'ADTrustChangePassIntervalDays',
  'ADTrustChangePassIntervalDaysFlag',
  'AcceptCookies',
  'AllowPasswordSync',
  'AllowPrivateBrowsing',
  'AllowWebLoginPasswordSync',
  'AuthenticationCredentialsAssetReference',
  'AuthenticationTokenAssetReference',
  'AuthorizationGroups',
  'BackupSkipSys',
  'CaptiveBypass',
  'CredentialAssetReference',
  'CredentialsAssetReference',
  'DeferForceAtUserLoginMaxBypassAttempts',
  'DisableUsingiCloudPassword',
  'EnableAuthorization',
  'EncryptedPayloadContent',
  'FTPPassive',
  'ForceEnableInSetupAssistant',
  'MaximumPasscodeAgeInDays',
  'NewUserAuthorizationMode',
  'OAuthTokenRequestURL',
  'OneTimeUserPassword',
  'OutgoingPasswordSameAsIncomingPassword',
  'OverridePreviousPassword',
  'PIRPrivacyPassIssuerURL',
  'PasscodeReuseLimit',
  'PasscodeType',
  'PasswordEncryption',
  'PrivacyPassIssuerURL',
  'PrivateBrowsing',
  'PromptForCredentials',
  'PromptUserToAllowBootstrapTokenForAuthentication',
  'RequireAlphanumericPasscode',
  'RequireComplexPasscode',
  'RequirePasscode',
  'SafariPasswordAutoFillDomains',
  'SystemModeCredentialsSource',
  'SystemModeUseOpenDirectoryCredentials',
  'TokenCard',
  'TokenRequestURL',
  'TokenToUserMapping',
  'UserAuthorizationMode',
  'XAuthPasswordEncryption',
  'allowAirPrintCredentialsStorage',
  'allowCloudPrivateRelay',
  'allowPassbookWhileLocked',
  'allowPasscodeModification',
  'allowPassword',
  'allowPasswordAutoFill',
  'allowPasswordChange',
  'allowPasswordProximityRequests',
  'allowPasswordSharing',
  'allowSafariPrivateBrowsing',
  'askForPassword',
  'askForPasswordDelay',
  'cachedaccounts.askForSecureTokenAuthBypass',
  'credentialBundleIdACL',
  'credentialUseMode',
  'dontAllowPasswordResetUI',
  'forceAirPlayIncomingRequestsPairingPassword',
  'forceAirPlayOutgoingRequestsPairingPassword',
  'forceBypassScreenCaptureAlert',
  'forceEncryptedBackup',
  'forceITunesStorePasswordEntry',
  'monitorCredentialsCache',
  'passwordContentDescription',
  'passwordContentRegex',
  'safariAcceptCookies',
  'syncLocalPassword',
  'tokenRemovalAction',
]

test('secret-named catalogue keys: which mask and which do not, with no secret key missed', () => {
  const wireKeys = new Set()
  for (const type of catalogue.types)
    for (const field of type.fields)
      if (!field.arrayItem) wireKeys.add(field.wireKey)
  const looksSecret = [...wireKeys].filter((key) => secretLike.test(key))
  const masked = looksSecret.filter((key) => facts.sensitiveKeyName(key))
  const unmasked = looksSecret.filter((key) => !facts.sensitiveKeyName(key))
  assert.deepEqual(masked.sort(), [...holdsSecret].sort())
  assert.deepEqual(unmasked.sort(), [...onlyNamesASecret].sort())
  // Each listed key is a real catalogue key, so a stale entry fails.
  for (const key of [...holdsSecret, ...onlyNamesASecret])
    assert.ok(wireKeys.has(key), key)
  // The two the diff reported as over-masked.
  assert.equal(facts.sensitiveKeyName('AllowPasswordSync'), false)
  assert.equal(facts.sensitiveKeyName('TokenRequestURL'), false)
  // Names that hold a secret never slip through a setting shape.
  for (const key of [
    'AllowedToken',
    'UserPassword',
    'SecretKey',
    'ApiToken',
    'Credentials',
    'PasswordValue',
    'Use_Token_Secret',
    'bearer-token',
    'Cookie',
  ])
    assert.equal(facts.sensitiveKeyName(key), true, key)
})

test('the edit diff masks secret-named keys, and values under them, like the preview', () => {
  const before = {
    PortBase: 5900,
    AcceptCookies: 'Never',
    Password: 'old-secret',
    Server: { Token: 'abc', Name: 'a', Hooks: [{ Secret: 's1', Label: 'x' }] },
    Credentials: { User: 'u', Pass: 'p' },
  }
  const after = {
    PortBase: 5901,
    AcceptCookies: 'Always',
    Password: 'new-secret',
    Server: { Token: 'def', Name: 'b', Hooks: [{ Secret: 's2', Label: 'y' }] },
    Credentials: { User: 'v', Pass: 'q' },
  }
  const shown = diffs
    .payloadChanges(before, after)
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  const text = JSON.stringify(shown)
  for (const secret of ['old-secret', 'new-secret', 'abc', 'def', 's1', 's2'])
    assert.ok(!text.includes(secret), secret)
  assert.deepEqual(shown, [
    ['AcceptCookies', 'Never', 'Always'],
    ['Credentials.Pass', facts.maskedValue, facts.maskedValue],
    ['Credentials.User', facts.maskedValue, facts.maskedValue],
    ['Password', facts.maskedValue, facts.maskedValue],
    ['PortBase', '5900', '5901'],
    ['Server.Hooks', facts.maskedValue, facts.maskedValue],
    ['Server.Name', 'a', 'b'],
    ['Server.Token', facts.maskedValue, facts.maskedValue],
  ])
  // A value that was never set stays "not set" (presence only), set or not.
  assert.deepEqual(
    diffs
      .payloadChanges({}, { Password: 'x' })
      .map((c) => [
        diffs.changeText(c, 'before'),
        diffs.changeText(c, 'after'),
      ]),
    [['not set', facts.maskedValue]],
  )
})

// BMC-0434. com.apple.declarations Declarations items are base64 declaration
// JSON: the builder preview, the plist preview and the edit diff decode them
// and mask inside with the same rules, and mask an item that does not decode
// whole.
const inlineItem = (declaration) =>
  Buffer.from(declaration, 'utf8').toString('base64')
const inlineSecret = JSON.stringify({
  Type: 'com.apple.configuration.example',
  Identifier: 'example.one',
  Payload: {
    Host: 'vpn.example.test',
    Password: 'SYNTHETIC-INLINE-PASSWORD',
    OneTimeUserPassword: 'SYNTHETIC-INLINE-BOOLNAME',
    forcePIN: true,
    Nested: {
      PayloadType: 'com.apple.security.pkcs12',
      PayloadContent: 'SYNTHETIC-INLINE-P12',
      Label: 'corp',
    },
  },
})

test('the inline declaration rule is in the catalogue and matches by type and key', () => {
  for (const rule of facts.inlineDeclarations)
    assert.ok(
      catalogue.types.some(
        (type) =>
          type.payloadType === rule.payloadType &&
          type.fields.some(
            (field) =>
              field.wireKey === rule.key &&
              field.path === rule.key &&
              field.valueType === 'array',
          ) &&
          type.fields.some(
            (field) =>
              field.arrayItem === true &&
              field.path.startsWith(`${rule.key}.`) &&
              field.valueType === 'data',
          ),
      ),
      `inline rule ${rule.payloadType} ${rule.key} names no catalogue array of data items`,
    )
  assert.equal(
    facts.inlineDeclarationKey('com.apple.declarations', 'Declarations'),
    true,
  )
  assert.equal(
    facts.inlineDeclarationKey('COM.APPLE.DECLARATIONS', 'declarations'),
    true,
  )
  assert.equal(
    facts.inlineDeclarationKey('com.apple.wifi.managed', 'Declarations'),
    false,
  )
  assert.equal(facts.inlineDeclarationKey('', 'Declarations'), false)
})

test('the builder preview masks inside inline declaration items', () => {
  const item = inlineItem(inlineSecret)
  const masked = facts.maskSecrets(
    {
      Declarations: [
        item,
        inlineItem('{"Type":"x","Identifier":"two","Payload":{"Note":"v"}}'),
      ],
      PayloadDisplayName: 'declarations',
    },
    'com.apple.declarations',
  )
  const text = JSON.stringify(masked)
  for (const leak of ['SYNTHETIC-INLINE', item])
    assert.ok(!text.includes(leak), leak)
  assert.deepEqual(masked.Declarations[0].Payload, {
    Host: 'vpn.example.test',
    Password: facts.maskedValue,
    OneTimeUserPassword: facts.maskedValue,
    forcePIN: true,
    Nested: {
      PayloadType: 'com.apple.security.pkcs12',
      PayloadContent: facts.maskedValue,
      Label: 'corp',
    },
  })
  assert.equal(masked.Declarations[1].Identifier, 'two')
  assert.equal(masked.PayloadDisplayName, 'declarations')
  // A nested payload answers to its own type; another type keeps its member.
  assert.ok(
    !JSON.stringify(
      facts.maskSecrets({
        Wrapper: {
          PayloadType: 'com.apple.declarations',
          Declarations: [item],
        },
      }),
    ).includes('SYNTHETIC'),
  )
  assert.deepEqual(
    facts.maskSecrets({ Declarations: ['visible'] }, 'com.apple.wifi.managed'),
    { Declarations: ['visible'] },
  )
  // The plist preview is built from the same masked payload.
  const plist = save.profilePlist(
    'com.apple.declarations',
    facts.maskSecrets({ Declarations: [item] }, 'com.apple.declarations'),
    {
      identifier: 'com.example.declarations',
      displayName: 'Declarations',
      profileUuid: '00000000-0000-4000-8000-000000000001',
      payloadUuid: '00000000-0000-4000-8000-000000000002',
    },
    catalogue.types.find((t) => t.payloadType === 'com.apple.declarations')
      .fields,
  )
  assert.ok(!plist.includes('SYNTHETIC') && !plist.includes(item), plist)
})

test('an inline declaration item that cannot be decoded, or is oversized, is masked whole', () => {
  const items = [
    'SYNTHETIC-NOT-BASE64!!',
    inlineItem('not json SYNTHETIC-NOT-JSON'),
    inlineItem('["SYNTHETIC-ARRAY"]'),
    inlineItem('{"Type":"x"} SYNTHETIC-TRAILING'),
    Buffer.from([0xff, 0xfe, 0x7b, 0x7d]).toString('base64'),
    inlineItem(
      JSON.stringify({ Type: 'x', Payload: { Note: 'a'.repeat(2 << 20) } }),
    ),
    '',
    7,
    null,
  ]
  const masked = facts.maskSecrets(
    { Declarations: items },
    'com.apple.declarations',
  )
  assert.deepEqual(
    masked.Declarations,
    items.map(() => facts.maskedValue),
  )
  // A member that is not an array is masked whole.
  assert.equal(
    facts.maskSecrets(
      { Declarations: 'SYNTHETIC-STRING' },
      'com.apple.declarations',
    ).Declarations,
    facts.maskedValue,
  )
  // Padding, the URL alphabet and whitespace do not turn a decodable item
  // into a blob.
  const url = Buffer.from('{"Type":"x","Identifier":"??>>"}').toString(
    'base64url',
  )
  const spaced = inlineItem('{"Type":"x","Identifier":"y"}')
  assert.equal(facts.decodeInlineDeclaration(url).Identifier, '??>>')
  assert.equal(
    facts.decodeInlineDeclaration(
      `${spaced.slice(0, 8)}\r\n ${spaced.slice(8)}`,
    ).Identifier,
    'y',
  )
})

test('inline declarations nest to a bounded depth, then mask whole', () => {
  let declaration = JSON.stringify({
    Level: 'level-5',
    Payload: { Password: 'SYNTHETIC-DEEP' },
  })
  for (let level = 4; level >= 0; level--)
    declaration = JSON.stringify({
      Level: `level-${level}`,
      PayloadType: 'com.apple.declarations',
      Declarations: [inlineItem(declaration)],
    })
  const text = JSON.stringify(facts.maskSecrets(JSON.parse(declaration)))
  for (const visible of ['level-0', 'level-1', 'level-2', 'level-3'])
    assert.ok(text.includes(visible), visible)
  for (const hidden of ['level-4', 'level-5', 'SYNTHETIC-DEEP'])
    assert.ok(!text.includes(hidden), hidden)
})

test('the edit diff masks inside inline declaration items', () => {
  const before = {
    Declarations: [inlineItem(inlineSecret)],
    PayloadDisplayName: 'a',
  }
  const after = {
    Declarations: [
      inlineItem(inlineSecret.replace('vpn.example', 'new.example')),
      'SYNTHETIC-NOT-BASE64!!',
    ],
    PayloadDisplayName: 'b',
  }
  const shown = diffs
    .payloadChanges(before, after, 'com.apple.declarations')
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  const text = JSON.stringify(shown)
  assert.ok(!text.includes('SYNTHETIC'), text)
  assert.ok(!text.includes(inlineItem(inlineSecret)), text)
  const declarations = shown.find(([path]) => path === 'Declarations')
  assert.equal(declarations[1], facts.maskedValue)
  assert.equal(declarations[2], facts.maskedValue)
  assert.deepEqual(
    shown.find(([path]) => path === 'PayloadDisplayName'),
    ['PayloadDisplayName', 'a', 'b'],
  )
  // A Declarations member of the wrong shape is masked whole, never walked.
  const wrongShape = diffs
    .payloadChanges(
      { Declarations: { k: 'SYNTHETIC-OLD' } },
      { Declarations: { k: 'SYNTHETIC-NEW' } },
      'com.apple.declarations',
    )
    .map((c) => [
      c.path,
      diffs.changeText(c, 'before'),
      diffs.changeText(c, 'after'),
    ])
  assert.deepEqual(wrongShape, [
    ['Declarations', facts.maskedValue, facts.maskedValue],
  ])
})

// The decoder accepts and refuses what the server's decoder does: the same
// vectors file is read by internal/auditexport's test, and the bounds are the
// same numbers.
test('the web inline declaration decoder agrees with the server vectors', () => {
  assert.equal(facts.maxInlineDeclarationBytes, inlineVectors.maxDecodedBytes)
  assert.equal(facts.maxInlineDeclarationDepth, inlineVectors.maxDepth)
  for (const vector of inlineVectors.accept)
    assert.notEqual(
      facts.decodeInlineDeclaration(vector.item),
      undefined,
      `${vector.name} must decode`,
    )
  for (const vector of inlineVectors.refuse)
    assert.equal(
      facts.decodeInlineDeclaration(vector.item),
      undefined,
      `${vector.name} must be refused`,
    )
  assert.ok(
    inlineVectors.accept.length >= 5 && inlineVectors.refuse.length >= 10,
  )
})

test('an inline declaration item nested past the stack is masked whole, not thrown', () => {
  const depth = 200000
  const item = inlineItem(
    `{"Type":"x","Payload":${'['.repeat(depth)}${']'.repeat(depth)}}`,
  )
  let masked
  assert.doesNotThrow(() => {
    masked = facts.maskSecrets(
      { Declarations: [item, inlineItem('{"Type":"ok"}')] },
      'com.apple.declarations',
    )
  })
  assert.equal(masked.Declarations[0], facts.maskedValue)
  assert.deepEqual(masked.Declarations[1], { Type: 'ok' })
})

test('the configuration detail lists targets through the truncation-aware view', async () => {
  const source = await readFile(
    new URL('./ConfigurationDetailPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(source, /declarationTargetsView\(/u)
  assert.match(source, /deviceRecordHref\(/u)
  assert.doesNotMatch(source, /to=\{`\/devices\/\$\{/u)
})

test('profile targets use the server roll-up without adding selector counts', () => {
  const item = {
    ...library.items[0],
    layerAssignments: { groups: 2, devices: 1 },
    standingPlatforms: ['macos'],
    targets: {
      total: 9,
      ok: 5,
      warn: 2,
      fail: 2,
      withdrawing: 1,
      unactivated: 0,
    },
  }
  assert.equal(
    presentation.assignedText(item),
    '2 group layer assignments, 1 device layer assignment, All devices (standing), 9 assigned targets',
  )
  assert.equal(
    presentation.deploymentText(item),
    '5 deployed, 3 pending, 2 failed',
  )
  const layerOnly = {
    ...item,
    worst: 'INFO',
    targets: {
      total: 0,
      ok: 0,
      warn: 0,
      fail: 0,
      withdrawing: 0,
      unactivated: 0,
    },
  }
  assert.equal(presentation.stateNote(layerOnly), 'no current targets')
  assert.equal(
    presentation.deploymentText(layerOnly),
    '0 deployed, 0 pending, 0 failed',
  )
  assert.equal(presentation.targetsText(item), '9 assigned targets')
  const unassignedDeclaration = library.items[3]
  assert.equal(presentation.assignedText(unassignedDeclaration), 'Not assigned')
  assert.equal(
    presentation.deploymentText(unassignedDeclaration),
    '0 deployed, 0 pending, 0 failed',
  )
})

const targetsAssignment = (n) => ({
  enrolmentId: `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`,
  assignedAt: '2026-11-01T00:00:00Z',
  ownership: 'direct',
  channel: 'device',
  observationStatus: 'unavailable',
  lastReportAt: null,
  lastFullReportAt: null,
  manifestRecomputeFailedAt: null,
  evidenceDeviceId: null,
  deviceName: null,
  sentAt: null,
  sentRevisionId: null,
  reported: null,
})
const targetsDeclaration = (id, assignmentsStatus, assignments) => ({
  id,
  identifier: 'example.' + id.slice(0, 4),
  class: 'configuration',
  type: 'com.apple.configuration.safari.settings',
  origin: 'operator',
  revisionId: '22222222-2222-4222-8222-222222222222',
  configuredAt: '2026-11-01T00:00:00Z',
  assignmentsStatus,
  assignments,
})

test('declaration targets report a truncated or unlisted result', () => {
  const listedId = '11111111-1111-4111-8111-111111111111'
  const otherId = '33333333-3333-4333-8333-333333333333'
  const rows = [targetsAssignment(1), targetsAssignment(2)]
  const complete = {
    status: 'complete',
    readAt: '2026-11-02T00:00:00Z',
    items: [targetsDeclaration(listedId, 'complete', rows)],
  }
  // A listed declaration with complete assignments: its rows and no notice.
  assert.deepEqual(presentation.declarationTargetsView(complete, listedId), {
    rows,
    notice: 'none',
    revisionId: complete.items[0].revisionId,
  })
  // An absent declaration in a complete list has no targets and no notice.
  assert.deepEqual(presentation.declarationTargetsView(complete, otherId), {
    rows: [],
    notice: 'none',
    revisionId: null,
  })
  // A listed declaration whose assignment list was cut is truncated.
  const cut = {
    status: 'partial',
    readAt: complete.readAt,
    items: [targetsDeclaration(listedId, 'partial', rows)],
  }
  assert.deepEqual(presentation.declarationTargetsView(cut, listedId), {
    rows,
    notice: 'truncated',
    revisionId: cut.items[0].revisionId,
  })
  // An absent declaration in a partial list is beyond the server's cap.
  assert.deepEqual(presentation.declarationTargetsView(cut, otherId), {
    rows: [],
    notice: 'not-listed',
    revisionId: null,
  })
  // A partial list whose cut is elsewhere does not mark a complete item.
  const elsewhere = {
    status: 'partial',
    readAt: complete.readAt,
    items: [targetsDeclaration(listedId, 'complete', rows)],
  }
  assert.equal(
    presentation.declarationTargetsView(elsewhere, listedId).notice,
    'none',
  )
  assert.match(presentation.targetsTruncatedNote, /first 100 targets/u)
  assert.match(presentation.targetsNotListedNote, /count above is correct/u)
})

test('delivery keeps assignment, channel check-in and stale revision reports separate', async () => {
  const { DeclarationDeliveryEvidence } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationDetailPage.tsx',
  )
  const item = client
    .parseLibrary(library)
    .items.find((row) => row.kind === 'declaration')
  const previous = targetsAssignment(1)
  const pending = targetsAssignment(2)
  const observedRevision = '10000000-0000-4000-8000-000000000009'
  const readAt = '2026-11-05T00:00:00Z'
  const render = (view) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(DeclarationDeliveryEvidence, {
          item,
          view,
          onRetry: () => {},
        }),
      ),
    )
  const markup = render({
    notice: 'truncated',
    revisionId: item.revisionId,
    readAt,
    rows: [
      {
        ...previous,
        channel: 'user',
        ownership: 'cohort',
        lastReportAt: '2026-11-04T00:00:00Z',
        observationStatus: 'reported',
        reported: {
          state: 'stale-token',
          revisionId: observedRevision,
          active: true,
          valid: 'valid',
          reasons: [],
          observedAt: '2026-11-03T00:00:00Z',
        },
      },
      pending,
    ],
  })
  const [, previousRow, pendingRow] = Array.from(
    markup.matchAll(/<tr(?:\s[^>]*)?>.*?<\/tr>/gu),
    ([row]) => row,
  )
  assert.match(markup, /Only the first 100 targets/u)
  assert.ok(previousRow.includes(previous.enrolmentId))
  assert.doesNotMatch(previousRow, /<a\b/u)
  assert.match(
    previousRow,
    new RegExp(
      String.raw`\buser\b.*Assigned by cohort.*2026-11-01T00:00:00\.000Z.*No payload send recorded.*revision ${observedRevision}; the report does not match the current revision.*2026-11-03T00:00:00\.000Z.*2026-11-04T00:00:00\.000Z`,
      'u',
    ),
  )
  assert.match(
    pendingRow,
    /Assigned directly.*No payload send recorded.*Not reported for this declaration/u,
  )
  assert.match(
    render({ notice: 'none', revisionId: null, rows: [], readAt }),
    /No declaration assignments were returned/u,
  )
  const failed = render('failed')
  assert.match(failed, /Retry evidence read/u)
  assert.doesNotMatch(failed, /No declaration assignments were returned/u)
})

test('direct user assignments retain their own enrolment evidence without device-channel links', async () => {
  const { DeclarationDeliveryEvidence } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationDetailPage.tsx',
  )
  const item = client
    .parseLibrary(library)
    .items.find((row) => row.kind === 'declaration')
  const correlated = {
    ...targetsAssignment(3),
    channel: 'user',
    evidenceDeviceId: targetsAssignment(9).enrolmentId,
  }
  const uncorrelated = { ...targetsAssignment(4), channel: 'user' }
  const device = targetsAssignment(5)
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(DeclarationDeliveryEvidence, {
        item,
        view: {
          notice: 'none',
          revisionId: item.revisionId,
          readAt: '2026-11-05T00:00:00Z',
          rows: [correlated, uncorrelated, device],
        },
        onRetry: () => {},
      }),
    ),
  )
  const rows = Array.from(
    markup.matchAll(/<tr(?:\s[^>]*)?>.*?<\/tr>/gu),
    ([row]) => row,
  )
  for (const target of [correlated, uncorrelated]) {
    const row = rows.find((entry) => entry.includes(target.enrolmentId))
    assert.ok(row, 'the user enrolment is identified even when correlated')
    assert.doesNotMatch(row, /<a\b/u)
    assert.match(row, /\buser\b.*Assigned directly.*No payload send recorded/u)
  }
  assert.ok(
    markup.includes(
      `/devices/enrolments/${device.enrolmentId}?tab=configuration&amp;section=declarations`,
    ),
  )
})

test('preview names platforms only for targeted enrolments and counts missing facts once', async () => {
  const { targetPlatforms } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/target-platforms.ts',
  )
  const enrolments = [
    { enrolmentId: 'mac', platform: 'macos', modelFamily: 'Mac' },
    { enrolmentId: 'tablet', platform: 'ios', modelFamily: 'iPad' },
    { enrolmentId: 'phone', platform: 'ios', modelFamily: 'iPhone' },
    { enrolmentId: 'unknown', platform: null, modelFamily: null },
  ]
  assert.deepEqual(
    targetPlatforms(enrolments, [
      'mac',
      'tablet',
      'unknown',
      'unknown',
      'missing',
    ]),
    {
      known: ['iPadOS', 'macOS'],
      unknown: 2,
    },
  )
  assert.deepEqual(targetPlatforms(enrolments, []), { known: [], unknown: 0 })
})

test('platform checks respect iOS schema support, version boundaries and missing facts', async () => {
  const { platformCheck } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/target-platforms.ts',
  )
  const rows = [
    { OS: 'iOS', Introduced: '16.2', Removed: '18.0' },
    { OS: 'macOS', Introduced: 'n/a' },
  ]
  const check = (platform, osVersion) =>
    platformCheck({ platform, osVersion }, rows).status
  assert.equal(check('ios', '16.1.9'), 'incompatible')
  assert.equal(check('ios', '16.2'), 'match')
  assert.equal(check('ios', '17.10'), 'match')
  assert.equal(check('ios', '18'), 'incompatible')
  assert.equal(check('macos', '15.1'), 'incompatible')
  assert.equal(check('ios', null), 'unknown')
  assert.equal(check('ios', 'not reported'), 'unknown')
  assert.equal(check(null, '15.1'), 'unknown')
  assert.equal(platformCheck(undefined, rows).status, 'unknown')
  assert.equal(
    platformCheck({ platform: 'ios', osVersion: '16.2' }, []).status,
    'unknown',
  )
})

test('more than 64 direct targets are refused before saving', () => {
  assert.equal(presentation.maximumDirectTargets, 64)
  assert.equal(presentation.directTargetsRefusal(0), null)
  assert.equal(presentation.directTargetsRefusal(64), null)
  assert.equal(
    presentation.directTargetsRefusal(65),
    'At most 64 devices can be targeted individually in one save. Use a group for more.',
  )
  // The server refuses more than 64 ids in one save; the constant is that bound.
  assert.match(
    readFileSync(
      new URL(
        '../../../../internal/httpapi/mdm_declaration_routes.go',
        import.meta.url,
      ),
      'utf8',
    ),
    /len\(values\) > 64/u,
  )
})

test('the builder loads enrolments through the bounded walker', async () => {
  const source = await readFile(
    new URL('./ConfigurationBuilderPage.tsx', import.meta.url),
    'utf8',
  )
  assert.ok(source.includes('loadMDMOnlyEnrolments('))
  assert.ok(!/getMDMEnrolments\(\)/u.test(source))
  assert.ok(source.includes('directTargetsRefusal('))
  assert.ok(source.includes('devicesTruncatedNote'))
})

// #1106. Every value under PlatformSSO.AdditionalHTTPHeaders is masked by the
// dictionary's key name. Header names may stay visible; values never.
const headerValue = 'SYNTHETIC-HEADER-VALUE'
const headerPayload = (headers) => ({
  PlatformSSO: {
    AuthenticationMethod: 'Password',
    AdditionalHTTPHeaders: headers,
  },
})

test('the preview and the local diff never show a Platform SSO header value', () => {
  assert.equal(facts.sensitiveKeyName('AdditionalHTTPHeaders'), true)
  assert.equal(facts.sensitiveKeyName('AdditionalHTTPHeaders', 'object'), true)
  const preview = JSON.stringify(
    facts.maskSecrets(
      headerPayload({ 'X-Test': headerValue }),
      'com.apple.configuration.extensible-sso',
    ),
  )
  assert.equal(preview.includes(headerValue), false, preview)
  assert.match(preview, /"AuthenticationMethod":"Password"/u)
  for (const [before, after] of [
    [
      headerPayload({ 'X-Test': 'SYNTHETIC-OLD' }),
      headerPayload({ 'X-Test': headerValue }),
    ],
    [
      { PlatformSSO: { AuthenticationMethod: 'Password' } },
      headerPayload({ 'X-Test': headerValue }),
    ],
    [{ Hosts: [] }, { Hosts: [], ...headerPayload({ 'X-Test': headerValue }) }],
    [headerPayload({ 'X-Test': 'SYNTHETIC-OLD' }), headerPayload(headerValue)],
  ]) {
    const changes = diffs.payloadChanges(before, after)
    assert.ok(changes.length > 0)
    for (const change of changes) {
      assert.equal(change.masked, true, change.path)
      for (const side of ['before', 'after']) {
        const text = diffs.changeText(change, side)
        assert.equal(text.includes('SYNTHETIC'), false, text)
      }
    }
  }
})

test('the generated form conceals Platform SSO header values and keeps their names', async () => {
  const { GeneratedForm } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const payload = headerPayload({ 'X-Test': headerValue })
  const render = (type) =>
    renderToStaticMarkup(
      createElement(GeneratedForm, {
        type,
        payload,
        onChange: () => {},
        serverErrors: {},
      }),
    )
  const wildcardPath = 'PlatformSSO.AdditionalHTTPHeaders.ANY'
  for (const [family, schema] of [
    ['declaration', 'extensible-sso'],
    ['profile', 'com.apple.extensiblesso'],
  ]) {
    const type = catalogue.types.find(
      (t) => t.family === family && t.schema === schema,
    )
    assert.ok(type, schema)
    assert.ok(
      type.fields.some((field) => field.path === wildcardPath),
      schema,
    )
    const entries = render(type)
    assert.match(entries, /X-Test/u)
    assert.match(
      entries,
      /<input[^>]*type="password"[^>]*value="SYNTHETIC-HEADER-VALUE"/u,
    )
    const preview = JSON.stringify(facts.maskSecrets(payload, type.payloadType))
    assert.equal(preview.includes(headerValue), false, preview)
    assert.match(preview, /"AuthenticationMethod":"Password"/u)

    // Without a wildcard child the dictionary is one JSON control.
    const whole = render({
      ...type,
      fields: type.fields.filter((field) => field.path !== wildcardPath),
    })
    assert.doesNotMatch(whole, /<textarea[^>]*>[^<]*SYNTHETIC/u)
    assert.match(
      whole,
      /<input[^>]*type="password"[^>]*value="[^"]*SYNTHETIC-HEADER-VALUE/u,
    )
  }
})

test('management properties are authored as named JSON entries, and only they are', async () => {
  const { GeneratedForm, initialPayload } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const render = (type, payload) =>
    renderToStaticMarkup(
      createElement(GeneratedForm, {
        type,
        payload,
        onChange: () => {},
        serverErrors: {},
      }),
    )
  const declaration = (schema) =>
    catalogue.types.find(
      (t) => t.family === 'declaration' && t.schema === schema,
    )
  const properties = declaration('properties')
  assert.deepEqual(initialPayload(properties), {})
  const markup = render(properties, {
    'is-part-time': false,
    groups: ['teacher', 'grade 1'],
  })
  assert.match(markup, /Add key/u)
  assert.match(markup, /aria-label="is-part-time"[^>]*>false<\/textarea>/u)
  assert.match(
    markup,
    /aria-label="groups"[^>]*>\[&quot;teacher&quot;,&quot;grade 1&quot;\]<\/textarea>/u,
  )
  assert.match(markup, /@property\(name\)/u)
  // A declaration without a root wildcard takes only the keys Apple names, and
  // a profile's root wildcard is still not offered.
  for (const type of [
    declaration('organization-info'),
    catalogue.types.find(
      (t) => t.family === 'profile' && t.fields.some((f) => f.path === 'ANY'),
    ),
  ]) {
    assert.ok(type)
    const other = render(type, { groups: ['teacher'] })
    assert.doesNotMatch(other, /aria-label="groups"/u)
    assert.doesNotMatch(other, /@property\(name\)/u)
  }
})

test('the management property editor shows the exact numbers from the mounted document fixture', async (t) => {
  const { readBuilderDocument } = await server.ssrLoadModule(
    '/src/features/mdm-declarations/builder-api.ts',
  )
  const { GeneratedForm } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const id = '11111111-1111-4111-8111-111111111111'
  const type = catalogue.types.find((row) => row.schema === 'properties')
  assert.ok(type)
  const typeId = type.payloadType
  // The mounted Go route test checks all numbers in this fixture against
  // a real authorised save and a separate persisted document read.
  const envelope = await readFile(
    new URL(
      '../../../../internal/httpapi/testdata/mdm-management-properties/document.json',
      import.meta.url,
    ),
    'utf8',
  )
  let response = envelope
  const writes = []
  const duplicate = '{"n":1,"\\u006e":2}'
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    if (init.method === 'GET') {
      assert.equal(path, `/api/v1/mdm/declarations/${id}/document`)
      return new Response(response)
    }
    assert.equal(path, '/api/v1/mdm/declarations')
    const body = JSON.parse(init.body)
    assert.equal(body.class, 'management')
    assert.equal(body.type, typeId)
    const wire = Buffer.from(body.payload, 'base64').toString('utf8')
    writes.push(wire)
    if (wire === `{"label":${duplicate}}`)
      return new Response(null, { status: 400 })
    return Response.json({ declarationId: id, state: 'saved' })
  })
  const beforeDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic' }
  t.after(() => {
    if (beforeDocument === undefined) delete globalThis.document
    else globalThis.document = beforeDocument
  })
  const read = await readBuilderDocument(id, undefined, true)
  const markup = renderToStaticMarkup(
    createElement(GeneratedForm, {
      type,
      payload: read.payload,
      onChange: () => {},
      serverErrors: {},
    }),
  )
  assert.match(
    markup,
    /aria-label="inventorySequence"[^>]*>9007199254740993<\/textarea>/u,
  )
  assert.match(
    markup,
    /aria-label="calibration"[^>]*>\[0\.10000000000000000001,12\.34567890123456789\]<\/textarea>/u,
  )
  const write = (values) =>
    save.saveDeclaration(
      {
        declarationId: id,
        class: 'management',
        type: typeId,
        identifier: read.identifier,
        payload: values,
        enrolmentIds: [],
      },
      'exact-property-save',
    )
  await write(read.payload)
  assert.deepEqual(writes, [
    '{"inventorySequence":9007199254740993,"calibration":[0.10000000000000000001,12.34567890123456789],"label":"  text  "}',
  ])

  const { ManagementPropertyJSON, managementPropertiesView } =
    await server.ssrLoadModule(
      '/src/features/mdm-configuration/management-property-json.ts',
    )
  const authored = '  {"number": 1.234567890123456789e1, "text": "  exact  "}  '
  await write({ ...read.payload, label: new ManagementPropertyJSON(authored) })
  assert.ok(writes[1].endsWith(`"label":${authored}}`))
  await assert.rejects(write({ label: new ManagementPropertyJSON('1e') }))
  assert.equal(writes.length, 2)
  // A duplicate that the native JSON parser would collapse must still reach
  // the server as authored, leaving the mounted route's refusal authoritative.
  await assert.rejects(write({ label: new ManagementPropertyJSON(duplicate) }))
  assert.equal(writes[2], `{"label":${duplicate}}`)

  const view = managementPropertiesView({
    ...read.payload,
    secret: new ManagementPropertyJSON('9007199254740993'),
  })
  const preview = JSON.stringify(facts.maskSecrets(view, typeId))
  assert.ok(preview.includes('0.10000000000000000001'))
  assert.ok(preview.includes(`"secret":"${facts.maskedValue}"`))

  response = envelope.replace(typeId, 'com.apple.management.organization-info')
  await assert.rejects(readBuilderDocument(id, undefined, true))
  response = envelope.replace('"payload":', '"unknown":true,"payload":')
  await assert.rejects(readBuilderDocument(id, undefined, true))
  const plain = JSON.parse(envelope)
  response = JSON.stringify({ ...plain, payload: 12 })
  await assert.rejects(readBuilderDocument(id, undefined, true))
  response = JSON.stringify({
    ...plain,
    type: 'com.apple.management.organization-info',
    payload: { Name: 'Example' },
  })
  const ordinary = await readBuilderDocument(id, undefined, true)
  assert.deepEqual(ordinary.payload, { Name: 'Example' })
  response = envelope
  await assert.rejects(readBuilderDocument(id))
})

test('new organisation declarations default only Apple contact fields from Settings', async () => {
  const { initialPayload } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const type = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.management.organization-info',
  )
  const properties = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.management.properties',
  )
  assert.ok(type)
  assert.ok(properties)
  const contact = {
    displayName: 'Example Ltd',
    supportEmail: 'help@example.test',
    supportLink: 'https://help.example.test/',
    helpDeskName: 'Example Support',
    supportPhone: '+44 20 7946 0000',
  }
  assert.deepEqual(initialPayload(type, contact), {
    Name: contact.displayName,
    Email: contact.supportEmail,
    URL: contact.supportLink,
  })
  assert.deepEqual(
    initialPayload(type, { ...contact, supportEmail: '', supportLink: '' }),
    { Name: contact.displayName },
  )
  assert.deepEqual(initialPayload(type), { Name: '' })
  assert.deepEqual(initialPayload(properties, contact), {})
})

test('a configuration target with no activation is flagged on its row and detail', () => {
  const item = {
    ...library.items[3],
    class: 'configuration',
    worst: 'WARN',
    targets: {
      total: 3,
      ok: 1,
      warn: 0,
      fail: 0,
      withdrawing: 0,
      unactivated: 2,
    },
  }
  assert.equal(presentation.stateNote(item), '2 of 3: no activation')
  assert.equal(
    presentation.deploymentText(item),
    '1 deployed, 0 pending, 0 failed, 2 with no activation listing it',
  )
  // The strict parser takes the new count and refuses a read without it.
  const parsed = client.parseLibrary({
    ...library,
    items: [{ ...library.items[3], targets: item.targets }],
  })
  assert.equal(parsed.items[0].targets.unactivated, 2)
  const { unactivated: _omitted, ...without } = item.targets
  assert.throws(() =>
    client.parseLibrary({
      ...library,
      items: [{ ...library.items[3], targets: without }],
    }),
  )
})

test('device-reported declaration status shows active, valid and reasons', () => {
  assert.equal(presentation.reportedDeclaration(null), null)
  const base = {
    state: 'matched',
    revisionId: '10000000-0000-4000-8000-000000000001',
    active: true,
    valid: 'valid',
    reasons: [],
    observedAt: '2026-11-01T00:00:00Z',
  }
  assert.deepEqual(presentation.reportedDeclaration(base), {
    status: 'ok',
    text: `active, valid; revision ${base.revisionId}`,
    observedAt: '2026-11-01T00:00:00Z',
  })
  assert.deepEqual(
    presentation.reportedDeclaration({
      ...base,
      state: 'inactive',
      active: false,
    }),
    {
      status: 'warn',
      text: `inactive, valid; revision ${base.revisionId}`,
      observedAt: '2026-11-01T00:00:00Z',
    },
  )
  assert.deepEqual(
    presentation.reportedDeclaration({
      ...base,
      state: 'invalid',
      active: false,
      valid: 'invalid',
    }),
    {
      status: 'fail',
      text: `inactive, invalid; revision ${base.revisionId}`,
      observedAt: '2026-11-01T00:00:00Z',
    },
  )
  const stale = { ...base, state: 'stale-token' }
  assert.match(
    presentation.reportedDeclaration(stale).text,
    new RegExp(`revision ${base.revisionId};.*does not match`, 'u'),
  )
  assert.match(
    presentation.reportedDeclaration({ ...stale, revisionId: null }).text,
    /revision unknown;.*does not match/u,
  )
  assert.equal(
    presentation.reasonsText([
      {
        code: 'Error.ConfigurationCannotBeApplied',
        description: 'Not supported.',
        details: null,
      },
      { code: 'Error.Other', description: '', details: null },
    ]),
    'Error.ConfigurationCannotBeApplied: Not supported.; Error.Other',
  )
  // The structured details a device attaches are shown, text first.
  assert.equal(
    presentation.reasonsText([
      {
        code: 'Error.A',
        description: 'Failed.',
        details: { text: 'Payload could not be applied', Attempt: 2 },
      },
      { code: 'Error.B', description: '', details: { Attempt: 3 } },
      { code: 'Error.C', description: '', details: {} },
    ]),
    'Error.A: Failed. [text: Payload could not be applied; Attempt: 2]; Error.B [Attempt: 3]; Error.C',
  )
})

test('the reported-state cell carries the time of the report it came from', () => {
  const reported = {
    state: 'inactive',
    revisionId: null,
    active: false,
    valid: 'valid',
    reasons: [],
    observedAt: '2026-11-01T00:00:00Z',
  }
  assert.equal(
    presentation.reportedDeclaration(reported).observedAt,
    '2026-11-01T00:00:00Z',
  )
  assert.equal(
    presentation.reportedDeclaration({ ...reported, observedAt: null })
      .observedAt,
    null,
  )
})

test('an item without delivery problems shows no empty attention heading', async () => {
  const base = library.items[3]
  const none = {
    targets: { total: 0, ok: 0, warn: 0, fail: 0, withdrawing: 0 },
  }
  const detail = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationDetailPage.tsx',
  )
  const quiet = renderToStaticMarkup(
    createElement(detail.NeedsAttention, { item: { ...base, ...none } }),
  )
  assert.equal(quiet, '')
  const loud = renderToStaticMarkup(
    createElement(detail.NeedsAttention, {
      item: {
        ...base,
        targets: { total: 1, ok: 0, warn: 0, fail: 1, withdrawing: 0 },
      },
    }),
  )
  assert.match(loud, /Needs attention/u)
})

test('a detail link built by either list resolves to its library item', () => {
  for (const item of library.items) {
    const [, , , family, id] = presentation.detailPath(item).split('/')
    assert.equal(presentation.findLibraryItem(library.items, family, id), item)
  }
  // The Declarations list builds its link from a declaration id alone.
  const declaration = library.items.find((item) => item.kind === 'declaration')
  const [, , , family, id] = presentation
    .detailPath({ kind: 'declaration', id: declaration.id })
    .split('/')
  assert.equal(
    presentation.findLibraryItem(library.items, family, id),
    declaration,
  )
})

test('a recursive catalogue value is described at every depth', async () => {
  const bookmarks = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.configuration.safari.bookmarks',
  )
  const item = 'ManagedBookmarks.BookmarkGroup.Bookmarks.bookmarks-item'
  const { childFields } = await server.ssrLoadModule(
    '/src/features/mdm-declarations/BuilderFields.tsx',
  )
  assert.deepEqual(
    childFields(bookmarks.fields, `${item}.Folder.folder-item`).map(
      (f) => f.wireKey,
    ),
    ['Folder', 'Title', 'URL'],
  )
  const { GeneratedForm, parameterDomId } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const depth = (levels) =>
    levels === 0
      ? { Title: 'leaf', URL: 'https://example.test' }
      : { Title: `level ${levels}`, Folder: [depth(levels - 1)] }
  const refused =
    'ManagedBookmarks.0.Bookmarks.1.Folder.0.Folder.0.Folder.0.Title'
  const markup = renderToStaticMarkup(
    createElement(GeneratedForm, {
      type: bookmarks,
      payload: {
        ManagedBookmarks: [
          {
            GroupIdentifier: 'com.example.links',
            Title: 'Links',
            Bookmarks: [depth(0), depth(3)],
          },
        ],
      },
      onChange: () => {},
      serverErrors: { [refused]: 'named refusal' },
    }),
  )
  // Every entry is a set of typed controls, never an opaque JSON value.
  assert.doesNotMatch(markup, /<textarea/u)
  for (const title of ['level 3', 'level 2', 'level 1'])
    assert.ok(markup.includes(`value="${title}"`), title)
  assert.equal(markup.split('value="leaf"').length - 1, 2)
  assert.equal(markup.split('named refusal').length - 1, 1)
  const ids = [...markup.matchAll(/ id="(field-[^"]+)"/gu)].map((m) => m[1])
  assert.equal(new Set(ids).size, ids.length, 'every control has its own id')
  assert.ok(ids.includes(parameterDomId(bookmarks.fields, refused)))
  // A profile refusal names the generated path, the id of its first control.
  assert.equal(
    parameterDomId(
      bookmarks.fields,
      'ManagedBookmarks.BookmarkGroup.Bookmarks',
    ),
    'field-ManagedBookmarks-BookmarkGroup-Bookmarks',
  )
  assert.equal(
    facts.valueKind(
      bookmarks.fields.find((f) => f.path === `${item}.Folder`),
      bookmarks.fields,
    ),
    'array of dictionaries',
  )
})

test('a recursive profile value is written with its described types', () => {
  const layout = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.homescreenlayout',
  )
  const pages = layout.fields.find(
    (f) => f.recursesTo === 'Pages' && f.path.startsWith('Pages.'),
  )
  assert.ok(pages, 'the Home Screen folder pages are recursive')
  const xml = save.profilePlist(
    layout.payloadType,
    {
      Pages: [
        [
          {
            Type: 'Folder',
            DisplayName: 'Folder',
            Pages: [[{ Type: 'Application', BundleID: 'com.example.app' }]],
          },
        ],
      ],
    },
    {
      identifier: 'com.example.layout',
      displayName: 'Layout',
      profileUuid: 'u1',
      payloadUuid: 'u2',
    },
    layout.fields,
  )
  assert.match(xml, /<key>BundleID<\/key><string>com\.example\.app<\/string>/u)
})

test('a payload refusal is shown as words, with the stored declaration to repair', () => {
  const refuse = (details) =>
    ConsoleAPIError.fromHTTPStatus(400, { code: 'invalid-request', ...details })
  const context = {
    family: 'declaration',
    pppc: false,
    identifier: 'com.example.package',
    library: [],
  }
  assert.deepEqual(
    errors.saveFailure(
      refuse({ detail: 'payload-key-required', parameter: 'ManifestURL' }),
      context,
    ),
    {
      kind: 'field',
      parameter: 'ManifestURL',
      message: 'ManifestURL is required and has no value. Nothing was saved.',
    },
  )
  assert.equal(
    errors.saveFailure(refuse({ detail: 'payload-value-type' }), context)
      .message,
    'A key in the payload has a value of the wrong type. Nothing was saved.',
  )
  // Assigning or enabling reports the stored declaration that needs repair.
  assert.equal(
    refuse({
      detail: 'payload-value-type',
      parameter: 'ManagedBookmarks.0.Title',
      declarationIdentifier: 'com.example.bookmarks',
    }).message,
    'The stored configuration com.example.bookmarks needs repair: ManagedBookmarks.0.Title has a value of the wrong type. Save a corrected revision of it, or unassign it, then try again. Nothing was changed.',
  )
  // A binary policy that could stop the agent is refused by the same words.
  assert.equal(
    errors.saveFailure(
      refuse({
        detail: 'payload-agent-denied',
        parameter: 'Allowed.DeniedBinaries.0.TeamID',
      }),
      context,
    ).message,
    'Allowed.DeniedBinaries.0.TeamID would stop the BrewMDM agent from running. Nothing was saved.',
  )
  assert.equal(
    errors.saveFailure(
      refuse({
        detail: 'payload-agent-identity',
        parameter: 'Allowed.DeniedBinaries.0.CDHash',
      }),
      context,
    ).message,
    "Allowed.DeniedBinaries.0.CDHash needs the binary's exact Team ID or signing ID beside it, to show that the rule can't match the BrewMDM agent. Nothing was saved.",
  )
  assert.equal(
    refuse({
      detail: 'payload-agent-not-allowed',
      parameter: 'Allowed.AllowedBinaries',
      declarationIdentifier: 'com.example.allow',
    }).message,
    'The stored configuration com.example.allow needs repair: Allowed.AllowedBinaries does not allow the BrewMDM agent, which the server adds to every revision it saves. Send a corrected revision through the API, or publish a replacement to the same devices through an activation. Withdraw the old policy only when you can identify every device that the withdrawal affects and each reports the current replacement revision as active and valid. The declaration identifier and revision token must match exactly, including case, and an earlier revision does not count. While both are active, macOS keeps the deny rules of both and allows only binaries that both allow lists name, although Always Allow Managed Apps in the replacement can allow managed apps that the old list excluded. Use the declaration unassignment API for direct assignments, and the configuration withdrawal API for group assignments, which withdraws the old policy from all its targets. Then try again. Nothing was changed.',
  )
  // Any other cause, a device reason included, keeps its own text.
  assert.equal(
    refuse({ detail: 'Error.ConfigurationIsInvalid' }).message,
    'Error.ConfigurationIsInvalid',
  )
  assert.equal(
    errors.saveFailure(refuse({ parameter: 'PortBase' }), context).message,
    errors.refusedSummary,
  )
})

test('a binary policy is authored as flat rules, with the agent note and the refused key marked', async () => {
  const type = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.configuration.app.settings',
  )
  const { independentlyAssignable } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/credential-asset-forms.ts',
  )
  assert.equal(independentlyAssignable(type), true)
  const { GeneratedForm, parameterDomId } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/GeneratedForm.tsx',
  )
  const refused = 'Allowed.DeniedBinaries.1.SigningID'
  const markup = renderToStaticMarkup(
    createElement(GeneratedForm, {
      type,
      payload: {
        Allowed: {
          DeniedBinaries: [
            { SigningID: 'com.example.tool', PathPrefix: '/opt/homebrew' },
            { SigningID: 'app.brewmdm.daemon' },
          ],
        },
      },
      onChange: () => {},
      serverErrors: { [refused]: 'named refusal' },
    }),
  )
  // Each rule is the array entry itself, with no BinaryIdentifier level.
  assert.ok(markup.includes('value="com.example.tool"'))
  assert.ok(markup.includes('value="/opt/homebrew"'))
  assert.ok(markup.includes('value="app.brewmdm.daemon"'))
  assert.equal(markup.split('named refusal').length - 1, 1)
  const ids = [...markup.matchAll(/ id="(field-[^"]+)"/gu)].map((m) => m[1])
  assert.ok(ids.includes(parameterDomId(type.fields, refused)))

  const { AgentBinariesNote } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/AgentBinariesNote.tsx',
  )
  const note = (payloadType) =>
    renderToStaticMarkup(createElement(AgentBinariesNote, { payloadType }))
  const appSettingsNote = note(type.payloadType)
  assert.match(appSettingsNote, /keeps its own agent running/u)
  assert.match(
    appSettingsNote,
    /no device results for these ad hoc launch cases on macOS 27\.0 to 27\.2/u,
  )
  assert.match(
    appSettingsNote,
    /Adhoc signed apps are now allowed when restricting the ability to launch apps using an app\.settings configuration\./u,
  )
  assert.match(
    appSettingsNote,
    /Observed on one macOS 27\.3 virtual machine, not a physical Mac: under an allow list, an unlisted ad-hoc-signed binary was killed at launch/u,
  )
  assert.match(
    appSettingsNote,
    /on that build an allow list did not stop two unlisted command-line programs with Developer ID signatures\. Do not rely on an allow list alone to block them\. The cause is unknown\./u,
  )
  assert.match(
    appSettingsNote,
    /Not tested: a physical Mac, macOS 27\.0 to 27\.2/u,
  )
  // The repair text sends the operator elsewhere because of this.
  assert.equal(
    presentation.editableDeclarationTypes.has(type.payloadType),
    false,
  )
  // The note names the team the server adds.
  const agentTeam = /agentTeamID = "([A-Z0-9]{10})"/u.exec(
    await readFile(
      new URL(
        '../../../../internal/mdm/declarative/agent_binaries.go',
        import.meta.url,
      ),
      'utf8',
    ),
  )[1]
  assert.ok(appSettingsNote.includes(agentTeam))
  assert.equal(note('com.apple.configuration.passcode.settings'), '')
})

test('a value of another type than the schema gives is named before it is saved', () => {
  const field = (valueType) => ({ valueType, path: 'X', wireKey: 'X' })
  for (const [valueType, wrong, right] of [
    ['string', 7, 'a'],
    ['boolean', 'true', true],
    ['integer', 'x', 3],
    ['array', {}, []],
    ['dictionary', [], {}],
  ]) {
    assert.match(facts.fieldHint(field(valueType), wrong), /not of type/u)
    assert.equal(facts.fieldHint(field(valueType), right), null)
  }
  assert.equal(facts.fieldHint(field('any'), 7), null)
})

function mountTargetsStep(t, props, CapabilityProvider) {
  const capabilityProps = {
    role: 'owner',
    ownerAuthority: props.owner,
    sessionIdentity: {},
    capabilities: [
      'operations.create',
      'operations.read',
      'fleet.read',
      'device-groups.read',
    ],
  }
  const slots = []
  const effects = []
  const internals =
    React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE
  const sameDeps = (a, b) =>
    a !== undefined &&
    b !== undefined &&
    a.length === b.length &&
    a.every((value, index) => Object.is(value, b[index]))
  const render = (TargetsStep) => {
    let hookIndex = 0
    const pendingEffects = []
    const previous = internals.H
    let provider
    internals.H = {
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
        const prev = slots[index]
        if (prev && sameDeps(prev.dependencies, dependencies)) return prev.value
        const value = factory()
        slots[index] = { value, dependencies }
        return value
      },
      useCallback(callback, dependencies) {
        const index = hookIndex++
        const prev = slots[index]
        if (prev && sameDeps(prev.dependencies, dependencies))
          return prev.callback
        slots[index] = { callback, dependencies }
        return callback
      },
      useContext(context) {
        return context === provider?.type
          ? provider.props.value
          : context._currentValue
      },
      useId() {
        return 'test-targets-step'
      },
      useLayoutEffect(effect, dependencies) {
        this.useEffect(effect, dependencies)
      },
      useEffect(effect, dependencies) {
        const index = hookIndex++
        const prev = effects[index]
        effects[index] = { dependencies, cleanup: prev?.cleanup }
        if (!prev || !sameDeps(prev.dependencies, dependencies))
          pendingEffects.push({ effect, index, prev })
      },
    }
    let output
    try {
      provider = CapabilityProvider(capabilityProps)
      output = TargetsStep(props)
    } finally {
      internals.H = previous
    }
    for (const pending of pendingEffects) {
      pending.prev?.cleanup?.()
      const cleanup = pending.effect()
      effects[pending.index].cleanup =
        typeof cleanup === 'function' ? cleanup : undefined
    }
    return output
  }
  t.after(() => {
    for (const entry of effects) entry?.cleanup?.()
  })
  return render
}

test('TargetsStep gates blocked-preview Owner override on ownerAuthority', async (t) => {
  const { TargetsStep } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
  )
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const groupId = '22222222-2222-4222-8222-222222222222'
  const previewId = '33333333-3333-4333-8333-333333333333'
  const previousDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=test-csrf' }
  t.after(() => {
    if (previousDocument === undefined) delete globalThis.document
    else globalThis.document = previousDocument
  })
  t.mock.method(globalThis, 'fetch', async (path) => {
    if (path === '/api/v1/mdm/cohorts/sources')
      return Response.json({
        sources: [],
        devices: [],
        groups: [{ id: groupId, name: 'Engineering', memberCount: 2 }],
        workloads: [],
        complete: true,
        asOf: '2026-10-18T21:42:55Z',
      })
    if (path === '/api/v1/mdm/cohorts/previews')
      return Response.json({
        id: previewId,
        asOf: '2026-10-18T21:42:55Z',
        expiresAt: '2026-10-18T21:57:55Z',
        total: 2,
        counts: {
          included: 1,
          excluded: 0,
          unknown: 1,
          conflicting: 0,
          add: 2,
          change: 0,
          withdraw: 0,
          unchanged: 0,
        },
        publishable: false,
      })
    if (path === `/api/v1/mdm/cohorts/previews/${previewId}`)
      return Response.json({
        items: [],
        nextCursor: '',
        total: 2,
        asOf: '2026-10-18T21:42:55Z',
        complete: true,
      })
    return new Response(null, { status: 404 })
  })

  const type = {
    ...catalogue.types.find((entry) => entry.family === 'declaration'),
    fields: [],
  }
  const baseProps = {
    type,
    canSaveProfile: false,
    title: 'Safari settings: targets',
    identifier: 'com.example.safari',
    editing: true,
    saved: {
      sourceId: declarationId,
      kind: 'declaration',
      revisionId: declarationId,
      assigned: 0,
      enrolmentIds: [],
      fingerprint: 'fp',
    },
    draft: { devices: null, include: [groupId], exclude: [] },
    onDraftChange: () => {},
    pending: false,
    busy: false,
    directOnly: false,
    relayProblem: null,
    failure: null,
    onBack: () => {},
    onSave: async () => null,
    onWithdraw: async () => null,
    onRetry: () => {},
  }
  const renderFor = async (owner) => {
    const render = mountTargetsStep(
      t,
      { ...baseProps, owner },
      CapabilityProvider,
    )
    render(TargetsStep)
    await setImmediate()
    await setImmediate()
    render(TargetsStep)
    await setImmediate()
    await setImmediate()
    await setImmediate()
    await setImmediate()
    return renderToStaticMarkup(
      createElement(MemoryRouter, null, render(TargetsStep)),
    )
  }

  const nonOwner = await renderFor(false)
  assert.match(nonOwner, /Publication blocked · 1 unknown · 0 conflicting/)
  assert.doesNotMatch(
    nonOwner,
    /Owner override|id="override-reason"|Publish to 1, leave 1 out/,
  )

  const owner = await renderFor(true)
  assert.match(owner, /Owner override publishes/)
  assert.match(owner, /id="override-reason"/)
  assert.match(owner, /Publish to 1, leave 1 out/)
})

test('Mac starting points validate against the catalogue and carry no organisation data', async () => {
  const { macStarters } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/starters.ts',
  )
  assert.deepEqual(
    macStarters.map((s) => s.id),
    ['filevault', 'firewall', 'gatekeeper', 'passcode'],
  )
  for (const starter of macStarters) {
    const entry = catalogue.types.find(
      (t) => t.family === starter.family && t.schema === starter.schema,
    )
    assert.ok(entry, `missing catalogue entry for ${starter.id}`)
    assert.equal(entry.payloadType, starter.payloadType)
    assert.ok(
      entry.support.some(
        (row) => row.OS === 'macOS' && row.Introduced !== 'n/a',
      ),
      `${starter.id} supports macOS`,
    )
    const rootFields = new Map(
      entry.fields
        .filter(
          (f) => f.path === f.wireKey && !f.arrayItem && f.wireKey !== 'ANY',
        )
        .map((f) => [f.wireKey, f]),
    )
    for (const field of rootFields.values()) {
      if (field.required) {
        assert.ok(
          Object.hasOwn(starter.payload, field.wireKey),
          `${starter.id} omits required ${field.wireKey}`,
        )
      }
    }
    for (const [key, value] of Object.entries(starter.payload)) {
      const field = rootFields.get(key)
      assert.ok(field, `${starter.id} uses unknown key ${key}`)
      if (field.valueType === 'boolean') assert.equal(typeof value, 'boolean')
      else if (field.valueType === 'integer') {
        assert.ok(Number.isSafeInteger(value))
        if (field.minimum !== undefined)
          assert.ok(value >= Number(field.minimum))
        if (field.maximum !== undefined)
          assert.ok(value <= Number(field.maximum))
      } else if (field.valueType === 'string') {
        assert.equal(typeof value, 'string')
      }
      if (field.range !== undefined) {
        assert.ok(field.range.includes(String(value)))
      }
    }
    const serialized = JSON.stringify(starter)
    assert.doesNotMatch(serialized, /@|https?:\/\/|example\.|com\.example/iu)
  }
  const byId = Object.fromEntries(macStarters.map((s) => [s.id, s]))
  assert.deepEqual(byId.filevault.payload, {
    Enable: 'On',
    Defer: true,
    UseRecoveryKey: true,
  })
  assert.equal(
    Object.hasOwn(byId.filevault.payload, 'ForceEnableInSetupAssistant'),
    false,
  )
  assert.deepEqual(byId.firewall.payload, {
    EnableFirewall: true,
    EnableStealthMode: false,
    BlockAllIncoming: false,
  })
  assert.deepEqual(byId.gatekeeper.payload, {
    EnableAssessment: true,
    AllowIdentifiedDevelopers: true,
  })
  assert.deepEqual(byId.passcode.payload, {
    RequirePasscode: true,
    MinimumLength: 8,
    MaximumInactivityInMinutes: 15,
  })
})

test('Picker offers all four starting points when empty search and routes FileVault and tasks cleanly', async () => {
  const { Picker } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/ConfigurationBuilderPage.tsx',
  )
  const { typeMatchesTaskSearch } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/task-picker.ts',
  )
  const blank = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(Picker, {
        types: catalogue.types,
        view: { query: '', family: 'tasks' },
        onViewChange: assert.fail,
        onPick: assert.fail,
        onPPPC: assert.fail,
      }),
    ),
  )
  assert.match(blank, /Starting points/u)
  for (const title of ['FileVault', 'Firewall', 'Gatekeeper', 'Passcode']) {
    assert.match(blank, new RegExp(`<button[^>]*>${title}</button>`, 'u'))
  }
  const searched = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(Picker, {
        types: catalogue.types,
        view: { query: 'gatekeeper', family: 'tasks' },
        onViewChange: assert.fail,
        onPick: assert.fail,
        onPPPC: assert.fail,
      }),
    ),
  )
  assert.doesNotMatch(searched, /id="builder-starters"/u)
  assert.match(searched, /com\.apple\.systempolicy\.control/u)
  const firewall = catalogue.types.find(
    (t) => t.payloadType === 'com.apple.security.firewall',
  )
  assert.equal(typeMatchesTaskSearch(firewall, 'firewall stealth'), true)
})
