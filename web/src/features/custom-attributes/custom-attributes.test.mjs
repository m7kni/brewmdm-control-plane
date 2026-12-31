import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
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
  customAttributeConflictMessage,
  customAttributePublishConflict,
  customAttributePublishFailure,
  customAttributePublishNeedsReread,
  customAttributeSourceLabel,
  customAttributeValueState,
  customAttributeValuesCSV,
  scriptObservationsCSV,
} = await server.ssrLoadModule(
  '/src/features/custom-attributes/CustomAttributesPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const {
  CustomAttributeScriptEditor,
  followsSettingsSchedule,
  parseScriptInterval,
  withDefinitionScript,
} = await server.ssrLoadModule(
  '/src/features/custom-attributes/CustomAttributeScriptEditor.tsx',
)
const {
  createCustomAttributes,
  deviceAttributeObservations,
  importCustomAttributeValues,
  listCustomAttributes,
  writeCustomAttributeValue,
} = await server.ssrLoadModule(
  '/src/features/custom-attributes/custom-attributes-api.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
test.after(async () => server.close())

test('a refused publish points to in-session confirmation if asked', () => {
  for (const status of [401, 403]) {
    const refused = ConsoleAPIError.fromHTTPStatus(status)
    assert.equal(
      customAttributePublishFailure(refused),
      'Publishing was refused. Choose Publish definition again and confirm with your identity provider when asked. Nothing was changed.',
      `HTTP ${status}`,
    )
    assert.equal(customAttributePublishNeedsReread(refused), false)
  }
})

test('a failed publish names the server cause', async () => {
  const badRequest = await ConsoleAPIError.fromHTTPResponse(
    new Response(JSON.stringify({ cause: 'Invalid definition' }), {
      status: 400,
    }),
  )
  assert.match(customAttributePublishFailure(badRequest), /Invalid definition/)
  const transport = ConsoleAPIError.fromTransportFailure(
    new Error('private detail'),
  )
  assert.match(
    customAttributePublishFailure(transport),
    /Browser could not reach server/,
  )
  for (const failure of [badRequest, transport, new Error('private detail')]) {
    assert.doesNotMatch(
      customAttributePublishFailure(failure),
      /private detail|not published|Nothing was changed/i,
    )
    assert.equal(customAttributePublishNeedsReread(failure), true)
  }
})

test('a publish failure stays out of the load error and publishing locks the button', async () => {
  const source = await readFile(
    new URL('./CustomAttributesPage.tsx', import.meta.url),
    'utf8',
  )
  const publish = source.slice(source.indexOf('const publish = async'))
  assert.doesNotMatch(publish.slice(0, publish.indexOf('return (')), /setError/)
  assert.match(
    source,
    /disabled=\{\s*publishLocked \|\|\s*name\.trim\(\) === ''/,
  )
})

test('custom attributes are reachable from the primary navigation', async () => {
  const [manifest, navigation] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'custom-attributes', path: '\/devices\/attributes', testPath: '\/devices\/attributes', label: 'Attributes', navigation: true, section: 'Devices', rail: false, tab: 'custom-attributes', capability: 'custom-attributes\.read'/,
  )
  assert.match(navigation, /Devices: Desktop/)
})

test('a publish sends the revision it was built from', async () => {
  const sent = []
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.fetch = async (path, init) => {
    sent.push({ path, method: init.method, body: JSON.parse(init.body) })
    return new Response(
      JSON.stringify({
        revision: 8,
        issuedAt: '2026-01-01T00:00:00Z',
        definitions: [],
      }),
      { status: 201 },
    )
  }
  try {
    const definition = {
      definitionId: '11111111-1111-4111-8111-111111111111',
      name: 'Rack',
      valueType: 'string',
    }
    const created = await createCustomAttributes(7, [definition])
    assert.equal(created.revision, 8)
    assert.deepEqual(sent, [
      {
        path: '/api/v1/custom-attributes',
        method: 'POST',
        body: { expectedRevision: 7, definitions: [definition] },
      },
    ])
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
})

test('setting false and clearing an MDM attribute send different values', async () => {
  const sent = []
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.fetch = async (path, init) => {
    sent.push({ path, method: init.method, body: JSON.parse(init.body) })
    return new Response(null, { status: 204 })
  }
  try {
    const subject = {
      subjectKind: 'enrolment',
      deviceId: '11111111-1111-4111-8111-111111111111',
      definitionId: '22222222-2222-4222-8222-222222222222',
    }
    await writeCustomAttributeValue({ ...subject, value: false })
    await writeCustomAttributeValue({ ...subject, value: null })
    assert.deepEqual(
      sent,
      [false, null].map((value) => ({
        path: '/api/v1/custom-attributes/values',
        method: 'PUT',
        body: { ...subject, value },
      })),
    )
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
})

test('the CSV import sends quoted cells unchanged to the protected import route', async () => {
  const csv =
    'subjectKind,deviceId,definitionId,operation,value\r\nendpoint,11111111-1111-4111-8111-111111111111,22222222-2222-4222-8222-222222222222,set,"pilot, ring"\r\n'
  let request
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.fetch = async (path, init) => {
    request = [
      path,
      init.method,
      init.headers['X-CSRF-Token'],
      JSON.parse(init.body),
    ]
    return new Response(null, { status: 204 })
  }
  try {
    await importCustomAttributeValues(csv)
    assert.deepEqual(request, [
      '/api/v1/custom-attributes/values/import',
      'POST',
      'fixture',
      { csv },
    ])
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
})

test('custom attributes reads keep Accept, CSRF, credentials, cache and signal options', async () => {
  const calls = []
  const realFetch = globalThis.fetch
  const hadDocument = 'document' in globalThis
  const realDocument = globalThis.document
  globalThis.document = { cookie: '__Host-brewmdm-csrf=fixture' }
  globalThis.fetch = async (path, init) => {
    calls.push({ path, init })
    return new Response(
      JSON.stringify({
        definitions: {
          revision: 1,
          issuedAt: '2026-01-01T00:00:00Z',
          definitions: [],
        },
        values: [],
      }),
      { status: 200 },
    )
  }
  try {
    const controller = new AbortController()
    await listCustomAttributes()
    await deviceAttributeObservations(
      '11111111-1111-4111-8111-111111111111',
      controller.signal,
    )
    assert.equal(calls.length, 2)
    for (const call of calls) {
      assert.equal(call.init.method, undefined)
      assert.equal(call.init.credentials, 'same-origin')
      assert.equal(call.init.cache, undefined)
      assert.deepEqual(call.init.headers, {
        Accept: 'application/json',
        'X-CSRF-Token': 'fixture',
      })
    }
    assert.equal(calls[1].init.signal, controller.signal)
  } finally {
    globalThis.fetch = realFetch
    if (hadDocument) globalThis.document = realDocument
    else delete globalThis.document
  }
})

test('a stale publish is a conflict that asks the operator to reload', async () => {
  const conflict = await ConsoleAPIError.fromHTTPResponse(
    new Response(JSON.stringify({ error: 'invalid-state' }), { status: 409 }),
  )
  assert.equal(customAttributePublishConflict(conflict), true)
  for (const other of [
    ConsoleAPIError.fromHTTPStatus(400),
    ConsoleAPIError.fromHTTPStatus(403),
    ConsoleAPIError.fromHTTPStatus(500),
    ConsoleAPIError.fromTransportFailure(new Error('offline')),
    new Error('unrelated'),
  ]) {
    assert.equal(customAttributePublishConflict(other), false)
  }
  assert.match(customAttributeConflictMessage, /nothing was published/)
  assert.match(customAttributeConflictMessage, /Reload the definitions/)
  const source = await readFile(
    new URL('./CustomAttributesPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(source, /createCustomAttributes\(expectedRevision, next\)/)
  assert.match(source, /publishState\.kind === 'conflict'/)
  assert.match(source, /Reload definitions/)
})

test('a reported value says whether it is stale and why', () => {
  assert.equal(
    customAttributeValueState({ source: 'agent', stale: false }),
    'Reported by the agent',
  )
  assert.match(
    customAttributeValueState({ source: 'agent', stale: true }),
    /stale/i,
  )
  assert.equal(
    customAttributeValueState({ source: 'script', stale: false }),
    'Current',
  )
  assert.equal(
    customAttributeValueState({
      source: 'script',
      stale: true,
      lastError: 'timed-out',
    }),
    'Stale: the script timed out',
  )
  assert.equal(
    customAttributeValueState({
      source: 'script',
      stale: true,
      lastError: 'output-unavailable',
    }),
    'Stale: the output could not be read or was masked',
  )
  // A script change makes the last value stale without a failed run.
  assert.equal(
    customAttributeValueState({ source: 'script', stale: true }),
    'Stale: the script has changed',
  )
})

test('the visible values CSV leaves historical values blank and keeps typed false and zero', () => {
  const observed = {
    deviceId: 'device',
    collectedAt: '2026-01-01T00:00:00Z',
    source: 'agent',
    stale: false,
  }
  const csv = customAttributeValuesCSV([
    {
      ...observed,
      definitionId: 'enabled',
      valueType: 'boolean',
      value: false,
    },
    { ...observed, definitionId: 'count', valueType: 'integer', value: 0 },
    {
      ...observed,
      definitionId: 'previous-count',
      valueType: 'integer',
      value: 7,
      stale: true,
    },
  ])
  const [header, enabled, count, stale] = csv.split('\r\n')
  assert.equal(
    header,
    '"Device ID","Definition ID","Value","State","Collected"',
  )
  assert.match(enabled, /^"device","enabled","false",/)
  assert.match(count, /^"device","count","0",/)
  assert.match(
    stale,
    /^"device","previous-count","","Stale:[^"]*","2026-01-01T00:00:00Z"$/,
  )
})

test('script report separates current, missing and stale observations without exporting other sources', () => {
  const attempt = {
    deviceId: 'device',
    definitionId: 'enabled',
    source: 'script',
    valueType: 'boolean',
    value: false,
    stale: false,
    collectedAt: '2026-01-01T00:00:00Z',
    lastAttemptAt: '2026-01-01T00:00:00Z',
    scriptRevision: 2,
  }
  const rows = scriptObservationsCSV(
    [
      attempt,
      { ...attempt, source: 'agent' },
      {
        ...attempt,
        definitionId: 'missing',
        value: null,
        stale: true,
        lastError: 'unparseable',
      },
      { ...attempt, definitionId: 'changed', stale: true },
      { ...attempt, definitionId: 'text', valueType: 'string', value: '=1+1' },
    ],
    new Map([['enabled', 'Enabled']]),
  ).split('\r\n')
  assert.equal(rows.length, 6)
  assert.match(
    rows[1],
    /"Enabled","boolean","false","","2026-01-01T00:00:00Z","Current"/,
  )
  assert.match(
    rows[2],
    /"missing","","boolean","","","","Stale: .*","2","2026-01-01T00:00:00Z","unparseable"$/,
  )
  assert.match(
    rows[3],
    /"changed","","boolean","","false","2026-01-01T00:00:00Z","Stale: the script has changed"/,
  )
  assert.match(rows[4], /"text","","string","'=1\+1"/)
  assert.equal(scriptObservationsCSV([], new Map()).split('\r\n').length, 2)
})

test('a definition names its script, revision and interval', () => {
  assert.equal(customAttributeSourceLabel({}), 'Reported by the agent')
  assert.equal(
    customAttributeSourceLabel({
      script: {
        runAs: 'root',
        interpreter: 'zsh',
        body: 'echo 1',
        intervalSeconds: 3600,
        revision: 2,
      },
    }),
    'Script (zsh, revision 2, every 1 h), runs as root',
  )
  assert.equal(
    customAttributeSourceLabel({
      script: { runAs: 'signed-in-user', interpreter: 'bash', body: 'x' },
    }),
    'Script (bash, revision 1, on the Settings schedule), runs as the signed-in user',
  )
  assert.equal(
    customAttributeSourceLabel({ script: { interpreter: 'bash', body: 'x' } }),
    'Choose who this script runs as. Script (bash, revision 1, on the Settings schedule)',
  )
})

test('a script edit publishes the whole set with one script replaced or removed', () => {
  const script = { interpreter: 'zsh', body: 'echo 1', revision: 3 }
  const definitions = [
    { definitionId: 'a', name: 'A', valueType: 'string', script },
    { definitionId: 'b', name: 'B', valueType: 'integer', script },
  ]
  const next = { interpreter: 'bash', body: 'echo 2', intervalSeconds: 3600 }
  assert.deepEqual(withDefinitionScript(definitions, 'b', next), [
    definitions[0],
    { definitionId: 'b', name: 'B', valueType: 'integer', script: next },
  ])
  assert.deepEqual(withDefinitionScript(definitions, 'b', null), [
    definitions[0],
    { definitionId: 'b', name: 'B', valueType: 'integer' },
  ])
})

test('an empty interval follows Settings and an invalid one is not published', () => {
  assert.equal(parseScriptInterval(' '), undefined)
  assert.equal(parseScriptInterval('900'), 900)
  for (const invalid of ['899', '31536001', '1000.5', 'soon']) {
    assert.equal(parseScriptInterval(invalid), null)
  }
  assert.equal(followsSettingsSchedule({}), true)
  assert.equal(followsSettingsSchedule({ intervalSeconds: 3600 }), false)
})

test('the script editor shows the current script and links to its schedule', () => {
  const definition = {
    definitionId: 'a',
    name: 'Cycle count',
    valueType: 'integer',
    script: {
      interpreter: 'bash',
      body: 'echo 17',
      intervalSeconds: 3600,
      revision: 4,
    },
  }
  const html = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(
        CapabilityProvider,
        {
          role: 'custom',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities: ['governance.read'],
        },
        createElement(CustomAttributeScriptEditor, {
          definition,
          definitions: [definition],
          revision: 9,
          disabled: false,
          onClose() {},
          onPublished() {},
          onReload() {},
        }),
      ),
    ),
  )
  assert.match(html, /Edit the script for Cycle count/)
  assert.match(html, /Current revision: 4/)
  // Nobody has said who this older script runs as, so no Mac runs it.
  assert.match(html, /Choose who this script runs as/)
  assert.match(html, /No Mac runs this script until you choose/)
  assert.match(html, />echo 17<\/textarea>/)
  assert.match(html, /value="3600"/)
  assert.match(
    html,
    /href="\/settings\/features#setting-customAttributes\.scriptIntervalSeconds"/,
  )
})

test('the value editor marks a protected definition read-only and keeps other values editable', async () => {
  const { CustomAttributeValueEditor } = await server.ssrLoadModule(
    '/src/features/custom-attributes/CustomAttributeValueEditor.tsx',
  )
  const locked = {
    definitionId: 'cost',
    name: 'Cost',
    valueType: 'string',
    adminSet: true,
    readOnly: true,
  }
  const render = (definitions) =>
    renderToStaticMarkup(
      createElement(CustomAttributeValueEditor, { definitions }),
    )
  assert.match(render([locked]), /fleet-wide access/)
  assert.match(render([locked]), / (?:aria-)?disabled="(?:true)?"/)
  assert.doesNotMatch(
    render([locked, { ...locked, definitionId: 'site', readOnly: false }]),
    / (?:aria-)?disabled="(?:true)?"/,
  )
})
