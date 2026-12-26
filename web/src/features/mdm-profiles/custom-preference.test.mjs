import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const form = await server.ssrLoadModule(
  '/src/features/mdm-profiles/custom-preference-form.ts',
)
const api = await server.ssrLoadModule(
  '/src/features/mdm-profiles/mdm-profiles-api.ts',
)
const refusal = await server.ssrLoadModule(
  '/src/features/mdm-profiles/profile-refusal.ts',
)
const { MDMProfilesPage } = await server.ssrLoadModule(
  '/src/features/mdm-profiles/MDMProfilesPage.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

const enrolmentId = '11111111-1111-4111-8111-111111111111'
const identity = {
  domain: 'com.example.vpn',
  identifier: 'com.example.vpn.settings',
  displayName: 'VPN settings',
}
const valuesText =
  '{"Server":"vpn.example.test","Retries":3,"Timeout":1.0,"Auto":true}'
const route = '/api/v1/mdm/profile-editors/custom-preferences'

function transport(fetch) {
  const previous = {
    fetch: globalThis.fetch,
    document: globalThis.document,
    window: globalThis.window,
  }
  globalThis.document = { cookie: '__Host-brewmdm-csrf=profile-fixture-csrf' }
  globalThis.window = { location: { origin: 'https://console.example' } }
  globalThis.fetch = fetch
  return () => Object.assign(globalThis, previous)
}
function receipt(overrides = {}) {
  return {
    domain: identity.domain,
    assignment: {
      id: enrolmentId,
      profileId: '22222222-2222-4222-8222-222222222222',
      profileIdentifier: identity.identifier,
      profileUuid: '33333333-3333-4333-8333-333333333333',
      displayName: identity.displayName,
      payloadTypes: [identity.domain],
      commandUuid: enrolmentId,
      source: 'raw_upload',
      requestedAt: '2026-11-27T10:00:00Z',
    },
    ...overrides,
  }
}

test('custom preference values must be a non-empty JSON object without null', () => {
  assert.deepEqual(form.customPreferenceValues(` ${valuesText} `), {
    ok: true,
    text: valuesText,
  })
  for (const text of [
    '',
    '  ',
    '{',
    '[]',
    '"x"',
    '3',
    'null',
    '{}',
    '{"a":null}',
    '{"a":[{"b":null}]}',
  ])
    assert.equal(form.customPreferenceValues(text).ok, false, text)
  assert.deepEqual(form.customPreferenceErrors(identity, valuesText), [])
  assert.equal(
    form.customPreferenceErrors(
      { domain: '', identifier: '', displayName: '' },
      valuesText,
    ).length,
    3,
  )
})

test('custom preference save posts the authoring route with the values text untouched', async () => {
  let seen
  const restore = transport(async (url, init) => {
    seen = { url, init }
    return Response.json(receipt(), { status: 202 })
  })
  try {
    const result = await api.saveCustomPreference(
      { enrolmentId, identity, valuesText },
      'custom-preference-key-0001',
    )
    assert.equal(result.domain, identity.domain)
  } finally {
    restore()
  }
  assert.equal(seen.url, route)
  assert.equal(seen.init.method, 'POST')
  assert.equal(seen.init.credentials, 'same-origin')
  assert.equal(seen.init.redirect, 'error')
  assert.equal(
    seen.init.headers['Idempotency-Key'],
    'custom-preference-key-0001',
  )
  assert.equal(seen.init.headers['X-CSRF-Token'], 'profile-fixture-csrf')
  assert.equal(seen.init.headers['Sec-Fetch-Mode'], 'cors')
  const body = JSON.parse(seen.init.body)
  assert.deepEqual(Object.keys(body).sort(), [
    'displayName',
    'domain',
    'enrolmentId',
    'profileIdentifier',
    'values',
  ])
  assert.equal(body.profileIdentifier, identity.identifier)
  // 1.0 is a real and 3 an integer on the server: the source text must survive.
  assert.ok(seen.init.body.includes('"Timeout":1.0'))
})

test('custom preference save posts native type annotations without reserialising values', async () => {
  let body
  const restore = transport(async (url, init) => {
    assert.equal(url, route)
    body = init.body
    return Response.json(receipt(), { status: 202 })
  })
  const typed =
    '{"Rows":[{"Date/~":"2030-01-02T03:04:05Z","Blob":"AQI=","Rate":1.0}],"Offset":9223372036854775807}'
  const valueTypes = { '/Rows/0/Date~1~0': 'date', '/Rows/0/Blob': 'data' }
  try {
    await api.saveCustomPreference(
      { enrolmentId, identity, valuesText: typed, valueTypes },
      'custom-preference-key-0001',
    )
  } finally {
    restore()
  }
  assert.deepEqual(JSON.parse(body).valueTypes, valueTypes)
  assert.ok(body.includes(`"values":${typed}`))
})

test('custom preference save refuses invalid values before transport and uncorrelated receipts', async () => {
  let requests = 0
  const restore = transport(async () => {
    requests++
    return Response.json(receipt(), { status: 202 })
  })
  try {
    await assert.rejects(() =>
      api.saveCustomPreference(
        { enrolmentId, identity, valuesText: '[]' },
        'custom-preference-key-0001',
      ),
    )
    assert.equal(requests, 0)
  } finally {
    restore()
  }
  for (const changes of [
    { domain: 'com.example.other' },
    { extra: true },
    { assignment: { ...receipt().assignment, profileIdentifier: 'other' } },
    { assignment: { ...receipt().assignment, displayName: 'other' } },
    { assignment: { ...receipt().assignment, source: 'editor_sysext' } },
    {
      assignment: { ...receipt().assignment, payloadTypes: ['com.apple.mdm'] },
    },
    {
      assignment: {
        ...receipt().assignment,
        payloadTypes: [identity.domain, 'x.y'],
      },
    },
  ]) {
    const restoreOne = transport(async () =>
      Response.json(receipt(changes), { status: 202 }),
    )
    try {
      await assert.rejects(
        () =>
          api.saveCustomPreference(
            { enrolmentId, identity, valuesText },
            'custom-preference-key-0001',
          ),
        (error) => error.cause?.kind === 'invalid-response',
        JSON.stringify(changes),
      )
    } finally {
      restoreOne()
    }
  }
  const restoreStatus = transport(async () =>
    Response.json(receipt(), { status: 200 }),
  )
  try {
    await assert.rejects(() =>
      api.saveCustomPreference(
        { enrolmentId, identity, valuesText },
        'custom-preference-key-0001',
      ),
    )
  } finally {
    restoreStatus()
  }
})

test('an Apple domain refusal reads as a sentence', async () => {
  const restore = transport(async () =>
    Response.json(
      {
        error: 'invalid-request',
        cause: 'apple-domain',
        parameter: 'domain',
        generatedType: true,
      },
      { status: 400 },
    ),
  )
  try {
    await assert.rejects(
      () =>
        api.saveCustomPreference(
          {
            enrolmentId,
            identity: { ...identity, domain: 'com.apple.dock' },
            valuesText,
          },
          'custom-preference-key-0001',
        ),
      (error) => {
        assert.ok(error instanceof ConsoleAPIError)
        assert.match(refusal.profileAPIErrorMessage(error), /belongs to Apple/)
        return true
      },
    )
  } finally {
    restore()
  }
})

test('the custom preference editor is reachable for an Owner or Admin and hidden from everyone else', () => {
  for (const [role, ownerAuthority] of [
    ['owner', true],
    ['admin', false],
    ['custom', false],
    ['operator', false],
    ['viewer', false],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          capabilities:
            role === 'viewer'
              ? ['operations.read']
              : role === 'operator'
                ? ['operations.read', 'operations.create']
                : ['operations.read', 'operations.create', 'software.manage'],
        },
        createElement(MDMProfilesPage),
      ),
    )
    assert.equal(
      markup.includes('Custom preference domain'),
      role === 'owner' || role === 'admin',
      role,
    )
    assert.equal(
      markup.includes('Preference values (JSON)'),
      role === 'owner' || role === 'admin',
      role,
    )
  }
})

test.after(() => server.close())
