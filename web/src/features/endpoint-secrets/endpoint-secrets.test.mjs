import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const api = await server.ssrLoadModule(
  '/src/features/endpoint-secrets/endpoint-secrets-api.ts',
)
const {
  endpointSecretDeletionPhrase,
  endpointSecretsQueryState,
  endpointSecretVisibleCSV,
  secretTargetsColumn,
} = await server.ssrLoadModule(
  '/src/features/endpoint-secrets/EndpointSecretsPage.tsx',
)
test.after(async () => {
  await server.close()
})

test('secret metadata parser fails closed if a read response grows a value field', async () => {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic-csrf' }
  globalThis.fetch = async () =>
    Response.json({
      items: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          revisionId: '55555555-5555-4555-8555-555555555555',
          displayName: 'Synthetic',
          environmentVariableName: 'BREWMDM_TEST_MARKER',
          targets: { endpointIds: [], groupIds: [] },
          createdAt: '2026-08-12T00:00:00Z',
          rotatedAt: null,
          deletedAt: null,
          value: 'BREWMDM_SYNTHETIC_VALUE_MUST_BE_REFUSED_79',
        },
      ],
    })
  try {
    await assert.rejects(api.listEndpointSecrets())
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
})

test('a secret names the Linux members of its target group as skipped', async () => {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic-csrf' }
  globalThis.fetch = async () =>
    Response.json({
      items: [
        {
          id: '44444444-4444-4444-8444-444444444444',
          revisionId: '55555555-5555-4555-8555-555555555555',
          displayName: 'Synthetic',
          environmentVariableName: 'BREWMDM_TEST_MARKER',
          targets: {
            endpointIds: [],
            groupIds: ['66666666-6666-4666-8666-666666666666'],
          },
          createdAt: '2026-08-12T00:00:00Z',
          rotatedAt: null,
          deletedAt: null,
          skippedTargets: [
            {
              endpointId: '77777777-7777-4777-8777-777777777777',
              reason: 'platform-unsupported',
            },
          ],
        },
      ],
    })
  try {
    const [secret] = await api.listEndpointSecrets()
    assert.match(
      secretTargetsColumn.render(secret),
      /1 group.*1 Linux device skipped/,
    )
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
})

test('Secrets page is reachable from the capability-gated primary navigation', async () => {
  const [manifest, navigation, router] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
    readFile(new URL('../../app/router.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'endpoint-secrets', path: '\/settings\/secrets', testPath: '\/settings\/secrets', label: 'Secrets', navigation: true, section: 'Settings', rail: false, tab: 'endpoint-secrets', capability: 'endpoint-secrets\.manage'/,
  )
  assert.match(
    navigation,
    /visibleTasks\(section, hasCapability, deviceGroupScoped\)/,
  )
  const { visibleTasks } = await server.ssrLoadModule(
    '/src/app/operator-navigation.ts',
  )
  const offered = (grant) =>
    visibleTasks('Settings', (key) => key === grant, false)
      .flatMap(({ first, rest }) => [first, ...rest])
      .some((route) => route.id === 'endpoint-secrets')
  assert.equal(offered('endpoint-secrets.manage'), true)
  assert.equal(offered(null), false)
  assert.match(router, /path: 'settings\/secrets'/)
})

test('endpoint secrets do not present loading beside a failed initial read', () => {
  const failure = ConsoleAPIError.invalidResponse()
  assert.equal(endpointSecretsQueryState(null, null).status, 'loading')
  assert.equal(endpointSecretsQueryState(null, failure).status, 'error')
  const ready = endpointSecretsQueryState([], null)
  assert.equal(ready.status, 'ready')
  assert.deepEqual(ready.data, [])
})

test('a failed refresh keeps the rows already shown and says the list is partial', () => {
  const row = { id: '44444444-4444-4444-8444-444444444444' }
  const state = endpointSecretsQueryState(
    [row],
    ConsoleAPIError.invalidResponse(),
  )
  assert.equal(state.status, 'partial')
  assert.equal(state.retainedCount, 1)
  assert.deepEqual(state.data, [row])
})

test('permanent deletion needs the secret display name typed, and the value is never rendered', async () => {
  assert.equal(
    endpointSecretDeletionPhrase({ displayName: 'Prod token' }),
    'Prod token',
  )
  const page = await readFile(
    new URL('./EndpointSecretsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(
    page,
    /typedConfirmation=\{endpointSecretDeletionPhrase\(pendingDeletion\)\}/,
  )
  assert.match(page, /<ListPage/)
  assert.match(page, /<CreateDialog/)
  // The row type carries no value field: metadata only.
  assert.doesNotMatch(page, /item\.value|\.secretValue/)
})

test('endpoint secrets use the shared table, timestamps, sanctioned actions, and blast-radius confirmation', async () => {
  const page = await readFile(
    new URL('./EndpointSecretsPage.tsx', import.meta.url),
    'utf8',
  )
  assert.match(page, /<FilterBar/)
  assert.match(page, /<Table/)
  assert.match(page, /<Timestamp/)
  assert.match(page, /<ConfirmWithBlastRadius/)
  assert.match(page, /<DevicePicker[\s\S]*?id="secret-endpoints"/)
  assert.match(page, /<EntityPicker[\s\S]*?id="secret-groups"/)
  assert.match(page, /Paste identifiers if the device list is unavailable/)
  assert.match(page, /Download visible CSV/)
  assert.doesNotMatch(page, /<button/)
})

test('endpoint secret visible CSV follows filtered sorted row order and visible columns', () => {
  const csv = endpointSecretVisibleCSV([
    {
      id: '44444444-4444-4444-8444-444444444444',
      revisionId: null,
      displayName: 'A "quoted" secret',
      environmentVariableName: 'BREWMDM_TEST',
      targets: { endpointIds: ['one'], groupIds: ['two'] },
      createdAt: '2026-08-25T12:00:00Z',
      rotatedAt: null,
      deletedAt: null,
    },
  ])
  assert.match(csv, /^"Secret ID","Display name"/)
  assert.match(csv, /"A ""quoted"" secret"/)
  assert.match(csv, /"active","1","1"/)
  assert.match(
    endpointSecretVisibleCSV([
      {
        id: '=formula',
        revisionId: null,
        displayName: 'safe',
        environmentVariableName: 'SAFE',
        targets: { endpointIds: [], groupIds: [] },
        createdAt: '2026-08-25T12:00:00Z',
        rotatedAt: null,
        deletedAt: null,
      },
    ]),
    /"'=formula"/,
  )
})
