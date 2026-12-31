import assert from 'node:assert/strict'
import test from 'node:test'
import { chromium, expect } from '@playwright/test'
import { createServer, preview } from 'vite'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { browserLaunchOptions } from '../../../e2e/fixtures/browser-network-isolation.ts'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { createAPITokenApiClient } = await server.ssrLoadModule(
  '/src/features/api-tokens/api-tokens-api.ts',
)
test.after(async () => server.close())

test('API token mint returns the secret only from the mint response', async () => {
  const calls = []
  const client = createAPITokenApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf',
    fetch: async (url, init) => {
      calls.push([url, init])
      return Response.json(
        {
          token: {
            id: '11111111-1111-4111-8111-111111111111',
            name: 'ci',
            scopes: ['fleet-config:apply'],
            createdByUserId: '22222222-2222-4222-8222-222222222222',
            createdAt: '2026-08-28T00:00:00Z',
            expiresAt: '2026-08-29T00:00:00Z',
            lastUsedAt: null,
            revokedAt: null,
          },
          secret: 'bmdm_secret',
        },
        { status: 201 },
      )
    },
  })
  const minted = await client.mint({
    name: 'ci',
    scopes: ['fleet-config:apply'],
    expiresAt: '2026-08-29T00:00:00Z',
  })
  assert.equal(minted.secret, 'bmdm_secret')
  assert.equal(calls[0][0], '/api/v1/access/api-tokens')
  assert.equal(calls[0][1].headers['X-CSRF-Token'], 'csrf')
})

test('API token listing rejects a non-object response', async () => {
  const client = createAPITokenApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf',
    fetch: async () => Response.json(null),
  })
  await assert.rejects(() => client.list())
})

test('the API token panel explains the required capability to an Auditor', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const { APITokensPanel } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: ['access.read'],
      },
      createElement(APITokensPanel),
    ),
  )
  assert.match(markup, /role="status".*access\.mutate/su)
})

// Issue #89 (07-credential-lifecycle.md): unscoped Owners and Admins may issue
// full agent credentials; group-limited Admins and custom roles may not.
test('the agent credential action is offered to unscoped Owners and Admins, not scoped or custom roles', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const { APITokensPanel } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const render = (
    role,
    ownerAuthority,
    deviceGroupScoped = false,
    assignments,
  ) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role,
          ownerAuthority,
          deviceGroupScoped,
          assignments,
          sessionIdentity: {},
          capabilities: ['access.mutate', 'fleet.read'],
        },
        createElement(APITokensPanel),
      ),
    )
  assert.match(render('owner', true), /New agent credential/u)
  assert.match(render('admin', false), /New agent credential/u)
  assert.doesNotMatch(render('admin', false, true), /New agent credential/u)
  assert.doesNotMatch(render('custom', false), /New agent credential/u)
  assert.doesNotMatch(
    render('admin', false, false, [
      { role: 'admin', limited: false, capabilities: ['fleet.read'] },
      {
        customRoleId: 'custom',
        limited: false,
        capabilities: ['access.mutate'],
      },
    ]),
    /New agent credential/u,
  )
})

test('an eligible Admin gets agent credential and read-only mint actions in Access', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { CapabilityProvider } = await server.ssrLoadModule(
    '/src/auth/CapabilityContext.tsx',
  )
  const { APITokensPanel } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const render = (capabilities) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'admin',
          ownerAuthority: false,
          sessionIdentity: {},
          capabilities,
        },
        createElement(APITokensPanel),
      ),
    )
  const eligible = render(['access.mutate', 'fleet.read'])
  assert.match(eligible, /<button[^>]*>New read-only API token<\/button>/u)
  assert.match(eligible, /<button[^>]*>New API token<\/button>/u)
  assert.match(eligible, /<button[^>]*>New agent credential<\/button>/u)
  assert.doesNotMatch(render(['access.mutate']), /New read-only API token/u)
  assert.doesNotMatch(render(['fleet.read']), /New read-only API token/u)
})

const tokenRow = (overrides) => ({
  id: '11111111-1111-4111-8111-111111111111',
  name: 'ci',
  scopes: ['fleet-config:apply'],
  createdByUserId: '22222222-2222-4222-8222-222222222222',
  createdAt: '2026-08-28T00:00:00Z',
  expiresAt: '2099-08-29T00:00:00Z',
  lastUsedAt: null,
  revokedAt: null,
  ...overrides,
})

test('the token list is a table with status words, Revoke only while active and no raw instants', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokensTable } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const { apiTokenStatus } = await server.ssrLoadModule(
    '/src/features/access/access-presentation.tsx',
  )
  assert.deepEqual(apiTokenStatus(false), { status: 'ok', note: 'Active' })
  assert.deepEqual(apiTokenStatus(true), { status: 'retired', note: 'Revoked' })

  const markup = renderToStaticMarkup(
    createElement(APITokensTable, {
      busy: false,
      onRevoke: () => {},
      tokens: [
        tokenRow({}),
        tokenRow({
          id: '33333333-3333-4333-8333-333333333333',
          name: 'agent',
          scopes: ['agent:operations'],
          lastUsedAt: '2026-09-01T00:00:00Z',
          revokedAt: '2026-09-02T00:00:00Z',
        }),
      ],
    }),
  )
  assert.match(markup, /<table/u)
  assert.match(markup, /console-table--cards/u)
  assert.match(markup, /Never used/u)
  assert.match(markup, /Agent credential/u)
  assert.match(markup, />Revoked</u)
  assert.equal((markup.match(/>Revoke</gu) ?? []).length, 1)
  assert.match(
    markup,
    /<button\b[^>]*\bclass="(?:[^"\n]*\s)?border-\[color:var\(--nav-button-border,var\(--color-border-action-destructive\)\)\]\sbg-action-destructive\stext-on-action-destructive(?:\s[^"\n]*)?"[^>]*>Revoke<\/button>/u,
  )
  assert.doesNotMatch(markup, /expires 20/u)
  assert.match(markup, /dateTime="2099-08-29T00:00:00.000Z"/u)
})

test('a revoked token row says when and by whom, and the list can hide revoked rows', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokensTable, visibleAPITokens } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const revoked = tokenRow({
    id: '33333333-3333-4333-8333-333333333333',
    name: 'retired-ci',
    revokedAt: '2026-09-02T00:00:00Z',
    revokedByUserId: '44444444-4444-4444-8444-444444444444',
    revokedByName: 'Fixture Owner',
  })
  const markup = renderToStaticMarkup(
    createElement(APITokensTable, {
      busy: false,
      onRevoke: () => {},
      tokens: [revoked],
    }),
  )
  assert.match(markup, /Revoked/u)
  assert.match(
    markup,
    /title="44444444-4444-4444-8444-444444444444">by Fixture Owner/u,
  )
  assert.match(markup, /dateTime="2026-09-02T00:00:00.000Z"/u)
  const active = tokenRow({})
  assert.deepEqual(visibleAPITokens([active, revoked], true), [active, revoked])
  assert.deepEqual(visibleAPITokens([active, revoked], false), [active])
})

test('API tokens search by name or scope and sort by the visible columns', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokensTable, filterAPITokens, sortAPITokens } =
    await server.ssrLoadModule('/src/features/api-tokens/APITokensPanel.tsx')
  const ci = tokenRow({ name: 'Zeta-ci' })
  const agent = tokenRow({
    id: '33333333-3333-4333-8333-333333333333',
    name: 'alpha',
    scopes: ['agent:operations'],
    expiresAt: '2098-01-01T00:00:00Z',
  })
  assert.deepEqual(filterAPITokens([ci, agent], ''), [ci, agent])
  assert.deepEqual(filterAPITokens([ci, agent], ' ZETA '), [ci])
  assert.deepEqual(filterAPITokens([ci, agent], 'agent:operations'), [agent])
  assert.deepEqual(filterAPITokens([ci, agent], 'agent credential'), [agent])
  assert.deepEqual(filterAPITokens([ci, agent], 'export fleet'), [])
  assert.deepEqual(
    sortAPITokens([ci, agent], { key: 'name', direction: 'ascending' }),
    [agent, ci],
  )
  assert.deepEqual(
    sortAPITokens([ci, agent], { key: 'expiresAt', direction: 'descending' }),
    [ci, agent],
  )
  const early = tokenRow({
    id: '55555555-5555-4555-8555-555555555555',
    name: 'early',
    lastUsedAt: '2026-12-12T10:00:00.9Z',
  })
  const late = tokenRow({
    id: '66666666-6666-4666-8666-666666666666',
    name: 'late',
    lastUsedAt: '2026-12-12T10:00:00.11Z',
  })
  const never = tokenRow({ id: '77777777-7777-4777-8777-777777777777' })
  assert.deepEqual(
    sortAPITokens([late, never, early], {
      key: 'lastUsedAt',
      direction: 'ascending',
    }),
    [never, late, early],
  )
  assert.deepEqual(
    sortAPITokens([late, never, early], {
      key: 'lastUsedAt',
      direction: 'descending',
    }),
    [early, late, never],
  )
  const markup = renderToStaticMarkup(
    createElement(APITokensTable, {
      busy: false,
      onRevoke: () => {},
      tokens: [ci, agent],
    }),
  )
  assert.ok(markup.indexOf('alpha') < markup.indexOf('Zeta-ci'))
  assert.match(markup, /aria-sort="ascending"/u)
  const empty = renderToStaticMarkup(
    createElement(APITokensTable, {
      busy: false,
      onRevoke: () => {},
      tokens: [],
    }),
  )
  assert.match(empty, /No API token matches the search/u)
})

test('revoking asks for confirmation naming the token', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { RevokeAPITokenConfirmation } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const markup = renderToStaticMarkup(
    createElement(RevokeAPITokenConfirmation, {
      token: tokenRow({ name: 'release-bot' }),
      busy: false,
      onCancel: () => {},
      onConfirm: () => {},
    }),
  )
  assert.match(markup, /Revoke API token/u)
  assert.match(markup, /release-bot/u)
  assert.doesNotMatch(markup, /mirror materialiser/u)
  assert.doesNotMatch(markup, /self-service offers/iu)
  const agent = renderToStaticMarkup(
    createElement(RevokeAPITokenConfirmation, {
      token: tokenRow({ name: 'Mirror issuer', scopes: ['agent:operations'] }),
      busy: false,
      onCancel: () => {},
      onConfirm: () => {},
    }),
  )
  assert.match(
    agent,
    /mirror materialiser credentials it issued stop working immediately/u,
  )
  assert.match(
    agent,
    /Revoke separate API tokens and agent credentials individually/u,
  )
  assert.match(
    agent,
    /self-service offers[^.<]*stay live[^.<]*withdraw/iu,
    'Agent credential revocation must explain that self-service offers stay live and need separate withdrawal',
  )
  assert.match(markup, />Revoke</u)
  assert.equal(
    renderToStaticMarkup(
      createElement(RevokeAPITokenConfirmation, {
        token: null,
        busy: false,
        onCancel: () => {},
        onConfirm: () => {},
      }),
    ),
    '',
  )
})

test('a missing revoker name does not turn the UUID into a label or imply a directory credential', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokensTable } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const render = (revokedByUserId) =>
    renderToStaticMarkup(
      createElement(APITokensTable, {
        busy: false,
        onRevoke: () => {},
        tokens: [
          tokenRow({ revokedAt: '2026-09-02T00:00:00Z', revokedByUserId }),
        ],
      }),
    )
  assert.match(
    render('44444444-4444-4444-8444-444444444444'),
    /title="44444444-4444-4444-8444-444444444444">by a person \(name unavailable\)/u,
  )
  assert.match(render(null), /Revoked by a directory credential/u)
})

test('issuing enrolment profiles is off for a new agent credential and named in the list', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const {
    AgentEnrolmentProfilesChoice,
    agentCredentialScopes,
    APITokensTable,
  } = await server.ssrLoadModule('/src/features/api-tokens/APITokensPanel.tsx')
  assert.deepEqual(agentCredentialScopes(false), ['agent:operations'])
  assert.deepEqual(agentCredentialScopes(false, true), [
    'agent:operations',
    'agent:device-secrets',
  ])
  assert.deepEqual(agentCredentialScopes(true, true), [
    'agent:operations',
    'agent:enrolment-profiles',
    'agent:device-secrets',
  ])
  assert.deepEqual(agentCredentialScopes(true), [
    'agent:operations',
    'agent:enrolment-profiles',
  ])
  const choice = renderToStaticMarkup(
    createElement(AgentEnrolmentProfilesChoice, {
      checked: false,
      disabled: false,
      onChange: () => {},
    }),
  )
  assert.match(choice, /Issue MDM enrolment profiles/u)
  assert.doesNotMatch(choice, /checked/u)
  const plain = tokenRow({ scopes: ['agent:operations'] })
  const granted = tokenRow({
    id: '33333333-3333-4333-8333-333333333333',
    scopes: ['agent:enrolment-profiles', 'agent:operations'],
  })
  const markup = renderToStaticMarkup(
    createElement(APITokensTable, {
      busy: false,
      onRevoke: () => {},
      tokens: [
        plain,
        granted,
        tokenRow({
          id: '44444444-4444-4444-8444-444444444444',
          scopes: agentCredentialScopes(false, true),
        }),
        tokenRow({ id: '55555555-5555-4555-8555-555555555555' }),
      ],
    }),
  )
  assert.equal((markup.match(/Issue MDM enrolment profiles/gu) ?? []).length, 1)
  assert.equal((markup.match(/Device secrets/gu) ?? []).length, 1)
  assert.match(
    markup,
    /Apply fleet configuration changes[^<]*<code[^>]*>fleet-config:apply/u,
  )
  assert.match(
    markup,
    /Issue MDM enrolment profiles[^<]*<code[^>]*>agent:enrolment-profiles/u,
  )
})

test('issuing single-use enrolment tokens is off by default, builds bounded grants and renders bounds in the table', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const {
    AgentPreauthorisationsChoice,
    agentCredentialScopes,
    APITokensTable,
    buildPreauthorizationGrant,
    defaultPreauthorizationGrantDraft,
  } = await server.ssrLoadModule('/src/features/api-tokens/APITokensPanel.tsx')

  assert.deepEqual(agentCredentialScopes(false, false, true), [
    'agent:operations',
    'agent:enrolment-preauthorizations',
  ])
  assert.deepEqual(agentCredentialScopes(true, true, true), [
    'agent:operations',
    'agent:enrolment-profiles',
    'agent:device-secrets',
    'agent:enrolment-preauthorizations',
  ])

  const groupId = '11111111-1111-4111-8111-111111111111'
  assert.equal(
    buildPreauthorizationGrant(defaultPreauthorizationGrantDraft),
    null,
  )
  assert.equal(
    buildPreauthorizationGrant({
      ...defaultPreauthorizationGrantDraft,
      targetGroupId: groupId,
      maximumLifetimeSeconds: '59',
    }),
    null,
  )
  assert.equal(
    buildPreauthorizationGrant({
      ...defaultPreauthorizationGrantDraft,
      targetGroupId: groupId,
      maximumLifetimeSeconds: '86401',
    }),
    null,
  )
  assert.deepEqual(
    buildPreauthorizationGrant({
      targetGroupId: groupId,
      endpointUpdateVariant: 'test',
      placement: '  lab-1  ',
      maximumLifetimeSeconds: '1800',
    }),
    {
      targetGroupId: groupId,
      endpointUpdateVariant: 'test',
      placement: 'lab-1',
      maximumLifetimeSeconds: 1800,
    },
  )
  assert.deepEqual(
    buildPreauthorizationGrant({
      targetGroupId: groupId,
      endpointUpdateVariant: 'production',
      placement: '   ',
      maximumLifetimeSeconds: '3600',
    }),
    {
      targetGroupId: groupId,
      endpointUpdateVariant: 'production',
      placement: null,
      maximumLifetimeSeconds: 3600,
    },
  )

  const unchecked = renderToStaticMarkup(
    createElement(AgentPreauthorisationsChoice, {
      checked: false,
      disabled: false,
      draft: defaultPreauthorizationGrantDraft,
      groups: [],
      onCheckedChange: () => {},
      onDraftChange: () => {},
    }),
  )
  assert.match(unchecked, /Issue single-use enrolment tokens/u)
  assert.doesNotMatch(unchecked, /Target device group/u)

  const checked = renderToStaticMarkup(
    createElement(AgentPreauthorisationsChoice, {
      checked: true,
      disabled: false,
      draft: {
        ...defaultPreauthorizationGrantDraft,
        targetGroupId: groupId,
      },
      groups: [
        {
          id: groupId,
          name: 'Lab Macs',
          description: null,
          kind: 'static',
          currentRevision: 1,
          memberCount: 0,
          endpointCount: 0,
          createdAt: '2026-08-28T00:00:00Z',
          updatedAt: '2026-08-28T00:00:00Z',
          ownership: null,
        },
      ],
      onCheckedChange: () => {},
      onDraftChange: () => {},
    }),
  )
  assert.match(checked, /Target device group/u)
  assert.match(checked, /Lab Macs/u)
  assert.match(checked, /Device update variant/u)
  assert.match(checked, /Maximum token lifetime \(seconds\)/u)

  const tableMarkup = renderToStaticMarkup(
    createElement(APITokensTable, {
      busy: false,
      onRevoke: () => {},
      groupNames: new Map([[groupId, 'Lab Macs']]),
      tokens: [
        tokenRow({
          scopes: ['agent:operations', 'agent:enrolment-preauthorizations'],
          preauthorizationGrant: {
            targetGroupId: groupId,
            endpointUpdateVariant: 'test',
            placement: 'rack-2',
            maximumLifetimeSeconds: 1800,
          },
        }),
      ],
    }),
  )
  assert.match(
    tableMarkup,
    /Issue single-use enrolment tokens[^<]*<code[^>]*>agent:enrolment-preauthorizations/u,
  )
  assert.match(tableMarkup, /Group: Lab Macs/u)
  assert.match(tableMarkup, /Variant: test/u)
  assert.match(tableMarkup, /Placement: rack-2/u)
  assert.match(tableMarkup, /Max lifetime: 1800s/u)

  const calls = []
  const client = createAPITokenApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf',
    fetch: async (url, init) => {
      calls.push([url, init])
      return Response.json(
        {
          token: tokenRow({
            scopes: ['agent:operations', 'agent:enrolment-preauthorizations'],
            preauthorizationGrant: {
              targetGroupId: groupId,
              endpointUpdateVariant: 'test',
              placement: 'rack-2',
              maximumLifetimeSeconds: 1800,
            },
          }),
          secret: 'bmdm_secret',
        },
        { status: 201 },
      )
    },
  })
  const minted = await client.mint({
    name: 'lab-enroller',
    scopes: ['agent:operations', 'agent:enrolment-preauthorizations'],
    expiresAt: '2026-08-29T00:00:00Z',
    preauthorizationGrant: {
      targetGroupId: groupId,
      endpointUpdateVariant: 'test',
      placement: 'rack-2',
      maximumLifetimeSeconds: 1800,
    },
  })
  assert.equal(minted.token.preauthorizationGrant?.targetGroupId, groupId)
  assert.deepEqual(JSON.parse(calls[0][1].body).preauthorizationGrant, {
    targetGroupId: groupId,
    endpointUpdateVariant: 'test',
    placement: 'rack-2',
    maximumLifetimeSeconds: 1800,
  })
})

test('the API token table offers rotation only on eligible active rows', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokensTable } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const render = (overrides) =>
    renderToStaticMarkup(
      createElement(APITokensTable, {
        busy: false,
        onRotate: () => {},
        onRevoke: () => {},
        tokens: [
          tokenRow({ scopes: ['fleet:read'], canRotate: true, ...overrides }),
        ],
      }),
    )
  const eligible = render({})
  assert.match(eligible, /Read fleet inventory[^<]*<code[^>]*>fleet:read/u)
  assert.match(eligible, />Rotate</u)
  assert.doesNotMatch(render({ canRotate: false }), />Rotate</u)
  assert.doesNotMatch(
    render({ revokedAt: '2026-09-02T00:00:00Z' }),
    />Rotate</u,
  )
})

test('the maximum expiry and shorter presets are UTC instants within the cap', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokenExpiryField, tokenExpiryPreset } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const now = Date.parse('2026-10-25T01:39:45Z')
  const defaultValue = tokenExpiryPreset(90, now)
  assert.deepEqual(
    [30, 60, 90].map((days) => tokenExpiryPreset(days, now)),
    ['2026-11-24T01:39', '2026-12-24T01:39', '2027-01-23T01:39'],
  )
  const markup = renderToStaticMarkup(
    createElement(APITokenExpiryField, {
      value: defaultValue,
      onChange: () => {},
      disabled: false,
    }),
  )
  assert.match(markup, /type="datetime-local"[^>]*value="2027-01-23T01:39"/u)
  for (const days of [30, 60, 90])
    assert.match(markup, new RegExp(`>${days} days<`, 'u'))
})

test('the rotation client uses the selected ID, and the receipt example uses only an issued scope', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokenReceipt } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const original = tokenRow({ scopes: ['vulnerabilities:read'] })
  const sample = '<opaque response placeholder>'
  const deadline = '2099-08-01T12:00:00Z'
  const client = createAPITokenApiClient({
    cookies: () => '__Host-brewmdm-csrf=synthetic',
    fetch: async (path, init) => {
      assert.equal(path, `/api/v1/access/api-tokens/${original.id}/rotate`)
      assert.equal(init.method, 'POST')
      assert.equal(init.body, undefined)
      assert.deepEqual(init.headers, { 'X-CSRF-Token': 'synthetic' })
      return Response.json(
        {
          token: { ...original, id: '55555555-5555-4555-8555-555555555555' },
          secret: sample,
          previousExpiresAt: deadline,
        },
        { status: 201 },
      )
    },
  })
  const { token, secret, previousExpiresAt } = await client.rotate(original.id)
  const origin = 'https://console.example.test'
  const render = (previous) =>
    renderToStaticMarkup(
      createElement(APITokenReceipt, {
        issued: { token, secret, previous },
        origin,
        onDone: () => {},
        onRevoke: () => {},
      }),
    )
  const rotation = render({ token: original, expiresAt: previousExpiresAt })
  assert.match(
    rotation,
    /GET https:\/\/console\.example\.test\/api\/v1\/vulnerabilities\/packages\nAuthorization: Bearer &lt;API_TOKEN&gt;/u,
  )
  assert.equal(
    (rotation.match(/&lt;opaque response placeholder&gt;/gu) ?? []).length,
    1,
  )
  assert.match(rotation, /dateTime="2099-08-01T12:00:00.000Z"/u)
  assert.match(rotation, />I copied it - revoke old token</u)
  assert.doesNotMatch(render(undefined), /revoke old token/u)
})

test('selected tokens with no surviving groups have no devices, not fleet access', async () => {
  const { createElement } = await import('react')
  const { renderToStaticMarkup } = await import('react-dom/server')
  const { APITokensTable, filterAPITokens } = await server.ssrLoadModule(
    '/src/features/api-tokens/APITokensPanel.tsx',
  )
  const selected = tokenRow({
    scopes: undefined,
    actions: ['fleet:read', 'scripts:read', 'scripts:run'],
    scope: { kind: 'groups', deviceGroupIds: [] },
  })
  assert.deepEqual(filterAPITokens([selected, tokenRow({})], 'scripts:run'), [
    selected,
  ])
  const markup = renderToStaticMarkup(
    createElement(APITokensTable, {
      tokens: [selected],
      busy: false,
      onRevoke: () => {},
    }),
  )
  assert.match(markup, /No devices/u)
  assert.doesNotMatch(markup, /All devices/u)
  assert.match(markup, /scripts:run/u)
})

test(
  'Settings opens Full access for Owner and Admin and submits only explicitly selected actions and groups',
  { timeout: 60_000 },
  async () => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      for (const role of ['owner', 'admin']) {
        const context = await browser.newContext({
          serviceWorkers: 'block',
          viewport: { width: 1440, height: 900 },
        })
        const groupId = '44444444-4444-4444-8444-444444444444'
        const issuer = tokenRow({}).createdByUserId
        const requests = []
        let issued
        await context.route('**/*', async (route) => {
          const request = route.request()
          const url = new URL(request.url())
          if (url.origin !== origin) return route.abort('blockedbyclient')
          if (request.method() === 'GET' && !url.pathname.startsWith('/api/'))
            return route.continue()
          switch (url.pathname) {
            case '/api/v1/session': {
              const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
              return route.fulfill({
                headers: {
                  'Set-Cookie':
                    '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
                },
                json: {
                  authenticated: true,
                  userId: issuer,
                  displayName: 'Fixture issuer',
                  role,
                  ownerAuthority: role === 'owner',
                  capabilities: [
                    'access.read',
                    'access.mutate',
                    'device-groups.read',
                    'device-secrets.reveal',
                    'fleet.read',
                    'operations.create',
                    'scripts.run',
                    'policy.read',
                    'vulnerabilities.read',
                  ],
                  scope: 'general',
                  idleExpiresAt: expiresAt,
                  absoluteExpiresAt: expiresAt,
                },
              })
            }
            case '/api/v1/device-groups':
              return route.fulfill({
                json: {
                  items: [
                    {
                      id: groupId,
                      name: 'Lab Macs',
                      description: null,
                      kind: 'static',
                      currentRevision: 1,
                      memberCount: 0,
                      endpointCount: 0,
                      ownership: null,
                      createdAt: '2026-08-28T00:00:00Z',
                      updatedAt: '2026-08-28T00:00:00Z',
                    },
                  ],
                  nextCursor: null,
                },
              })
            case '/api/v1/access/api-tokens':
              if (request.method() === 'POST') {
                const input = request.postDataJSON()
                requests.push(input)
                issued = tokenRow({
                  scopes: undefined,
                  canRotate: true,
                  ...input,
                })
                return route.fulfill({
                  status: 201,
                  json: {
                    token: issued,
                    secret: 'opaque response placeholder',
                  },
                })
              }
              return route.fulfill({ json: { items: issued ? [issued] : [] } })
            case '/api/v1/access/api-token-audit-events':
              if (issued === undefined)
                return route.fulfill({ json: { items: [] } })
              return route.fulfill({
                json: {
                  items: [
                    {
                      id: 'event',
                      operation: 'use',
                      actorKind: 'api-token',
                      actorUserId: issuer,
                      actorTokenId: issued.id,
                      subjectTokenId: issued.id,
                      actions: ['packages:install'],
                      scope: issued.scope,
                      expiresAt: issued.expiresAt,
                      occurredAt: issued.createdAt,
                    },
                  ],
                },
              })
            default:
              return route.fulfill({
                status: 404,
                json: { error: 'not-found' },
              })
          }
        })
        const page = await context.newPage()
        page.setDefaultTimeout(10_000)
        await page.goto(`${origin}/settings/all?q=api+tokens`)
        await page
          .getByRole('link', {
            name: 'API tokens and agent credentials',
            exact: true,
          })
          .click()
        await expect(page).toHaveURL(`${origin}/settings/api-tokens`)
        await page
          .getByRole('button', { name: 'Show API token audit log' })
          .click()
        await expect(
          page.getByText('No recent API token events.'),
        ).toBeVisible()
        await page.getByRole('button', { name: 'Back to API tokens' }).click()
        const open = page.getByRole('button', { name: 'New agent credential' })
        const drawer = page.getByRole('dialog', {
          name: 'New agent credential',
        })
        await open.click()
        await drawer.getByLabel('Token name').fill('Discard this draft')
        await page.evaluate(() => history.back())
        const guard = page.getByRole('dialog', {
          name: 'Discard unsaved changes?',
        })
        await expect(guard).toBeVisible()
        await guard.getByRole('button', { name: 'Keep editing' }).click()
        await expect(drawer.getByLabel('Token name')).toHaveValue(
          'Discard this draft',
        )
        await page.evaluate(() => history.back())
        await guard.getByRole('button', { name: /^Discard/u }).click()
        await expect(page).toHaveURL(/view=activity/u)
        await expect(drawer).toBeHidden()
        assert.deepEqual(requests, [])
        await page.getByRole('button', { name: 'Back to API tokens' }).click()
        await open.click()
        const full = drawer.getByRole('radio', { name: 'Full access' })
        await expect(full).toBeChecked()
        const optIn = drawer.getByRole('checkbox', {
          name: /agent:device-secrets/u,
        })
        await expect(optIn).not.toBeChecked()
        await optIn.check()
        await drawer.getByRole('radio', { name: 'Selected actions' }).check()
        await expect(optIn).toHaveCount(0)
        await drawer.getByLabel('Token name').fill('Lab automation')
        const expiresAt = new Date(
          `${await drawer.getByLabel('Expires at', { exact: true }).inputValue()}Z`,
        ).toISOString()
        const submit = drawer.getByRole('button', { name: 'Mint API token' })
        const action = (key) =>
          drawer.getByRole('checkbox', { name: new RegExp(key, 'u') })
        await expect(submit).toBeDisabled()
        await action('packages:install').check()
        await expect(submit).toBeDisabled()
        await action('fleet:read').check()
        await expect(submit).toBeDisabled()
        await action('packages:read').check()
        await expect(submit).toBeEnabled()
        await drawer
          .getByRole('radio', { name: 'Selected device groups' })
          .check()
        await expect(submit).toBeDisabled()
        await action('Select Lab Macs').check()
        await action('policy:read').check()
        await expect(submit).toBeDisabled()
        await action('policy:read').uncheck()
        await action('scripts:run').check()
        await expect(submit).toBeDisabled()
        await action('scripts:read').check()
        await expect(submit).toBeEnabled()
        await action('fleet:read').uncheck()
        await expect(submit).toBeDisabled()
        await action('fleet:read').check()
        const terms = drawer.locator('[aria-label="Credential review"]')
        await expect(terms).toContainText('1 selected device group')
        await expect(
          terms.locator(`time[datetime="${expiresAt}"]`),
        ).toHaveCount(1)
        await submit.click()
        const receipt = page.getByRole('dialog', { name: 'API token created' })
        await expect(receipt).toContainText('scripts:run')
        assert.deepEqual(requests, [
          {
            name: 'Lab automation',
            expiresAt,
            actions: [
              'packages:install',
              'packages:read',
              'scripts:run',
              'scripts:read',
              'fleet:read',
            ],
            scope: { kind: 'groups', deviceGroupIds: [groupId] },
          },
        ])
        await receipt.getByRole('button', { name: 'I copied it' }).click()
        const row = page.getByRole('row', { name: /Lab automation/u })
        await expect(row).toContainText('Lab Macs')
        await expect(row.getByRole('button', { name: 'Rotate' })).toBeEnabled()
        await page
          .getByRole('button', { name: 'Show API token audit log' })
          .click()
        await expect(page).toHaveURL(/view=activity/u)
        await expect(
          page.getByRole('heading', { name: 'API token activity' }),
        ).toBeVisible()
        await expect(open).toHaveCount(0)
        const audit = page.getByRole('table', {
          name: 'Recent API token audit events',
        })
        await expect(audit).toContainText('packages:install')
        await expect(audit).not.toContainText('scripts:run')
        await expect(audit).toContainText('Lab Macs')
        await expect(
          audit.locator(`time[datetime="${expiresAt}"]`),
        ).toHaveCount(1)
        const activitySearch = page.getByRole('searchbox', {
          name: 'Search token activity',
        })
        await activitySearch.fill('unknown event')
        await expect(audit).toContainText(
          'No token activity matches these filters.',
        )
        await activitySearch.fill('packages:install')
        await expect(audit).toContainText('Lab Macs')
        await page.getByRole('combobox', { name: 'Event' }).selectOption('use')
        await expect(audit).toContainText('packages:install')
        // Return from activity and issue a credential before any deferred
        // Access filters can settle. Its one-time receipt must stay open.
        await page.clock.install()
        await page.clock.pauseAt(new Date(Date.now() + 60_000))
        await page.reload()
        await expect(audit).toBeVisible()
        await page.getByRole('button', { name: 'Back to API tokens' }).click()
        await expect(page).toHaveURL(/settings\/api-tokens$/u)
        await expect(row).toBeVisible()
        await open.click()
        await expect(full).toBeChecked()
        await expect(optIn).not.toBeChecked()
        await drawer.getByLabel('Token name').fill('Full automation')
        const fullExpiry = await drawer
          .getByLabel('Expires at', { exact: true })
          .inputValue()
        const fullExpiresAt = new Date(`${fullExpiry}Z`).toISOString()
        await expect(terms).toContainText('Runs agent operations')
        await expect(
          terms.locator(`time[datetime="${fullExpiresAt}"]`),
        ).toHaveCount(1)
        assert.equal(requests.length, 1)
        await drawer
          .getByRole('button', { name: 'Issue agent credential' })
          .click()
        await expect(receipt).toBeVisible()
        await page.clock.runFor(1_000)
        await page.waitForLoadState('networkidle')
        await expect(
          receipt.getByText('opaque response placeholder', { exact: true }),
        ).toBeVisible()
        assert.equal(requests.length, 2)
        assert.deepEqual(requests[1], {
          name: 'Full automation',
          expiresAt: fullExpiresAt,
          scopes: ['agent:operations'],
        })
        await context.close()
      }
    } finally {
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)

test(
  'Settings reaches expiry presets, rotation and revocation of only the old token',
  { timeout: 60_000 },
  async () => {
    const bundle = await preview({
      preview: { host: '127.0.0.1', port: 0, strictPort: true },
    })
    let browser
    const failedList = Promise.withResolvers()
    try {
      const origin = `http://127.0.0.1:${bundle.httpServer.address().port}`
      const oldToken = tokenRow({
        name: 'Inventory automation',
        scopes: ['fleet:read'],
        canRotate: true,
      })
      const replacement = {
        ...oldToken,
        id: '55555555-5555-4555-8555-555555555555',
      }
      const collection = '/api/v1/access/api-tokens'
      const deadline = '2099-08-01T12:00:00Z'
      const placeholder = 'opaque response placeholder'
      let rotated = false
      let revoked = false
      let listMode = 'populated'
      browser = await chromium.launch({
        headless: true,
        ...browserLaunchOptions(),
      })
      const context = await browser.newContext({
        serviceWorkers: 'block',
        viewport: { width: 1440, height: 900 },
      })
      await context.route('**/*', async (route) => {
        const request = route.request()
        const url = new URL(request.url())
        if (url.origin !== origin) return route.abort('blockedbyclient')
        const method = request.method()
        if (method === 'GET' && !url.pathname.startsWith('/api/'))
          return route.continue()
        if (method === 'GET' && url.pathname === '/api/v1/session') {
          const expiresAt = new Date(Date.now() + 60 * 60_000).toISOString()
          return route.fulfill({
            headers: {
              'Set-Cookie':
                '__Host-brewmdm-csrf=synthetic; Path=/; Secure; SameSite=Strict',
            },
            json: {
              authenticated: true,
              userId: oldToken.createdByUserId,
              displayName: 'Fixture operator',
              role: 'admin',
              ownerAuthority: false,
              capabilities: ['access.read', 'access.mutate', 'fleet.read'],
              scope: 'general',
              idleExpiresAt: expiresAt,
              absoluteExpiresAt: expiresAt,
            },
          })
        }
        if (method === 'GET' && url.pathname === collection) {
          if (listMode === 'failed' || listMode === 'partial') {
            if (listMode === 'failed') await failedList.promise
            return route.fulfill({
              status: 503,
              json: { error: 'unavailable' },
            })
          }
          if (listMode === 'empty')
            return route.fulfill({ json: { items: [] } })
          const old = rotated
            ? {
                ...oldToken,
                canRotate: false,
                expiresAt: deadline,
                revokedAt: revoked ? '2099-08-01T11:00:00Z' : null,
              }
            : oldToken
          return route.fulfill({
            json: { items: rotated ? [replacement, old] : [old] },
          })
        }
        if (
          method === 'POST' &&
          url.pathname === `${collection}/${oldToken.id}/rotate` &&
          !rotated &&
          request.postData() === null
        ) {
          rotated = true
          return route.fulfill({
            status: 201,
            json: {
              token: replacement,
              secret: placeholder,
              previousExpiresAt: deadline,
            },
          })
        }
        if (
          method === 'DELETE' &&
          url.pathname === `${collection}/${oldToken.id}` &&
          rotated
        ) {
          revoked = true
          listMode = 'partial'
          return route.fulfill({ status: 204 })
        }
        return route.fulfill({ status: 404, json: { error: 'not-found' } })
      })
      const page = await context.newPage()
      page.setDefaultTimeout(10_000)
      await page.goto(`${origin}/settings/all?q=api+tokens`)
      await page
        .getByRole('link', {
          name: 'API tokens and agent credentials',
          exact: true,
        })
        .click()
      await expect(page).toHaveURL(`${origin}/settings/api-tokens`)
      const table = page.getByRole('table', { name: 'API tokens' })
      const row = table.getByRole('row', { name: /Inventory automation/u })
      // Confirm the populated fixture rendered before checking the control grouping.
      await expect(row).toBeVisible()
      const controls = page.getByRole('region', {
        name: 'API token list controls',
      })
      const search = controls.getByRole('searchbox', {
        name: 'Search API tokens',
      })
      const showRevoked = controls.getByRole('checkbox', {
        name: 'Show revoked tokens',
      })
      const newReadToken = controls.getByRole('button', {
        name: 'New read-only API token',
      })
      await expect(
        controls.getByRole('button', { name: 'New API token', exact: true }),
      ).toBeVisible()
      await expect(row).toBeInViewport({ ratio: 1 })
      const toolbarBox = await controls.boundingBox()
      const tableBox = await table.boundingBox()
      assert.ok(
        toolbarBox &&
          tableBox &&
          toolbarBox.y + toolbarBox.height <= tableBox.y,
      )
      await search.fill('no matching scope')
      await expect(row).toHaveCount(0)
      await search.fill('fleet:read')
      await expect(row).toBeVisible()
      await showRevoked.uncheck()
      await newReadToken.click()
      const create = page.getByRole('dialog', {
        name: 'New read-only API token',
      })
      const expiry = create.getByLabel('Expires at', { exact: true })
      const maximum = await expiry.inputValue()
      assert.ok(Date.parse(`${maximum}Z`) > Date.now() + 89 * 86_400_000)
      // A preset picked a minute after the drawer opened is still the same
      // choice, so closing below must not stop to ask about discarding it.
      await page.clock.setFixedTime(Date.now() + 61_000)
      await create.getByRole('button', { name: '30 days' }).click()
      const shorter = await expiry.inputValue()
      await create.getByRole('button', { name: '60 days' }).click()
      assert.ok(shorter < (await expiry.inputValue()))
      await create.getByRole('button', { name: '90 days' }).click()
      assert.ok((await expiry.inputValue()) >= maximum)
      await expect(
        create.getByText('Read fleet inventory', { exact: false }),
      ).toBeVisible()
      await create
        .getByRole('button', { name: 'Close New read-only API token' })
        .click()

      await expect(search).toHaveValue('fleet:read')
      await expect(showRevoked).not.toBeChecked()
      await expect(newReadToken).toBeFocused()
      await table.getByRole('button', { name: 'Rotate' }).click()
      await page
        .getByRole('dialog', { name: 'Rotate API token' })
        .getByRole('button', { name: 'Rotate', exact: true })
        .click()
      const receipt = page.getByRole('dialog', { name: 'API token rotated' })
      await expect(
        receipt.getByText(placeholder, { exact: true }),
      ).toBeVisible()
      await expect(
        receipt.getByText(`GET ${origin}/api/v1/devices`, { exact: false }),
      ).toBeVisible()
      await receipt
        .getByRole('button', { name: 'I copied it - revoke old token' })
        .click()
      await expect(page.getByText(placeholder, { exact: true })).toHaveCount(0)
      await expect(
        page.getByRole('row', {
          name: /Inventory automation/u,
          includeHidden: true,
        }),
      ).toHaveCount(2)
      await page
        .getByRole('dialog', { name: 'Revoke API token' })
        .getByRole('button', { name: 'Revoke', exact: true })
        .click()
      await expect(
        page.getByRole('heading', { name: 'Refresh is partial' }),
      ).toBeVisible()
      await expect(search).toHaveValue('fleet:read')
      await expect(
        table.getByRole('row', { name: /Inventory automation/u }),
      ).toHaveCount(2)
      const revokeButtons = table.getByRole('button', { name: 'Revoke' })
      await expect(revokeButtons).toHaveCount(2)
      await expect(revokeButtons.first()).toBeDisabled()
      await expect(revokeButtons.last()).toBeDisabled()
      await expect(table.getByRole('button', { name: 'Rotate' })).toBeDisabled()
      listMode = 'populated'
      await page.getByRole('button', { name: 'Try again' }).click()
      await expect(
        page
          .getByRole('table', { name: 'API tokens' })
          .getByRole('button', { name: 'Revoke', exact: true }),
      ).toHaveCount(1)
      assert.ok(revoked)
      await expect(revokeButtons).toBeEnabled()
      await expect(table.getByRole('button', { name: 'Rotate' })).toBeEnabled()
      await expect(
        table.getByRole('row', { name: /Inventory automation/u }),
      ).toHaveCount(1)
      await showRevoked.check()
      await expect(
        table.getByRole('row', { name: /Inventory automation/u }),
      ).toHaveCount(2)
      await expect(
        table.getByRole('button', { name: 'Revoke', exact: true }),
      ).toHaveCount(1)

      listMode = 'failed'
      await page.reload()
      try {
        await expect(
          page.getByRole('status', { name: 'Loading API tokens' }),
        ).toBeVisible()
        await expect(newReadToken).toBeEnabled()
        await expect(table).toHaveCount(0)
      } finally {
        failedList.resolve()
      }
      await expect(
        page.getByText('The API tokens could not be loaded', { exact: true }),
      ).toBeVisible()
      await expect(newReadToken).toBeEnabled()
      await expect(table).toHaveCount(0)
      listMode = 'empty'
      await page.getByRole('button', { name: 'Try again' }).click()
      await expect(
        page.getByText('No API tokens have been created.'),
      ).toBeVisible()
      await expect(newReadToken).toBeEnabled()
      await expect(table).toHaveCount(0)
    } finally {
      failedList.resolve()
      try {
        await browser?.close()
      } finally {
        await bundle.close()
      }
    }
  },
)
