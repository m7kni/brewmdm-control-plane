import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  ceilingChanges,
  ceilingLines,
  ceilingScopeText,
  heldStateText,
  installedSpreadText,
  newestAvailableText,
  parseCeilingLines,
  parseVersionCeilings,
} = await server.ssrLoadModule('/src/features/policy-terms/version-ceilings.ts')
const { createPolicyTermsApi } = await server.ssrLoadModule(
  '/src/features/policy-terms/policy-terms-api.ts',
)
const { VersionCeilingsSection } = await server.ssrLoadModule(
  '/src/features/policy-terms/VersionCeilingsSection.tsx',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

test.after(async () => {
  await server.close()
})

const git = {
  package: { kind: 'formula', identity: 'homebrew/core/git' },
  maximumVersion: '2.40.1',
}
const firefox = {
  package: { kind: 'cask', identity: 'homebrew/cask/firefox' },
  maximumVersion: '120',
}
const held = {
  ...git,
  scope: { kind: 'group', id: 'g', name: 'Design', policyRevision: 4 },
  devices: {
    covered: 5,
    advertisedSupport: 2,
    installed: 4,
    heldBack: 2,
    unproven: 1,
    aboveCeiling: 1,
    installAboveCeiling: 0,
    installUnproven: 0,
  },
  installed: [
    { version: '2.40.1', relation: 'within', devices: 2 },
    { version: '2.41', relation: 'above', devices: 1 },
    { version: 'HEAD', relation: 'incomparable', devices: 1 },
  ],
  newestAvailable: {
    state: 'observed',
    version: '2.43.0',
    revisionOmitted: false,
    hasIncomparableReports: false,
  },
}

test('the editor round-trips the fleet set and an empty editor removes it', () => {
  const parsed = parseCeilingLines(ceilingLines([firefox, git]))
  assert.deepEqual(parsed, { ok: true, ceilings: [firefox, git] })
  assert.deepEqual(parseCeilingLines(' \n\n'), { ok: true, ceilings: [] })
})

test('the editor refuses a malformed line and a second ceiling for one package', () => {
  for (const text of [
    'tap homebrew/core 1',
    'formula homebrew/core/git',
    'formula homebrew/core/git 1 2',
  ])
    assert.equal(parseCeilingLines(text).ok, false, text)
  assert.match(
    parseCeilingLines(
      'formula homebrew/core/git 1\nformula homebrew/core/git 2',
    ).message,
    /more than one ceiling/,
  )
})

test('the confirmation names every new, moved and removed ceiling', () => {
  assert.deepEqual(ceilingChanges([git], [git]), [])
  assert.deepEqual(
    ceilingChanges([git], [{ ...git, maximumVersion: '3' }, firefox]),
    [
      'formula homebrew/core/git will move from 2.40.1 to 3.',
      'cask homebrew/cask/firefox will have a maximum version of 120.',
    ],
  )
  assert.deepEqual(ceilingChanges([git], []), [
    'formula homebrew/core/git will no longer have a ceiling of 2.40.1 in the fleet baseline. Other policy checks still apply.',
  ])
})

test('a held package shows its ceiling evidence without mixing evidence classes', () => {
  assert.equal(
    heldStateText(held.devices),
    '2 reporting an update above the ceiling, 1 already above the ceiling, 1 with no proven newest version',
  )
  assert.equal(
    installedSpreadText(held),
    '2.40.1 (2), 2.41 (1, above), HEAD (1, not comparable)',
  )
  assert.equal(
    installedSpreadText({ ...held, installed: [] }),
    'No reliable installed versions',
  )
  assert.equal(
    installedSpreadText({
      ...held,
      devices: { ...held.devices, installed: 0 },
      installed: [],
    }),
    'No installed versions reported',
  )
  assert.equal(newestAvailableText(held), '2.43.0')
  assert.equal(
    newestAvailableText({
      ...held,
      newestAvailable: { ...held.newestAvailable, revisionOmitted: true },
    }),
    '2.43.0 (Homebrew revision not reported)',
  )
  assert.equal(
    newestAvailableText({
      ...held,
      newestAvailable: {
        state: 'incomparable',
        version: null,
        revisionOmitted: false,
        hasIncomparableReports: true,
      },
    }),
    'Not comparable',
  )
  assert.equal(
    newestAvailableText({
      ...held,
      newestAvailable: {
        state: 'unavailable',
        version: null,
        revisionOmitted: false,
        hasIncomparableReports: false,
      },
    }),
    'Not reported',
  )
  assert.equal(ceilingScopeText(held.scope), 'Group Design')
})

test('catalogue install holds are visible without counting them as updates', () => {
  const devices = {
    covered: 4,
    advertisedSupport: 0,
    installed: 0,
    heldBack: 0,
    unproven: 0,
    aboveCeiling: 0,
    installAboveCeiling: 1,
    installUnproven: 2,
  }
  const page = parseVersionCeilings({
    revision: 4,
    ceilings: [git],
    items: [{ ...held, devices, installed: [] }],
    truncated: false,
  })
  assert.equal(
    heldStateText(page.items[0].devices),
    '1 with a catalogue install above the ceiling, 2 with an unproven catalogue install version',
  )
})

test('mixed available reports qualify the ranked version and keep the revision caveat', async () => {
  const mixed = {
    ...held,
    newestAvailable: { ...held.newestAvailable, hasIncomparableReports: true },
  }
  const api = createPolicyTermsApi({
    fetch: async () =>
      Response.json({
        revision: 4,
        ceilings: [git],
        items: [
          mixed,
          {
            ...mixed,
            newestAvailable: {
              ...mixed.newestAvailable,
              revisionOmitted: true,
            },
          },
        ],
        truncated: false,
      }),
    cookies: () => '__Host-brewmdm-csrf=fixture',
  })
  const page = await api.versionCeilings()
  assert.deepEqual(page.items.map(newestAvailableText), [
    'Highest comparable: 2.43.0; other reports could not be compared.',
    'Highest comparable: 2.43.0 (Homebrew revision not reported); other reports could not be compared.',
  ])
})

test('the read model refuses a response that would misstate evidence', () => {
  const page = {
    revision: 4,
    ceilings: [git],
    items: [held],
    truncated: false,
  }
  assert.deepEqual(parseVersionCeilings(page), page)
  for (const broken of [
    {
      ...held,
      newestAvailable: { ...held.newestAvailable, state: 'unavailable' },
    },
    { ...held, newestAvailable: { ...held.newestAvailable, version: null } },
    {
      ...held,
      newestAvailable: { ...held.newestAvailable, revisionOmitted: undefined },
    },
    {
      ...held,
      newestAvailable: {
        ...held.newestAvailable,
        hasIncomparableReports: undefined,
      },
    },
    {
      ...held,
      newestAvailable: {
        ...held.newestAvailable,
        hasIncomparableReports: 'true',
      },
    },
    {
      ...held,
      newestAvailable: {
        state: 'unavailable',
        version: null,
        revisionOmitted: true,
        hasIncomparableReports: false,
      },
    },
    {
      ...held,
      newestAvailable: {
        state: 'unavailable',
        version: null,
        revisionOmitted: false,
        hasIncomparableReports: true,
      },
    },
    {
      ...held,
      newestAvailable: {
        state: 'incomparable',
        version: null,
        revisionOmitted: false,
        hasIncomparableReports: false,
      },
    },
    { ...held, devices: { ...held.devices, heldBack: -1 } },
    { ...held, devices: { ...held.devices, installAboveCeiling: -1 } },
    { ...held, devices: { ...held.devices, installUnproven: undefined } },
    { ...held, devices: { ...held.devices, advertisedSupport: undefined } },
    { ...held, scope: { ...held.scope, kind: 'site' } },
    {
      ...held,
      installed: [{ version: '1', relation: 'newer', devices: 1 }],
    },
  ])
    assert.throws(() => parseVersionCeilings({ ...page, items: [broken] }))
})

test('the read model rejects a non-string newest state but accepts unavailable', () => {
  const pageWithState = (state) => ({
    revision: 4,
    ceilings: [git],
    items: [
      {
        ...held,
        newestAvailable: {
          state,
          version: null,
          revisionOmitted: false,
          hasIncomparableReports: false,
        },
      },
    ],
    truncated: false,
  })
  const unavailable = pageWithState('unavailable')
  assert.deepEqual(parseVersionCeilings(unavailable), unavailable)
  assert.throws(
    () => parseVersionCeilings(pageWithState(['unavailable'])),
    (error) => error.cause?.kind === 'invalid-response',
  )
})

test('an activation sends the whole set with the revision it was read at', async () => {
  const requests = []
  const api = createPolicyTermsApi({
    fetch: async (path, options) => {
      requests.push({ path, body: JSON.parse(options.body) })
      return new Response('{}', { status: 200 })
    },
    cookies: () => '__Host-brewmdm-csrf=fixture',
    idempotencyKey: () => 'version-ceilings-0001',
  })
  await api.activateVersionCeilings(4, [])
  assert.deepEqual(requests, [
    {
      path: '/api/v1/policy/version-ceilings/activate',
      body: { expectedRevision: 4, versionCeilings: [] },
    },
  ])
})

test('the first read is busy and offers no edit before the set is known', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['policy.read', 'policy.activate', 'conformance.read'],
      },
      createElement(VersionCeilingsSection, { onActivated() {} }),
    ),
  )
  assert.match(markup, /Version ceilings<\/h2>/)
  assert.match(markup, /aria-label="Loading version ceilings"/)
  assert.doesNotMatch(markup, /Edit version ceilings/)
})
