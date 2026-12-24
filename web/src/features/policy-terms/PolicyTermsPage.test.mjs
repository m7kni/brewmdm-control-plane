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
  PolicyTermsPage,
  policyTermsChanges,
  policyTermsFormFromPolicy,
  fleetBaselineLabel,
  buildPolicyTermsActivation,
  policyTermRows,
  visiblePolicyTermRows,
} = await server.ssrLoadModule('/src/features/policy-terms/PolicyTermsPage.tsx')
const { createPolicyTermsApi } = await server.ssrLoadModule(
  '/src/features/policy-terms/policy-terms-api.ts',
)
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

test.after(async () => {
  await server.close()
})

test('policy terms names the fleet pointer without showing revision zero as activated', () => {
  assert.equal(fleetBaselineLabel(0), 'No fleet baseline activated')
  assert.equal(fleetBaselineLabel(3), 'Fleet baseline revision 3')
})

test('policy-terms confirmation suppresses no-op activation and names a cleared field', () => {
  const policy = {
    forbiddenLicences: ['GPL-3.0-only'],
    forbiddenPackages: [{ kind: 'formula', identity: 'homebrew/core/example' }],
    allowedTaps: ['homebrew/core'],
    tapTrustTerms: [],
  }
  assert.deepEqual(
    policyTermsChanges(policy, policyTermsFormFromPolicy(policy)),
    [],
  )
  assert.deepEqual(
    policyTermsChanges(policy, {
      licences: '',
      packages: '',
      taps: '',
      remotes: {},
    }),
    [
      'Forbidden SPDX licences will be cleared: GPL-3.0-only.',
      'Forbidden packages will be cleared: formula homebrew/core/example.',
      'Allowed taps will be cleared: homebrew/core.',
    ],
  )
})

test('policy-terms form seeds all active revision term families', () => {
  assert.deepEqual(
    policyTermsFormFromPolicy({
      forbiddenLicences: ['Apache-2.0', 'GPL-3.0-only'],
      forbiddenPackages: [
        { kind: 'cask', identity: 'homebrew/cask/example' },
        { kind: 'formula', identity: 'homebrew/core/example' },
      ],
      allowedTaps: ['homebrew/core', 'owner/tools'],
      tapTrustTerms: [],
    }),
    {
      licences: 'Apache-2.0\nGPL-3.0-only',
      packages: 'cask homebrew/cask/example\nformula homebrew/core/example',
      taps: 'homebrew/core\nowner/tools',
      remotes: {},
    },
  )
})

test('the first read shows the page title and a busy state, never terms or a baseline', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['policy.read', 'policy.activate'],
      },
      createElement(PolicyTermsPage),
    ),
  )
  assert.match(markup, /<h1[^>]*>Policy terms<\/h1>/)
  assert.match(markup, /aria-label="Loading policy terms"/)
  assert.doesNotMatch(markup, /Fleet baseline|Sign and activate|read-only/)
})

const basePolicy = {
  revision: 3,
  formulae: { admission: 'open', allowed: [], required: [], prohibited: [] },
  casks: { admission: 'open', allowed: [], required: [], prohibited: [] },
  forbiddenLicences: [],
  forbiddenPackages: [],
  allowedTaps: [],
  tapTrustTerms: [],
}
const emptyCategories = {
  formulae: { allowed: '', required: '', prohibited: '' },
  casks: { allowed: '', required: '', prohibited: '' },
}

test('activation request carries the chosen categories per kind and list', () => {
  const form = {
    ...policyTermsFormFromPolicy(basePolicy),
    categories: {
      formulae: {
        allowed: 'databases\n databases \nweb',
        required: '',
        prohibited: 'games',
      },
      casks: { allowed: '', required: 'editors', prohibited: '' },
    },
  }
  const request = buildPolicyTermsActivation(basePolicy, form)
  assert.equal(request.expectedRevision, 3)
  assert.deepEqual(request.categories, {
    formulae: {
      allowed: ['databases', 'web'],
      required: [],
      prohibited: ['games'],
    },
    casks: { allowed: [], required: ['editors'], prohibited: [] },
  })
})

test('activation request omits categories when none are chosen', () => {
  const form = {
    ...policyTermsFormFromPolicy(basePolicy),
    categories: emptyCategories,
  }
  assert.equal(
    'categories' in buildPolicyTermsActivation(basePolicy, form),
    false,
  )
  assert.equal(
    'categories' in
      buildPolicyTermsActivation(
        basePolicy,
        policyTermsFormFromPolicy(basePolicy),
      ),
    false,
  )
})

test('a category alone is a change and the confirmation says it expands at activation', () => {
  const form = {
    ...policyTermsFormFromPolicy(basePolicy),
    categories: {
      ...emptyCategories,
      formulae: { allowed: '', required: '', prohibited: 'games' },
    },
  }
  assert.deepEqual(policyTermsChanges(basePolicy, form), [
    'Categories will be expanded to explicit package identities at activation: formulae prohibited games.',
  ])
})

test('category previews read the package list for the kind and tag', async () => {
  const requests = []
  const api = createPolicyTermsApi({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async (path) => {
      requests.push(path)
      return new Response(
        JSON.stringify({
          items: [
            {
              kind: 'formula',
              tapKey: 'homebrew/core',
              token: 'postgresql',
              identity: 'homebrew/core/postgresql',
              tags: ['databases'],
              installedDevices: 2,
            },
          ],
        }),
        { status: 200 },
      )
    },
  })
  assert.deepEqual(await api.categoryPackages('formula', 'data bases'), [
    'homebrew/core/postgresql',
  ])
  assert.deepEqual(requests, [
    '/api/v1/package-taxonomy/packages?kind=formula&tag=data%20bases',
  ])
})

test('category previews tolerate an empty category and name tags', async () => {
  const api = createPolicyTermsApi({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async (path) =>
      new Response(
        JSON.stringify({
          items: path.endsWith('/tags')
            ? [{ tag: 'databases', installedDevices: 2 }]
            : [],
        }),
        { status: 200 },
      ),
  })
  assert.deepEqual(await api.categoryPackages('cask', 'empty'), [])
  assert.deepEqual(await api.categoryTags(), ['databases'])
})

test('taxonomy picker accepts an empty tag list', async () => {
  const api = createPolicyTermsApi({
    cookies: () => '__Host-brewmdm-csrf=token',
    fetch: async () => Response.json({ items: [] }),
  })
  assert.deepEqual(await api.categoryTags(), [])
})

for (const [name, tags, packages] of [
  [
    'Go-case fields',
    [{ Tag: 'databases', InstalledDevices: 2 }],
    [
      {
        Kind: 'formula',
        TapKey: 'homebrew/core',
        Token: 'postgresql',
        Identity: 'homebrew/core/postgresql',
        Tags: ['databases'],
        InstalledDevices: 2,
      },
    ],
  ],
  ['null items', null, null],
]) {
  test(`taxonomy category reads reject ${name}`, async () => {
    const api = createPolicyTermsApi({
      cookies: () => '__Host-brewmdm-csrf=token',
      fetch: async (path) =>
        Response.json({ items: path.endsWith('/tags') ? tags : packages }),
    })
    const invalidResponse = (error) => error.cause?.kind === 'invalid-response'
    await Promise.all([
      assert.rejects(api.categoryTags(), invalidResponse),
      assert.rejects(
        api.categoryPackages('formula', 'databases'),
        invalidResponse,
      ),
    ])
  })
}

test('policy terms rows list every active term with its family and package kind', () => {
  const policy = {
    forbiddenLicences: ['GPL-3.0-only'],
    forbiddenPackages: [
      { kind: 'cask', identity: 'homebrew/cask/example' },
      { kind: 'formula', identity: 'homebrew/core/example' },
    ],
    allowedTaps: ['homebrew/core'],
    tapTrustTerms: [],
  }
  assert.deepEqual(
    policyTermRows(policy).map((row) => [row.family, row.kind, row.term]),
    [
      ['Forbidden SPDX licence', '', 'GPL-3.0-only'],
      ['Forbidden package', 'cask', 'homebrew/cask/example'],
      ['Forbidden package', 'formula', 'homebrew/core/example'],
      ['Allowed tap', '', 'homebrew/core'],
    ],
  )
  const rows = policyTermRows(policy)
  assert.deepEqual(
    visiblePolicyTermRows(rows, 'CASK', null).map((row) => row.term),
    ['homebrew/cask/example'],
  )
  assert.deepEqual(
    visiblePolicyTermRows(rows, '', {
      key: 'term',
      direction: 'descending',
    }).map((row) => row.term),
    [
      'homebrew/core/example',
      'homebrew/core',
      'homebrew/cask/example',
      'GPL-3.0-only',
    ],
  )
})

test('activation always sends the remotes the form shows', () => {
  const policy = {
    ...basePolicy,
    allowedTaps: ['owner/tools'],
    tapTrustTerms: [
      { identity: 'owner/tools', remote: 'https://git.example.com/tools' },
    ],
  }
  const form = policyTermsFormFromPolicy(policy)
  // An unrelated edit keeps the remote by sending it.
  assert.deepEqual(
    buildPolicyTermsActivation(policy, { ...form, licences: 'GPL-3.0-only' })
      .tapTrustTerms,
    policy.tapTrustTerms,
  )
  // Removing the remote, or its tap, sends an empty list, which clears it.
  for (const edited of [
    { ...form, remotes: { 'owner/tools': '' } },
    { ...form, taps: '' },
  ])
    assert.deepEqual(
      buildPolicyTermsActivation(policy, edited).tapTrustTerms,
      [],
    )
})
