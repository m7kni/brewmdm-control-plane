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
const api = await server.ssrLoadModule(
  '/src/features/enrolment-issuer/enrolment-issuer-api.ts',
)
const page = await server.ssrLoadModule(
  '/src/features/enrolment-issuer/EnrolmentIssuerPage.tsx',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { consoleRouteForPath } = await server.ssrLoadModule(
  '/src/app/route-manifest.ts',
)
const directory = await server.ssrLoadModule(
  '/src/features/settings-directory/settings-directory.ts',
)
test.after(async () => {
  await server.close()
})

const root = '/api/v1/mdm/enrolment-issuer'
const canary = 'SCEP-CHALLENGE-CANARY-issuer-7c21'
const issuer = {
  id: '22222222-2222-4222-8222-222222222222',
  state: 'draft',
  displayName: 'Corporate device CA',
  urlScheme: 'https',
  urlHost: 'ca.example.test',
  trustAnchorSubject: 'CN=Example Root',
  trustAnchorSha256: 'a'.repeat(64),
  intermediates: 1,
  trustNotAfter: '2036-12-12T10:00:00Z',
  savedAt: '2026-12-21T10:00:00Z',
}
const active = {
  ...issuer,
  id: '33333333-3333-4333-8333-333333333333',
  state: 'active',
  activatedAt: '2026-12-21T11:00:00Z',
}
const status = (more = {}) => ({
  format: 'brewmdm.mdm-enrolment-issuer.v1',
  newIdentities: {
    scep: more.active === undefined ? 'built-in' : 'external',
    acme: 'built-in',
  },
  expiryWarningDays: 30,
  chainWarnings: [],
  ...more,
})

async function withFetch(handler, run) {
  const originalDocument = globalThis.document
  const originalFetch = globalThis.fetch
  const calls = []
  globalThis.document = { cookie: '__Host-brewmdm-csrf=synthetic-csrf' }
  globalThis.fetch = async (path, init) => {
    calls.push({ path, init })
    return handler(path, init)
  }
  try {
    await run(calls)
  } finally {
    globalThis.document = originalDocument
    globalThis.fetch = originalFetch
  }
}

const render = (value, more = {}) =>
  renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(page.EnrolmentIssuerView, {
        status: value,
        busy: false,
        notice: null,
        failure: null,
        onAction: () => undefined,
        ...more,
      }),
    ),
  )

test('the issuer page is a mounted Settings page an Owner can search for', () => {
  const path = '/settings/enrolment-identity-issuer'
  assert.equal(consoleRouteForPath(path)?.id, 'enrolment-identity-issuer')
  for (const query of ['scep', 'certificate authority', 'enrolment identity'])
    assert.ok(
      directory
        .matchingEntries(query, directory.editorEntries)
        .some(({ href }) => href === path),
      query,
    )
})

test('a status that disagrees with itself or grows a secret is refused', () => {
  assert.deepEqual(api.parseIssuerStatus(status()), {
    expiryWarningDays: 30,
    chainWarnings: [],
  })
  assert.equal(
    api.parseIssuerStatus(status({ draft: issuer, active })).active.id,
    active.id,
  )
  for (const value of [
    { ...status(), format: 'other' },
    { ...status(), newIdentities: { scep: 'external', acme: 'built-in' } },
    {
      ...status({ active }),
      newIdentities: { scep: 'built-in', acme: 'built-in' },
    },
    { ...status(), newIdentities: { scep: 'built-in', acme: 'external' } },
    status({ draft: active }),
    status({ chainWarnings: ['other'] }),
    status({ draft: { ...issuer, challenge: canary } }),
    status({ draft: { ...issuer, url: 'https://ca.example.test/secret' } }),
    status({
      active,
      health: {
        unavailable: false,
        consecutiveFailures: 1,
        lastFailureCause: 'text from the CA',
      },
    }),
  ])
    assert.throws(() => api.parseIssuerStatus(value))
})

test('each action calls its own route, and a blank challenge is left out', async () => {
  const input = {
    displayName: 'Corporate device CA',
    url: 'https://ca.example.test/scep',
    caIdentifier: '',
    challenge: '',
    caCertificatesPem: 'PEM',
  }
  await withFetch(
    async (path, init) => {
      if (path.endsWith('/test')) return Response.json({ result: 'dns' })
      if (path.endsWith('/activation'))
        return init.method === 'DELETE'
          ? Response.json({ ...active, state: 'retired' })
          : Response.json({ result: 'ok', issuer: active })
      if (path.includes('/external/drafts/'))
        return new Response(null, { status: 204 })
      return Response.json(issuer)
    },
    async (calls) => {
      await api.saveIssuer(input)
      await api.saveIssuer({ ...input, challenge: canary, caIdentifier: 'mdm' })
      assert.equal(await api.testIssuer(), 'dns')
      assert.equal(await api.activateIssuer(), 'ok')
      await api.deactivateIssuer()
      await api.discardIssuerDraft(issuer.id)
      assert.deepEqual(
        calls.map(({ path, init }) => [init.method, path]),
        [
          ['PUT', `${root}/external`],
          ['PUT', `${root}/external`],
          ['POST', `${root}/external/test`],
          ['POST', `${root}/external/activation`],
          ['DELETE', `${root}/external/activation`],
          ['DELETE', `${root}/external/drafts/${issuer.id}`],
        ],
      )
      assert.deepEqual(JSON.parse(calls[0].init.body), {
        displayName: input.displayName,
        url: input.url,
        caCertificatesPem: 'PEM',
      })
      assert.equal(JSON.parse(calls[1].init.body).challenge, canary)
      assert.equal(JSON.parse(calls[1].init.body).caIdentifier, 'mdm')
      assert.equal(calls[4].init.body, undefined)
      assert.equal(calls[5].init.body, undefined)
      await assert.rejects(() => api.discardIssuerDraft('not-a-uuid'))
    },
  )
})

test('a failed activation says why and is not read as active', async () => {
  await withFetch(
    async () => Response.json({ result: 'ca-untrusted', issuer }),
    async () => assert.equal(await api.activateIssuer(), 'ca-untrusted'),
  )
  await withFetch(
    async () => Response.json({ result: 'ok', issuer }),
    async () => assert.rejects(() => api.activateIssuer()),
  )
  for (const code of ['ok', ...api.failureCodes])
    assert.ok(page.resultText[code].length > 0, code)
})

test('the page offers only what the stored state allows', () => {
  const builtIn = render(api.parseIssuerStatus(status()))
  assert.match(builtIn, /Built-in CA/u)
  assert.doesNotMatch(builtIn, /<button/u)

  const described = render(
    api.parseIssuerStatus(
      status({
        builtIn: {
          issuerSubject: 'CN=Built-in issuer',
          rootSubject: 'CN=Built-in root',
          rootSha256: 'c'.repeat(64),
          notAfter: '2030-01-02T03:04:05Z',
        },
      }),
    ),
  )
  assert.match(described, /CN=Built-in issuer/u)
  assert.match(described, /c{64}/u)

  const drafted = render(api.parseIssuerStatus(status({ draft: issuer })))
  for (const label of [
    'Activate',
    'Test connection',
    'Download chain',
    'Discard draft',
  ])
    assert.match(drafted, new RegExp(`>${label}</button>`, 'u'))
  assert.doesNotMatch(drafted, /Switch back/u)
  assert.match(drafted, /Nothing uses this CA yet/u)

  const live = render(
    api.parseIssuerStatus(
      status({
        active,
        health: {
          unavailable: true,
          consecutiveFailures: 3,
          lastFailureAt: '2026-12-21T12:00:00Z',
          lastFailureCause: 'timeout',
        },
      }),
    ),
  )
  assert.match(live, /External: Corporate device CA/u)
  assert.match(live, /last 3 requests to this CA failed/u)
  assert.match(live, /did not answer in time/u)
  assert.match(live, />Switch back to built-in CA<\/button>/u)
  assert.doesNotMatch(live, />Activate<\/button>/u)
  assert.doesNotMatch(live, />Discard draft<\/button>/u)
})

test('a chain inside the expiry warning says when it ends and what to do', () => {
  const warned = render(
    api.parseIssuerStatus(
      status({ draft: issuer, active, chainWarnings: ['active', 'draft'] }),
    ),
  )
  assert.match(warned, /inside the 30-day certificate expiry warning/u)
  assert.match(warned, /with a renewed chain, then activate it/u)
  assert.match(warned, /with a renewed chain before you activate it/u)
  assert.doesNotMatch(warned, /Replace the built-in CA/u)
  const builtIn = {
    issuerSubject: 'CN=Built-in issuer',
    rootSubject: 'CN=Built-in root',
    rootSha256: 'c'.repeat(64),
    notAfter: '2027-01-02T03:04:05Z',
  }
  assert.match(
    render(
      api.parseIssuerStatus(status({ builtIn, chainWarnings: ['built-in'] })),
    ),
    /Replace the built-in CA before then/u,
  )
  assert.doesNotMatch(
    render(api.parseIssuerStatus(status({ draft: issuer, active }))),
    /expiry warning/u,
  )
})

const due = {
  certificateSha256: 'd'.repeat(64),
  serialNumber: '0aff',
  issuer: { id: active.id, displayName: 'Corporate device CA' },
  expiresAt: '2027-03-01T00:00:00Z',
  reason: 'superseded',
}

test('the revocation list is read a page at a time and refuses unknown reasons', async () => {
  await withFetch(
    async (path) =>
      Response.json(
        path.includes('?') ? { items: [] } : { items: [due], next: '17.ab' },
      ),
    async (calls) => {
      assert.deepEqual(await api.readRevocationsDue(null), {
        items: [due],
        next: '17.ab',
      })
      assert.deepEqual(await api.readRevocationsDue('17.ab'), { items: [] })
      assert.deepEqual(
        calls.map(({ path }) => path),
        [
          `${root}/external/revocations-due`,
          `${root}/external/revocations-due?after=17.ab`,
        ],
      )
    },
  )
  await withFetch(
    async () => Response.json({ items: [{ ...due, reason: 'other' }] }),
    async () => assert.rejects(() => api.readRevocationsDue(null)),
  )
})

test('the page lists each certificate to revoke with its serial number and reason', () => {
  const list = (value, first = true) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(page.RevocationsDue, {
          page: value,
          first,
          onFirst: () => undefined,
          onPrevious: () => undefined,
          onNext: () => undefined,
        }),
      ),
    )
  const only = list({ items: [due] })
  assert.match(only, /Revoke each one at your CA/u)
  assert.match(only, /0aff/u)
  assert.match(only, /Corporate device CA/u)
  assert.match(only, /The device moved to a newer identity/u)
  assert.doesNotMatch(only, /(?:First|Previous|Next) page/u)
  assert.match(only, />Copy serial</u)
  assert.match(only, />Copy SHA-256</u)
  assert.match(only, />Download all pages \(CSV\)</u)
  assert.match(only, /fetches every page from the server/u)
  assert.match(list({ items: [due] }, false), />Previous page</u)
  assert.match(list({ items: [due], next: '17.ab' }), />Next page</u)
  assert.match(list({ items: [] }, false), />First page</u)
  assert.match(list({ items: [] }), /No certificate needs revoking/u)
  for (const reason of api.revocationReasons)
    assert.ok(page.revocationText[reason].length > 0, reason)
})

test('revocation CSV export collects every cursor page and neutralises spreadsheet formulae', async () => {
  const pageTwoItem = {
    ...due,
    certificateSha256: 'e'.repeat(64),
    serialNumber: '0bee',
    issuer: { id: active.id, displayName: ' =SUM(1,2)' },
  }
  const pageThreeItem = {
    ...due,
    certificateSha256: 'f'.repeat(64),
    serialNumber: '0cff',
    issuer: { id: active.id, displayName: '@HYPERLINK("https://evil.test")' },
  }
  const pages = new Map([
    [null, { items: [due], next: 'c1' }],
    ['c1', { items: [pageTwoItem], next: 'c2' }],
    ['c2', { items: [pageThreeItem] }],
  ])
  const visited = []
  const all = await page.loadAllRevocationsDue(async (after) => {
    visited.push(after)
    return pages.get(after)
  })
  assert.deepEqual(visited, [null, 'c1', 'c2'])
  assert.equal(all.length, 3)

  const formulaRows = [
    '=CMD("calc")',
    '+1+1',
    '-2+3',
    '@SUM(A1:A2)',
    '\t=1',
    ' ＝1',
    '\ufeff=1',
  ].map((displayName, index) => ({
    ...due,
    certificateSha256: String(index).repeat(64),
    issuer: { id: active.id, displayName },
  }))
  const csv = page.revocationsDueCSV([...all, ...formulaRows])
  assert.ok(
    csv.startsWith('"Serial number","CA","Expires","Reason","SHA-256"\r\n'),
  )
  assert.ok(csv.includes('"0aff","Corporate device CA"'), csv)
  assert.ok(csv.includes('"0bee","\' =SUM(1,2)"'), csv)
  assert.ok(csv.includes('"0cff","\'@HYPERLINK(""https://evil.test"")"'), csv)
  for (const raw of [
    '=CMD(""calc"")',
    '+1+1',
    '-2+3',
    '@SUM(A1:A2)',
    '\t=1',
    ' ＝1',
    '\ufeff=1',
  ]) {
    assert.ok(csv.includes(`"'${raw}"`), `missing neutralised ${raw} in ${csv}`)
  }
})

test('each confirmation says what happens to new and enrolled devices', () => {
  assert.match(page.activationText, /New SCEP enrolment identities/u)
  assert.match(page.activationText, /move to it at their next renewal/u)
  assert.match(page.activationText, /ACME identities stay on the built-in CA/u)
  assert.match(page.activationText, /add this chain to it first/u)
  assert.match(page.deactivationText, /built-in CA again/u)
  assert.match(page.deactivationText, /move at their next renewal/u)
  assert.match(page.discardDraftText, /active CA does not change/u)
})

test('an unsupported key identifies the certificate on the chain field', async () => {
  const cause =
    'Certificate 2 in the uploaded chain has an unsupported public key. Use RSA with 2048 to 4096 bits and an odd exponent from 3 to 65537, or ECDSA on P-256, P-384 or P-521.'
  const response = Response.json(
    {
      error: 'invalid-request',
      parameter: 'caCertificatesPem.publicKey',
      cause,
    },
    { status: 400 },
  )
  const error = await ConsoleAPIError.fromHTTPResponse(response)
  assert.deepEqual(page.changeFailure(error), {
    field: 'caCertificatesPem',
    message: cause,
  })
})

test('a refused save lands on the field the server named', () => {
  const refused = (parameter) =>
    ConsoleAPIError.fromHTTPStatus(400, { parameter })
  assert.equal(page.changeFailure(refused('url')).field, 'url')
  assert.match(
    page.changeFailure(refused('caCertificatesPem')).message,
    /exactly one self-signed root/u,
  )
  assert.equal(page.changeFailure(refused('other')).field, undefined)
})
