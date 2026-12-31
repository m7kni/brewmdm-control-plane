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
const { parseAppsLocations, parseAppsLocationReceipt, registrationFailure } =
  await server.ssrLoadModule(
    '/src/features/mdm-apps-locations/apps-locations-api.ts',
  )
const { tokenFileLimit, tokenFileTooLarge } = await server.ssrLoadModule(
  '/src/features/mdm-apps-locations/apps-locations-api.ts',
)
const { AppsLocationsTable, RegisterLocationForm } = await server.ssrLoadModule(
  '/src/features/mdm-apps-locations/AppsBooksSetupPage.tsx',
)
const { createOwnerApiClient } = await server.ssrLoadModule('/src/admin-api.ts')
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

test.after(async () => {
  await server.close()
})

const fixture = async (name) =>
  JSON.parse(
    await readFile(
      new URL(
        `../../../../internal/httpapi/testdata/apps-catalogue/${name}`,
        import.meta.url,
      ),
      'utf8',
    ),
  )
const token = 'opaque-fixture-content'

function client(respond) {
  const calls = []
  const api = createOwnerApiClient({
    cookies: () => '__Host-brewmdm-csrf=locations-csrf',
    onUnauthenticated: () => {},
    fetch: async (url, init) => {
      calls.push({ url: String(url), init })
      return respond(calls.length)
    },
  }).appsLocations
  return { api, calls }
}
const reply = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })

test('the captured server replies parse, and anything else is refused', async () => {
  for (const [name, states] of [
    ['locations-none.json', []],
    ['locations-incomplete.json', ['incomplete']],
    ['locations-registered.json', ['registered']],
  ])
    assert.deepEqual(
      parseAppsLocations(await fixture(name)).locations.map(
        ({ state }) => state,
      ),
      states,
    )
  assert.equal(
    parseAppsLocationReceipt(await fixture('location-receipt.json'))
      .assetRefresh,
    'recorded',
  )
  const good = await fixture('locations-registered.json')
  const [location] = good.locations
  for (const bad of [
    { ...good, extra: true },
    { ...good, locations: [{ ...location, contentToken: token }] },
    { ...good, locations: [{ ...location, state: 'unknown' }] },
    { ...good, locations: [{ ...location, expiresAt: null }] },
    { ...good, locations: [location, location] },
  ])
    assert.throws(() => parseAppsLocations(bad))
})

test('a server that does not route registration answers null, other failures are failures', async () => {
  const absent = client(() => reply(404, { error: 'not-found' }))
  assert.equal(await absent.api.read(), null)
  const failed = client(() => reply(503, { error: 'unavailable' }))
  await assert.rejects(failed.api.read(), { status: 503 })
})

test('the token stays in the body and the preview pins the registration', async () => {
  const receipt = await fixture('location-receipt.json')
  const location = {
    libraryUid: 'fixture-library',
    locationName: 'Fixture Campus',
    expiresAt: '2027-11-01T00:00:00Z',
  }
  const { api, calls } = client((count) =>
    reply(200, count === 1 ? location : receipt),
  )
  const seen = await api.preview(token)
  assert.deepEqual(seen, location)
  const input = {
    expectedLibraryUid: seen.libraryUid,
    displayName: 'Fixture library',
    contentToken: token,
  }
  await api.register({ ...input, recoverIncomplete: false })
  await api.register({ ...input, recoverIncomplete: true })
  assert.equal(calls.length, 3)
  for (const { url, init } of calls) {
    assert.equal(url, '/api/v1/mdm/apps-catalogue/locations')
    assert.equal(init.method, 'POST')
    const headers = [...new Headers(init.headers)]
    assert.deepEqual(headers, [
      ['content-type', 'application/json'],
      ['x-csrf-token', 'locations-csrf'],
    ])
  }
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    preview: true,
    contentToken: token,
  })
  const body = { ...input, confirmExclusiveLocation: true }
  assert.deepEqual(JSON.parse(calls[1].init.body), body)
  assert.deepEqual(JSON.parse(calls[2].init.body), {
    ...body,
    recoverIncomplete: true,
  })
})

test('each refusal says what to do next and only what the server supports', () => {
  const at = (status, details) =>
    registrationFailure(ConsoleAPIError.fromHTTPStatus(status, details))
  assert.match(
    at(503, { code: 'apps-books-registration-incomplete' }),
    /same token.*replacement token/u,
  )
  const conflict = 'another management service has claimed this location'
  assert.equal(at(409, { code: 'invalid-state', detail: conflict }), conflict)
  assert.match(
    at(403, { code: 'forbidden' }),
    /Only an Owner or Admin can register/u,
  )
  assert.doesNotMatch(at(403, { code: 'forbidden' }), /passkey/u)
  // A step-up can be asked for after Apple holds the claim, so this never says
  // that nothing changed.
  assert.match(at(403, { code: 'step-up-required' }), /recent confirmation/u)
  assert.doesNotMatch(
    at(403, { code: 'step-up-required' }),
    /nothing was changed/iu,
  )
  assert.match(at(404), /needs Apple device management/u)
  assert.match(at(400), /was not accepted/u)
  assert.match(
    at(400, { code: 'apps-books-token-rejected' }),
    /Apple did not accept.*Download a new/u,
  )
  assert.match(registrationFailure(null, true), /Nothing was registered/u)
  assert.match(at(503, { code: 'unavailable' }), /try again/u)
  for (const unknown of [
    null,
    ConsoleAPIError.invalidResponse(),
    ConsoleAPIError.fromTransportFailure(new TypeError('network')),
  ])
    assert.match(registrationFailure(unknown), /may have taken effect/u)
})

const location = (state) => ({
  unitId: 'abf603d3-3d1c-4902-aa11-e07852d95653',
  libraryUid: 'fixture-library',
  displayName: 'Fixture Campus',
  state,
  expiresAt: state === 'incomplete' ? null : '2027-11-01T00:00:00Z',
})

test('location names lead and the location reference is kept separately', () => {
  const named = location('registered')
  const unnamed = {
    ...location('incomplete'),
    unitId: '11111111-1111-4111-8111-111111111111',
    libraryUid: '1234567',
    displayName: '1234567',
  }
  const markup = renderToStaticMarkup(
    createElement(
      MemoryRouter,
      null,
      createElement(AppsLocationsTable, {
        locations: [named, unnamed],
        canRegister: true,
        onFinish: () => {},
        onRenew: () => {},
      }),
    ),
  )
  assert.match(markup, /<strong>Fixture Campus<\/strong>/u)
  assert.match(markup, /<strong>Unnamed Apps and Books location<\/strong>/u)
  assert.match(
    markup,
    /<summary>Connection details<\/summary>.*<dt>Location reference<\/dt><dd><code>1234567<\/code><\/dd>/u,
  )
})

test('the Owner can renew registered and expired locations, not incomplete or withdrawn ones', () => {
  const render = (state, canRegister) =>
    renderToStaticMarkup(
      createElement(
        MemoryRouter,
        null,
        createElement(AppsLocationsTable, {
          locations: [location(state)],
          canRegister,
          onFinish: () => {},
          onRenew: () => {},
        }),
      ),
    )
  assert.match(render('incomplete', true), /Finish registration/u)
  assert.doesNotMatch(render('incomplete', false), /Finish registration/u)
  assert.doesNotMatch(render('incomplete', true), /href="\/library\/apps"/u)
  for (const state of ['registered', 'expired']) {
    assert.match(render(state, true), /<button\b[^>]*>[^<]*Renew token/u, state)
    assert.doesNotMatch(render(state, false), /Renew token/u, state)
    assert.match(render(state, true), /href="\/library\/apps"/u, state)
  }
  for (const state of ['incomplete', 'quarantined']) {
    assert.doesNotMatch(render(state, true), /Renew token/u, state)
  }
  assert.match(render('quarantined', true), /href="\/library\/apps"/u)
})

test('renewal uploads only the replacement token for the selected unit and returns its refresh state', async () => {
  const receipt = {
    ...(await fixture('location-receipt.json')),
    assetRefresh: 'pending',
  }
  const { api, calls } = client(() => reply(200, receipt))
  assert.deepEqual(await api.renew(receipt.unitId, token), receipt)
  assert.equal(calls.length, 1)
  const [{ url, init }] = calls
  assert.equal(
    url,
    `/api/v1/mdm/apps-catalogue/locations/${receipt.unitId}/renew`,
  )
  assert.equal(init.method, 'POST')
  assert.deepEqual(
    [...new Headers(init.headers)],
    [
      ['content-type', 'application/json'],
      ['x-csrf-token', 'locations-csrf'],
    ],
  )
  assert.deepEqual(JSON.parse(init.body), { contentToken: token })
})

test('the form is write-only and offers recovery only for an incomplete location', () => {
  const render = (locations) =>
    renderToStaticMarkup(
      createElement(RegisterLocationForm, {
        api: {},
        locations,
        initialLibrary: 'fixture-library',
        onRegistered: () => {},
        onFailed: () => {},
      }),
    )
  const recovery = /A replacement token/u
  const fresh = render([])
  assert.match(fresh, /id="apps-location-token"/u)
  assert.doesNotMatch(fresh, /Library identifier/u)
  assert.match(fresh, /Check token with Apple/u)
  assert.doesNotMatch(fresh, /Register location/u)
  assert.match(
    /<input[^>]*type="password"[^>]*>/u.exec(fresh)[0],
    /autoComplete="off"/u,
  )
  assert.doesNotMatch(fresh, recovery)
  assert.match(render([location('incomplete')]), recovery)
  assert.doesNotMatch(render([location('registered')]), recovery)
  assert.match(render([location('registered')]), /already registered/u)
})

test('a chosen token file is capped at the server bound from the limits file', async () => {
  const limits = JSON.parse(
    await readFile(
      new URL(
        '../../../../internal/mdm/appsbooks/apps-books-limits.v1.json',
        import.meta.url,
      ),
      'utf8',
    ),
  )
  assert.equal(tokenFileLimit, limits.custodyTokenBytes)
  assert.equal(tokenFileTooLarge(tokenFileLimit), false)
  assert.equal(tokenFileTooLarge(tokenFileLimit + 1), true)
})
