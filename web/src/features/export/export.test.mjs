import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { MemoryRouter } from 'react-router'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { createErrorMessage, createExportApiClient } =
  await server.ssrLoadModule('/src/features/export/export-api.ts')

const { setMatchingExportHandoff } = await server.ssrLoadModule(
  '/src/features/export/matching-export-handoff.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)
const { ExportHistory, ExportPage, ExportWorkspace } =
  await server.ssrLoadModule('/src/features/export/ExportPage.tsx')
const { CapabilityProvider } = await server.ssrLoadModule(
  '/src/auth/CapabilityContext.tsx',
)

test.after(async () => {
  await server.close()
})

test('matching export keeps people search out of the URL and requires count and cap metadata', async () => {
  let complete = true
  const client = createExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async (path, init) => {
      assert.equal(path, '/api/v1/directory-users/search')
      assert.equal(init.method, 'POST')
      assert.equal(init.headers.get('X-CSRF-Token'), 'csrf-token')
      assert.equal(init.headers.get('Accept'), 'text/csv')
      assert.equal(init.headers.get('BrewMDM-Export-Columns'), 'displayName')
      assert.deepEqual(JSON.parse(init.body), { search: 'fixture-name' })
      const headers = { 'content-type': 'text/csv', 'brewmdm-export-rows': '1' }
      if (complete) headers['brewmdm-export-capped'] = 'true'
      return new Response('displayName\nFixture\n', { headers })
    },
  })
  const input = {
    model: 'people',
    columns: ['displayName'],
    peopleSearch: 'fixture-name',
  }
  const result = await client.matching(input)
  assert.equal(result.rows, 1)
  assert.equal(result.capped, true)
  assert.equal(await result.blob.text(), 'displayName\nFixture\n')
  complete = false
  await assert.rejects(() => client.matching(input))
})

test('inventory export creation carries CSRF and idempotency proofs', async () => {
  const calls = []
  const client = createExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    idempotencyKey: () => 'request-key',
    fetch: async (input, init) => {
      calls.push([input, init])
      return Response.json(
        {
          id: '11111111-1111-4111-8111-111111111111',
          model: 'installed-packages',
          sourceAt: '2026-08-11T12:00:00Z',
          rowCount: 0,
          createdAt: '2026-08-11T12:00:00Z',
          expiresAt: '2026-08-18T12:00:00Z',
        },
        { status: 201 },
      )
    },
  })
  const result = await client.create('installed-packages')
  assert.equal(result.rowCount, 0)
  assert.equal(calls[0][0], '/api/v1/exports')
  assert.equal(
    new Headers(calls[0][1].headers).get('X-CSRF-Token'),
    'csrf-token',
  )
  assert.equal(
    new Headers(calls[0][1].headers).get('Idempotency-Key'),
    'request-key',
  )
  assert.equal(JSON.parse(calls[0][1].body).model, 'installed-packages')
})

test('an export that is too large says so and offers no second try', async () => {
  const refusal = async (status) =>
    createExportApiClient({
      cookies: () => '__Host-brewmdm-csrf=csrf-token',
      idempotencyKey: () => 'request-key',
      fetch: async () => new Response('{}', { status }),
    })
      .create('installed-packages')
      .then(assert.fail, createErrorMessage)
  assert.equal(
    await refusal(413),
    'This export is larger than the largest file an export can be.',
  )
  assert.match(await refusal(503), /Try again\.$/)
})

test('inventory export history retains expired jobs for visible state', async () => {
  const client = createExportApiClient({
    cookies: () => '__Host-brewmdm-csrf=csrf-token',
    fetch: async () =>
      Response.json({
        items: [
          {
            id: '11111111-1111-4111-8111-111111111111',
            requestedByUserId: '22222222-2222-4222-8222-222222222222',
            model: 'devices',
            rowCount: 4,
            state: 'expired',
            createdAt: '2026-08-11T12:00:00Z',
            expiresAt: '2026-08-18T12:00:00Z',
          },
        ],
      }),
  })
  const history = await client.list()
  assert.equal(history.length, 1)
  assert.equal(history[0].state, 'expired')
})

test('the export history renders through the console Table, not raw ui-table markup', () => {
  const markup = renderToStaticMarkup(
    createElement(ExportHistory, {
      items: [
        {
          id: '11111111-1111-4111-8111-111111111111',
          requestedByUserId: '22222222-2222-4222-8222-222222222222',
          model: 'devices',
          rowCount: 4,
          state: 'available',
          createdAt: '2026-08-11T12:00:00Z',
          expiresAt: '2026-08-18T12:00:00Z',
        },
      ],
      busy: false,
      onDownload: () => undefined,
    }),
  )

  assert.match(markup, /role="region" aria-label="Saved export history"/)
  assert.equal(markup.match(/data-slot="table-container"/g)?.length, 1)
  assert.match(markup, /<caption[^>]*>Saved export history<\/caption>/)
  assert.match(markup, /console-table--cards/)
  assert.doesNotMatch(markup, /<table class="ui-table"/)
  assert.doesNotMatch(markup, /class="[^"]*\bui-table\b(?!-)/)
})

test('export history searches loaded jobs by model, requester and state', () => {
  const shared = {
    rowCount: 4,
    createdAt: '2026-08-11T12:00:00Z',
    expiresAt: '2026-08-18T12:00:00Z',
  }
  const render = (search) =>
    renderToStaticMarkup(
      createElement(ExportHistory, {
        items: [
          {
            ...shared,
            id: 'devices-job',
            requestedByUserId: '11111111-1111-4111-8111-111111111111',
            model: 'devices',
            state: 'available',
          },
          {
            ...shared,
            id: 'packages-job',
            requestedByUserId: '22222222-2222-4222-8222-222222222222',
            model: 'installed-packages',
            state: 'expired',
          },
        ],
        busy: false,
        onDownload: () => undefined,
        search,
      }),
    )

  for (const query of [' PACKAGES ', '22222222', 'expired', 'packages-job']) {
    const filtered = render(query)
    assert.match(filtered, />installed-packages</u)
    assert.doesNotMatch(filtered, />devices</u)
    assert.match(filtered, /<button[^>]*disabled[^>]*>JSON<\/button>/u)
  }
  assert.match(render('no such job'), /No export jobs match your search/u)
  assert.match(render(''), />devices<[\s\S]*>installed-packages</u)
})

test('an export history that has not loaded never reads as an empty history', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'owner',
        ownerAuthority: true,
        sessionIdentity: {},
        capabilities: ['fleet.read'],
      },
      createElement(MemoryRouter, null, createElement(ExportPage)),
    ),
  )
  assert.match(markup, /aria-label="Loading export history"/)
  assert.doesNotMatch(markup, /No export jobs yet/)
  assert.match(markup, /<h1[^>]*>Saved exports<\/h1>/)
  assert.match(markup, /Create export/)
  assert.match(markup, /Search export history/u)
  assert.match(markup, /<button[^>]*>Matching rows CSV<\/button>/u)
  assert.doesNotMatch(
    markup,
    /Prepare matching CSV|Choose new filters|Check-in state/u,
  )
})

test('history remains the collection across empty, failed, populated and partial reads', () => {
  const failure = ConsoleAPIError.invalidResponse()
  const data = [
    {
      id: 'synthetic-export',
      requestedByUserId: 'synthetic-requester',
      model: 'installed-packages',
      rowCount: 4,
      state: 'available',
      createdAt: '2026-08-11T12:00:00Z',
      expiresAt: '2026-08-18T12:00:00Z',
    },
  ]
  for (const [state, expected, hasRows] of [
    [
      { status: 'ready', data: [], refreshing: false },
      /No export jobs yet/u,
      false,
    ],
    [{ status: 'error', failure }, /Try again/u, false],
    [{ status: 'ready', data, refreshing: false }, /Available until/u, true],
    [
      {
        status: 'partial',
        data,
        failure,
        missing: 'The export history',
        retainedCount: 1,
        refreshing: false,
      },
      /Refresh is partial/u,
      true,
    ],
  ]) {
    const markup = renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: {},
          capabilities: ['fleet.read'],
        },
        createElement(
          MemoryRouter,
          null,
          createElement(ExportWorkspace, {
            api: createExportApiClient(),
            history: { state, reload: () => {} },
          }),
        ),
      ),
    )
    assert.match(markup, expected)
    assert.match(markup, /Search export history/u)
    assert.match(markup, /Matching rows CSV/u)
    assert.doesNotMatch(markup, /Prepare matching CSV|Check-in state/u)
    if (state.status !== 'ready')
      assert.doesNotMatch(markup, /No export jobs yet/u)
    assert.equal(markup.includes('installed-packages'), hasRows)
    if (hasRows) {
      assert.match(markup, /synthetic-requester[\s\S]*Copy requester ID/u)
      assert.match(markup, /synthetic-export[\s\S]*Copy export ID/u)
    }
  }
})

test('a list handoff opens matching CSV directly and an expired handoff requires new filters', () => {
  const sessionIdentity = {}
  const matchingExport = setMatchingExportHandoff(sessionIdentity, {
    model: 'devices',
    query: 'showHidden=1',
    columns: ['name'],
  })
  const render = (session) =>
    renderToStaticMarkup(
      createElement(
        CapabilityProvider,
        {
          role: 'owner',
          ownerAuthority: true,
          sessionIdentity: session,
          capabilities: ['fleet.read'],
        },
        createElement(
          MemoryRouter,
          {
            initialEntries: [
              { pathname: '/activity/exports', state: { matchingExport } },
            ],
          },
          createElement(ExportPage),
        ),
      ),
    )
  const current = render(sessionIdentity)
  assert.match(
    current,
    /role="dialog"[\s\S]*Includes devices normally hidden[\s\S]*selected columns[\s\S]*Prepare matching CSV/u,
  )
  const expired = render({})
  assert.match(expired, /role="dialog"[\s\S]*Choose new filters/u)
  assert.doesNotMatch(
    expired,
    /Prepare matching CSV|Includes devices normally hidden/u,
  )
})

test('a session without fleet.read gets the permission state, not the export controls', () => {
  const markup = renderToStaticMarkup(
    createElement(
      CapabilityProvider,
      {
        role: 'auditor',
        ownerAuthority: false,
        sessionIdentity: {},
        capabilities: [],
      },
      createElement(MemoryRouter, null, createElement(ExportPage)),
    ),
  )
  assert.match(markup, /Required permission: view devices/)
  assert.match(markup, /fleet\.read/)
  assert.doesNotMatch(markup, /Create export/)
})

test('the base .ui-table stylesheet block is gone while the Table wrap and sort button keep their rules', () => {
  const base = readFileSync('src/styles/components.css', 'utf8')

  // Nothing renders the bare .ui-table class any more, so no rule may target it
  // or a descendant of it. The console Table still emits the wrap and the sort
  // button, so those two stay.
  assert.doesNotMatch(base, /\.ui-table(?![\w-])/)
  assert.match(base, /^\.ui-table-wrap \{/m)
  assert.match(base, /^\.ui-table__sort-button \{/m)
})
