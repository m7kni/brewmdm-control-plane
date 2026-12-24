import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { taxonomyTagFromSearchParams, taxonomyTagToSearchParams } =
  await server.ssrLoadModule(
    '/src/features/package-taxonomy/PackageTaxonomyFilter.tsx',
  )
const api = await server.ssrLoadModule(
  '/src/features/package-taxonomy/package-taxonomy-api.ts',
)
const { parseCategoryInput } = await server.ssrLoadModule(
  '/src/features/package-taxonomy/PackageCategories.tsx',
)

test.after(async () => {
  await server.close()
})

test('taxonomy client reads published category and package responses', async () => {
  const tags = [{ tag: 'security', installedDevices: 4 }]
  const packages = [
    {
      kind: 'formula',
      tapKey: 'homebrew/core',
      token: 'openssl',
      identity: 'homebrew/core/openssl',
      tags: ['security'],
      installedDevices: 2,
    },
  ]
  const replies = new Map([
    ['/api/v1/package-taxonomy/tags', { items: tags }],
    [
      '/api/v1/package-taxonomy/packages?kind=formula&tag=security',
      { items: packages },
    ],
  ])
  const client = api.createPackageTaxonomyApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path) => Response.json(replies.get(path)),
  })
  assert.deepEqual(await client.tags(), tags)
  assert.deepEqual(await client.packages('formula', 'security'), packages)
})

test('taxonomy client accepts empty arrays from both reads', async () => {
  const client = api.createPackageTaxonomyApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async () => Response.json({ items: [] }),
  })
  assert.deepEqual(await client.tags(), [])
  assert.deepEqual(await client.packages('formula', 'security'), [])
})

test('package taxonomy is composed into the reachable Packages view', async () => {
  const source = await import('node:fs/promises').then((fs) =>
    fs.readFile(
      new URL('../packages/PackagesPage.tsx', import.meta.url),
      'utf8',
    ),
  )
  assert.match(source, /<PackageTaxonomyFilter/)
  assert.match(source, /taxonomyApi[\s\S]*?\.packages\(kind, taxonomyTag\)/)
})

test('taxonomy category selection has a shareable URL contract', () => {
  const current = new URLSearchParams('kind=formula&search=client')
  const selected = taxonomyTagToSearchParams('security', current)
  assert.equal(selected.toString(), 'kind=formula&search=client&tag=security')
  assert.equal(taxonomyTagFromSearchParams(selected), 'security')
  assert.equal(
    taxonomyTagToSearchParams('', selected).toString(),
    'kind=formula&search=client',
  )
})

test('override client sends the CSRF header, the encoded identity and a JSON body', async () => {
  const calls = []
  const client = api.createPackageTaxonomyApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async (path, init) => {
      calls.push({ path, init })
      return init.method === 'GET'
        ? Response.json({
            kind: 'formula',
            tapKey: 'homebrew/core',
            token: 'openssl',
            identity: 'homebrew/core/openssl',
            automaticTags: ['security'],
            tags: ['databases'],
            overridden: true,
          })
        : Response.json({})
    },
  })
  const record = await client.record('formula', 'homebrew/core/openssl')
  assert.equal(record.overridden, true)
  await client.setOverride('formula', 'homebrew/core/openssl', ['databases'])
  await client.clearOverride('formula', 'homebrew/core/openssl')
  const base =
    '/api/v1/package-taxonomy/packages/formula/homebrew%2Fcore%2Fopenssl'
  assert.deepEqual(
    calls.map((call) => [call.init.method, call.path]),
    [
      ['GET', base],
      ['PUT', base + '/override'],
      ['DELETE', base + '/override'],
    ],
  )
  assert.equal(calls[1].init.headers['X-CSRF-Token'], 'fixture')
  assert.equal(calls[1].init.headers['Content-Type'], 'application/json')
  assert.equal(calls[1].init.body, '{"tags":["databases"]}')
  assert.equal(calls[2].init.body, undefined)
})

test('override client refuses a malformed record', async () => {
  const client = api.createPackageTaxonomyApi({
    cookies: () => '__Host-brewmdm-csrf=fixture',
    fetch: async () => Response.json({ kind: 'formula', tags: [] }),
  })
  await assert.rejects(client.record('formula', 'homebrew/core/openssl'))
})

test('category input is trimmed, lowercased, de-duplicated and sorted', () => {
  assert.deepEqual(parseCategoryInput(' Security, databases  security\n'), [
    'databases',
    'security',
  ])
  assert.deepEqual(parseCategoryInput('  '), [])
})

test('the package detail page composes the category editor', async () => {
  const source = await import('node:fs/promises').then((fs) =>
    fs.readFile(
      new URL('../packages/PackageDetailPage.tsx', import.meta.url),
      'utf8',
    ),
  )
  assert.match(source, /<PackageCategories kind=\{kind\} identity=\{identity\}/)
})
