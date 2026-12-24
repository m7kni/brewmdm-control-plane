import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { appSettingValues } = await server.ssrLoadModule(
  '/src/features/mdm-profiles/app-manifest-values.ts',
)

test.after(() => server.close())

test('App Settings cannot select a domain owned by the patcher publisher', async () => {
  const { macAppSettings } = await server.ssrLoadModule(
    '/src/features/mdm-profiles/app-manifest.ts',
  )
  const { matchingAppManifests } = await server.ssrLoadModule(
    '/src/features/mdm-configuration/AppManifestCatalogue.tsx',
  )
  for (const apps of [macAppSettings, matchingAppManifests('')]) {
    const domains = apps.map(({ domain }) => domain.toLowerCase())
    assert.ok(!domains.includes('com.gilburns.patcher'))
    assert.ok(!domains.includes('xyz.techitout.appautopatch'))
    assert.ok(domains.includes('org.mozilla.firefox'))
  }
})

const setting = (name, kind, value, metadata = {}) => ({
  id: name,
  name,
  value,
  field: { name, title: name, kind, children: [], ...metadata },
})

test('typed form preserves real and integer lexemes and annotates nested native values', () => {
  const draft = [
    setting('Rows', 'array', [
      setting('', 'dictionary', [
        setting('A~/B', 'date', '2030-01-02T03:04:05Z'),
        setting('Blob', 'data', ''),
        setting('Rate', 'real', '1'),
      ]),
    ]),
    setting('Offset', 'integer', '9223372036854775807'),
    setting('Enabled', 'boolean', 'false'),
    setting('Name', 'string', ''),
  ]
  const result = appSettingValues(draft)
  assert.equal(
    result.valuesText,
    '{"Rows":[{"A~/B":"2030-01-02T03:04:05Z","Blob":"","Rate":1.0}],"Offset":9223372036854775807,"Enabled":false,"Name":""}',
  )
  assert.deepEqual(
    { ...result.valueTypes },
    { '/Rows/0/A~0~1B': 'date', '/Rows/0/Blob': 'data' },
  )
  assert.deepEqual(appSettingValues([setting('Name', 'string', '')]), {
    valuesText: '{"Name":""}',
  })
})

test('incomplete or invalid typed entries cannot produce a different setting', () => {
  const broken = [
    setting('Blob', 'data', 'AR=='),
    setting('Date', 'date', '2030-02-30T00:00:00Z'),
    setting('Level', 'integer', '4', {
      choices: [{ value: '1', title: 'Low' }],
    }),
    setting('Rate', 'real', '2', { max: '1' }),
    setting('Names', 'array', [setting('', 'string', null)]),
    setting('Map', 'dictionary', [
      setting('A', 'boolean', 'true'),
      setting('A', 'boolean', 'false'),
    ]),
  ]
  for (const entry of broken)
    assert.equal(appSettingValues([entry]), undefined, entry.name)
})
