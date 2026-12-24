import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
const { observedTapTruncationMessage } = await server.ssrLoadModule(
  '/src/features/taps/TapsPage.tsx',
)

test.after(async () => {
  await server.close()
})

test('observed tap results disclose a bounded response', () => {
  assert.equal(
    observedTapTruncationMessage({
      items: [{ name: 'homebrew/core', devices: 3, packages: 8 }],
      truncated: true,
    }),
    'Only the first 1 observed taps are shown.',
  )
  assert.equal(
    observedTapTruncationMessage({ items: [], truncated: false }),
    null,
  )
})

test('observed taps are reachable from the primary navigation', async () => {
  const [manifest, navigation] = await Promise.all([
    readFile(new URL('../../app/route-manifest.ts', import.meta.url), 'utf8'),
    readFile(new URL('../../app/Navigation.tsx', import.meta.url), 'utf8'),
  ])
  assert.match(
    manifest,
    /id: 'taps', path: '\/software\/taps', testPath: '\/software\/taps', label: 'Taps', navigation: true, section: 'Software', rail: false, tab: 'taps', capability: 'fleet\.read'/,
  )
  assert.match(navigation, /Software: Package/)
})
