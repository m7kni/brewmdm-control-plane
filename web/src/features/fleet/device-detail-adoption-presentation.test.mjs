import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const {
  packageAdoptionLabel,
  packageAdoptionExplanation,
  packageAdoptionTone,
} = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-adoption-presentation.ts',
)
test.after(async () => server.close())

const item = (overrides) => ({
  kind: 'formula',
  identity: 'homebrew/core/jq',
  state: 'adopted',
  conflict: null,
  minimumVersion: null,
  observedVersions: ['1.7.1'],
  observedTaps: ['homebrew/core'],
  installExecutionId: null,
  effectiveRevision: 3,
  decidedAt: '2026-11-26T10:00:00Z',
  confirmedAt: '2026-11-26T10:00:00Z',
  stale: false,
  ...overrides,
})

test('adopted and platform-installed packages read differently', () => {
  assert.equal(packageAdoptionLabel(item({})), 'Adopted')
  assert.match(
    packageAdoptionExplanation(item({})),
    /without installing anything/,
  )
  const installed = item({
    state: 'platform-installed',
    installExecutionId: '11111111-1111-4111-8111-111111111111',
  })
  assert.equal(packageAdoptionLabel(installed), 'Installed by BrewMDM')
  assert.match(
    packageAdoptionExplanation(installed),
    /execution 11111111-1111-4111-8111-111111111111/,
  )
  assert.notEqual(packageAdoptionTone(item({})), packageAdoptionTone(installed))
})

test('every conflict names the decision and says nothing was adopted', () => {
  for (const [conflict, extra, pattern] of [
    [
      'wrong-tap',
      { observedTaps: ['other/tools'] },
      /other\/tools, not the required tap homebrew\/core/,
    ],
    [
      'mixed-tap',
      { observedTaps: ['homebrew/core', 'other/tools'] },
      /also from other\/tools/,
    ],
    ['tap-unverifiable', { observedTaps: [''] }, /does not say which tap/],
    [
      'out-of-window',
      { minimumVersion: '1.8' },
      /below the policy's target version 1\.8/,
    ],
    [
      'version-unverifiable',
      { minimumVersion: '1.8', observedVersions: ['HEAD-1a2b'] },
      /cannot be compared/,
    ],
  ]) {
    const conflicted = item({ state: 'conflict', conflict, ...extra })
    assert.equal(packageAdoptionLabel(conflicted), 'Conflict: decision needed')
    assert.match(packageAdoptionExplanation(conflicted), pattern, conflict)
    assert.match(
      packageAdoptionExplanation(conflicted),
      /has not adopted/,
      conflict,
    )
    assert.equal(packageAdoptionTone(conflicted), 'danger')
  }
})

test('stale evidence is not shown as a confident state', () => {
  assert.equal(packageAdoptionTone(item({ stale: true })), 'neutral')
})
