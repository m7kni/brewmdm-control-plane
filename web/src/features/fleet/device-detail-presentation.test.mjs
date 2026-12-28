import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const { groupCheckIns, chronologicalRange } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-presentation.ts',
)
const { outcomeHint } = await server.ssrLoadModule(
  '/src/features/fleet/device-detail-shared.tsx',
)
test.after(async () => server.close())

test('only consecutive check-ins collapse, retaining count and both times', () => {
  const event = (kind, occurredAt) => ({ kind, occurredAt })
  const items = [
    event('check-in', '2026-09-27T10:03:00Z'),
    event('check-in', '2026-09-27T10:02:00Z'),
    event('enrollment', '2026-09-27T10:01:00Z'),
    event('check-in', '2026-09-27T10:00:00Z'),
  ]
  assert.deepEqual(groupCheckIns(items), [
    {
      kind: 'check-in',
      firstAt: '2026-09-27T10:03:00Z',
      lastAt: '2026-09-27T10:02:00Z',
      count: 2,
    },
    {
      kind: 'enrollment',
      firstAt: '2026-09-27T10:01:00Z',
      lastAt: '2026-09-27T10:01:00Z',
      count: 1,
    },
    {
      kind: 'check-in',
      firstAt: '2026-09-27T10:00:00Z',
      lastAt: '2026-09-27T10:00:00Z',
      count: 1,
    },
  ])
})

test('a descending group presents its range from earliest to latest', () => {
  assert.deepEqual(
    chronologicalRange('2026-09-27T10:03:00Z', '2026-09-27T10:02:00Z'),
    ['2026-09-27T10:02:00Z', '2026-09-27T10:03:00Z'],
  )
})

test('a failed preview says what to do about a tap the Mac has not added', () => {
  assert.match(
    outcomeHint('prediction-unavailable-or-ambiguous'),
    /tap this Mac has not added.*published Brewfile/,
  )
  assert.equal(
    outcomeHint('prediction-unavailable-or-ambiguous', 'linux'),
    'Homebrew could not preview the change. Check the formula and its tap in the Linux inventory and effective policy.',
  )
  assert.equal(outcomeHint('executed-contained'), null)
})

test('a refused app cask on a Mac points at who installed the app, and other hints stay', () => {
  const outcome = 'prediction-unavailable-or-ambiguous'
  const cask = outcomeHint(outcome, 'macos', 'cask')
  assert.match(
    cask,
    /may not belong to the managed Homebrew account.*unchanged.*own updater.*device management/,
  )
  assert.doesNotMatch(cask, /tap|formula/i)
  assert.equal(
    outcomeHint(outcome, 'macos', 'formula'),
    'Homebrew could not preview the change. One cause is a formula from a tap this Mac has not added: allow the tap in policy or list it in a published Brewfile for this Mac, then try again.',
  )
  assert.equal(
    outcomeHint(outcome, 'linux', 'formula'),
    'Homebrew could not preview the change. Check the formula and its tap in the Linux inventory and effective policy.',
  )
  assert.equal(outcomeHint('executed-contained', 'macos', 'cask'), null)
})
