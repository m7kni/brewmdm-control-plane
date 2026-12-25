import limits from '../../../../internal/mdm/enrolmentlife/link-limits.v1.json' with { type: 'json' }
import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const {
  enrolmentExpiryPresets,
  enrolmentInvitation,
  enrolmentLinkState,
  parseEnrolmentLinkPage,
  resolveEnrolmentExpiry,
} = await server.ssrLoadModule('/src/features/add-device/enrolment-links.ts')
const observedAt = '2026-01-01T15:00:00Z'
const current = {
  id: '11111111-1111-4111-8111-111111111111',
  platform: 'iOS',
  expiresAt: '2026-01-02T00:00:00Z',
  maxUses: 2,
  requireSignIn: true,
  uses: 1,
  revokedAt: null,
}

test('management status respects the observed service clock, revocation and exhausted downloads', () => {
  assert.equal(enrolmentLinkState(current, observedAt), 'Active')
  assert.equal(
    enrolmentLinkState({ ...current, expiresAt: observedAt }, observedAt),
    'Expired',
  )
  assert.equal(
    enrolmentLinkState({ ...current, uses: 2 }, observedAt),
    'Used up',
  )
  assert.equal(
    enrolmentLinkState({ ...current, maxUses: null, uses: 10 }, observedAt),
    'Active',
  )
  assert.equal(
    enrolmentLinkState(
      { ...current, revokedAt: observedAt, expiresAt: observedAt },
      observedAt,
    ),
    'Revoked',
  )
})

test('management metadata can be empty or paginated and does not carry a share URL', () => {
  assert.deepEqual(
    parseEnrolmentLinkPage({ items: [], next: null, observedAt }),
    { items: [], next: null, observedAt },
  )
  const input = {
    items: [{ ...current, shareUrl: 'not-management-metadata' }],
    next: current.id,
    observedAt,
  }
  assert.deepEqual(parseEnrolmentLinkPage(input), {
    items: [current],
    next: current.id,
    observedAt,
  })
  assert.throws(
    () =>
      parseEnrolmentLinkPage({ ...input, items: [{ ...current, uses: -1 }] }),
    /invalid enrolment link/i,
  )
  assert.throws(
    () => parseEnrolmentLinkPage({ ...input, observedAt: null }),
    /invalid enrolment link/i,
  )
})

test('invitation text names the device, link, expiry and sign-in, and builds a mailto', () => {
  const url = 'https://mdm.example.test/enrol#link=abc_DEF-1'
  const plain = enrolmentInvitation({ ...current, requireSignIn: false }, url)
  assert.match(
    plain.body,
    /Open this link in Safari on your iPhone or iPad:\nhttps:\/\/mdm\.example\.test\/enrol#link=abc_DEF-1\n/,
  )
  assert.doesNotMatch(plain.body, /work account/)
  const mac = enrolmentInvitation({ ...current, platform: 'macOS' }, url)
  assert.match(mac.subject, /Mac/)
  assert.match(mac.body, /work account/)
  assert.ok(mac.mailto.startsWith('mailto:?subject='))
  assert.ok(mac.mailto.includes(encodeURIComponent(url)))
})

test('expiry presets stay within the 30-day limit and custom expiry requires a future timestamp', () => {
  const now = Date.parse('2026-01-01T15:00:00Z')
  assert.ok(enrolmentExpiryPresets.length >= 3)
  for (const preset of enrolmentExpiryPresets) {
    assert.ok(preset.seconds > 0)
    assert.ok(preset.seconds <= limits.maximumLifetimeSeconds)
    const resolved = resolveEnrolmentExpiry(preset.id, '', now)
    assert.ok(resolved instanceof Date)
    assert.equal(resolved.getTime(), now + preset.seconds * 1000)
  }
  const customFuture = '2026-01-02T15:00:00Z'
  assert.equal(
    resolveEnrolmentExpiry('custom', customFuture, now)?.toISOString(),
    '2026-01-02T15:00:00.000Z',
  )
  assert.equal(
    resolveEnrolmentExpiry('custom', '2026-01-01T15:00:00Z', now),
    null,
  )
  assert.equal(resolveEnrolmentExpiry('custom', '', now), null)
  assert.equal(resolveEnrolmentExpiry('unknown-preset', '', now), null)
})
