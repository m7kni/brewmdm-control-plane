import assert from 'node:assert/strict'
import test from 'node:test'
import {
  publishSecretRevealSession,
  secretRevealSessionLive,
} from '../src/lib/secret-reveal-gate.ts'

for (const field of ['idleExpiresAt', 'absoluteExpiresAt']) {
  test(`the reveal gate refuses an impossible calendar date in ${field}`, (t) => {
    t.mock.method(Date, 'now', () => Date.UTC(2026, 1, 28))
    t.after(() => publishSecretRevealSession(null))
    const session = {
      idleExpiresAt: '2026-03-01T00:00:00Z',
      absoluteExpiresAt: '2026-03-04T00:00:00Z',
    }
    publishSecretRevealSession(session)
    assert.equal(secretRevealSessionLive(), true)
    // Date.parse can normalise this into March, when both deadlines look live.
    publishSecretRevealSession({ ...session, [field]: '2026-02-31T03:34:00Z' })
    assert.equal(secretRevealSessionLive(), false)
  })
}

test('the reveal gate accepts a UTC leap day and expires at millisecond precision', (t) => {
  const second = Date.UTC(2028, 1, 29, 3, 34, 0)
  let now = second - 1
  t.mock.method(Date, 'now', () => now)
  t.after(() => publishSecretRevealSession(null))
  for (const [fraction, millis] of [
    ['', 0],
    ['.1', 100],
    ['.123456789', 123],
  ]) {
    now = second + millis - 1
    publishSecretRevealSession({
      idleExpiresAt: `2028-02-29T03:34:00${fraction}Z`,
      absoluteExpiresAt: '2028-03-01T00:00:00Z',
    })
    assert.equal(secretRevealSessionLive(), true, fraction)
    now++
    assert.equal(secretRevealSessionLive(), false, fraction)
  }
})
