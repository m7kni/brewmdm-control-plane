import assert from 'node:assert/strict'
import test from 'node:test'
import {
  clearSessionEndHint,
  csrfCookiePresent,
  inferSessionEnd,
  readSessionEndHint,
  sessionEndHintKey,
  sessionEndNotice,
  writeSessionEndHint,
} from './session-end.ts'

function memoryStorage() {
  const values = new Map()
  return {
    getItem: (key) => (values.has(key) ? values.get(key) : null),
    setItem: (key, value) => values.set(key, String(value)),
    removeItem: (key) => values.delete(key),
    values,
  }
}

const hint = { absoluteExpiresAt: '2026-11-29T12:00:00Z' }
const beforeAbsolute = Date.parse('2026-11-29T11:00:00Z')
const afterAbsolute = Date.parse('2026-11-29T12:00:01Z')

test('AC2 of issue 1567: the server reason wins over anything the browser can infer', () => {
  for (const serverReason of ['idle-timeout', 'absolute-lifetime']) {
    assert.equal(
      inferSessionEnd({
        serverReason,
        hint: null,
        csrfCookiePresent: true,
        now: beforeAbsolute,
      }),
      serverReason,
    )
  }
})

test('AC2 of issue 1567: a session that vanished with its cookies timed out, or reached its absolute end', () => {
  assert.equal(
    inferSessionEnd({
      serverReason: null,
      hint,
      csrfCookiePresent: false,
      now: beforeAbsolute,
    }),
    'timed-out',
  )
  assert.equal(
    inferSessionEnd({
      serverReason: null,
      hint,
      csrfCookiePresent: false,
      now: afterAbsolute,
    }),
    'absolute-lifetime',
  )
})

test('no reason is claimed without evidence that the session ended on its own', () => {
  // Cookies still held: revoked or otherwise ended, not timed out.
  assert.equal(
    inferSessionEnd({
      serverReason: null,
      hint,
      csrfCookiePresent: true,
      now: afterAbsolute,
    }),
    null,
  )
  // Never signed in with live cookies in this browser.
  assert.equal(
    inferSessionEnd({
      serverReason: null,
      hint: null,
      csrfCookiePresent: false,
      now: afterAbsolute,
    }),
    null,
  )
})

test('each reason has its own sign-in message', () => {
  assert.match(sessionEndNotice('idle-timeout'), /inactive for too long/)
  // Lapsed cookies do not prove inactivity: activity does not renew them.
  assert.match(sessionEndNotice('timed-out'), /timed out/)
  assert.doesNotMatch(sessionEndNotice('timed-out'), /inactive/)
  assert.match(sessionEndNotice('absolute-lifetime'), /maximum length/)
  assert.notEqual(
    sessionEndNotice('idle-timeout'),
    sessionEndNotice('absolute-lifetime'),
  )
})

test('the hint holds only the absolute end and refuses anything else', () => {
  const storage = memoryStorage()
  assert.equal(readSessionEndHint(storage), null)
  writeSessionEndHint(storage, hint)
  assert.deepEqual(JSON.parse(storage.values.get(sessionEndHintKey)), hint)
  assert.deepEqual(readSessionEndHint(storage), hint)
  clearSessionEndHint(storage)
  assert.equal(readSessionEndHint(storage), null)
  for (const raw of [
    'not json',
    '[]',
    '{}',
    '{"absoluteExpiresAt":"soon"}',
    '{"absoluteExpiresAt":"2026-11-29T12:00:00Z","token":"x"}',
  ]) {
    storage.setItem(sessionEndHintKey, raw)
    assert.equal(readSessionEndHint(storage), null, raw)
  }
  assert.equal(readSessionEndHint(null), null)
})

test('the CSRF cookie is detected by exact name and a non-empty value', () => {
  assert.equal(csrfCookiePresent('a=1; __Host-brewmdm-csrf=abc'), true)
  assert.equal(csrfCookiePresent('__Host-brewmdm-csrf='), false)
  assert.equal(csrfCookiePresent('x__Host-brewmdm-csrf=abc'), false)
  assert.equal(csrfCookiePresent(''), false)
})
