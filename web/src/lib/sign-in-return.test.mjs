import assert from 'node:assert/strict'
import test from 'node:test'

import {
  rememberSignInReturn,
  signInReturnKey,
  takeSignInReturn,
} from './sign-in-return.ts'

function storage(initial) {
  const values = new Map(
    initial === undefined ? [] : [[signInReturnKey, initial]],
  )
  return {
    values,
    getItem: (key) => values.get(key) ?? null,
    setItem: (key, value) => void values.set(key, value),
    removeItem: (key) => void values.delete(key),
  }
}

const known = (pathname) =>
  pathname === '/' ||
  pathname === '/devices' ||
  pathname.startsWith('/devices/')

test('a deep link survives one trip to the identity provider, query included', () => {
  const kept = storage()
  rememberSignInReturn(
    kept,
    { pathname: '/devices/groups', search: '?tab=rules', hash: '#secret' },
    known,
  )
  assert.equal(kept.values.get(signInReturnKey), '/devices/groups?tab=rules')
  assert.equal(takeSignInReturn(kept, known), '/devices/groups?tab=rules')
  assert.equal(takeSignInReturn(kept, known), null)
})

test('a store that cannot keep the address never stops a sign-in and leaves no earlier one', () => {
  // A full store refuses the write and still reads and removes.
  const full = {
    ...storage('/devices/groups'),
    setItem() {
      throw new DOMException('full', 'QuotaExceededError')
    },
  }
  rememberSignInReturn(full, { pathname: '/devices', search: '' }, known)
  assert.equal(takeSignInReturn(full, known), null)

  // A refusing store throws for everything, whatever page the sign-in is from.
  const refuse = () => {
    throw new DOMException('refused', 'SecurityError')
  }
  const refusing = { getItem: refuse, setItem: refuse, removeItem: refuse }
  for (const pathname of ['/devices', '/'])
    rememberSignInReturn(refusing, { pathname, search: '' }, known)
  assert.equal(takeSignInReturn(refusing, known), null)
})

test('an address that cannot be forgotten is not returned to', () => {
  const kept = {
    ...storage('/devices'),
    removeItem() {
      throw new DOMException('refused', 'SecurityError')
    },
  }
  assert.equal(takeSignInReturn(kept, known), null)
})

test('a sign-in from the root or an unknown path forgets an earlier address', () => {
  for (const pathname of ['/', '/email/confirm', '/nowhere']) {
    const kept = storage('/devices')
    rememberSignInReturn(kept, { pathname, search: '' }, known)
    assert.equal(kept.values.size, 0, pathname)
  }
})

test('only a console path of this origin is ever returned to', () => {
  for (const target of [
    '//devices',
    '/\\devices',
    '/devices\\..\\x',
    'https://elsewhere.example.test/devices',
    'javascript:alert(1)',
    '/devices#recovery-token=x',
    // The path is known here: only the pattern refuses the fragment.
    '/devices?tab=rules#recovery-token=x',
    '/unknown',
    '/',
    '',
  ]) {
    const kept = storage(target)
    assert.equal(takeSignInReturn(kept, known), null, target)
    assert.equal(kept.values.size, 0, target)
  }
  // Even if every path were known, another origin is refused.
  for (const target of [
    '//devices',
    '/\\devices',
    'https://elsewhere.example.test/',
  ])
    assert.equal(
      takeSignInReturn(storage(target), () => true),
      null,
      target,
    )
})

test('a browser without tab storage signs in without a return address', () => {
  rememberSignInReturn(null, { pathname: '/devices', search: '' }, known)
  assert.equal(takeSignInReturn(null, known), null)
})
