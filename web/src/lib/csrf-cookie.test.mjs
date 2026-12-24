import assert from 'node:assert/strict'
import test from 'node:test'
import { readCSRFCookie } from './csrf-cookie.ts'

test('reads exactly one non-empty CSRF cookie, without decoding it', () => {
  const read = (source) => readCSRFCookie(source)
  assert.equal(read('a=1; __Host-brewmdm-csrf=token; b=2'), 'token')
  assert.equal(read('__Host-brewmdm-csrf=a%2Fb%'), 'a%2Fb%')
  assert.equal(read(''), null)
  assert.equal(read('__Host-brewmdm-csrf='), null)
  assert.equal(read('x__Host-brewmdm-csrf=token'), null)
  assert.equal(read('__Host-brewmdm-csrf-old=token'), null)
  assert.equal(read('__Host-brewmdm-csrf=one; __Host-brewmdm-csrf=two'), null)
})
