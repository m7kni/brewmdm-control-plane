import assert from 'node:assert/strict'
import test from 'node:test'
import { exactKeys, record } from './wire-json.ts'

test('record accepts non-array objects and rejects null, arrays and primitives', () => {
  assert.equal(record({}), true)
  assert.equal(record({ key: 'value' }), true)
  assert.equal(record(Object.create(null)), true)

  for (const invalid of [null, undefined, [], ['a'], 'text', 0, 42, true]) {
    assert.equal(record(invalid), false)
  }
})

test('exactKeys accepts objects with the exact own keys and rejects mismatches', () => {
  assert.equal(exactKeys({}, []), true)
  assert.equal(exactKeys({ a: 1, b: undefined }, ['a', 'b']), true)

  const nullProto = Object.assign(Object.create(null), { id: '1' })
  assert.equal(exactKeys(nullProto, ['id']), true)

  assert.equal(exactKeys(null, []), false)
  assert.equal(exactKeys([], []), false)
  assert.equal(exactKeys({ a: 1 }, ['a', 'b']), false)
  assert.equal(exactKeys({ a: 1, b: 2 }, ['a']), false)
  assert.equal(exactKeys({ a: 1, c: 2 }, ['a', 'b']), false)

  const inherited = Object.create({ a: 1 })
  assert.equal(exactKeys(inherited, ['a']), false)
  assert.equal(exactKeys({ a: 1 }, ['toString']), false)
})
