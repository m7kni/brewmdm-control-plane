import assert from 'node:assert/strict'
import test from 'node:test'
import {
  appendBrewfileRow,
  editBrewfileRow,
  parseBrewfileRows,
  removeBrewfileRow,
} from './brewfile-source.ts'

test('row edits splice only owned tokens and preserve every untouched byte', () => {
  const source =
    '# heading\r\n\r\n  cask   \'first\' , greedy: true # keep\r\nbrew "second"  # tail\r\ntap "org/tap"\r\n'
  const rows = parseBrewfileRows(source)
  assert.deepEqual(
    rows.map(({ kind, value }) => ({ kind, value })),
    [
      { kind: 'cask', value: 'first' },
      { kind: 'brew', value: 'second' },
      { kind: 'tap', value: 'org/tap' },
    ],
  )
  const edited = editBrewfileRow(source, rows[1], 'cask', 'changed')
  assert.equal(
    edited,
    '# heading\r\n\r\n  cask   \'first\' , greedy: true # keep\r\ncask "changed"  # tail\r\ntap "org/tap"\r\n',
  )
  assert.equal(editBrewfileRow(source, rows[0], 'cask', 'first'), source)
  assert.equal(
    removeBrewfileRow(source, rows[1]),
    '# heading\r\n\r\n  cask   \'first\' , greedy: true # keep\r\ntap "org/tap"\r\n',
  )
  assert.equal(
    appendBrewfileRow(source, 'brew', 'last'),
    `${source}brew "last"\r\n`,
  )
})

test('an empty quoted draft row can be completed visually', () => {
  const source = '# draft\nbrew ""\n'
  const row = parseBrewfileRows(source)[0]
  assert.equal(
    editBrewfileRow(source, row, 'brew', 'git'),
    '# draft\nbrew "git"\n',
  )
})
