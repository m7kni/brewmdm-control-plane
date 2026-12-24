// Reading another process's memory map races with that process ending: with two Playwright
// workers, one worker's renderer can exit while the other inspects it. The reader must treat
// a process that is gone, or that has no map left, as absent (web/e2e/fixtures/process-maps.ts),
// and must not hide a real library mapping.
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import { mapsOf } from '../e2e/fixtures/process-maps.ts'

function withProcRoot(body) {
  return async () => {
    const root = mkdtempSync(join(tmpdir(), 'proc-maps-'))
    try {
      await body(root)
    } finally {
      rmSync(root, { recursive: true, force: true })
    }
  }
}

test(
  'a process with a memory map gives its text',
  withProcRoot((root) => {
    mkdirSync(join(root, '41'))
    writeFileSync(
      join(root, '41', 'maps'),
      '7f00-7f01 r-xp 0 0 0 /cache/lib.so\n',
    )
    assert.match(mapsOf(41, root) ?? '', /\/cache\/lib\.so/)
  }),
)

test(
  'a process that ended between listing and reading is absent, not an error',
  withProcRoot((root) => {
    assert.equal(mapsOf(42, root), undefined)
  }),
)

test(
  'a process that is exiting and shows an empty map is absent',
  withProcRoot((root) => {
    mkdirSync(join(root, '43'))
    writeFileSync(join(root, '43', 'maps'), '')
    assert.equal(mapsOf(43, root), undefined)
  }),
)

test(
  'a fault other than the process ending is still raised',
  withProcRoot((root) => {
    // A directory where the map file should be: EISDIR, not a vanished process.
    mkdirSync(join(root, '44', 'maps'), { recursive: true })
    assert.throws(() => mapsOf(44, root), { code: 'EISDIR' })
  }),
)
