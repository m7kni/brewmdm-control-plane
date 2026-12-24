import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'

import {
  downloadBlob,
  downloadCSV,
  downloadRevokeDelayMs,
} from '../src/lib/download.ts'

function withBrowserDouble(run: (calls: unknown[], link: any) => void) {
  const calls: unknown[] = []
  const link: any = {
    style: {},
    click() {
      calls.push('click')
    },
    remove() {
      calls.push('remove')
    },
  }
  const prior = {
    document: globalThis.document,
    window: globalThis.window,
    create: URL.createObjectURL,
    revoke: URL.revokeObjectURL,
  }
  const timers: Array<() => void> = []
  Object.assign(globalThis, {
    document: {
      createElement: () => link,
      body: {
        appendChild(value: unknown) {
          assert.equal(value, link)
          calls.push('append')
        },
      },
    },
    window: {
      setTimeout(callback: () => void, delay: number) {
        calls.push(['delay', delay])
        timers.push(callback)
      },
    },
  })
  URL.createObjectURL = () => 'blob:download'
  URL.revokeObjectURL = (value) => calls.push(['revoke', value])
  try {
    run(calls, link)
    // Nothing has been revoked yet: the revoke waits for the timer.
    assert.equal(
      calls.some((call) => Array.isArray(call) && call[0] === 'revoke'),
      false,
      'object URL must not be revoked in the same tick as the click',
    )
    for (const timer of timers) timer()
  } finally {
    Object.assign(globalThis, {
      document: prior.document,
      window: prior.window,
    })
    URL.createObjectURL = prior.create
    URL.revokeObjectURL = prior.revoke
  }
  return calls
}

test('downloadBlob revokes the object URL only after the click, deferred', () => {
  let link: any
  const calls = withBrowserDouble((_calls, l) => {
    link = l
    downloadBlob(new Blob(['x']), 'file.csv')
  })
  assert.deepEqual(calls, [
    'append',
    'click',
    'remove',
    ['delay', downloadRevokeDelayMs],
    ['revoke', 'blob:download'],
  ])
  assert.equal(link.download, 'file.csv')
  assert.equal(link.href, 'blob:download')
})

test('downloadCSV keeps the CSV media type and filename', () => {
  let blob: Blob | undefined
  let link: any
  withBrowserDouble((_calls, l) => {
    link = l
    URL.createObjectURL = (value) => {
      blob = value as Blob
      return 'blob:download'
    }
    downloadCSV('visible.csv', 'a,b\r\n')
  })
  assert.equal(blob?.type, 'text/csv;charset=utf-8')
  assert.equal(link.download, 'visible.csv')
})

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: { port: 24_681 } },
})
const { downloadVisiblePageCSV } = await server.ssrLoadModule(
  '/src/features/fleet/fleet-surface-contracts.tsx',
)
const { downloadVisibleCSV } = await server.ssrLoadModule(
  '/src/features/packages/software-surface.tsx',
)
await server.close()

for (const [name, download] of [
  ['fleet downloadVisiblePageCSV', downloadVisiblePageCSV],
  ['packages downloadVisibleCSV', downloadVisibleCSV],
] as const) {
  test(`${name} defers the object URL revoke past the click`, () => {
    let link: any
    const calls = withBrowserDouble((_calls, l) => {
      link = l
      download('visible.csv', 'a,b\r\n')
    })
    assert.equal(calls.indexOf('click') < calls.findIndex(Array.isArray), true)
    assert.deepEqual(calls.at(-1), ['revoke', 'blob:download'])
    assert.equal(link.download, 'visible.csv')
  })
}

function sourceFiles(dir: string): string[] {
  return readdirSync(dir).flatMap((entry) => {
    const path = join(dir, entry)
    if (statSync(path).isDirectory()) return sourceFiles(path)
    return /\.(ts|tsx)$/u.test(entry) ? [path] : []
  })
}

test('no web source revokes an object URL in the same tick as its click', () => {
  const offenders: string[] = []
  for (const file of sourceFiles(new URL('../src', import.meta.url).pathname)) {
    readFileSync(file, 'utf8')
      .split('\n')
      .forEach((line, index) => {
        if (
          line.includes('URL.revokeObjectURL(') &&
          !/setTimeout\(\(\) => URL\.revokeObjectURL\(/u.test(line)
        ) {
          offenders.push(`${file}:${index + 1}`)
        }
      })
  }
  assert.deepEqual(offenders, [])
})
