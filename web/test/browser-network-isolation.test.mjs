// The browser isolation (web/e2e/fixtures/browser-network-isolation.ts) is a reliability
// aid that must fail open, and it must reach the browser and nothing else. Both need a
// browser this test launches by hand, which the Playwright e2e specs may not do (every
// spec gets its page from the console-test fixture), so they are proved here, with Chromium
// started directly. What a console page sees through the fixture is checked by
// web/e2e/browser-network-isolation.spec.ts.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test } from 'node:test'

import { chromium } from '@playwright/test'

// @ts-expect-error TS5097 -- Node's direct TypeScript runner needs the source extension.
import {
  launchOptionsFor,
  prepareIsolation,
} from '../e2e/fixtures/browser-network-isolation.ts'

const source = fileURLToPath(
  new URL('../e2e/fixtures/no-netlink-membership.c', import.meta.url),
)
const linux = process.platform === 'linux'
const limit = { timeout: 120_000 }

function withTemporaryDirectory(body) {
  return async () => {
    const dir = mkdtempSync(join(tmpdir(), 'isolation-'))
    try {
      await body(dir)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
}

function options(dir, compiler, cacheDir = join(dir, 'cache')) {
  return {
    mode: 'auto',
    platform: 'linux',
    compiler,
    sourcePath: source,
    cacheDir,
  }
}

async function launchesWithoutThePreload(result) {
  assert.equal(result.path, undefined)
  assert.match(
    result.warning ?? '',
    /not isolated.*Running without the preload/,
  )
  assert.deepEqual(launchOptionsFor(result.path), {})
  const browser = await chromium.launch(launchOptionsFor(result.path))
  try {
    const page = await browser.newPage()
    await page.goto('about:blank')
    assert.equal(page.url(), 'about:blank')
  } finally {
    await browser.close()
  }
}

// Each way the library can be unavailable, from a compiler that is not there to a library
// the dynamic loader refuses, ends the same: no library, one warning, and a browser that
// launches with the launch options the suite would then use.
test(
  'with no compiler the suite still launches its browser, without the preload, after one warning',
  { ...limit, skip: !linux },
  withTemporaryDirectory(async (dir) => {
    await launchesWithoutThePreload(
      prepareIsolation(options(dir, '/nonexistent/compiler/cc')),
    )
  }),
)

test(
  'with a compiler that fails the suite still launches its browser, without the preload, after one warning',
  { ...limit, skip: !linux },
  withTemporaryDirectory(async (dir) => {
    await launchesWithoutThePreload(
      prepareIsolation(options(dir, '/bin/false')),
    )
  }),
)

test(
  'with a library the loader refuses the suite still launches its browser, without the preload, after one warning',
  { ...limit, skip: !linux },
  withTemporaryDirectory(async (dir) => {
    const fake = join(dir, 'fake-cc')
    writeFileSync(
      fake,
      '#!/bin/sh\nwhile [ "$1" != -o ]; do shift; done\necho not-a-library > "$2"\n',
    )
    chmodSync(fake, 0o755)
    await launchesWithoutThePreload(prepareIsolation(options(dir, fake)))
  }),
)

test(
  'with a cache that cannot be written the suite still launches its browser, without the preload, after one warning',
  { ...limit, skip: !linux },
  withTemporaryDirectory(async (dir) => {
    // A path below a regular file cannot be created, whoever runs the suite.
    const blocker = join(dir, 'a-file')
    writeFileSync(blocker, '')
    await launchesWithoutThePreload(
      prepareIsolation(options(dir, '/bin/false', join(blocker, 'cache'))),
    )
  }),
)

test(
  'the explicit opt-out gives no library and no warning',
  { skip: !linux },
  withTemporaryDirectory((dir) => {
    assert.deepEqual(
      prepareIsolation({
        ...options(dir, '/nonexistent/compiler/cc'),
        mode: 'off',
      }),
      {},
    )
  }),
)

test('another platform gets no library and no warning', () => {
  assert.deepEqual(
    prepareIsolation({
      mode: 'auto',
      platform: 'darwin',
      compiler: '/nonexistent/compiler/cc',
      sourcePath: source,
      cacheDir: '/nonexistent/cache',
    }),
    {},
  )
})

function processes() {
  const found = []
  for (const entry of readdirSync('/proc')) {
    if (!/^[0-9]+$/.test(entry)) continue
    try {
      const stat = readFileSync(`/proc/${entry}/stat`, 'utf8')
      // The command name is parenthesised and may hold spaces; the parent is the
      // second field after it.
      const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
      found.push({
        pid: Number(entry),
        parent: Number(fields[1]),
        exe: readlinkSync(`/proc/${entry}/exe`),
      })
    } catch {
      // The process ended, or is not ours to read.
    }
  }
  return found
}

function descendantsOf(root, all) {
  const owned = new Set([root])
  let grew = true
  while (grew) {
    grew = false
    for (const candidate of all)
      if (!owned.has(candidate.pid) && owned.has(candidate.parent)) {
        owned.add(candidate.pid)
        grew = true
      }
  }
  return all.filter(
    (candidate) => candidate.pid !== root && owned.has(candidate.pid),
  )
}

const isBrowser = (candidate) =>
  /chrom|headless_shell/i.test(candidate.exe) &&
  !/crashpad/i.test(candidate.exe)

const maps = (pid) => readFileSync(`/proc/${pid}/maps`, 'utf8')

// The launch options carry the library to the browser alone: this test runner (the
// stand-in for the Playwright runner and the web server it starts) and a process started
// with the ordinary environment never map it.
test(
  'the preload reaches every Chromium process and nothing else',
  { ...limit, skip: !linux },
  withTemporaryDirectory(async (dir) => {
    const built = prepareIsolation(
      options(dir, process.env.CC ?? 'cc', join(dir, 'cache')),
    )
    if (built.path === undefined) {
      console.warn(built.warning)
      return // No compiler on this host: the fail-open path above is what runs.
    }
    const library = built.path
    const browser = await chromium.launch(launchOptionsFor(library))
    try {
      const page = await browser.newPage()
      await page.goto('about:blank')
      const browsers = descendantsOf(process.pid, processes()).filter(isBrowser)
      assert.ok(
        browsers.length > 0,
        'no Chromium process found under this runner',
      )
      assert.deepEqual(
        browsers
          .filter((candidate) => !maps(candidate.pid).includes(library))
          .map((candidate) => `${candidate.pid} ${candidate.exe}`),
        [],
        'Chromium processes without the isolation library mapped',
      )
      assert.ok(
        !maps(process.pid).includes(library),
        'the test runner has the isolation library mapped',
      )
      const sibling = spawnSync('/bin/sh', ['-c', 'cat /proc/self/maps'], {
        encoding: 'utf8',
      })
      assert.ok(
        !sibling.stdout.includes(library),
        'a process started with the ordinary environment has the library mapped',
      )
    } finally {
      await browser.close()
    }
  }),
)

// A browser launched without the preload fails its requests whenever a container starts or
// stops beside the suite, and a lost module leaves the page blank.
test('every browser a test launches is kept from host network changes', () => {
  const root = fileURLToPath(new URL('..', import.meta.url))
  const bare = []
  for (const tree of ['src', 'test']) {
    for (const file of readdirSync(join(root, tree), { recursive: true })) {
      // This file launches both ways on purpose.
      if (!/\.test\.(mjs|ts)$/.test(file)) continue
      if (file.endsWith('browser-network-isolation.test.mjs')) continue
      const text = readFileSync(join(root, tree, file), 'utf8')
      const launches = text.match(/chromium\.launch\w*\(/g)?.length ?? 0
      const isolated = text.match(/browserLaunchOptions\(\)/g)?.length ?? 0
      if (launches > isolated) bare.push(`${tree}/${file}`)
    }
  }
  assert.deepEqual(bare, [])
})
