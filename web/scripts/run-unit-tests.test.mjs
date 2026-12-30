import assert from 'node:assert/strict'
import {
  copyFileSync,
  mkdtempSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  rmSync,
} from 'node:fs'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  balanceTests,
  browserTestConcurrency,
  discoverTests,
  partitionTests,
  warmViteDepsCache,
} from './run-unit-tests.mjs'

test('partitionTests separates browser and listening tests into serial pass', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'unit-partition-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src'), { recursive: true })
  mkdirSync(join(root, 'test'), { recursive: true })
  writeFileSync(join(root, 'test', 'p1-wire-server.test.mjs'), '')
  writeFileSync(
    join(root, 'src', 'pure.test.mjs'),
    "import { createServer } from 'vite'\nconst preview = () => {}\n",
  )
  writeFileSync(
    join(root, 'src', 'browser.test.mjs'),
    "import { chromium } from '@playwright/test'\n",
  )
  writeFileSync(join(root, 'src', 'listen.test.mjs'), 'await server.listen()\n')
  writeFileSync(
    join(root, 'src', 'preview.test.mjs'),
    "import { preview } from 'vite'\n",
  )
  const files = discoverTests(root, {})
  assert.deepEqual(partitionTests(root, files), {
    parallel: ['src/pure.test.mjs'],
    serial: [
      'src/browser.test.mjs',
      'src/listen.test.mjs',
      'src/preview.test.mjs',
    ],
  })
})

test('discovers nested tests and rejects unsupported kinds and stale exclusions', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'unit-discovery-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'src', 'nested'), { recursive: true })
  writeFileSync(join(root, 'src', 'nested', 'new.test.mjs'), '')
  assert.deepEqual(discoverTests(root, {}), ['src/nested/new.test.mjs'])
  assert.throws(
    () => discoverTests(root, { 'missing.test.mjs': 'other recipe' }),
    /missing\.test\.mjs/,
  )
  writeFileSync(join(root, 'src', 'nested', 'bad.test.tsx'), '')
  assert.throws(() => discoverTests(root, {}), /bad\.test\.tsx/)
})

test('CLI preflight rejects unsupported files', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'unit-cli-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  mkdirSync(join(root, 'test'))
  copyFileSync(
    fileURLToPath(new URL('./run-unit-tests.mjs', import.meta.url)),
    join(root, 'scripts', 'run-unit-tests.mjs'),
  )
  for (const name of ['p1-wire-server', 'example']) {
    writeFileSync(join(root, 'test', `${name}.test.mjs`), '')
  }
  const run = () =>
    spawnSync(
      process.execPath,
      [join(root, 'scripts', 'run-unit-tests.mjs'), '--list'],
      { encoding: 'utf8' },
    )
  assert.equal(run().status, 0)
  writeFileSync(join(root, 'test', 'bad.test.tsx'), '')
  const result = run()
  assert.notEqual(result.status, 0)
  assert.match(result.stderr, /bad\.test\.tsx/)
})

test('long browser files share the load with the bundle and unmeasured files still run', () => {
  const files = ['a', 'b', 'c', 'd', 'new']
  const shards = balanceTests(files, [20, 0, 0], {
    a: 10,
    b: 15,
    c: 30,
    d: 45,
    removed: 90,
  })
  assert.deepEqual(shards.flat().sort(), files)
  assert.deepEqual(
    shards.map((shard) => shard.filter((file) => file !== 'new')),
    [['b'], ['d'], ['c', 'a']],
  )
})

test('the three CI shards run every discovered file once, including the wire server', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'unit-shards-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  mkdirSync(join(root, 'test'))
  const script = join(root, 'scripts', 'run-unit-tests.mjs')
  copyFileSync(
    fileURLToPath(new URL('./run-unit-tests.mjs', import.meta.url)),
    script,
  )
  const names = ['p1-wire-server', 'a', 'b', 'c', 'd', 'e', 'f', 'g']
  for (const [i, name] of names.entries()) {
    writeFileSync(
      join(root, 'test', `${name}.test.mjs`),
      `// ${i > 4 ? 'chromium' : 'ordinary'}
import { appendFileSync } from 'node:fs'
appendFileSync('ran', '${name}\\n')
`,
    )
  }
  const run = (shard) =>
    spawnSync(process.execPath, [script, `--shard=${shard}`], {
      env: { ...process.env, NODE_TEST_CONTEXT: undefined },
      encoding: 'utf8',
    })
  for (const shard of ['0/3', '4/3', '2/0', '2', '1/3extra']) {
    assert.notEqual(run(shard).status, 0)
  }
  for (const shard of ['1/3', '2/3', '3/3']) {
    const result = run(shard)
    assert.equal(result.status, 0, result.stdout + result.stderr)
  }
  assert.deepEqual(
    readFileSync(join(root, 'ran'), 'utf8').trim().split('\n').sort(),
    names.sort(),
  )
})

test('Vite test config disables WebSocket and HMR so parallel unit tests do not collide on port 24678', async (t) => {
  const cacheRoot = mkdtempSync(join(tmpdir(), 'unit-vite-hmr-'))
  t.after(() => rmSync(cacheRoot, { recursive: true, force: true }))
  const webRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
  const probe = spawnSync(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `
        import { createServer } from 'vite'
        const [first, second] = await Promise.all([
          createServer({ appType: 'custom', server: { middlewareMode: true } }),
          createServer({ appType: 'custom', server: { middlewareMode: true } }),
        ])
        if (first.config.server.ws !== false || second.config.server.ws !== false) {
          console.error('expected server.ws to be false', first.config.server.ws, second.config.server.ws)
          process.exit(1)
        }
        await Promise.all([first.close(), second.close()])
      `,
    ],
    {
      cwd: webRoot,
      env: { ...process.env, BREWMDM_VITE_TEST_CACHE_ROOT: cacheRoot },
      encoding: 'utf8',
    },
  )
  assert.equal(probe.status, 0, probe.stderr)
  assert.doesNotMatch(
    probe.stdout + probe.stderr,
    /Port 24678 is already in use/,
  )
})

test('a failing parallel test still lets the serial tests run and report', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'unit-run-all-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  mkdirSync(join(root, 'scripts'))
  mkdirSync(join(root, 'test'))
  mkdirSync(join(root, 'src'))
  copyFileSync(
    fileURLToPath(new URL('./run-unit-tests.mjs', import.meta.url)),
    join(root, 'scripts', 'run-unit-tests.mjs'),
  )
  writeFileSync(join(root, 'test', 'p1-wire-server.test.mjs'), '')
  writeFileSync(
    join(root, 'src', 'parallel-fails.test.mjs'),
    "import { test } from 'node:test'\ntest('deliberate parallel failure', () => {\n  throw new Error('deliberate parallel failure')\n})\n",
  )
  writeFileSync(
    join(root, 'src', 'serial-reports.test.mjs'),
    "// serial because it names chromium\nimport { test } from 'node:test'\ntest('serial test ran after the parallel failure', () => {})\n",
  )
  const result = spawnSync(
    process.execPath,
    [join(root, 'scripts', 'run-unit-tests.mjs')],
    {
      encoding: 'utf8',
      env: { ...process.env, NODE_TEST_CONTEXT: undefined },
    },
  )
  assert.notEqual(result.status, 0)
  assert.match(result.stdout, /deliberate parallel failure/)
  assert.match(result.stdout, /serial test ran after the parallel failure/)
})

test('browserTestConcurrency scales with host parallelism within [2, 4]', () => {
  assert.equal(browserTestConcurrency(1), 2)
  assert.equal(browserTestConcurrency(2), 2)
  assert.equal(browserTestConcurrency(4), 2)
  assert.equal(browserTestConcurrency(6), 3)
  assert.equal(browserTestConcurrency(8), 4)
  assert.equal(browserTestConcurrency(12), 4)
})

test(
  'Vite test config seeds per-PID cacheDir from BREWMDM_VITE_TEST_CACHE_SEED without re-bundling deps',
  { timeout: 60_000 },
  async (t) => {
    const cacheRoot = mkdtempSync(join(tmpdir(), 'unit-vite-seed-'))
    t.after(() => rmSync(cacheRoot, { recursive: true, force: true }))
    const webRoot = resolve(fileURLToPath(new URL('..', import.meta.url)))
    const seed = await warmViteDepsCache(webRoot, cacheRoot)
    assert.ok(seed, 'expected warmViteDepsCache to produce a seeded deps dir')

    const probe = spawnSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        `
          import { existsSync } from 'node:fs'
          import { join } from 'node:path'
          import { createServer } from 'vite'
          const server = await createServer({
            server: { host: '127.0.0.1', port: 0, ws: false },
          })
          try {
            await server.listen()
            const expectedCacheDir = join(
              process.env.BREWMDM_VITE_TEST_CACHE_ROOT,
              String(process.pid),
            )
            if (server.config.cacheDir !== expectedCacheDir) {
              console.error('unexpected cacheDir', server.config.cacheDir, expectedCacheDir)
              process.exit(1)
            }
            if (!existsSync(join(expectedCacheDir, 'deps', '_metadata.json'))) {
              console.error('missing seeded _metadata.json in per-PID cacheDir')
              process.exit(1)
            }
            const port = server.httpServer.address().port
            const res = await fetch('http://127.0.0.1:' + port + '/src/main.tsx')
            if (!res.ok) {
              console.error('unexpected status', res.status)
              process.exit(1)
            }
            await server.waitForRequestsIdle()
          } finally {
            await server.close()
          }
        `,
      ],
      {
        cwd: webRoot,
        env: {
          ...process.env,
          BREWMDM_VITE_TEST_CACHE_ROOT: cacheRoot,
          BREWMDM_VITE_TEST_CACHE_SEED: seed,
        },
        encoding: 'utf8',
      },
    )
    assert.equal(probe.status, 0, probe.stderr)
    assert.doesNotMatch(
      probe.stdout + probe.stderr,
      /bundling dependencies|Re-optimizing dependencies/i,
    )
  },
)
