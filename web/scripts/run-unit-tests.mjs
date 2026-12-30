import {
  existsSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
} from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnSync } from 'node:child_process'

const exclusions = {}
const serverTest = 'test/p1-wire-server.test.mjs'
const serialPattern =
  /\bchromium\b|@playwright\/test|\.listen\(|import\s*\{[^}]*\bpreview\b[^}]*\}\s*from\s*['"]vite['"]/
const skippedDirectories = new Set([
  'node_modules',
  'e2e',
  'test-results',
  'playwright-report',
])

export function isSerialTestSource(source) {
  return serialPattern.test(source)
}

export function partitionTests(root, files) {
  const parallel = []
  const serial = []
  for (const file of files) {
    if (file === serverTest) continue
    const source = readFileSync(join(root, file), 'utf8')
    if (isSerialTestSource(source)) serial.push(file)
    else parallel.push(file)
  }
  return { parallel, serial }
}

// Rounded seconds for the longer browser files from CI run 52799333334,
// summing named cases. Split walks and viewport cases use run 52813383644.
const browserSeconds = {
  'src/features/audit-export/activity-navigation-browser.test.mjs': 72,
  'src/features/mdm-configuration/delivery-evidence.test.mjs': 68,
  'src/features/mdm-configuration/mdm-configuration.test.mjs': 63,
  'src/app/console-poll.test.mjs': 46,
  'src/features/fleet/ade-browser.test.mjs': 43,
  'src/features/fleet-groups/group-app-removals-browser.test.mjs': 42,
  'src/features/mdm-apps-catalogue/managed-app-provenance.test.mjs': 41,
  'src/features/operations/campaigns-browser.test.mjs': 38,
  'src/app/route-walk-devices-settings.test.mjs': 37,
  'src/app/route-walk-other.test.mjs': 35,
  'src/features/fleet-groups/group-record-controls.test.mjs': 28,
  'src/features/mdm-package-catalogue/catalogue-scripts.test.mjs': 26,
  'src/app/empty-server.test.mjs': 25,
  'src/features/fleet/device-controls-browser.test.mjs': 23,
  'src/app/session-menu.test.mjs': 23,
  'src/features/fleet/linux-day-two.test.mjs': 22,
  'test/standalone-appearance.test.mjs': 22,
  'src/app/page-order-desktop.test.mjs': 24,
  'src/app/page-order-tablet.test.mjs': 22,
  'src/app/page-order-phone.test.mjs': 25,
}

// Schedule long files first, then fill the gaps with shorter or new files.
// Discovery, never the timing table, decides which files run.
export function balanceTests(files, loads, seconds) {
  const shards = loads.map(() => [])
  const weight = (file) => seconds[file] ?? 8
  for (const file of files.toSorted((a, b) => weight(b) - weight(a))) {
    const lightest = loads.indexOf(Math.min(...loads))
    shards[lightest].push(file)
    loads[lightest] += weight(file)
  }
  return shards
}

export function unitTestConcurrency(cpus = availableParallelism()) {
  return Math.min(Math.max(cpus, 2), 8)
}

export function browserTestConcurrency(cpus = availableParallelism()) {
  return Math.min(Math.max(Math.floor(cpus / 2), 2), 4)
}

export async function warmViteDepsCache(root, viteCacheRoot) {
  if (
    !existsSync(join(root, 'vite.config.ts')) ||
    !existsSync(join(root, 'src', 'main.tsx')) ||
    !existsSync(join(root, 'node_modules', 'vite'))
  ) {
    return undefined
  }
  const seedDir = join(viteCacheRoot, 'seed')
  const depsDir = join(seedDir, 'deps')
  const metadataPath = join(depsDir, '_metadata.json')
  const { createServer } = await import('vite')
  const server = await createServer({
    root,
    cacheDir: seedDir,
    logLevel: 'silent',
    server: { host: '127.0.0.1', port: 0, ws: false, hmr: false },
  })
  try {
    await server.listen()
    const address = server.httpServer?.address()
    if (!address || typeof address === 'string') return undefined
    await fetch(`http://127.0.0.1:${address.port}/src/main.tsx`)
    await server.waitForRequestsIdle()
    for (let i = 0; i < 50 && !existsSync(metadataPath); i++) {
      await new Promise((resolveDelay) => setTimeout(resolveDelay, 100))
    }
  } finally {
    await server.close()
  }
  return existsSync(metadataPath) ? depsDir : undefined
}

export function discoverTests(root, excluded = exclusions) {
  const files = []
  const foundExclusions = new Set()
  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name)
      if (entry.isDirectory()) {
        if (
          !skippedDirectories.has(entry.name) &&
          !entry.name.startsWith('.tmp-adherence-')
        )
          walk(path)
      } else if (entry.isFile() && /\.test\.[^.]+$/.test(entry.name)) {
        const name = relative(root, path).split('\\').join('/')
        if (!/\.test\.(mjs|ts)$/.test(name))
          throw new Error(`Unsupported test file: ${name}`)
        if (Object.hasOwn(excluded, name)) foundExclusions.add(name)
        else files.push(name)
      }
    }
  }
  walk(root)
  for (const name of Object.keys(excluded)) {
    if (!foundExclusions.has(name))
      throw new Error(`Missing excluded test file: ${name}`)
  }
  return files.sort()
}

async function main() {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
  const files = discoverTests(root)
  if (!files.includes(serverTest))
    throw new Error(`Missing required test file: ${serverTest}`)
  let { parallel, serial } = partitionTests(root, files)
  if (parallel.length === 0 && serial.length === 0)
    throw new Error('No unit tests found')
  const args = process.argv.slice(2)
  const list = args[0] === '--list'
  if (list) args.shift()
  let runServer = true
  if (args.length !== 0) {
    const shard = /^--shard=([1-9]\d*)\/([1-9]\d*)$/.exec(args[0])
    if (!shard || args.length !== 1)
      throw new Error(
        'Usage: run-unit-tests.mjs [--list] [--shard=INDEX/COUNT]',
      )
    const index = Number(shard[1])
    const count = Number(shard[2])
    if (index > count || count > files.length)
      throw new Error('Invalid test shard')
    parallel = parallel.filter((_, i) => i % count === index - 1)
    // The first CI job also builds the bundle. Reserve 40 of its observed
    // 65 extra seconds across two browser workers, independent of local CPU count.
    const loads = Array(count).fill(0)
    loads[0] = 80
    serial = balanceTests(serial, loads, browserSeconds)[index - 1]
    runServer = index === 1
    if (!runServer && !parallel.length && !serial.length)
      throw new Error('Empty test shard')
  }
  if (list) {
    console.log(
      [...parallel, ...serial, ...(runServer ? [serverTest] : [])]
        .sort()
        .join('\n'),
    )
    return
  }
  const runs = runServer
    ? [['--experimental-vm-modules', '--test', serverTest]]
    : []
  if (parallel.length > 0) {
    runs.push([
      '--test',
      `--test-concurrency=${unitTestConcurrency()}`,
      '--experimental-strip-types',
      ...parallel,
    ])
  }
  if (serial.length > 0) {
    runs.push([
      '--test',
      `--test-concurrency=${browserTestConcurrency()}`,
      '--experimental-strip-types',
      ...serial,
    ])
  }
  const viteCacheRoot = mkdtempSync(join(tmpdir(), 'brewmdm-vite-test-'))
  try {
    const viteCacheSeed =
      serial.length > 0
        ? await warmViteDepsCache(root, viteCacheRoot)
        : undefined
    const childEnv = {
      ...process.env,
      BREWMDM_VITE_TEST_CACHE_ROOT: viteCacheRoot,
      ...(viteCacheSeed ? { BREWMDM_VITE_TEST_CACHE_SEED: viteCacheSeed } : {}),
    }
    for (const args of runs) {
      const result = spawnSync(process.execPath, args, {
        cwd: root,
        env: childEnv,
        stdio: 'inherit',
      })
      if (result.error) throw result.error
      // Run every pass so a parallel failure cannot hide the browser/listening tests.
      if (result.status !== 0 && !process.exitCode)
        process.exitCode = result.status ?? 1
    }
  } finally {
    rmSync(viteCacheRoot, { recursive: true, force: true })
  }
}

if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    await main()
  } catch (error) {
    console.error(error.message)
    process.exitCode = 1
  }
}
