// Keeps the browser under test from seeing host network changes. A reliability aid that
// fails open: whatever goes wrong here, the suite runs, one warning says why, and the
// browser runs without it.
//
// The suite and its server share one host network with whatever else runs beside them: on a
// gate pod the Docker daemon that Go integration tests start and stop containers through
// shares the pod's network namespace, and a CI runner is one host for its jobs. Chromium
// subscribes to the kernel's link and address events and, on any of them (a container
// runtime adding or removing a bridge or a veth pair), closes its pooled sockets and fails
// the requests in flight with net::ERR_NETWORK_CHANGED. The suite only ever talks to
// 127.0.0.1, so such a change is never meaningful to it, but it fails an unrelated test
// at random: a lazily loaded chunk lost mid-test, a sign-in page that never loads.
//
// Chromium has no switch to ignore it, and neither a gate pod nor a CI runner lets the
// browser run in a network namespace of its own (the pod's seccomp profile refuses
// unshare). So the browser, and only the browser (Playwright's launchOptions.env; never the
// test runner or the web server), gets a small preloaded library (no-netlink-membership.c)
// that refuses its subscription to the routing netlink groups. Chromium then uses its own
// fallback for a notifier that cannot subscribe: it stops tracking and treats the host as
// online. The library is compiled with the system C compiler into node_modules/.cache,
// keyed by the hash of its source, and loaded once into a throwaway process to prove the
// loader accepts it before the browser is asked to use it.
//
// There is no mode that fails the run. No compiler, a failed compile, a library the loader
// will not take, an unwritable cache each give one warning and a browser without the
// library. BREWMDM_E2E_BROWSER_NETWORK_ISOLATION=off is the explicit opt-out (no warning).
// Linux only: another platform has no netlink and nothing to isolate.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
} from 'node:fs'
import { fileURLToPath } from 'node:url'

declare const process: {
  env: Record<string, string | undefined>
  pid: number
  platform: string
}

export type Isolation = {
  /** The library to preload into the browser; absent when the browser runs without it. */
  path?: string
  /** Why the browser runs without it, when that is a fault and not a choice. */
  warning?: string
}

/**
 * Build (or find) the library and prove the loader takes it. Never throws: a fault becomes
 * a warning and no path.
 */
export function prepareIsolation(options: {
  mode: 'auto' | 'off'
  platform: string
  compiler: string
  sourcePath: string
  cacheDir: string
}): Isolation {
  if (options.mode === 'off' || options.platform !== 'linux') return {}
  const without = (reason: string): Isolation => ({
    warning: `The browser is not isolated from host network changes, so a container starting or stopping beside the suite can fail a test with net::ERR_NETWORK_CHANGED (${reason}). Running without the preload.`,
  })
  try {
    const digest = createHash('sha256')
      .update(readFileSync(options.sourcePath))
      .digest('hex')
      .slice(0, 16)
    const path = `${options.cacheDir}/no-netlink-membership-${digest}.so`
    if (!existsSync(path)) {
      mkdirSync(options.cacheDir, { recursive: true })
      // Built beside the target and renamed into place: the main process and each worker
      // load this module, and none of them may see a half-written library.
      const partial = `${path}.${process.pid}.tmp`
      const built = spawnSync(
        options.compiler,
        [
          '-shared',
          '-fPIC',
          '-O2',
          '-Wall',
          '-Werror',
          '-o',
          partial,
          options.sourcePath,
          '-ldl',
        ],
        { encoding: 'utf8', timeout: 60_000 },
      )
      if (built.status !== 0) {
        rmSync(partial, { force: true })
        const detail = built.error?.message ?? built.stderr.trim()
        return without(
          `${options.compiler} could not build the library: ${detail === '' ? `exit ${built.status}` : detail}`,
        )
      }
      renameSync(partial, path)
    }
    // The dynamic loader ignores a preload it cannot use and says so on stderr, so a
    // throwaway process shows whether the browser would get it.
    const probe = spawnSync('/bin/sh', ['-c', ':'], {
      encoding: 'utf8',
      timeout: 10_000,
      env: { ...process.env, LD_PRELOAD: path },
    })
    if (
      probe.status !== 0 ||
      /cannot be preloaded|LD_PRELOAD/.test(probe.stderr)
    )
      return without(
        `the loader will not take ${path}: ${probe.stderr.trim() || `exit ${probe.status}`}`,
      )
    return { path }
  } catch (error) {
    return without(error instanceof Error ? error.message : String(error))
  }
}

/**
 * Chromium launch options that preload the library into the browser and its child
 * processes. Playwright's `env` replaces the browser's whole environment, so this
 * carries the caller's own. Without a library there are no options at all.
 */
export function launchOptionsFor(path: string | undefined): {
  env?: Record<string, string | undefined>
} {
  if (path === undefined) return {}
  const inherited = process.env.LD_PRELOAD
  return {
    env: {
      ...process.env,
      LD_PRELOAD:
        inherited === undefined || inherited === ''
          ? path
          : `${path}:${inherited}`,
    },
  }
}

function parseMode(): 'auto' | 'off' {
  const raw = process.env.BREWMDM_E2E_BROWSER_NETWORK_ISOLATION
  if (raw === undefined || raw === '' || raw === 'auto') return 'auto'
  if (raw === 'off') return 'off'
  console.warn(
    `BREWMDM_E2E_BROWSER_NETWORK_ISOLATION is '${raw}': only 'off' opts out, so the isolation stays on.`,
  )
  return 'auto'
}

export const isolationMode = parseMode()

const sourcePath = fileURLToPath(
  new URL('./no-netlink-membership.c', import.meta.url),
)
const cacheDir = fileURLToPath(
  new URL('../../node_modules/.cache/brewmdm-e2e', import.meta.url),
)

const prepared = prepareIsolation({
  mode: isolationMode,
  platform: process.platform,
  compiler: process.env.CC ?? 'cc',
  sourcePath,
  cacheDir,
})
// The workers inherit this from the process that loaded the config first, so a fault is
// reported once for the run and not once per process.
if (
  prepared.warning !== undefined &&
  process.env.BREWMDM_E2E_ISOLATION_WARNED === undefined
) {
  process.env.BREWMDM_E2E_ISOLATION_WARNED = '1'
  console.warn(prepared.warning)
}

/** Where the library is, or undefined when the browser runs without it. */
export const isolationLibraryPath = prepared.path

/** Launch options for the suite's browser: the library, or nothing. */
export function browserLaunchOptions(): ReturnType<typeof launchOptionsFor> {
  return launchOptionsFor(isolationLibraryPath)
}
