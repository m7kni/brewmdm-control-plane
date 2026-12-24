import { useConsoleQuery } from '../lib/use-console-query'

async function readRelease(signal: AbortSignal) {
  const response = await fetch('/api/v1/system/info', {
    cache: 'no-store',
    credentials: 'same-origin',
    redirect: 'error',
    signal,
  })
  if (!response.ok) throw new Error('Release unavailable')
  const info = (await response.json()) as {
    readonly version?: unknown
    readonly commitSha?: unknown
  } | null
  const commitSha =
    typeof info?.commitSha === 'string' &&
    /^[0-9a-f]{40}$/u.test(info.commitSha) &&
    !/^0+$/u.test(info.commitSha)
      ? info.commitSha
      : undefined
  // `unstable` is the local Compose placeholder, not a release identity.
  const version =
    typeof info?.version === 'string' &&
    /^[a-z0-9][a-z0-9.+_-]*$/iu.test(info.version) &&
    !/^(?:unstable|unknown)$/iu.test(info.version)
      ? info.version
      : undefined
  return { version, commitSha }
}

/** Reads the public release identity from the server that serves this console. */
export function useShellRelease() {
  return useConsoleQuery({ key: 'shell-release', load: readRelease }).state
}
