/*
 * The console's copy of the server's tap remote rules: canonical tap names
 * (internal/taptrust) and the public remote contract (internal/tapremote). The
 * server stays the authority; the shared verdict corpus is tested against both.
 * Length and count bounds are left to the server, which owns those numbers.
 */

export interface TapTrustPair {
  readonly identity: string
  readonly remote: string
}

/** Draft remotes by canonical tap name; an empty string means no remote. */
export type TapRemoteDraft = Readonly<Record<string, string>>

export const changedRemoteEffect =
  'A Mac that already has this tap from another address is not repointed: BrewMDM stops trusting the tap there until the Mac’s address matches.'

const repositoryPrefixes = ['homebrew-', 'linuxbrew-']
const pinnableName = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}$/u

function trimRepositoryPrefix(repository: string): string {
  const prefix = repositoryPrefixes.find((item) => repository.startsWith(item))
  return prefix === undefined ? repository : repository.slice(prefix.length)
}

/** The one name Homebrew gives a tap; a name it cannot be given is unchanged. */
export function canonicalTap(name: string): string {
  const separator = name.indexOf('/')
  if (separator < 0) return name
  const user = name.slice(0, separator).toLowerCase()
  const repository = trimRepositoryPrefix(
    name.slice(separator + 1),
  ).toLowerCase()
  if (
    user === '' ||
    repository === '' ||
    repository.includes('/') ||
    trimRepositoryPrefix(repository) !== repository
  )
    return name
  if (
    (user === 'homebrew' || user === 'linuxbrew') &&
    (repository === 'core' || repository === 'homebrew')
  )
    return 'homebrew/core'
  return `${user}/${repository}`
}

export function isOfficialTap(tap: string): boolean {
  return tap.startsWith('homebrew/')
}

export function canPinRemote(tap: string): boolean {
  return (
    !isOfficialTap(tap) && canonicalTap(tap) === tap && pinnableName.test(tap)
  )
}

/** What Homebrew clones for a tap named without an address. */
export function defaultRemote(tap: string): string {
  const [user, repository] = tap.split('/')
  return `https://github.com/${user}/homebrew-${repository}`
}

const hostLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u
const unescapedPathByte = /^[A-Za-z0-9\-_.~$&+,/:;=@]$/u

/** Why the server would refuse this remote, or null. */
export function remoteProblem(remote: string): string | null {
  if (
    /\s/u.test(remote) &&
    remote.split(/\s+/u).every((part) => part.startsWith('https://'))
  )
    return 'This names more than one remote. Keep one.'
  if (/[^\x21-\x7e]|\\/u.test(remote))
    return 'Remove spaces, backslashes and non-ASCII characters.'
  if (!remote.startsWith('https://')) return 'Start the address with https://.'
  if (/[?#]/u.test(remote)) return 'Remove the query or fragment.'
  const rest = remote.slice('https://'.length)
  const slash = rest.indexOf('/')
  const host = slash < 0 ? rest : rest.slice(0, slash)
  if (/[@:]/u.test(host)) return 'Remove any user name, password or port.'
  const labels = host.split('.')
  if (
    labels.length < 2 ||
    !labels.every((label) => hostLabel.test(label)) ||
    /^(\d{1,3}\.){3}\d{1,3}$/u.test(host) ||
    host.endsWith('.local') ||
    host.endsWith('.localhost')
  )
    return 'Use a public host name in lower case, for example git.example.com.'
  const path = slash < 0 ? '' : rest.slice(slash + 1)
  if (
    path.split('/').some((part) => part === '' || part === '.' || part === '..')
  )
    return 'Give the repository path, with no empty, “.” or “..” parts and no trailing slash.'
  // An escape is kept only where the byte needs one, written in upper case.
  const literal = path.replace(/%([0-9A-F]{2})/gu, (escape, hex: string) => {
    const byte = String.fromCharCode(Number.parseInt(hex, 16))
    return byte === '%' || byte === '\\' || unescapedPathByte.test(byte)
      ? escape
      : ''
  })
  if (![...literal].every((character) => unescapedPathByte.test(character)))
    return 'The path has a character that must be removed or percent-encoded.'
  return null
}

/** The remotes the policy holds, as the form shows them. */
export function tapRemoteDraft(terms: readonly TapTrustPair[]): TapRemoteDraft {
  const remotes = new Map<string, Set<string>>()
  for (const term of terms) {
    const tap = canonicalTap(term.identity)
    remotes.set(tap, (remotes.get(tap) ?? new Set()).add(term.remote))
  }
  // Two names of one tap with two remotes show both, so a person keeps one.
  return Object.fromEntries(
    [...remotes].map(([tap, values]) => [tap, [...values].join(' ')]),
  )
}

/** Each allowed tap once, under its canonical name, in order. */
export function allowedTapNames(allowed: readonly string[]): readonly string[] {
  return [...new Set(allowed.map(canonicalTap))].sort()
}

/** The remotes to send: those the form shows for a tap it still allows. */
export function tapTrustTerms(
  allowed: readonly string[],
  draft: TapRemoteDraft,
): readonly TapTrustPair[] {
  return allowedTapNames(allowed).flatMap((identity) => {
    const remote = (draft[identity] ?? '').trim()
    return remote === '' ? [] : [{ identity, remote }]
  })
}

/** The server's reason for refusing a tap remote, and the tap it is about. */
export interface TapRemoteRefusal {
  /** Null when the refusal is about the whole list. */
  readonly tap: string | null
  readonly text: string
}

/**
 * Finds the field a refusal names. The parameter is a position in the list
 * that was sent, for example tapTrustTerms.2.remote. Null for any other field.
 */
export function tapRemoteRefusal(
  parameter: string | null,
  cause: string | null,
  sent: readonly TapTrustPair[],
): TapRemoteRefusal | null {
  const match = /^tapTrustTerms(?:\.(\d+)\.(?:identity|remote))?$/u.exec(
    parameter ?? '',
  )
  if (match === null) return null
  return {
    tap: match[1] === undefined ? null : (sent[+match[1]]?.identity ?? null),
    text: cause ?? 'The server refused this remote.',
  }
}

export function tapRemoteChanges(
  previous: TapRemoteDraft,
  allowed: readonly string[],
  draft: TapRemoteDraft,
): readonly string[] {
  const names = allowedTapNames(allowed)
  const next = new Map(
    tapTrustTerms(allowed, draft).map((term) => [term.identity, term.remote]),
  )
  return [...new Set([...Object.keys(previous), ...next.keys()])]
    .sort()
    .flatMap((tap) => {
      const before = previous[tap] ?? ''
      const after = next.get(tap) ?? ''
      if (before === after) return []
      if (before === '') return [`Remote for ${tap} will be set to ${after}.`]
      if (after !== '')
        return [`Remote for ${tap} will change from ${before} to ${after}.`]
      return [
        names.includes(tap)
          ? `Remote for ${tap} will be removed (was ${before}); the default remote applies.`
          : `Remote for ${tap} will be removed with its tap (was ${before}).`,
      ]
    })
}

/** How the terms table describes one allowed tap's remote. */
export function tapRemoteLabel(name: string, draft: TapRemoteDraft): string {
  const tap = canonicalTap(name)
  if (isOfficialTap(tap)) return 'Official Homebrew tap'
  const remote = draft[tap]
  if (remote !== undefined) return remote
  return canPinRemote(tap)
    ? `Default remote: ${defaultRemote(tap)}`
    : 'No remote can be set for this name'
}
