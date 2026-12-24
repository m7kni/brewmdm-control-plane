import { useShellRelease } from './shell-release'

/** The signed-in sidebar's release identity, as reported by this server. */
export function ShellReleaseVersion() {
  const state = useShellRelease()
  if (state.status === 'loading') return null
  const release = state.status === 'ready' ? state.data : undefined
  const commitSha = release?.commitSha
  const label = release?.version ?? commitSha?.slice(0, 7)
  return (
    <p className="m-0 truncate text-xs text-on-nav">
      {label ? (
        <>
          Release: <code title={commitSha}>{label}</code>
        </>
      ) : (
        'Release unavailable'
      )}
    </p>
  )
}
