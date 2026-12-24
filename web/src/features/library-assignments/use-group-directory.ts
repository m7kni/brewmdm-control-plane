import { useEffect, useState } from 'react'
import { loadGroupDirectory, type GroupDirectory } from './group-directory'

export type GroupDirectoryState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | { readonly kind: 'loaded'; readonly directory: GroupDirectory }

/** The device groups the session can read, for naming and choosing groups. */
export function useGroupDirectory(): GroupDirectoryState {
  const [state, setState] = useState<GroupDirectoryState>({ kind: 'loading' })
  useEffect(() => {
    let live = true
    loadGroupDirectory()
      .then((directory) => {
        if (live) setState({ kind: 'loaded', directory })
      })
      .catch(() => {
        if (live) setState({ kind: 'failed' })
      })
    return () => {
      live = false
    }
  }, [])
  return state
}
