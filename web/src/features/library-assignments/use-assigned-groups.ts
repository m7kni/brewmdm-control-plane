import { useCallback, useEffect, useState } from 'react'
import { loadChoices, type Choices } from '../mdm-cohorts/cohort-api'
import { assignedGroupsBySource, type AssignedGroup } from './assigned-groups'

export type AssignedGroupsState =
  | { readonly kind: 'loading' }
  | { readonly kind: 'failed' }
  | {
      readonly kind: 'loaded'
      readonly choices: Choices
      readonly bySource: ReadonlyMap<string, readonly AssignedGroup[]>
    }

/** The cohort sources read, joined into groups per library item. */
export function useAssignedGroups() {
  const [state, setState] = useState<AssignedGroupsState>({ kind: 'loading' })
  const [attempt, setAttempt] = useState(0)
  useEffect(() => {
    let live = true
    loadChoices()
      .then((choices) => {
        if (live)
          setState({
            kind: 'loaded',
            choices,
            bySource: assignedGroupsBySource(choices),
          })
      })
      .catch(() => {
        if (live) setState({ kind: 'failed' })
      })
    return () => {
      live = false
    }
  }, [attempt])
  const reload = useCallback((clear = false) => {
    if (clear) setState({ kind: 'loading' })
    setAttempt((value) => value + 1)
  }, [])
  return { state, reload }
}
