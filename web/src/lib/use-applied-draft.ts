import { useState, type Dispatch, type SetStateAction } from 'react'

/**
 * The value shown in a filter field. It follows `applied` when that value
 * changes, and only then: applying another filter keeps text still being typed.
 */
export function useAppliedDraft<Value>(
  applied: Value,
): [Value, Dispatch<SetStateAction<Value>>] {
  const [draft, setDraft] = useState(applied)
  const [followed, setFollowed] = useState(applied)
  if (followed !== applied) {
    setFollowed(applied)
    setDraft(applied)
  }
  return [draft, setDraft]
}
