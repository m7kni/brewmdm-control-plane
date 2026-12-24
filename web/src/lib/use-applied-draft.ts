import { useState, type Dispatch, type SetStateAction } from 'react'
import { useLocation, useNavigationType } from 'react-router'

type AddressUpdate = {
  readonly key: string
  readonly fromDraft: boolean
}

const draftWrite = 'brewmdm:address-draft'

/**
 * The value shown in a filter field. For a submitted filter, it follows
 * `applied` when that value changes. A live filter also follows external
 * address changes and keeps its draft when the router confirms its own write.
 */
export function useAppliedDraft<Value>(
  applied: Value,
  address?: AddressUpdate,
): [Value, Dispatch<SetStateAction<Value>>] {
  const key = address?.key
  const [draft, setDraft] = useState(applied)
  const [followed, setFollowed] = useState({ applied, key })
  if (followed.applied !== applied || followed.key !== key) {
    setFollowed({ applied, key })
    if (address?.fromDraft !== true) setDraft(applied)
  }
  return [draft, setDraft]
}

/** Update the draft now and pass the returned options with the address write. */
export function useAddressDraft<Value>(applied: Value) {
  const { key, state } = useLocation()
  const navigation = useNavigationType()
  const [draft, setDraft] = useAppliedDraft(applied, {
    key,
    fromDraft: navigation !== 'POP' && state === draftWrite,
  })
  return [
    draft,
    (next: Value) => {
      setDraft(next)
      return { state: draftWrite }
    },
  ] as const
}
