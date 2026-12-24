import { useState, type FormEvent } from 'react'
import {
  useUnsavedChanges,
  useBusyOverlay,
} from '../../components/unsaved-changes'

// Track whether an uncontrolled input differs from the loaded record. A credential
// stays in its password field and is never copied into the draft state.
export function useConnectorDraft(busy: boolean, selectionChanged = false) {
  const [edited, setEdited] = useState(false)
  const dirty = edited || selectionChanged
  useUnsavedChanges(dirty)
  useBusyOverlay(busy)
  return {
    dirty,
    onChange(event: FormEvent<HTMLFormElement>) {
      setEdited(
        Array.from(event.currentTarget.elements).some(
          (input) =>
            input instanceof HTMLInputElement &&
            input.value !== input.defaultValue,
        ),
      )
    },
    clear: () => setEdited(false),
  }
}
