import { useLayoutEffect, useState, type RefObject } from 'react'

type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement
function value(field: Control) {
  if (field instanceof HTMLInputElement) {
    if (field.type === 'checkbox' || field.type === 'radio')
      return field.checked
    // Passwords and files start empty. Never retain their contents.
    if (field.type === 'password' || field.type === 'file')
      return field.value !== ''
  }
  if (field instanceof HTMLSelectElement && field.multiple)
    return JSON.stringify(
      [...field.selectedOptions].map((option) => option.value),
    )
  return field.value
}

// Observe edits, not renders. Loading a form or adding options is not an edit.
// A picker search is transient. Its selected checkboxes are part of the draft.
export function useEditedFields(
  panel: RefObject<HTMLElement | null>,
  enabled: boolean,
  targetsCompared: boolean,
) {
  const [edited, setEdited] = useState(false)
  useLayoutEffect(() => {
    const root = panel.current
    if (!enabled || !root) return
    const initial = new WeakMap<Control, string | boolean>()
    const changed = new Set<Control>()
    function control(target: EventTarget | null): target is Control {
      return (
        (target instanceof HTMLInputElement ||
          target instanceof HTMLSelectElement ||
          target instanceof HTMLTextAreaElement) &&
        target.type !== 'search' &&
        // A chip removal or filtering the results can change or remove a
        // checkbox without any input event. Use the form's selection instead.
        !(
          targetsCompared &&
          target.type === 'checkbox' &&
          target.closest('.ui-entity-picker')
        ) &&
        target.closest('[role="dialog"]') === root
      )
    }
    function remember(field: EventTarget | null) {
      if (control(field) && !initial.has(field))
        initial.set(field, value(field))
    }
    root.querySelectorAll('input,textarea,select').forEach(remember)
    // Fields in later steps may not have existed when the editor opened.
    const focus = (event: Event) => remember(event.target)
    const edit = (event: Event) => {
      const field = event.target
      if (!control(field)) return
      changed.add(field)
      for (const item of changed) {
        if (!root.contains(item) || initial.get(item) === value(item))
          changed.delete(item)
      }
      setEdited(changed.size > 0)
    }
    root.addEventListener('focusin', focus)
    root.addEventListener('input', edit)
    root.addEventListener('change', edit)
    return () => {
      root.removeEventListener('focusin', focus)
      root.removeEventListener('input', edit)
      root.removeEventListener('change', edit)
    }
  }, [enabled, panel, targetsCompared])
  return edited
}
