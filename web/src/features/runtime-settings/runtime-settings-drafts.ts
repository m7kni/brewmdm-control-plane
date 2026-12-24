import type {
  RuntimeSetting,
  RuntimeSettingValue,
} from './runtime-settings-api'
import {
  followsDefault,
  sameValue,
  valueFromDraft,
  type SettingDraft,
} from './runtime-settings-model'

/**
 * Unsaved edits on Settings > Features, held above the loaded data so that a
 * refresh, a save and a refused save can finish in any order. The raw draft is
 * kept exactly as typed. Comparing its meaning with a stored value only decides
 * whether it counts as unsaved and whether a load may drop it.
 */
export interface Draft {
  readonly text: SettingDraft
  /** Changes with every edit, so a save can tell its own draft from a later one. */
  readonly generation: number
}

/** A PUT that has not answered yet. A setting has at most one. */
interface PendingSave {
  readonly value: RuntimeSettingValue
  /** A reset to following the shipped default, not a save of its value. */
  readonly reset: boolean
  /** The draft it was made from; null when there was none. */
  readonly generation: number | null
}

/** What the administrator tried to save when the server refused it as stale. */
export interface Conflict {
  readonly attempted: RuntimeSettingValue
  /** What was refused was a reset, so that is what reapplying it sends. */
  readonly reset: boolean
  readonly generation: number | null
}

type ByKey<T> = Readonly<Record<string, T>>

export interface DraftState {
  readonly edits: number
  readonly drafts: ByKey<Draft>
  readonly pending: ByKey<PendingSave>
  readonly conflicts: ByKey<Conflict>
  readonly failures: ByKey<string>
}

export const emptyDraftState: DraftState = {
  edits: 0,
  drafts: {},
  pending: {},
  conflicts: {},
  failures: {},
}

export type DraftAction =
  | {
      readonly type: 'edit'
      readonly key: string
      readonly text: SettingDraft
    }
  | {
      readonly type: 'submit'
      readonly key: string
      readonly value: RuntimeSettingValue
      readonly reset?: boolean
    }
  /** The server stored the submitted value. */
  | { readonly type: 'saved'; readonly key: string }
  /** The server refused the submitted value as stale. */
  | { readonly type: 'refused'; readonly key: string }
  /** The save ended another way; the message is shown on the row, if any. */
  | {
      readonly type: 'failed'
      readonly key: string
      readonly message: string | null
    }
  /** Use the stored value: drop the draft and its conflict. */
  | { readonly type: 'use-stored'; readonly key: string }
  /** Settle the conflict and leave the draft as an ordinary unsaved edit. */
  | { readonly type: 'keep-edit'; readonly key: string }
  | { readonly type: 'discard-all' }
  | { readonly type: 'clear-failures' }
  | {
      readonly type: 'loaded'
      readonly before: readonly RuntimeSetting[]
      readonly settings: readonly RuntimeSetting[]
      readonly writable: boolean
    }

/** An action that changes nothing returns the state it was given. */
export function reduceDrafts(
  state: DraftState,
  action: DraftAction,
): DraftState {
  switch (action.type) {
    case 'edit': {
      const generation = state.edits + 1
      return {
        ...state,
        edits: generation,
        drafts: {
          ...state.drafts,
          [action.key]: { text: action.text, generation },
        },
      }
    }
    case 'submit': {
      // While a conflict is open, only its refused value can be sent again, so
      // the save belongs to the draft that was refused, not to a later edit.
      const source =
        state.conflicts[action.key] ?? state.drafts[action.key] ?? null
      return {
        ...state,
        pending: {
          ...state.pending,
          [action.key]: {
            value: action.value,
            reset: action.reset === true,
            generation: source === null ? null : source.generation,
          },
        },
        failures: omit(state.failures, action.key),
      }
    }
    case 'saved': {
      const submitted = state.pending[action.key]
      const draft = state.drafts[action.key]
      return {
        ...state,
        drafts:
          draft !== undefined && draft.generation === submitted?.generation
            ? omit(state.drafts, action.key)
            : state.drafts,
        pending: omit(state.pending, action.key),
        conflicts: omit(state.conflicts, action.key),
        failures: omit(state.failures, action.key),
      }
    }
    case 'refused': {
      const submitted = state.pending[action.key]
      return {
        ...state,
        pending: omit(state.pending, action.key),
        // Discarded while the save was in flight: there is nothing to resolve.
        conflicts:
          submitted === undefined || state.drafts[action.key] === undefined
            ? omit(state.conflicts, action.key)
            : {
                ...state.conflicts,
                [action.key]: {
                  attempted: submitted.value,
                  reset: submitted.reset,
                  generation: submitted.generation,
                },
              },
      }
    }
    case 'failed':
      return {
        ...state,
        pending: omit(state.pending, action.key),
        failures:
          action.message === null
            ? state.failures
            : { ...state.failures, [action.key]: action.message },
      }
    case 'use-stored':
      return {
        ...state,
        drafts: omit(state.drafts, action.key),
        conflicts: omit(state.conflicts, action.key),
        failures: omit(state.failures, action.key),
      }
    case 'keep-edit':
      return { ...state, conflicts: omit(state.conflicts, action.key) }
    case 'discard-all':
      return isEmpty(state.drafts) &&
        isEmpty(state.conflicts) &&
        isEmpty(state.failures)
        ? state
        : { ...state, drafts: {}, conflicts: {}, failures: {} }
    case 'clear-failures':
      return isEmpty(state.failures) ? state : { ...state, failures: {} }
    case 'loaded':
      return action.writable
        ? prune(state, action.before, action.settings)
        : reduceDrafts(state, { type: 'discard-all' })
  }
}

/**
 * Drops, after a load, the drafts that hold no work: for a setting the server
 * no longer has, that mean the stored value now, or that meant the stored value
 * before the load (a stray blank line must not read as an edit because someone
 * else changed the setting). A draft beside a save in flight is always kept,
 * because what it will be compared with is not known yet, and one beside an
 * open conflict is kept until it means the stored value. A refused reset is kept
 * until the setting follows the default: an explicit value equal to it is not
 * what the administrator asked for.
 */
function prune(
  state: DraftState,
  before: readonly RuntimeSetting[],
  settings: readonly RuntimeSetting[],
): DraftState {
  let { drafts, conflicts } = state
  for (const [key, draft] of Object.entries(state.drafts)) {
    if (state.pending[key] !== undefined) continue
    const setting = settings.find((item) => item.key === key)
    const previous = before.find((item) => item.key === key)
    const conflict = state.conflicts[key]
    if (
      setting === undefined ||
      (means(draft, setting, setting.value) &&
        (conflict?.reset !== true || followsDefault(setting))) ||
      (conflict === undefined &&
        previous !== undefined &&
        means(draft, previous, previous.value))
    ) {
      drafts = omit(drafts, key)
      conflicts = omit(conflicts, key)
    }
  }
  return drafts === state.drafts ? state : { ...state, drafts, conflicts }
}

/** Whether a draft differs from what is stored, or is about to be stored. */
export function isUnsaved(
  state: DraftState,
  key: string,
  settings: readonly RuntimeSetting[],
): boolean {
  const draft = state.drafts[key]
  if (draft === undefined) return false
  const setting = settings.find((item) => item.key === key)
  if (setting === undefined || state.conflicts[key] !== undefined) return true
  const pending = state.pending[key]
  return (
    !means(draft, setting, setting.value) ||
    (pending !== undefined && !means(draft, setting, pending.value))
  )
}

export function unsavedCount(
  state: DraftState,
  settings: readonly RuntimeSetting[],
): number {
  return Object.keys(state.drafts).filter((key) =>
    isUnsaved(state, key, settings),
  ).length
}

/** The edit made after the refused save was sent, when it means something else. */
export function laterEdit(
  setting: RuntimeSetting,
  draft: Draft | undefined,
  conflict: Conflict | undefined,
): Draft | null {
  return draft === undefined ||
    conflict === undefined ||
    draft.generation === conflict.generation ||
    (!conflict.reset && means(draft, setting, conflict.attempted))
    ? null
    : draft
}

/**
 * The settings after a load. The server raises a setting's revision with every
 * save, so a read that started before a save finished never replaces it.
 */
export function mergeLoaded(
  current: readonly RuntimeSetting[],
  loaded: readonly RuntimeSetting[],
): readonly RuntimeSetting[] {
  return loaded.map((setting) => {
    const held = current.find((item) => item.key === setting.key)
    return held !== undefined && held.revision > setting.revision
      ? held
      : setting
  })
}

function means(
  draft: Draft,
  setting: RuntimeSetting,
  value: RuntimeSettingValue,
): boolean {
  const parsed = valueFromDraft(setting, draft.text)
  return parsed.ok && sameValue(parsed.value, value)
}

function omit<T>(record: ByKey<T>, key: string): ByKey<T> {
  if (record[key] === undefined) return record
  const { [key]: _gone, ...rest } = record
  return rest
}

function isEmpty(record: ByKey<unknown>): boolean {
  return Object.keys(record).length === 0
}
