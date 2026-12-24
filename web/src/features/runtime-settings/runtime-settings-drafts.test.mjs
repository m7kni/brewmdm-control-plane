import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true },
})
const drafts = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-drafts.ts',
)
const model = await server.ssrLoadModule(
  '/src/features/runtime-settings/runtime-settings-model.ts',
)

test.after(async () => {
  await server.close()
})

const list = {
  key: 'list',
  kind: 'text-list',
  unit: null,
  minimum: null,
  maximum: null,
  maxItems: 5,
  maxLength: 10,
  value: ['A'],
  revision: 3,
}
const text = { ...list, key: 'text', kind: 'text', value: 'one' }
const settings = [list, text]

const run = (actions, from = drafts.emptyDraftState) =>
  actions.reduce(drafts.reduceDrafts, from)
const edit = (key, value) => ({ type: 'edit', key, text: value })
const submit = (key, value) => ({ type: 'submit', key, value })
const load = (before, after, writable = true) => ({
  type: 'loaded',
  before,
  settings: after,
  writable,
})
const textOf = (state, key) => state.drafts[key]?.text

test('the raw text is kept as typed and only its meaning counts as unsaved', () => {
  const blank = run([edit('list', 'A\n'), edit('text', 'one ')])
  assert.equal(textOf(blank, 'list'), 'A\n')
  assert.equal(textOf(blank, 'text'), 'one ')
  assert.equal(drafts.unsavedCount(blank, settings), 0)
  const typed = run([edit('list', 'A\nB')], blank)
  assert.equal(drafts.isUnsaved(typed, 'list', settings), true)
  assert.equal(drafts.isUnsaved(typed, 'text', settings), false)
  // Text that does not parse is work too.
  assert.equal(drafts.unsavedCount(run([edit('text', ' ')]), settings), 1)
})

test('a save clears only the draft it was made from', () => {
  const sent = run([edit('list', 'A\nB'), submit('list', ['A', 'B'])])
  const done = run([{ type: 'saved', key: 'list' }], sent)
  assert.equal(textOf(done, 'list'), undefined)
  assert.deepEqual(done.pending, {})

  const edited = run([edit('list', 'A\nB\n')], sent)
  const later = run([{ type: 'saved', key: 'list' }], edited)
  assert.equal(textOf(later, 'list'), 'A\nB\n')
  assert.deepEqual(later.pending, {})
})

test('an edit typed again after a discard is not the draft that was sent', () => {
  const state = run([
    edit('text', 'two'),
    submit('text', 'two'),
    { type: 'discard-all' },
    edit('text', 'three'),
    { type: 'saved', key: 'text' },
  ])
  assert.equal(textOf(state, 'text'), 'three')
})

test('an edit back to the stored value counts as unsaved while another value is being saved', () => {
  const state = run([
    edit('text', 'two'),
    submit('text', 'two'),
    edit('text', 'one'),
  ])
  assert.equal(drafts.isUnsaved(state, 'text', settings), true)
  // A load before the save answers keeps it, as it cannot be judged yet.
  const loaded = run([load(settings, settings)], state)
  assert.equal(textOf(loaded, 'text'), 'one')
  const saved = run([{ type: 'saved', key: 'text' }], loaded)
  assert.equal(
    drafts.isUnsaved(saved, 'text', [
      list,
      { ...text, value: 'two', revision: 4 },
    ]),
    true,
  )
})

test('a refused save opens a conflict and keeps a later edit', () => {
  const refused = run([
    edit('text', 'two'),
    submit('text', 'two'),
    edit('text', 'three'),
    { type: 'refused', key: 'text' },
  ])
  assert.equal(refused.conflicts.text.attempted, 'two')
  assert.equal(textOf(refused, 'text'), 'three')
  assert.equal(
    drafts.laterEdit(text, refused.drafts.text, refused.conflicts.text).text,
    'three',
  )
  // Even an edit back to what was stored survives the reload after the refusal.
  const moved = [list, { ...text, value: 'other', revision: 4 }]
  const back = run([
    edit('text', 'two'),
    submit('text', 'two'),
    edit('text', 'one'),
    { type: 'refused', key: 'text' },
    load(settings, moved),
  ])
  assert.equal(textOf(back, 'text'), 'one')
  assert.equal(back.conflicts.text.attempted, 'two')

  const kept = run([{ type: 'keep-edit', key: 'text' }], refused)
  assert.deepEqual(kept.conflicts, {})
  assert.equal(textOf(kept, 'text'), 'three')
  const stored = run([{ type: 'use-stored', key: 'text' }], refused)
  assert.deepEqual(stored.conflicts, {})
  assert.equal(textOf(stored, 'text'), undefined)
})

test('reapplying the refused value leaves a later edit and clears an earlier one', () => {
  const conflict = [
    edit('text', 'two'),
    submit('text', 'two'),
    { type: 'refused', key: 'text' },
  ]
  const own = run([...conflict, submit('text', 'two')])
  assert.equal(
    drafts.laterEdit(text, own.drafts.text, own.conflicts.text),
    null,
  )
  assert.equal(
    textOf(run([{ type: 'saved', key: 'text' }], own), 'text'),
    undefined,
  )
  const later = run([
    edit('text', 'two'),
    submit('text', 'two'),
    edit('text', 'three'),
    { type: 'refused', key: 'text' },
    submit('text', 'two'),
    { type: 'saved', key: 'text' },
  ])
  assert.equal(textOf(later, 'text'), 'three')
  assert.deepEqual(later.conflicts, {})
})

test('a refused reset is still a reset when it is reapplied', () => {
  const reset = { type: 'submit', key: 'text', value: 'zero', reset: true }
  const refused = run([
    edit('text', 'zero'),
    reset,
    { type: 'refused', key: 'text' },
  ])
  assert.equal(refused.conflicts.text.reset, true)
  // Refused again, it is still a reset.
  const again = run([reset, { type: 'refused', key: 'text' }], refused)
  assert.equal(again.conflicts.text.reset, true)
  // A save of the same value is not one.
  const saved = run([
    edit('text', 'zero'),
    submit('text', 'zero'),
    { type: 'refused', key: 'text' },
  ])
  assert.equal(saved.conflicts.text.reset, false)

  // Someone else saved the default as an explicit value: nothing is settled.
  const pinned = { ...text, value: 'zero', revision: 4, followsDefault: false }
  const open = run([load(settings, [list, pinned])], refused)
  assert.equal(open.conflicts.text.reset, true)
  assert.equal(textOf(open, 'text'), 'zero')
  // Someone else reset it: it is.
  const following = { ...pinned, followsDefault: true }
  const settled = run([load(settings, [list, following])], refused)
  assert.deepEqual(settled.conflicts, {})
  assert.deepEqual(settled.drafts, {})
  // A refused save of that value is settled by either.
  assert.deepEqual(run([load(settings, [list, pinned])], saved).conflicts, {})
  // The default typed after the reset was sent is a choice of its own.
  const later = run([
    edit('text', 'zero'),
    reset,
    edit('text', 'zero'),
    { type: 'refused', key: 'text' },
  ])
  assert.equal(
    drafts.laterEdit(text, later.drafts.text, later.conflicts.text)?.text,
    'zero',
  )
})

test('a refusal of discarded work opens no conflict', () => {
  const state = run([
    edit('text', 'two'),
    submit('text', 'two'),
    { type: 'discard-all' },
    { type: 'refused', key: 'text' },
  ])
  assert.deepEqual(state.conflicts, {})
  assert.deepEqual(state.drafts, {})
  assert.deepEqual(state.pending, {})
})

test('a failed save keeps the draft and its message until the next try', () => {
  const failed = run([
    edit('text', 'two'),
    submit('text', 'two'),
    { type: 'failed', key: 'text', message: 'Not saved.' },
  ])
  assert.equal(failed.failures.text, 'Not saved.')
  assert.equal(textOf(failed, 'text'), 'two')
  assert.deepEqual(failed.pending, {})
  assert.deepEqual(run([submit('text', 'two')], failed).failures, {})
  assert.deepEqual(run([{ type: 'clear-failures' }], failed).failures, {})
})

test('a load drops the drafts that hold no work and keeps the rest', () => {
  const moved = [
    { ...list, value: ['Z'], revision: 4 },
    { ...text, value: 'two', revision: 4 },
  ]
  // A stray blank line beside a value someone else changed is not an edit.
  const stray = run([edit('list', 'A\n'), load(settings, moved)])
  assert.deepEqual(stray.drafts, {})
  // A draft the server already matches is done; an unrelated one stays.
  const mixed = run([
    edit('text', 'two'),
    edit('list', 'A\nB'),
    load(settings, moved),
  ])
  assert.deepEqual(Object.keys(mixed.drafts), ['list'])
  // A setting the server no longer has takes its draft with it.
  const gone = run([edit('text', 'three'), load(settings, [list])])
  assert.deepEqual(gone.drafts, {})
  // Losing write authority drops everything.
  const readOnly = run([edit('text', 'three'), load(settings, settings, false)])
  assert.deepEqual(readOnly.drafts, {})
})

const seconds = {
  ...list,
  kind: 'integer',
  unit: 'seconds',
  minimum: 1,
  maximum: 100,
}
const lower = {
  ...seconds,
  key: 'lower',
  label: 'Lower',
  atMostSetting: 'upper',
  value: 10,
}
const upper = {
  ...seconds,
  key: 'upper',
  label: 'Upper',
  atLeastSetting: 'lower',
  value: 20,
}

test('an out-of-order draft is kept by a load and judged against what the page then holds', () => {
  const pair = [lower, upper]
  const state = run([edit('lower', '30'), load(pair, pair)])
  assert.equal(textOf(state, 'lower'), '30')
  assert.equal(drafts.isUnsaved(state, 'lower', pair), true)
  assert.match(model.orderError(lower, 30, pair), /which is 20 seconds/u)
  // A read that started before the partner was saved does not judge it again
  // by the old value.
  const saved = [lower, { ...upper, value: 30, revision: 4 }]
  assert.equal(
    model.orderError(lower, 30, drafts.mergeLoaded(saved, pair)),
    null,
  )
})

test('a reapply refused for its order keeps the conflict and the draft', () => {
  const pair = [lower, upper]
  const moved = [lower, { ...upper, value: 15, revision: 4 }]
  const state = run([
    edit('lower', '18'),
    submit('lower', 18),
    { type: 'refused', key: 'lower' },
    submit('lower', 18),
    { type: 'failed', key: 'lower', message: null },
    load(pair, moved),
  ])
  assert.equal(state.conflicts.lower.attempted, 18)
  assert.equal(textOf(state, 'lower'), '18')
  assert.deepEqual(state.pending, {})
  assert.deepEqual(state.failures, {})
})

test('an action with nothing to do returns the same state', () => {
  for (const action of [
    { type: 'discard-all' },
    { type: 'clear-failures' },
    load([], settings),
    load([], settings, false),
  ])
    assert.equal(
      drafts.reduceDrafts(drafts.emptyDraftState, action),
      drafts.emptyDraftState,
    )
})

test('neither a late read nor a late save puts back an older revision', () => {
  const newer = { ...text, value: 'two', revision: 4 }
  assert.deepEqual(drafts.mergeLoaded([list, newer], settings), [list, newer])
  assert.deepEqual(drafts.mergeLoaded(settings, [newer]), [newer])
  const newest = { ...text, value: 'three', revision: 5 }
  assert.deepEqual(model.replaceSetting([list, newest], newer), [list, newest])
  assert.deepEqual(model.replaceSetting(settings, newer), [list, newer])
})
