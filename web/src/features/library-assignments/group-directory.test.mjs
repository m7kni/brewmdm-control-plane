import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { hmr: false, middlewareMode: true },
})
test.after(() => server.close())
const {
  loadGroupDirectory,
  assignedFromIds,
  sameGroups,
  checklistOptions,
  assignmentSaveFailure,
} = await server.ssrLoadModule(
  '/src/features/library-assignments/group-directory.ts',
)
const { ConsoleAPIError } = await server.ssrLoadModule(
  '/src/lib/console-api-error.ts',
)

const group = (id, name) => ({ id, name })

test('the directory follows every page and reports a complete list', async () => {
  const cursors = []
  const pages = {
    first: { items: [group('a', 'Alpha')], nextCursor: 'second' },
    second: { items: [group('b', 'Beta')], nextCursor: null },
  }
  const directory = await loadGroupDirectory({
    list: async (query) => {
      cursors.push(query.cursor ?? 'first')
      return pages[query.cursor ?? 'first']
    },
  })
  assert.deepEqual(cursors, ['first', 'second'])
  assert.deepEqual(directory.groups, [group('a', 'Alpha'), group('b', 'Beta')])
  assert.equal(directory.complete, true)
})

test('a list that never ends is cut off and says it is incomplete', async () => {
  let reads = 0
  const directory = await loadGroupDirectory({
    list: async () => {
      reads += 1
      return {
        items: [group('g' + reads, 'Group ' + reads)],
        nextCursor: 'more',
      }
    },
  })
  assert.equal(directory.complete, false)
  assert.equal(directory.groups.length, reads)
})

test('assigned ids are named from the directory and unknown ids stay unnamed', () => {
  const directory = { groups: [group('a', 'Zulu'), group('b', 'Alpha')] }
  const named = assignedFromIds(['a', 'missing', 'b'], directory)
  assert.deepEqual(
    named.map((entry) => [entry.id, entry.name, entry.relation]),
    [
      ['b', 'Alpha', 'included'],
      ['missing', 'Unnamed group', 'included'],
      ['a', 'Zulu', 'included'],
    ],
  )
})

test('group sets compare without order and checklist options keep unlisted assignments', () => {
  assert.equal(sameGroups(['a', 'b'], ['b', 'a']), true)
  assert.equal(sameGroups(['a'], ['a', 'b']), false)
  assert.equal(sameGroups([], []), true)
  const options = checklistOptions(
    { groups: [group('a', 'Alpha')], complete: true },
    ['a', 'gone'],
  )
  assert.deepEqual(
    options.map((option) => option.id),
    ['a', 'gone'],
  )
})

test('a refused assignment save shows the server cause, so the row cap is named', async () => {
  const cause =
    'This would exceed the installation-wide limit of 2000 group assignments. Remove an assignment before adding another.'
  const capped = ConsoleAPIError.fromHTTPStatus(409, {
    code: 'invalid-state',
    detail: cause,
  })
  assert.equal(assignmentSaveFailure(capped), cause + ' Nothing was changed.')
  assert.match(assignmentSaveFailure(capped), /limit of 2000/)
  // The page's transport throws OwnerApiError wrapping the ConsoleAPIError.
  const { OwnerApiError } = await server.ssrLoadModule('/src/admin-api.ts')
  assert.equal(
    assignmentSaveFailure(new OwnerApiError(409, capped)),
    cause + ' Nothing was changed.',
  )
})

test('a save failure with no server cause keeps the generic wording', () => {
  const generic = 'The assignment could not be saved. Nothing was changed.'
  assert.equal(assignmentSaveFailure(new Error('network')), generic)
  assert.equal(
    assignmentSaveFailure(ConsoleAPIError.fromHTTPStatus(409)),
    generic,
  )
})
