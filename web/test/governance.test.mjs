import assert from 'node:assert/strict'
import test from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const server = await createServer({
  appType: 'custom',
  server: { middlewareMode: true, hmr: false },
})
const {
  MaintenanceHealthTable,
  maintenanceHealthColumns,
  maintenanceHealthRefreshFailureMessage,
  admissionStateExplanation,
  maintenanceHealthLabel,
} = await server.ssrLoadModule('/src/features/governance/GovernancePage.tsx')

test.after(async () => {
  await server.close()
})

const domains = [
  {
    domain: 'invitation',
    receiptState: 'absent',
    lastCompletedAt: null,
    cursorState: 'uninitialized',
    leaseState: 'none',
    dueState: 'unknown',
    lastErrorClass: 'none',
    lastErrorAt: null,
    backlogState: 'unknown',
  },
  {
    domain: 'quota',
    receiptState: 'recorded',
    lastCompletedAt: '2026-08-09T01:02:03Z',
    cursorState: 'scheduled',
    leaseState: 'none',
    dueState: 'scheduled',
    lastErrorClass: 'none',
    lastErrorAt: null,
    backlogState: 'not-indicated',
  },
  {
    domain: 'retention',
    receiptState: 'recorded',
    lastCompletedAt: '2026-08-09T01:02:03Z',
    cursorState: 'run-attached',
    leaseState: 'active',
    dueState: 'due',
    lastErrorClass: 'task-failed',
    lastErrorAt: '2026-08-09T01:03:04Z',
    backlogState: 'possible',
  },
  {
    domain: 'transient',
    receiptState: 'absent',
    lastCompletedAt: null,
    cursorState: 'run-attached',
    leaseState: 'expired',
    dueState: 'overdue',
    lastErrorClass: 'run-interrupted',
    lastErrorAt: '2026-08-09T01:04:05Z',
    backlogState: 'unknown',
  },
]

test('maintenance health renders every closed field without claiming its backlog is clear', () => {
  assert.deepEqual(
    maintenanceHealthColumns.map((column) => column.key),
    [
      'domain',
      'receiptState',
      'lastCompletedAt',
      'cursorState',
      'leaseState',
      'dueState',
      'lastErrorClass',
      'lastErrorAt',
      'backlogState',
    ],
  )
  const markup = renderToStaticMarkup(
    createElement(MaintenanceHealthTable, { domains }),
  )
  for (const label of [
    'Invitations',
    'Recorded',
    'Not started',
    'Run in progress',
    'Active',
    'Overdue',
    'Task failed',
    'No backlog indicated',
    'Possible backlog',
  ])
    assert.match(markup, new RegExp(label))
  assert.doesNotMatch(markup, /backlog clear/i)
})

test('maintenance-health failure feedback retains only its own displayed facts', () => {
  assert.equal(
    maintenanceHealthRefreshFailureMessage(
      true,
      'The governance service is unavailable. Try again.',
    ),
    'Maintenance health could not be refreshed. The governance service is unavailable. Try again. The facts already shown remain available; retry when ready.',
  )
  assert.equal(
    maintenanceHealthRefreshFailureMessage(
      false,
      'The governance service is unavailable. Try again.',
    ),
    'Maintenance health could not be loaded. The governance service is unavailable. Try again.',
  )
})

test('an unavailable quota status says it is not reported, without claiming admission is blocked', () => {
  assert.match(
    admissionStateExplanation({
      surface: 'oidc-authorization',
      state: 'unavailable',
      retryAt: null,
    }),
    /cannot report this admission status.*check service health/i,
  )
  assert.equal(
    admissionStateExplanation({
      surface: 'oidc-authorization',
      state: 'available',
      retryAt: null,
    }),
    null,
  )
})

test('maintenance health translates the closed domain and state values', () => {
  assert.equal(
    maintenanceHealthLabel('external_device_metadata'),
    'Device metadata',
  )
  assert.equal(maintenanceHealthLabel('uninitialized'), 'Not started')
  assert.equal(maintenanceHealthLabel('not-indicated'), 'No backlog indicated')
  assert.equal(maintenanceHealthLabel('task-failed'), 'Task failed')
})
