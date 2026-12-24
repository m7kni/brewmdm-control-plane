import {
  createExecutionContext,
  createScheduledController,
  env,
  evictAllDurableObjects,
  reset,
  runInDurableObject,
  waitOnExecutionContext,
} from 'cloudflare:test'
import { afterEach, beforeAll, expect, it, vi } from 'vitest'

import worker, { type Env, type RecipientInbox } from '../src/index'
import {
  maxAttemptsPerInbox,
  maxInboxCallsPerTick,
  maxLegacyRecipients,
  sweepCoordinator,
} from '../src/sweep'

const bindings = env as Env
const recipients = bindings.INBOUND_RECIPIENTS
const retention = 60 * 60 * 1000
const rowsPerPage = 128
const legacyName = 'legacy@example.invalid'

type Inbox = DurableObjectStub<RecipientInbox>
type Outcome = {
  event: string
  status: string
  visited: number
  deleted: number
  active: number
  skipped: number
}

// The first call starts the Worker and both Durable Object classes. A cold start
// can take longer than a test may, so it has its own limit here.
beforeAll(async () => {
  await readRows(recipients.getByName('warm-up@example.invalid'))
  await directory()
  await tick(Date.now())
  await reset()
}, 60_000)

afterEach(() => reset())

it('reaches a legacy inbox named in the secret with no alarm, delivery or registration and deletes only expired rows', async () => {
  const legacy = recipients.getByName(legacyName)
  const unnamed = recipients.getByName('unnamed-legacy@example.invalid')
  const now = Date.now()
  await seed(legacy, [
    ['expired', now - 2 * retention],
    ['boundary', now - retention],
    ['fresh', now - retention + 1],
  ])
  await seed(unnamed, [['expired', now - 2 * retention]])
  expect(await directory()).toEqual([])
  expect(await alarmOf(legacy)).toBeNull()

  // Without the secret only registered inboxes are reached.
  expect(await tick(now)).toEqual([outcome('pass-complete')])
  expect(await tick(now, 'true', '')).toEqual([outcome('pass-complete')])
  expect(await readRows(legacy)).toEqual(['boundary', 'expired', 'fresh'])

  // Names are canonicalised like delivery recipients.
  expect(await tick(now, 'true', ` ${legacyName.toUpperCase()} , `)).toEqual([
    outcome('pass-complete', { visited: 1, deleted: 2 }),
  ])
  expect(await readRows(legacy)).toEqual(['fresh'])
  expect(await alarmOf(legacy)).toBeNull()
  // No discovery: an inbox that was never named or registered is not reached.
  expect(await readRows(unnamed)).toEqual(['expired'])

  // A rerun at the same cutoff deletes nothing more.
  expect(await tick(now, 'true', legacyName)).toEqual([
    outcome('pass-complete', { visited: 1 }),
  ])
  expect(await readRows(legacy)).toEqual(['fresh'])
})

it('admits no legacy name when the secret is over its cap', async () => {
  const legacy = recipients.getByName(legacyName)
  const now = Date.now()
  await seed(legacy, [['expired', now - 2 * retention]])
  const names = Array.from(
    { length: maxLegacyRecipients },
    (_, index) => `over-cap-${index}@example.invalid`,
  )
  expect(await tick(now, 'true', [legacyName, ...names].join(','))).toEqual([
    outcome('pass-complete'),
  ])
  expect(await readRows(legacy)).toEqual(['expired'])
})

it("registers each delivery's inbox by opaque id only and sweeps it once no alarm owns it", async () => {
  const to = 'registered@example.invalid'
  expect(await deliver(to)).toEqual([])
  const inbox = recipients.getByName(to)
  const entries = await runInDurableObject(
    sweepCoordinator(bindings),
    (_instance, { storage }) =>
      storage.sql.exec('SELECT * FROM inboxes').toArray(),
  )
  expect(entries).toEqual([
    { id: inbox.id.toString(), registered_at: expect.any(Number) },
  ])
  expect(JSON.stringify(entries)).not.toContain('example.invalid')

  const now = Date.now()
  await ageAll(inbox, now - 2 * retention)
  const alarm = await alarmOf(inbox)
  expect(alarm).not.toBeNull()
  // The pending alarm owns expiry: the sweep reads and deletes nothing there.
  expect(await tick(now)).toEqual([
    outcome('pass-complete', { visited: 1, active: 1 }),
  ])
  expect(await readRows(inbox)).toHaveLength(1)
  expect(await alarmOf(inbox)).toBe(alarm)

  // An alarm that exhausted its retries leaves the inbox with no scheduled expiry.
  await runInDurableObject(inbox, (_instance, { storage }) =>
    storage.deleteAlarm(),
  )
  expect(await tick(now)).toEqual([
    outcome('pass-complete', { visited: 1, deleted: 1 }),
  ])
  expect(await readRows(inbox)).toEqual([])
  expect(await alarmOf(inbox)).toBeNull()
  // A registration newer than the cutoff stays, in case its delivery has not stored yet.
  expect(await directory()).toEqual([inbox.id.toString()])

  await runInDurableObject(
    sweepCoordinator(bindings),
    (_instance, { storage }) => {
      storage.sql.exec(
        'UPDATE inboxes SET registered_at = ?',
        now - 2 * retention,
      )
    },
  )
  expect(await tick(now)).toEqual([outcome('pass-complete', { visited: 1 })])
  expect(await directory()).toEqual([])
})

it("never touches an active inbox's rows or alarm while sweeping an inactive one", async () => {
  const now = Date.now()
  expect(await deliver('active@example.invalid')).toEqual([])
  expect(await deliver('inactive@example.invalid')).toEqual([])
  const active = recipients.getByName('active@example.invalid')
  const inactive = recipients.getByName('inactive@example.invalid')
  // An expired row the active inbox's own alarm has not reached yet.
  await seed(active, [['expired-before-alarm', now - 2 * retention]])
  const before = await readRows(active)
  const alarm = await alarmOf(active)
  await runInDurableObject(inactive, (_instance, { storage }) =>
    storage.deleteAlarm(),
  )
  await seed(inactive, [['expired', now - 2 * retention]])

  expect(await tick(now)).toEqual([
    outcome('pass-complete', { visited: 2, deleted: 1, active: 1 }),
  ])

  expect(await readRows(active)).toEqual(before)
  expect(before).toContain('expired-before-alarm')
  expect(await alarmOf(active)).toBe(alarm)
  expect(await readRows(inactive)).not.toContain('expired')
  expect(await readRows(inactive)).toHaveLength(1)
  expect(await alarmOf(inactive)).toBeNull()
})

it('bounds each tick, pages a large inbox to completion without deleting fresh rows and is idempotent', async () => {
  const [large] = await inactiveInboxes(['large'])
  const now = Date.now()
  const expired = Array.from(
    { length: 520 },
    (_, index) => `expired-${index.toString().padStart(3, '0')}`,
  )
  await seed(
    large,
    expired.map((id): [string, number] => [id, now - 2 * retention]),
  )
  const fresh = (await readRows(large)).filter(
    (id) => !id.startsWith('expired'),
  )
  expect(fresh).toHaveLength(1)

  const first = await tick(now)
  expect(first).toHaveLength(1)
  expect(first[0].visited).toBeLessThanOrEqual(maxInboxCallsPerTick)
  expect(first[0].deleted).toBeLessThanOrEqual(
    maxInboxCallsPerTick * rowsPerPage,
  )
  // One tick cannot finish 520 rows: the rest waits for the next tick at the saved window.
  expect((await readRows(large)).length - fresh.length).toBe(
    520 - first[0].deleted,
  )
  expect(first[0].deleted).toBeLessThan(520)

  const second = await tick(now)
  expect(first[0].deleted + second[0].deleted).toBe(520)
  expect(await readRows(large)).toEqual(fresh)
  for (const rerun of [...(await tick(now)), ...(await tick(now))]) {
    expect(rerun.deleted).toBe(0)
  }
  expect(await readRows(large)).toEqual(fresh)
})

it('deletes nothing from a page that fails part-way, moves past it after bounded attempts and replays a lost reply', async () => {
  const [interrupted, last] = await inactiveInboxes(['interrupted', 'last'])
  const now = Date.now()
  const past = now - 2 * retention
  await seed(interrupted, [
    ['expired-a', past],
    ['expired-b', past],
    ['expired-c', past],
  ])
  await seed(last, [['expired', past]])
  const interruptedRows = await readRows(interrupted)
  const fresh = (rows: string[]) =>
    rows.filter((id) => !id.startsWith('expired'))
  const lastFresh = fresh(await readRows(last))
  // Abort the interrupted inbox's delete statement part-way through its page.
  await runInDurableObject(interrupted, (_instance, { storage }) => {
    storage.sql
      .exec(`CREATE TRIGGER interrupt_sweep BEFORE DELETE ON received_messages
      WHEN OLD.id = 'expired-b' BEGIN SELECT RAISE(ABORT, 'synthetic storage fault'); END`)
  })

  const faulted: Outcome[] = []
  const skipped = () => faulted.reduce((sum, result) => sum + result.skipped, 0)
  for (
    let index = 0;
    index < 8 &&
    (skipped() === 0 || (await readRows(last)).includes('expired'));
    index++
  ) {
    faulted.push(...(await tick(now)))
  }
  // The faulted inbox lost nothing, and the pass moved past it after its attempts.
  expect(await readRows(interrupted)).toEqual(interruptedRows)
  expect(faulted.filter((result) => result.status === 'retry')).toHaveLength(
    maxAttemptsPerInbox,
  )
  expect(skipped()).toBe(1)
  expect(await readRows(last)).toEqual(lastFresh)

  await runInDurableObject(interrupted, (_instance, { storage }) => {
    storage.sql.exec('DROP TRIGGER interrupt_sweep')
  })
  // Commit the inbox's work without giving the coordinator its reply, then lose the instances.
  expect(
    await interrupted.sweepExpired(
      new Date(now - retention).toISOString(),
      null,
    ),
  ).toEqual({ state: 'done', empty: false, deleted: 3 })
  await evictAllDurableObjects()
  const replay = [...(await tick(now)), ...(await tick(now))]
  expect(replay.reduce((sum, result) => sum + result.deleted, 0)).toBe(0)
  expect(await readRows(interrupted)).toEqual(fresh(interruptedRows))
  expect(await readRows(last)).toEqual(lastFresh)
})

it('fails closed when disabled, has no public sweep route and refuses unsafe inputs', async () => {
  const legacy = recipients.getByName(legacyName)
  const now = Date.now()
  await seed(legacy, [['expired', now - 2 * retention]])

  expect(await tick(now, 'false', legacyName)).toEqual([])
  expect(await readRows(legacy)).toEqual(['expired'])
  const response = await worker.fetch(
    new Request('https://worker.example/sweep', { method: 'POST' }),
    bindings,
  )
  expect(response.status).toBe(404)

  for (const [cutoff, window] of [
    [new Date(Date.now() + retention).toISOString(), null],
    ['not-a-date', null],
    [new Date(now - retention).toISOString(), { after: 5, through: 1 }],
  ] as const) {
    expect(await legacy.sweepExpired(cutoff, window)).toBe(false)
  }
  expect(await readRows(legacy)).toEqual(['expired'])

  const coordinator = sweepCoordinator(bindings)
  expect(await coordinator.register('0'.repeat(63))).toBe(false)
  expect(
    await coordinator.register(
      bindings.INBOUND_SWEEP.idFromName('foreign').toString(),
    ),
  ).toBe(false)
  expect(await directory()).toEqual([])
})

it('rejects a delivery it cannot register, so no stored row is unreachable', async () => {
  const to = 'unregistered@example.invalid'
  await runInDurableObject(
    sweepCoordinator(bindings),
    (_instance, { storage }) => {
      storage.sql
        .exec(`CREATE TRIGGER refuse_registration BEFORE INSERT ON inboxes
      BEGIN SELECT RAISE(ABORT, 'synthetic directory fault'); END`)
    },
  )
  const error = vi.spyOn(console, 'error').mockImplementation(() => undefined)
  try {
    expect(await deliver(to)).toHaveLength(1)
    expect(error.mock.calls).toEqual([
      [JSON.stringify({ event: 'inbound_reject', cause: 'storage' })],
    ])
  } finally {
    error.mockRestore()
  }
  expect(await readRows(recipients.getByName(to))).toEqual([])
})

// Registered by a real delivery, then left with no scheduled expiry, as after exhausted alarm retries.
async function inactiveInboxes(names: string[]): Promise<Inbox[]> {
  const inboxes: Inbox[] = []
  for (const name of names) {
    const to = `${name}@example.invalid`
    expect(await deliver(to)).toEqual([])
    const inbox = recipients.getByName(to)
    await runInDurableObject(inbox, (_instance, { storage }) =>
      storage.deleteAlarm(),
    )
    inboxes.push(inbox)
  }
  return inboxes
}

function outcome(
  status: string,
  counts: Partial<Omit<Outcome, 'event' | 'status'>> = {},
): Outcome {
  return {
    event: 'inbound_inbox_sweep',
    status,
    visited: 0,
    deleted: 0,
    active: 0,
    skipped: 0,
    ...counts,
  }
}

async function seed(inbox: Inbox, rows: [string, number][]) {
  await runInDurableObject(inbox, (_instance, { storage }) => {
    for (const [id, receivedAt] of rows) {
      storage.sql.exec(
        `INSERT INTO received_messages (id, received_at, subject, envelope_from, envelope_to, correlation)
         VALUES (?, ?, ?, ?, ?, ?)`,
        id,
        new Date(receivedAt).toISOString(),
        'synthetic mail',
        'sender@example.invalid',
        'inbox@example.invalid',
        id,
      )
    }
  })
}

function ageAll(inbox: Inbox, receivedAt: number) {
  return runInDurableObject(inbox, (_instance, { storage }) => {
    storage.sql.exec(
      'UPDATE received_messages SET received_at = ?',
      new Date(receivedAt).toISOString(),
    )
  })
}

function readRows(inbox: Inbox) {
  return runInDurableObject(inbox, (_instance, { storage }) =>
    storage.sql
      .exec<{ id: string }>('SELECT id FROM received_messages ORDER BY id')
      .toArray()
      .map((row) => row.id),
  )
}

function alarmOf(inbox: Inbox) {
  return runInDurableObject(inbox, (_instance, { storage }) =>
    storage.getAlarm(),
  )
}

function directory() {
  return runInDurableObject(
    sweepCoordinator(bindings),
    (_instance, { storage }) =>
      storage.sql
        .exec<{ id: string }>(
          'SELECT id FROM inboxes WHERE registered_at > 0 ORDER BY id',
        )
        .toArray()
        .map((row) => row.id),
  )
}

async function deliver(to: string) {
  const rejected: string[] = []
  const raw = new TextEncoder().encode(
    [`To: ${to}`, 'Subject: synthetic', '', 'synthetic body'].join('\r\n'),
  )
  await worker.email(
    {
      raw: new ReadableStream({
        start(controller) {
          controller.enqueue(raw)
          controller.close()
        },
      }),
      from: 'sender@example.invalid',
      to,
      setReject: (reason) => rejected.push(reason),
    },
    bindings,
  )
  return rejected
}

async function tick(
  now: number,
  enabled = 'true',
  legacy?: string,
): Promise<Outcome[]> {
  const log = vi.spyOn(console, 'log').mockImplementation(() => undefined)
  try {
    const ctx = createExecutionContext()
    const handler: ExportedHandler<Env> = worker
    await handler.scheduled?.(
      createScheduledController({ scheduledTime: new Date(now) }),
      {
        ...bindings,
        INBOUND_SWEEP_ENABLED: enabled,
        INBOUND_SWEEP_LEGACY_RECIPIENTS: legacy,
      },
      ctx,
    )
    await waitOnExecutionContext(ctx)
    return log.mock.calls.map(([line]) => JSON.parse(String(line)) as Outcome)
  } finally {
    log.mockRestore()
  }
}
