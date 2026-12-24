import { DurableObject } from 'cloudflare:workers'
import { canonicalRecipient, type Env } from './index'
import { durableObjectPeer, Tracer, type SpanContext } from './telemetry'

// Work for one scheduled invocation: at most this many inbox calls, each deleting at most one page
// (`sweepRowsPerPage` in index.ts). A pass that ends early stops; the next tick starts the next pass.
export const maxInboxCallsPerTick = 4
// Consecutive failed calls on one inbox before the pass moves past it. It is retried on the next pass.
export const maxAttemptsPerInbox = 3
const directoryName = 'inbox-directory-v1'
const hexId = /^[0-9a-f]{64}$/

// Legacy recipient names come from the INBOUND_SWEEP_LEGACY_RECIPIENTS secret, comma-separated. Their
// inboxes can predate the directory, so every pass admits them by name. Absent or empty means the
// directory only. Over either cap admits none rather than a prefix. Names never leave this Worker.
export const maxLegacyRecipients = 64
const maxLegacyRecipientCharacters = 4608

export type SweepWindow = { after: number; through: number }

// What one inbox call did. "active" means an expiry alarm is pending and the alarm owns the inbox:
// nothing was read or deleted. "more" carries the rowid window to resume.
export type InboxPage =
  | { state: 'active' }
  | { state: 'more'; window: SweepWindow; deleted: number }
  | { state: 'done'; empty: boolean; deleted: number }

type Outcome = {
  status: 'progress' | 'pass-complete' | 'retry' | 'busy'
  visited: number
  deleted: number
  active: number
  skipped: number
}

type Cursor = {
  after: string
  current: string | null
  window: SweepWindow | null
  failures: number
}

export function sweepCoordinator(env: Env) {
  return env.INBOUND_SWEEP.getByName(directoryName)
}

// Called before every store, so each inbox that holds a row is in the directory.
export async function registerInbox(
  env: Env,
  id: DurableObjectId,
): Promise<void> {
  if (!(await sweepCoordinator(env).register(id.toString()))) {
    throw new Error('inbox registration failed')
  }
}

export async function scheduledSweep(
  env: Env,
  cutoff: string,
  telemetry?: { tracer: Tracer; parent: SpanContext },
): Promise<void> {
  if (env.INBOUND_SWEEP_ENABLED !== 'true') {
    return
  }
  let outcome: Outcome
  try {
    const legacy = legacyInboxIds(env)
    outcome =
      telemetry === undefined
        ? await sweepCoordinator(env).advance(cutoff, legacy)
        : await telemetry.tracer.span(
            'InboxSweep.advance',
            {
              kind: 'client',
              parent: telemetry.parent,
              attributes: durableObjectPeer('InboxSweep', 'advance'),
            },
            (client) =>
              sweepCoordinator(env).advance(cutoff, legacy, client.traceparent),
          )
  } catch {
    outcome = { status: 'retry', visited: 0, deleted: 0, active: 0, skipped: 0 }
  }
  // Fixed status and counts only: no exception text, identifiers, cursor values or inbox data.
  console.log(JSON.stringify({ event: 'inbound_inbox_sweep', ...outcome }))
}

function legacyInboxIds(env: Env): string[] {
  const raw = env.INBOUND_SWEEP_LEGACY_RECIPIENTS ?? ''
  if (raw.length > maxLegacyRecipientCharacters) {
    return []
  }
  const names = [
    ...new Set(
      raw
        .split(',')
        .map(canonicalRecipient)
        .filter((name) => name !== ''),
    ),
  ]
  if (names.length > maxLegacyRecipients) {
    return []
  }
  return names.map((name) => env.INBOUND_RECIPIENTS.idFromName(name).toString())
}

// A singleton holding the inbox directory and the sweep cursor. It has no fetch handler: only this
// Worker's delivery path and scheduled handler reach it, through the binding.
export class InboxSweep extends DurableObject<Env> {
  private running = false

  constructor(state: DurableObjectState, env: Env) {
    super(state, env)
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS inboxes (id TEXT PRIMARY KEY, registered_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS cursor (
          singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
          after_id TEXT NOT NULL,
          current_id TEXT,
          window_after INTEGER,
          window_through INTEGER,
          failures INTEGER NOT NULL
        );
      `)
    })
  }

  register(id: string): boolean {
    try {
      if (!hexId.test(id)) {
        return false
      }
      this.env.INBOUND_RECIPIENTS.idFromString(id)
      this.ctx.storage.sql.exec(
        `INSERT INTO inboxes (id, registered_at) VALUES (?, ?)
         ON CONFLICT (id) DO UPDATE SET registered_at = excluded.registered_at`,
        id,
        Date.now(),
      )
      return true
    } catch {
      return false
    }
  }

  async advance(
    cutoff: string,
    legacy: string[],
    traceparent?: string,
  ): Promise<Outcome> {
    const tracer = new Tracer(this.env)
    try {
      return await tracer.span(
        'InboxSweep advance',
        {
          kind: 'server',
          parent: traceparent,
          attributes: {
            'rpc.system': 'cloudflare-durable-object',
            'rpc.method': 'advance',
            'db.system': 'cloudflare-durable-object-sqlite',
          },
        },
        async (span) => {
          const pass = await this.advancePass(
            cutoff,
            legacy,
            tracer,
            span.context,
          )
          span.setAttributes({
            'brewmdm.sweep.status': pass.status,
            'brewmdm.sweep.visited': pass.visited,
            'brewmdm.sweep.deleted': pass.deleted,
          })
          if (pass.status === 'retry') {
            span.setError('retry')
          }
          return pass
        },
      )
    } finally {
      tracer.flush(this.ctx)
    }
  }

  private async advancePass(
    cutoff: string,
    legacy: string[],
    tracer: Tracer,
    parent: SpanContext,
  ): Promise<Outcome> {
    const outcome: Outcome = {
      status: 'progress',
      visited: 0,
      deleted: 0,
      active: 0,
      skipped: 0,
    }
    if (this.running) {
      return { ...outcome, status: 'busy' }
    }
    this.running = true
    try {
      const sql = this.ctx.storage.sql
      const recipients = this.env.INBOUND_RECIPIENTS
      let cursor = this.readCursor()
      if (cursor.after === '' && cursor.current === null) {
        for (const id of legacy.slice(0, maxLegacyRecipients)) {
          if (hexId.test(id)) {
            sql.exec(
              'INSERT OR IGNORE INTO inboxes (id, registered_at) VALUES (?, 0)',
              id,
            )
          }
        }
      }
      while (outcome.visited < maxInboxCallsPerTick) {
        const id =
          cursor.current ??
          sql
            .exec<{ id: string }>(
              'SELECT id FROM inboxes WHERE id > ? ORDER BY id LIMIT 1',
              cursor.after,
            )
            .toArray()[0]?.id
        if (id === undefined) {
          this.writeCursor({
            after: '',
            current: null,
            window: null,
            failures: 0,
          })
          outcome.status = 'pass-complete'
          return outcome
        }
        outcome.visited++
        let inbox: DurableObjectId
        try {
          inbox = recipients.idFromString(id)
        } catch {
          // Not an inbox in this namespace, so it names no stored mail.
          sql.exec('DELETE FROM inboxes WHERE id = ?', id)
          cursor = { after: id, current: null, window: null, failures: 0 }
          this.writeCursor(cursor)
          continue
        }
        let page: InboxPage | false
        try {
          const window = cursor.window
          page = await tracer.span<InboxPage | false>(
            'RecipientInbox.sweepExpired',
            {
              kind: 'client',
              parent,
              attributes: durableObjectPeer('RecipientInbox', 'sweepExpired'),
            },
            async (client) =>
              await recipients
                .get(inbox)
                .sweepExpired(cutoff, window, client.traceparent),
          )
        } catch {
          page = false
        }
        if (page === false) {
          // Keep the same window: a replay can only repeat this page's expired-row predicate.
          const failures = cursor.failures + 1
          if (failures >= maxAttemptsPerInbox) {
            outcome.skipped++
            cursor = { after: id, current: null, window: null, failures: 0 }
          } else {
            cursor = { ...cursor, current: id, failures }
          }
          this.writeCursor(cursor)
          outcome.status = 'retry'
          return outcome
        }
        if (page.state === 'active') {
          outcome.active++
          cursor = { after: id, current: null, window: null, failures: 0 }
        } else if (page.state === 'more') {
          outcome.deleted += page.deleted
          cursor = {
            after: cursor.after,
            current: id,
            window: page.window,
            failures: 0,
          }
        } else {
          outcome.deleted += page.deleted
          cursor = { after: id, current: null, window: null, failures: 0 }
        }
        const done = cursor
        this.ctx.storage.transactionSync(() => {
          if (page.state === 'done' && page.empty) {
            // A delivery registers before it stores, so keep a registration newer than the cutoff.
            sql.exec(
              'DELETE FROM inboxes WHERE id = ? AND registered_at <= ?',
              id,
              Date.parse(cutoff),
            )
          }
          this.writeCursor(done)
        })
      }
      return outcome
    } catch {
      return { ...outcome, status: 'retry' }
    } finally {
      this.running = false
    }
  }

  private readCursor(): Cursor {
    const row = this.ctx.storage.sql
      .exec<{
        after_id: string
        current_id: string | null
        window_after: number | null
        window_through: number | null
        failures: number
      }>(
        'SELECT after_id, current_id, window_after, window_through, failures FROM cursor',
      )
      .toArray()[0]
    if (row === undefined) {
      return { after: '', current: null, window: null, failures: 0 }
    }
    const window =
      row.window_after === null || row.window_through === null
        ? null
        : { after: row.window_after, through: row.window_through }
    return {
      after: row.after_id,
      current: row.current_id,
      window,
      failures: row.failures,
    }
  }

  private writeCursor(cursor: Cursor): void {
    this.ctx.storage.sql.exec(
      `INSERT INTO cursor (singleton, after_id, current_id, window_after, window_through, failures)
       VALUES (1, ?, ?, ?, ?, ?)
       ON CONFLICT (singleton) DO UPDATE SET after_id = excluded.after_id, current_id = excluded.current_id,
         window_after = excluded.window_after, window_through = excluded.window_through,
         failures = excluded.failures`,
      cursor.after,
      cursor.current,
      cursor.window?.after ?? null,
      cursor.window?.through ?? null,
      cursor.failures,
    )
  }
}
