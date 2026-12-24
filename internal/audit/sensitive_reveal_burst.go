package audit

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
	"github.com/m7kni/brewmdm-protocol/go/email"
)

const SensitiveRevealBurst FoundationEventName = "sensitive.reveal.burst"

// No public constructor: only the transaction-bound detector produces alarms.
// This entry carries neither a revealed value nor any value-derived facts.
type sensitiveRevealBurstEntry struct {
	actor uuid.UUID
	at    time.Time
}

func (sensitiveRevealBurstEntry) auditEntry() {}

func (e sensitiveRevealBurstEntry) record() (postgresAuditRecord, error) {
	if e.actor == uuid.Nil || e.at.IsZero() {
		return postgresAuditRecord{}, errors.New("sensitive reveal alarm identity is required")
	}
	data, err := json.Marshal(struct {
		SchemaVersion   int       `json:"schemaVersion"`
		Reason          string    `json:"reason"`
		WindowStartedAt time.Time `json:"windowStartedAt"`
		WindowEndsAt    time.Time `json:"windowEndsAt"`
	}{1, "reveal_burst", e.at.UTC(), e.at.UTC().Add(sensitiveRevealWindow())})
	return postgresAuditRecord{eventType: string(SensitiveRevealBurst), actor: pgtype.UUID{Bytes: e.actor, Valid: true}, occurredAt: e.at.UTC(), data: data}, err
}

func sensitiveRevealWindow() time.Duration {
	return time.Duration(accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds) * time.Second
}

// Serialise the actor BEFORE inserting the counted fact, and sample DB time
// AFTER the wait. A later statement under READ COMMITTED sees the previous
// holder's committed facts. The lock lasts through the reveal's own commit.
func lockSensitiveRevealActor(ctx context.Context, tx pgx.Tx, actor uuid.UUID) (time.Time, error) {
	if email.EmailV1AuditRetentionSeconds <= accesscontrol.AccessControlV1SensitiveRevealBurstWindowSeconds {
		return time.Time{}, errors.New("audit retention does not cover the sensitive reveal window")
	}
	if actor == uuid.Nil {
		return time.Time{}, errors.New("sensitive reveal actor is required")
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "sensitive.reveal.burst:"+actor.String()); err != nil {
		return time.Time{}, err
	}
	return storepkg.DatabaseNow(ctx, tx)
}

func (appender *PostgresAppender) appendSensitiveRevealBurst(ctx context.Context, tx pgx.Tx, actor uuid.UUID, now time.Time) error {
	var suppressed bool
	lower := now.Add(-sensitiveRevealWindow())
	// Immutable alarm facts are the durable suppression receipt. The strict lower
	// edge makes exact expiry eligible; future facts are never eligible.
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM audit_events WHERE actor_user_id=$1 AND event_type='sensitive.reveal.burst' AND occurred_at>$2 AND occurred_at<=$3)`, actor, lower, now).Scan(&suppressed); err != nil {
		return err
	}
	if suppressed {
		return nil
	}
	var count int64
	// IDs, not request attempts or itemCount. LIMIT bounds scanning even if an
	// actor has a large history. The current reveal is visible in this same tx.
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT id FROM audit_events WHERE actor_user_id=$1 AND event_type='mdm.activation-lock.bypass-code-revealed' AND occurred_at>$2 AND occurred_at<=$3 ORDER BY occurred_at DESC LIMIT $4) facts`, actor, lower, now, int64(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold)).Scan(&count); err != nil {
		return err
	}
	reached, err := accesscontrol.SensitiveRevealBurstReachedV1(count)
	if err != nil || !reached {
		return err
	}
	// The alarm is not a counted entry, so this cannot recurse into detection.
	return appender.Append(ctx, tx, sensitiveRevealBurstEntry{actor: actor, at: now})
}
