package layercompose

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Composer owns the pause row. The evaluation implementation extends this
// type in the next packet; pausing does not interrupt per-unit delivery.
type Composer struct{ pool *pgxpool.Pool }

func NewControlWriter(pool *pgxpool.Pool) *Composer {
	if pool == nil {
		return nil
	}
	return &Composer{pool: pool}
}

func (c *Composer) SetPaused(ctx context.Context, session auth.Session, paused bool, reason string, idempotencyKey string) (Control, error) {
	if c == nil || c.pool == nil || !validKey(idempotencyKey) || paused && (strings.TrimSpace(reason) == "" || reason != strings.TrimSpace(reason) || len(reason) > 512) || !paused && reason != "" {
		return Control{}, ErrInvalid
	}
	actor, sessionID, err := authorIDs(session)
	if err != nil {
		return Control{}, err
	}
	digest, fingerprint, err := mutationDigests("composer-control", agentScopedKey(session, idempotencyKey), actor, struct {
		Paused bool   `json:"paused"`
		Reason string `json:"reason"`
	}{paused, reason})
	if err != nil {
		return Control{}, err
	}
	var result Control
	err = store.WithTx(ctx, c.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireAuthor(ctx, tx, session, actor, sessionID); err != nil {
			return err
		}
		if err := lockDigest(ctx, tx, digest); err != nil {
			return err
		}
		var got []byte
		var receiptReason *string
		var receiptPaused bool
		var receiptTime *time.Time
		err := tx.QueryRow(ctx, `SELECT request_fingerprint,paused,reason,changed_at FROM mdm_layer_control_receipts WHERE idempotency_digest=$1`, digest[:]).Scan(&got, &receiptPaused, &receiptReason, &receiptTime)
		if err == nil {
			if string(got) != string(fingerprint[:]) {
				return ErrConflict
			}
			result.Paused = receiptPaused
			if receiptReason != nil {
				result.Reason = *receiptReason
			}
			if receiptTime != nil {
				result.ChangedAt = receiptTime.UTC()
			}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var current bool
		var currentReason *string
		var changedAt *time.Time
		err = tx.QueryRow(ctx, `SELECT composer_paused,reason,changed_at FROM mdm_layer_control WHERE singleton=true FOR UPDATE`).Scan(&current, &currentReason, &changedAt)
		if err != nil {
			return err
		}
		if current == paused && ((currentReason == nil && reason == "") || (currentReason != nil && *currentReason == reason)) {
			result = Control{Paused: current, Reason: reason}
			if changedAt != nil {
				result.ChangedAt = changedAt.UTC()
			}
			return insertControlReceipt(ctx, tx, session, digest, fingerprint, actor, sessionID, result)
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		var nullableReason *string
		if paused {
			nullableReason = &reason
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_layer_control SET composer_paused=$1,reason=$2,changed_by_user_id=$3,changed_at=$4 WHERE singleton=true`, paused, nullableReason, actor, now); err != nil {
			return err
		}
		entry, err := audit.NewMDMComposerControl(actor.String(), paused, reason, now)
		if err != nil {
			return err
		}
		if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
			return err
		}
		result = Control{Paused: paused, Reason: reason, ChangedAt: now}
		return insertControlReceipt(ctx, tx, session, digest, fingerprint, actor, sessionID, result)
	})
	return result, err
}

// insertControlReceipt records the browser session, or for an agent grant the
// exact credential use, beside the control change. The pause row is a
// singleton, so the receipt and the audit event the appender links to the use
// are the record of an agent's change.
func insertControlReceipt(ctx context.Context, tx pgx.Tx, session auth.Session, digest, fingerprint [32]byte, actor, sessionID uuid.UUID, result Control) error {
	var reason *string
	if result.Reason != "" {
		reason = &result.Reason
	}
	var changedAt *time.Time
	if !result.ChangedAt.IsZero() {
		changedAt = &result.ChangedAt
	}
	if session.AgentGrant != nil {
		_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_control_receipts(idempotency_digest,request_fingerprint,actor_user_id,agent_use_id,paused,reason,changed_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, digest[:], fingerprint[:], actor, session.AgentGrant.UseID, result.Paused, reason, changedAt)
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO mdm_layer_control_receipts(idempotency_digest,request_fingerprint,actor_user_id,actor_session_id,paused,reason,changed_at) VALUES($1,$2,$3,$4,$5,$6,$7)`, digest[:], fingerprint[:], actor, sessionID, result.Paused, reason, changedAt)
	return err
}
func (c *Composer) GetControl(ctx context.Context, session auth.Session) (Control, error) {
	if c == nil || c.pool == nil {
		return Control{}, ErrInvalid
	}
	var result Control
	err := store.WithTx(ctx, c.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.OperationsRead); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return err
		}
		var reason *string
		var changedAt *time.Time
		if err := tx.QueryRow(ctx, `SELECT composer_paused,reason,changed_at FROM mdm_layer_control WHERE singleton=true`).Scan(&result.Paused, &reason, &changedAt); err != nil {
			return err
		}
		if reason != nil {
			result.Reason = *reason
		}
		if changedAt != nil {
			result.ChangedAt = changedAt.UTC()
		}
		return nil
	})
	return result, err
}
