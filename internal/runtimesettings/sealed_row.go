package runtimesettings

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// sealedRowKeys are private rows of runtime_settings. They are not registered
// settings: each holds an envelope sealed by the instance key, which the
// generic Settings API can neither show nor edit.
var sealedRowKeys = []string{outboundMailKey, packageStorageKey, gitCredentialKey, gitProposalKey, gitWebhookKey}

// replaceSealed stores a new envelope in one private row, or clears it when
// sealed is nil. A browser needs recent confirmation. The audit event says only
// that something is saved, never what.
func replaceSealed(ctx context.Context, pool *pgxpool.Pool, session auth.Session, key string, expected int64, sealed []byte) (int64, error) {
	// A sealed value is never a registered setting and every sealed row is
	// listed, so that the Settings API and Git both refuse it.
	if _, registered := Shipped.Lookup(key); registered || !slices.Contains(sealedRowKeys, key) {
		return 0, ErrUnavailable
	}
	actor, sid, err := auth.OperationIdentity(session)
	if err != nil || session.ReadGrant != nil {
		return 0, ErrForbidden
	}
	var next int64
	err = store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := authorizeConnectionWrite(ctx, tx, session); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.runtime-settings/' || $1, 0))`, key); err != nil {
			return ErrUnavailable
		}
		var previous bool
		var current int64
		if err := tx.QueryRow(ctx, `SELECT revision, value->0 <> 'null'::jsonb FROM runtime_settings WHERE key=$1 FOR UPDATE`, key).Scan(&current, &previous); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if current != expected {
			return ErrConflict
		}
		next = current + 1
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at,agent_use_id)
VALUES($1,jsonb_build_array($2::jsonb, NULL::boolean),$3,$4,$5,$6,$7)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=EXCLUDED.revision, updated_by_user_id=EXCLUDED.updated_by_user_id,
updated_by_session_id=EXCLUDED.updated_by_session_id, updated_at=EXCLUDED.updated_at, agent_use_id=EXCLUDED.agent_use_id`,
			key, sealed, next, actor, uuid.NullUUID{UUID: sid, Valid: sid != uuid.Nil}, now, session.AgentUseID()); err != nil {
			return ErrUnavailable
		}
		fact := audit.RuntimeSettingChangeFact{Actor: actor, Session: sid, Key: key, Before: sealedPresence(previous), After: sealedPresence(sealed != nil), Revision: next, At: now}
		auditCtx := ctx
		var entry audit.Entry
		if session.AgentGrant != nil {
			// The agent form of this event carries values for the mail row only.
			if key != outboundMailKey {
				fact.Before, fact.After = nil, nil
			}
			auditCtx = audit.WithAgentUse(ctx, session.AgentGrant.UseID)
			entry, err = audit.NewAgentRuntimeSettingChanged(fact)
		} else {
			entry, err = audit.NewRuntimeSettingChanged(fact)
		}
		if err != nil || audit.NewPostgresAppender().Append(auditCtx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	return next, err
}

func sealedPresence(configured bool) json.RawMessage {
	if configured {
		return json.RawMessage(`"configured"`)
	}
	return json.RawMessage(`"unconfigured"`)
}
