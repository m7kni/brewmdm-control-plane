package runtimesettings

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// agentRolloutKeyPrefix starts the key of one device group's "Automatic agent
// rollout" setting. The key ends with the group ID's 32 hex digits, so every
// group has its own row, revision and change history in the settings store.
// These keys are not in the registry: Settings does not list them, and the
// group page is their only editor.
const agentRolloutKeyPrefix = secrettarget.AgentRolloutKeyPrefix

// AgentRollout is one group's automatic agent rollout setting. A group that
// has never saved one is off at revision 0.
type AgentRollout struct {
	Enabled bool
	// TargetGroupID is the group new agents join. It is uuid.Nil when off.
	TargetGroupID uuid.UUID
	Revision      int64
	// UpdatedAt is zero until the setting is first saved.
	UpdatedAt time.Time
}

// AgentRolloutKey is the settings key of group's rollout setting.
func AgentRolloutKey(group uuid.UUID) string {
	return agentRolloutKeyPrefix + hex.EncodeToString(group[:])
}

// encodeAgentRollout writes the stored value: [enabled, target group or null].
// The settings store holds no JSON objects.
func encodeAgentRollout(enabled bool, target uuid.UUID) json.RawMessage {
	if !enabled {
		return json.RawMessage(`[false,null]`)
	}
	return json.RawMessage(`[true,"` + target.String() + `"]`)
}

func decodeAgentRollout(raw []byte) (bool, uuid.UUID, error) {
	var value []json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || len(value) != 2 {
		return false, uuid.Nil, errors.New("agent rollout value is not a pair")
	}
	var enabled bool
	if err := json.Unmarshal(value[0], &enabled); err != nil {
		return false, uuid.Nil, errors.New("agent rollout switch is not a boolean")
	}
	if !enabled {
		if !bytes.Equal(bytes.TrimSpace(value[1]), []byte("null")) {
			return false, uuid.Nil, errors.New("agent rollout that is off names a target")
		}
		return false, uuid.Nil, nil
	}
	var text string
	if err := json.Unmarshal(value[1], &text); err != nil {
		return false, uuid.Nil, errors.New("agent rollout target is not a string")
	}
	target, err := canonicalid.Read(text)
	if err != nil {
		return false, uuid.Nil, errors.New("agent rollout target is not a canonical UUID")
	}
	return true, target, nil
}

// ReadAgentRolloutTx reads group's setting without locking it.
func ReadAgentRolloutTx(ctx context.Context, tx pgx.Tx, group uuid.UUID) (AgentRollout, error) {
	if tx == nil || group == uuid.Nil {
		return AgentRollout{}, ErrUnavailable
	}
	return scanAgentRollout(tx.QueryRow(ctx, `SELECT value, revision, updated_at FROM runtime_settings WHERE key = $1`, AgentRolloutKey(group)))
}

// LockAgentRolloutTx serialises writers of group's setting through commit and
// returns the value they would replace. A setting with no row yet is held by
// the key's advisory lock, as for every other settings key.
func LockAgentRolloutTx(ctx context.Context, tx pgx.Tx, group uuid.UUID) (AgentRollout, error) {
	if tx == nil || group == uuid.Nil {
		return AgentRollout{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.runtime-settings/' || $1, 0))`, AgentRolloutKey(group)); err != nil {
		return AgentRollout{}, ErrUnavailable
	}
	return scanAgentRollout(tx.QueryRow(ctx, `SELECT value, revision, updated_at FROM runtime_settings WHERE key = $1 FOR UPDATE`, AgentRolloutKey(group)))
}

func scanAgentRollout(row pgx.Row) (AgentRollout, error) {
	var raw []byte
	var current AgentRollout
	err := row.Scan(&raw, &current.Revision, &current.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return AgentRollout{}, nil
	}
	if err != nil {
		return AgentRollout{}, ErrUnavailable
	}
	if current.Enabled, current.TargetGroupID, err = decodeAgentRollout(raw); err != nil {
		return AgentRollout{}, ErrUnavailable
	}
	current.UpdatedAt = current.UpdatedAt.UTC()
	return current, nil
}

// WriteAgentRolloutTx replaces group's setting and records the change as a
// settings change, with the group's key. The caller has authorised actor in
// this transaction, holds current from LockAgentRolloutTx, and has checked the
// target group. An enabled setting names its target; one that is off names none.
func WriteAgentRolloutTx(ctx context.Context, tx pgx.Tx, actor auth.Session, group uuid.UUID, current AgentRollout, enabled bool, target uuid.UUID, now time.Time) (AgentRollout, error) {
	if tx == nil || group == uuid.Nil || enabled != (target != uuid.Nil) || now.IsZero() {
		return AgentRollout{}, ErrInvalidValue
	}
	user, session, err := auth.OperationIdentity(actor)
	if err != nil || actor.ReadGrant != nil {
		return AgentRollout{}, ErrForbidden
	}
	key := AgentRolloutKey(group)
	before := encodeAgentRollout(current.Enabled, current.TargetGroupID)
	after := encodeAgentRollout(enabled, target)
	next := AgentRollout{Enabled: enabled, TargetGroupID: target, Revision: current.Revision + 1, UpdatedAt: now.UTC()}
	if _, err := tx.Exec(ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at,agent_use_id)
VALUES($1,$2::jsonb,$3,$4,$5,$6,$7)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=EXCLUDED.revision, updated_by_user_id=EXCLUDED.updated_by_user_id,
updated_by_session_id=EXCLUDED.updated_by_session_id, updated_at=EXCLUDED.updated_at, agent_use_id=EXCLUDED.agent_use_id`,
		key, string(after), next.Revision, user, uuid.NullUUID{UUID: session, Valid: session != uuid.Nil}, now, actor.AgentUseID()); err != nil {
		return AgentRollout{}, ErrUnavailable
	}
	fact := audit.RuntimeSettingChangeFact{Actor: user, Session: session, Key: key, Revision: next.Revision, At: now}
	if err := recordSettingChange(ctx, tx, actor, fact, before, after); err != nil {
		return AgentRollout{}, err
	}
	return next, nil
}

// AgentRolloutTargetsGroupTx reports whether an enabled rollout setting of
// another group that still exists adds its new agents to group. The setting of
// a deleted group stays in the store with its history and takes no part.
func AgentRolloutTargetsGroupTx(ctx context.Context, tx pgx.Tx, group uuid.UUID) (bool, error) {
	if tx == nil || group == uuid.Nil {
		return false, ErrUnavailable
	}
	var targeted bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM runtime_settings AS setting
JOIN device_groups AS source ON setting.key = $1 || replace(source.id::text, '-', '')
WHERE setting.value->0 = 'true'::jsonb AND setting.value->>1 = $2 AND source.id <> $3)`,
		agentRolloutKeyPrefix, group.String(), group).Scan(&targeted)
	if err != nil {
		return false, ErrUnavailable
	}
	return targeted, nil
}
