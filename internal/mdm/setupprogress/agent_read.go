package setupprogress

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ForAgentSession reads the authenticated Mac's setup progress. It accepts no
// selector and reads the session, match and task evidence in one snapshot.
func (s *Service) ForAgentSession(ctx context.Context, token endpoint.SessionTokenDigest) (Progress, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return Progress{}, ErrUnavailable
	}
	var out Progress
	// Read session authority without locks so concurrent session touches or
	// endpoint updates cannot trigger serialization conflicts in RepeatableRead.
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		deviceID, err := deviceauthority.ReadActiveDeviceID(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return store.ExpectedRollback(ErrForbidden)
		}
		if err != nil {
			return err
		}
		if deviceID == uuid.Nil {
			return store.ExpectedRollback(ErrForbidden)
		}
		id, err := currentAgentEnrolment(ctx, tx, deviceID, token)
		if err == ErrForbidden || err == ErrNotFound { //nolint:errorlint // Only direct refusals are expected rollbacks.
			return store.ExpectedRollback(err)
		}
		if err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		out, err = s.progress(ctx, tx, id, now.UTC())
		return err
	})
	switch {
	case err == nil:
		return out, nil
	case errors.Is(err, ErrForbidden), errors.Is(err, ErrNotFound):
		return Progress{}, err
	default:
		return Progress{}, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
}

func currentAgentEnrolment(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, token endpoint.SessionTokenDigest) (uuid.UUID, error) {
	// As with device self-service, a heuristic match cannot give a device
	// access to enrolment data. Do not pick a winner if matches disagree.
	rows, err := tx.Query(ctx, `SELECT e.id, ds.created_at >= witness.authenticated_at
 FROM mdm_agent_device_correlations c
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id AND target.platform='macos'
 JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 JOIN mdm_activation_lock_authentications witness ON witness.device_channel_id=d.device_channel_id AND witness.authentication_generation=d.authentication_generation
 JOIN device_sessions ds ON ds.token_digest=$2 AND ds.device_id=c.agent_device_id AND ds.status='active'
 WHERE c.agent_device_id=$1 AND c.status='verified' AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high'))
 LIMIT 2`, deviceID, token)
	if err != nil {
		return uuid.Nil, err
	}
	type match struct {
		id      uuid.UUID
		current bool
	}
	matches, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (match, error) {
		var m match
		return m, row.Scan(&m.id, &m.current)
	})
	if err != nil {
		return uuid.Nil, err
	}
	if len(matches) != 1 {
		return uuid.Nil, ErrNotFound
	}
	// Refuse a bearer issued before Authenticate even when the same Mac and
	// correlation survive the wipe. This is not evidence of agent arrival.
	if !matches[0].current {
		return uuid.Nil, ErrForbidden
	}
	return matches[0].id, nil
}
