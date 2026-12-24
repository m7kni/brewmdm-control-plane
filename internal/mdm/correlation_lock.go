package mdm

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// LockCorrelationTargets takes transaction locks for a proposed write set.
// Callers must recompute that set at READ COMMITTED after locking and roll
// back on any difference. Never wait on a channel while holding an endpoint.
func LockCorrelationTargets(ctx context.Context, tx pgx.Tx, endpoints []uuid.UUID, channels []string) error {
	if len(endpoints) > 0 {
		// This is the first lock in automatic reconciliation. Lifecycle and manual
		// writers may already hold other locks and use NOWAIT below instead.
		if err := lockCorrelationEndpoints(ctx, tx, endpoints, false); err != nil {
			return err
		}
	}
	slices.Sort(channels)
	for _, channel := range slices.Compact(channels) {
		if err := tryCorrelationChannel(ctx, tx, channel); err != nil {
			return err
		}
	}
	return nil
}

// NO KEY UPDATE excludes the other correlation and lifecycle writers, endpoint
// updates and erasure, but not a foreign-key KEY SHARE: rows that merely
// reference the endpoint, such as group memberships, need not wait.
func lockCorrelationEndpoints(ctx context.Context, tx pgx.Tx, endpoints []uuid.UUID, nowait bool) error {
	const query = `SELECT id FROM managed_endpoints /* mdm_agent_device_correlations */ WHERE id=ANY($1::uuid[]) ORDER BY id FOR NO KEY UPDATE`
	statement := query
	if nowait {
		statement += " NOWAIT"
	}
	tag, err := tx.Exec(ctx, statement, endpoints)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != int64(len(endpoints)) {
		return pgx.ErrNoRows
	}
	return nil
}

func tryCorrelationChannel(ctx context.Context, tx pgx.Tx, channel string) error {
	ok, err := TryLockDeviceChannel(ctx, tx, channel)
	if err != nil {
		return err
	}
	if !ok {
		return ErrTargetMutationSetChanged
	}
	return nil
}

// LockCorrelationChange serialises manual bind/unbind with reconciliation.
// Pass the proposed endpoint for a bind, nil otherwise. The caller owns a
// READ COMMITTED transaction and must roll back on error.
func LockCorrelationChange(ctx context.Context, tx pgx.Tx, channel string, next *uuid.UUID) error {
	return lockCorrelationChange(ctx, tx, channel, next, false, false)
}

// ErrEnrolmentFenceUnavailable means no lifecycle change was admitted.
// A check-in must retry rather than acknowledge an uncommitted transition.
var ErrEnrolmentFenceUnavailable = errors.New("MDM enrolment fence unavailable")

// LockEnrolmentChange extends the existing lifecycle barrier to a linked
// endpoint. The caller must roll back its READ COMMITTED transaction on error.
func LockEnrolmentChange(ctx context.Context, tx pgx.Tx, channel string) error {
	if err := lockCorrelationChange(ctx, tx, channel, nil, true, false); err != nil {
		return errors.Join(ErrEnrolmentFenceUnavailable, err)
	}
	return nil
}

// LockCheckOutChange is LockEnrolmentChange for a signed CheckOut, which a
// device does not reliably resend. It waits for a busy linked endpoint,
// bounded by the request context, instead of refusing. Call it only as the
// transaction's first lock, so the wait holds nothing another writer needs.
// The channel acquisition stays non-waiting.
func LockCheckOutChange(ctx context.Context, tx pgx.Tx, channel string) error {
	if err := lockCorrelationChange(ctx, tx, channel, nil, true, true); err != nil {
		return errors.Join(ErrEnrolmentFenceUnavailable, err)
	}
	return nil
}

func lockCorrelationChange(ctx context.Context, tx pgx.Tx, channel string, next *uuid.UUID, lifecycle, waitEndpoint bool) error {
	current := func() (*uuid.UUID, error) {
		var id *uuid.UUID
		err := tx.QueryRow(ctx, `SELECT agent_device_id FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return id, err
	}
	old, err := current()
	if err != nil {
		return err
	}
	var endpoints []uuid.UUID
	if old != nil {
		endpoints = append(endpoints, *old)
	}
	if next != nil && (old == nil || *old != *next) {
		endpoints = append(endpoints, *next)
	}
	if lifecycle && len(endpoints) == 0 {
		// Preserve the existing lifecycle barrier for an unlinked channel. There
		// is no endpoint lock to invert, and a newly linked channel aborts below.
		err = LockDeviceChannel(ctx, tx, channel)
	} else {
		if len(endpoints) > 0 {
			if err = lockCorrelationEndpoints(ctx, tx, endpoints, !waitEndpoint); err != nil {
				return err
			}
		}
		err = tryCorrelationChannel(ctx, tx, channel)
		if waitEndpoint {
			err = retryCheckOutChannel(ctx, tx, channel, err)
		}
	}
	if err != nil {
		return err
	}
	locked, err := current()
	if err != nil {
		return err
	}
	if (old == nil) != (locked == nil) || old != nil && *old != *locked {
		return ErrTargetMutationSetChanged
	}
	return nil
}

// checkOutChannelWait bounds how long a CheckOut polls a busy channel. It
// never blocks while holding the endpoint, so a holder that needs that
// endpoint cannot deadlock with it; it only waits until this gives up.
const checkOutChannelWait = 5 * time.Second

func retryCheckOutChannel(ctx context.Context, tx pgx.Tx, channel string, err error) error {
	deadline := time.Now().Add(checkOutChannelWait)
	for errors.Is(err, ErrTargetMutationSetChanged) && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return err
		case <-time.After(25 * time.Millisecond):
		}
		err = tryCorrelationChannel(ctx, tx, channel)
	}
	return err
}
