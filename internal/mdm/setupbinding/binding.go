// Package setupbinding attributes authenticated agent evidence to the active Mac enrolment.
package setupbinding

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Binding is the exact enrolment and MDM authentication generation. Both
// fields are NULL when there is no unambiguous active target.
type Binding struct {
	Enrolment, Generation pgtype.UUID
}

// Eligibility distinguishes absence of a current binding from a channel whose
// currentness could not be established without waiting.
type Eligibility uint8

const (
	Ineligible Eligibility = iota
	Eligible
	Busy
)

// Current keeps legacy evidence unbound on contention rather than refusing
// the request. Call Probe when the caller must distinguish that from absence.
func Current(ctx context.Context, tx pgx.Tx, endpointID pgtype.UUID) (Binding, error) {
	binding, _, err := Probe(ctx, tx, endpointID)
	return binding, err
}

// Probe tries the channel lock without waiting: callers hold agent authority
// locks, so waiting for MDM lifecycle writers would invert the lock order.
// Only the post-lock read establishes eligibility. Keep the lock to commit.
func Probe(ctx context.Context, tx pgx.Tx, endpointID pgtype.UUID) (Binding, Eligibility, error) {
	var channel string
	err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_agent_device_correlations
 WHERE agent_device_id=$1 AND status='verified' LIMIT 1`, endpointID).Scan(&channel)
	if errors.Is(err, pgx.ErrNoRows) {
		return Binding{}, Ineligible, nil
	}
	if err != nil {
		return Binding{}, Ineligible, err
	}
	locked, err := mdm.TryLockDeviceChannel(ctx, tx, channel)
	if err != nil {
		return Binding{}, Ineligible, err
	}
	if !locked {
		return Binding{}, Busy, nil
	}
	var b Binding
	err = tx.QueryRow(ctx, `SELECT e.id, d.authentication_generation
 FROM mdm_agent_device_correlations c
 JOIN mdm_devices d ON d.device_channel_id=c.device_channel_id
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 JOIN mdm_enrolment_validation_target target ON target.enrolment_id=e.id AND target.platform='macos'
 JOIN mdm_activation_lock_authentications witness ON witness.device_channel_id=d.device_channel_id AND witness.authentication_generation=d.authentication_generation
 JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
 WHERE c.agent_device_id=$1 AND c.device_channel_id=$2 AND c.status='verified' AND e.enabled AND NOT e.checked_out
 AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
 AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
  WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high'))`, endpointID, channel).Scan(&b.Enrolment, &b.Generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return Binding{}, Ineligible, nil
	}
	if err != nil {
		return Binding{}, Ineligible, err
	}
	return b, Eligible, nil
}

// SessionPair is Probe for an authority that only a confirmed reader pair may
// use. The session must have authenticated as the Mac's current pair, and the
// pair must still stand. Any other session is Ineligible.
func SessionPair(ctx context.Context, tx pgx.Tx, endpointID, sessionID pgtype.UUID) (Binding, Eligibility, error) {
	b, eligibility, err := Probe(ctx, tx, endpointID)
	if err != nil || eligibility != Eligible {
		return Binding{}, eligibility, err
	}
	var current bool
	err = tx.QueryRow(ctx, `SELECT reader_pair_matches($1,$2,$3) AND EXISTS (SELECT 1 FROM device_sessions s
 JOIN device_authentication_challenges c ON c.id=s.authentication_challenge_id AND c.device_id=s.device_id AND c.key_id=s.key_id
 WHERE s.id=$4 AND s.device_id=$1 AND c.purpose='device-session' AND c.status='consumed'
 AND c.setup_enrolment_id=$2 AND c.setup_authentication_generation=$3)`, endpointID, b.Enrolment, b.Generation, sessionID).Scan(&current)
	if err != nil {
		return Binding{}, Ineligible, err
	}
	if !current {
		return Binding{}, Ineligible, nil
	}
	return b, Eligible, nil
}
