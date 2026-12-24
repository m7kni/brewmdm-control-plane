package recoverylock

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
)

// Custody version states, as stored.
const (
	StatePending    = "pending"
	StateVerifying  = "verifying"
	StateCurrent    = "current"
	StateSuperseded = "superseded"
	StateFailed     = "failed"
	StateUncertain  = "uncertain"
	StateCleared    = "cleared"
	// StateRetiring is a verified password a clear the device acknowledged has
	// removed. It stays revealable until a SecurityInfo answer from the
	// device's current Authenticate generation, received after the clear,
	// reports the lock off; it is superseded from then on.
	StateRetiring = "retiring"
)

// Readiness credential vocabulary: what a recovery or migration step may rely
// on for one device. Only "current" is ready.
const (
	CredentialNone      = "none"
	CredentialPending   = "pending"
	CredentialCurrent   = "current"
	CredentialUncertain = "uncertain"
	CredentialCleared   = "cleared"
	CredentialStale     = "stale"
	// CredentialDisagrees is a current-generation version the device's own
	// later SecurityInfo report contradicts.
	CredentialDisagrees = "device-disagrees"
)

// recoveryLockFactPath is the device's own SecurityInfo report, stored by the
// inventory projection (the same fact the lock read model surfaces).
const recoveryLockFactPath = "SecurityInfo/SecurityInfo/IsRecoveryLockEnabled"

// maximumListedVersions bounds the value-free history a status read returns;
// maximumReadinessVersions bounds the versions readiness considers (failed and
// superseded ones never count, so only repeated clears or unresolved changes
// accumulate toward it).
const (
	maximumListedVersions    = 20
	maximumReadinessVersions = 256
)

// Version selections for readVersions. selectSettle is every version whose
// effective state can move without a device answer: open changes and retiring
// passwords.
const (
	selectAll = iota
	selectSettle
	selectRelevant
	selectOne
)

// version is one custody row with the facts its effective state rests on.
type version struct {
	id, enrolment     uuid.UUID
	operation, stored string
	sealed            bool
	generationCurrent bool
	enrolmentActive   bool
	live              bool
	requesterClosed   bool
	sent              pgtype.Bool
	// lockOffConfirmed is, for a retiring version, a current-generation
	// SecurityInfo report of the lock off received after the clear that
	// retired it, from the active enrolment or, when the device has none, from
	// the enrolment that owns the version: leaving management must not reopen
	// a password the Mac confirmed removed.
	lockOffConfirmed bool
	requestedAt      time.Time
	resolvedAt       *time.Time
}

// fresh reports whether the version belongs to the device's current
// Authenticate generation and its active enrolment: only then can it describe
// what the device holds now.
func (v version) fresh() bool { return v.generationCurrent && v.enrolmentActive }

// A sent change closed for requester access is still live for custody
// until its reply deadline. The queue will never deliver it again.
//
// effective is the state a reader may rely on. An open version whose command
// is no longer queued or in flight, or that belongs to an earlier generation
// or enrolment, can no longer be answered: it failed when its SetRecoveryLock
// was provably never sent, and is uncertain otherwise.
//
// A retiring version is superseded once the device confirms the lock off. An
// adoption changes nothing on the device, so one that can no longer be
// answered adopted nothing: it failed.
func (v version) effective() string {
	if v.stored == StateRetiring {
		if v.lockOffConfirmed {
			return StateSuperseded
		}
		return StateRetiring
	}
	if v.stored != StatePending && v.stored != StateVerifying {
		return v.stored
	}
	if v.live && v.fresh() {
		return v.stored
	}
	if v.operation == OperationAdopt {
		return StateFailed
	}
	if v.stored == StatePending && v.sent.Valid && !v.sent.Bool {
		return StateFailed
	}
	return StateUncertain
}

// revealable is a version whose sealed password the device may hold: never a
// failed, superseded or cleared one.
func (v version) revealable() bool {
	switch v.effective() {
	case StatePending, StateVerifying, StateCurrent, StateUncertain, StateRetiring:
		return v.sealed
	default:
		return false
	}
}

type deviceFacts = escrowcustody.DeviceFacts

func readDeviceFacts(ctx context.Context, tx pgx.Tx, channel string) (deviceFacts, error) {
	return escrowcustody.ReadDeviceFacts(ctx, tx, channel)
}

// readVersions lists the device's custody versions, newest first, with the
// queue facts their effective state needs. lock takes the open rows FOR
// UPDATE for a writer that settles them.
func readVersions(ctx context.Context, tx pgx.Tx, facts deviceFacts, limit, selection int, lock bool) ([]version, error) {
	return readVersionsWhere(ctx, tx, facts, limit, selection, uuid.Nil, lock)
}

func readVersionsWhere(ctx context.Context, tx pgx.Tx, facts deviceFacts, limit, selection int, id uuid.UUID, lock bool) ([]version, error) {
	query := `SELECT c.id, c.enrolment_id, c.operation, c.state, c.ciphertext IS NOT NULL,
  c.authentication_generation IS NOT DISTINCT FROM $2::uuid, c.enrolment_id IS NOT DISTINCT FROM $3::uuid,
  COALESCE(q.state IN ('queued','in_flight') OR
    (q.closed_reason='requester-ended' AND q.attempts>0 AND m.expires_at>clock_timestamp()),false),
  COALESCE(sent.closed_reason='requester-ended' AND sent.attempts>0,false),
  CASE WHEN sent.id IS NOT NULL THEN sent.sent_at IS NOT NULL OR sent.attempts>0 END,
  c.state='retiring' AND EXISTS(
    SELECT 1 FROM mdm_inventory_facts f
    JOIN mdm_activation_lock_authentications a ON a.device_channel_id=c.device_channel_id AND a.authentication_generation=$2::uuid
    WHERE f.enrolment_id=COALESCE($3::uuid, c.enrolment_id) AND f.path=$5 AND f.value='false'::jsonb AND f.observed_at > a.authenticated_at
      AND f.observed_at > (SELECT max(k.resolved_at) FROM mdm_recovery_lock_custody k WHERE k.current_from_id=c.id AND k.operation='clear' AND k.state='cleared')),
  c.requested_at, c.resolved_at
FROM mdm_recovery_lock_custody c
LEFT JOIN mdm_enrolment_queue q ON q.enrolment_id=c.enrolment_id AND q.command_id=CASE WHEN c.state='verifying' THEN c.verify_command_id ELSE c.command_id END
LEFT JOIN mdm_enrolment_queue sent ON sent.enrolment_id=c.enrolment_id AND sent.command_id=c.command_id
LEFT JOIN mdm_commands m ON m.id=q.command_id
WHERE c.device_channel_id=$1`
	switch selection {
	case selectSettle:
		query += ` AND c.state IN ('pending','verifying','retiring')`
	case selectRelevant:
		query += ` AND c.state NOT IN ('failed','superseded')`
	case selectOne:
		query += ` AND c.id=$6`
	}
	query += ` ORDER BY c.requested_at DESC, c.id DESC LIMIT $4`
	if lock {
		query += ` FOR UPDATE OF c`
	}
	var active any
	if facts.ActiveEnrolment != uuid.Nil {
		active = facts.ActiveEnrolment
	}
	args := []any{facts.Channel, facts.Generation, active, limit, recoveryLockFactPath}
	if selection == selectOne {
		args = append(args, id)
	}
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []version
	for rows.Next() {
		var v version
		var resolved pgtype.Timestamptz
		if err = rows.Scan(&v.id, &v.enrolment, &v.operation, &v.stored, &v.sealed, &v.generationCurrent, &v.enrolmentActive, &v.live, &v.requesterClosed, &v.sent, &v.lockOffConfirmed, &v.requestedAt, &resolved); err != nil {
			return nil, err
		}
		// A device with no recorded generation proves no currentness.
		v.generationCurrent = v.generationCurrent && facts.Generation.Valid
		v.requestedAt = v.requestedAt.UTC()
		if resolved.Valid {
			at := resolved.Time.UTC()
			v.resolvedAt = &at
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// Readiness says whether a recovery or migration step may rely on the held
// credential. Only a verified version from the device's current Authenticate
// generation and active enrolment, not contradicted by the device's own later
// report, is ready.
type Readiness struct {
	Credential string `json:"credential"`
	Ready      bool   `json:"ready"`
}

func recoveryLockReadiness(ctx context.Context, tx pgx.Tx, facts deviceFacts, versions []version) (Readiness, error) {
	var stale bool
	for _, v := range versions {
		state := v.effective()
		if !v.fresh() {
			if state == StateCurrent || state == StateUncertain || state == StatePending || state == StateVerifying {
				stale = true
			}
			continue
		}
		switch state {
		case StatePending, StateVerifying:
			if v.requesterClosed {
				return Readiness{Credential: CredentialUncertain}, nil
			}
			return Readiness{Credential: CredentialPending}, nil
		}
	}
	for _, v := range versions {
		if !v.fresh() {
			continue
		}
		switch v.effective() {
		case StateCurrent:
			enabled, observed, err := readRecoveryLockReport(ctx, tx, facts.ActiveEnrolment)
			if err != nil {
				return Readiness{}, err
			}
			if enabled != nil && !*enabled && v.resolvedAt != nil && observed.After(*v.resolvedAt) {
				return Readiness{Credential: CredentialDisagrees}, nil
			}
			return Readiness{Credential: CredentialCurrent, Ready: true}, nil
		case StateUncertain:
			return Readiness{Credential: CredentialUncertain}, nil
		case StateCleared:
			return Readiness{Credential: CredentialCleared}, nil
		}
	}
	if stale {
		return Readiness{Credential: CredentialStale}, nil
	}
	return Readiness{Credential: CredentialNone}, nil
}

// readRecoveryLockReport returns the active enrolment's stored SecurityInfo
// IsRecoveryLockEnabled report. A missing or non-boolean value is no report.
func readRecoveryLockReport(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (*bool, time.Time, error) {
	if enrolment == uuid.Nil {
		return nil, time.Time{}, nil
	}
	var raw json.RawMessage
	var observed time.Time
	err := tx.QueryRow(ctx, `SELECT value, observed_at FROM mdm_inventory_facts WHERE enrolment_id=$1 AND path=$2`, enrolment, recoveryLockFactPath).Scan(&raw, &observed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	var value *bool
	if json.Unmarshal(raw, &value) != nil || value == nil {
		return nil, time.Time{}, nil
	}
	return value, observed.UTC(), nil
}

// activationLockReadiness reads the escrowed bypass code's generation. A code
// from an earlier Authenticate generation is kept for a reveal but is stale:
// a re-enrolment or managed migration invalidates it.
func activationLockReadiness(ctx context.Context, tx pgx.Tx, facts deviceFacts) (Readiness, error) {
	var current bool
	err := tx.QueryRow(ctx, `SELECT x.authentication_generation IS NOT DISTINCT FROM d.authentication_generation AND d.authentication_generation IS NOT NULL
FROM mdm_activation_lock_bypass_escrow x JOIN mdm_devices d ON d.device_channel_id=x.device_channel_id WHERE x.device_channel_id=$1`, facts.Channel).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return Readiness{Credential: CredentialNone}, nil
	}
	if err != nil {
		return Readiness{}, err
	}
	if !current || facts.ActiveEnrolment == uuid.Nil {
		return Readiness{Credential: CredentialStale}, nil
	}
	return Readiness{Credential: CredentialCurrent, Ready: true}, nil
}

// LockReadiness is the combined, value-free credential readiness for one
// device: what a migration or recovery step may rely on.
type LockReadiness struct {
	EnrolmentID    uuid.UUID `json:"enrolmentId"`
	RecoveryLock   Readiness `json:"recoveryLock"`
	ActivationLock Readiness `json:"activationLock"`
}

// ReadLockReadiness reads both lock credentials' readiness for the device
// channel of one enrolment in the caller's transaction. It writes nothing.
func ReadLockReadiness(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (LockReadiness, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1 AND user_channel_id IS NULL`, enrolment).Scan(&channel); errors.Is(err, pgx.ErrNoRows) {
		return LockReadiness{}, ErrNotFound
	} else if err != nil {
		return LockReadiness{}, err
	}
	facts, err := readDeviceFacts(ctx, tx, channel)
	if err != nil {
		return LockReadiness{}, err
	}
	versions, err := readVersions(ctx, tx, facts, maximumReadinessVersions, selectRelevant, false)
	if err != nil {
		return LockReadiness{}, err
	}
	out := LockReadiness{EnrolmentID: enrolment}
	if out.RecoveryLock, err = recoveryLockReadiness(ctx, tx, facts, versions); err != nil {
		return LockReadiness{}, err
	}
	if out.ActivationLock, err = activationLockReadiness(ctx, tx, facts); err != nil {
		return LockReadiness{}, err
	}
	return out, nil
}

// heldSecret is one sealed password read for a delivery or reveal.
type heldSecret struct {
	id     uuid.UUID
	sealed mdmboundary.EscrowCiphertext
}

func readSealed(ctx context.Context, tx pgx.Tx, id uuid.UUID, channel string) (heldSecret, error) {
	held := heldSecret{id: id}
	s := &held.sealed
	err := tx.QueryRow(ctx, `SELECT dek_generation, aad_version, nonce, ciphertext, tag FROM mdm_recovery_lock_custody
WHERE id=$1 AND device_channel_id=$2 AND ciphertext IS NOT NULL`, id, channel).Scan(&s.DEKGeneration, &s.AADVersion, &s.Nonce, &s.Ciphertext, &s.Tag)
	return held, err
}
