package localadmin

import (
	"bytes"
	"context"
	"sort"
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
	StateCurrent    = "current"
	StateSuperseded = "superseded"
	StateFailed     = "failed"
	StateUncertain  = "uncertain"
)

// Operations.
const (
	OperationCreate = "create"
	OperationRotate = "rotate"
)

const (
	commandAccountConfiguration = "AccountConfiguration"
	commandSetAutoAdminPassword = "SetAutoAdminPassword"
)

// MaximumListedFailedVersions bounds the failed history a status read lists:
// a failed version is one the Mac never held, so it is history only. Every
// other version is listed in full (see Status). maximumSettleVersions bounds
// the open versions one settle considers; the one-open-change index allows
// one per device, so it is a safety bound only.
const (
	MaximumListedFailedVersions = 20
	maximumSettleVersions       = 16
)

// version is one custody row with the facts its effective state rests on.
type version struct {
	id, enrolment     uuid.UUID
	operation, stored string
	generationCurrent bool
	enrolmentActive   bool
	live              bool
	requesterClosed   bool
	sent              pgtype.Bool
	account           Account
	rotationDays      int
	requestedAt       time.Time
	resolvedAt        *time.Time
	firstRevealedAt   *time.Time
}

// fresh reports whether the version belongs to the device's current
// Authenticate generation and its active enrolment.
func (v version) fresh() bool { return v.generationCurrent && v.enrolmentActive }

// A sent change closed for requester access is still live for custody
// until its reply deadline. The queue will never deliver it again.
//
// effective is the state a reader may rely on. A pending version whose
// command is no longer queued or in flight, or that belongs to an earlier
// generation or enrolment, can no longer be answered: it failed when its
// command was provably never sent (the device never held the password), and
// is uncertain otherwise (the device may hold it).
func (v version) effective() string {
	if v.stored != StatePending {
		return v.stored
	}
	if v.live && v.fresh() {
		return StatePending
	}
	if v.sent.Valid && !v.sent.Bool {
		return StateFailed
	}
	return StateUncertain
}

// revealable is a version whose password the device may hold or may have
// held as the secure-token password: every version except a failed one.
// Apple changes only the login password of a managed administrator that holds
// a secure token, so a superseded password can still be the one FileVault or
// a secure-token operation needs.
func (v version) revealable() bool { return v.effective() != StateFailed }

type deviceFacts = escrowcustody.DeviceFacts

func readDeviceFacts(ctx context.Context, tx pgx.Tx, channel string) (deviceFacts, error) {
	return escrowcustody.ReadDeviceFacts(ctx, tx, channel)
}

// versionScope is whose versions a read may return: always one device
// channel's, and, when enrolment is set, only that enrolment's. A read made
// for an enrolment named by an API request always sets it, so a version bound
// to another enrolment is never listed, revealed or audited under this one.
// Device-wide reads (the open change, settling) leave it unset: the custody
// indexes allow one open and one current version per device.
type versionScope struct {
	channel   string
	enrolment uuid.UUID
}

func deviceScope(facts deviceFacts) versionScope { return versionScope{channel: facts.Channel} }

func enrolmentScope(facts deviceFacts, enrolment uuid.UUID) versionScope {
	return versionScope{channel: facts.Channel, enrolment: enrolment}
}

const (
	selectAll = iota
	selectPending
	selectOne
	selectCurrent
	selectHeld
	selectFailed
)

// noLimit reads every matching version.
const noLimit = 0

// readVersions lists custody versions in scope, newest first, with the queue
// facts their effective state needs; limit 0 reads them all. lock takes the
// rows FOR UPDATE. The device's current generation and active enrolment are
// read in the same statement as the versions, so a generation change or a new
// version that commits after the caller read facts can never make a live
// version look failed or stale.
//
// selectHeld is every version whose password the Mac holds or may hold (any
// stored state but failed); selectCurrent is the stored current version, at
// most one per device; selectFailed is versions the Mac never held.
func readVersions(ctx context.Context, tx pgx.Tx, scope versionScope, limit, selection int, id uuid.UUID, lock bool) ([]version, error) {
	query := `WITH f AS (
  SELECT d.authentication_generation AS generation,
    (SELECT e.id FROM mdm_enrolments e WHERE e.device_channel_id=d.device_channel_id AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out) AS active
  FROM mdm_devices d WHERE d.device_channel_id=$1)
SELECT c.id, c.enrolment_id, c.operation, c.state,
  f.generation IS NOT NULL AND c.authentication_generation=f.generation, f.active IS NOT NULL AND c.enrolment_id=f.active,
  COALESCE(q.state IN ('queued','in_flight') OR
    (q.closed_reason='requester-ended' AND q.attempts>0 AND m.expires_at>clock_timestamp()),false),
  COALESCE(q.closed_reason='requester-ended' AND q.attempts>0,false),
  CASE WHEN q.id IS NOT NULL THEN q.sent_at IS NOT NULL OR q.attempts>0 END,
  c.admin_short_name, c.admin_full_name, c.admin_hidden, c.primary_account, c.rotation_interval_days,
  c.requested_at, c.resolved_at, c.first_revealed_at
FROM mdm_ade_local_admin_custody c CROSS JOIN f
LEFT JOIN mdm_enrolment_queue q ON q.enrolment_id=c.enrolment_id AND q.command_id=c.command_id
LEFT JOIN mdm_commands m ON m.id=q.command_id
WHERE c.device_channel_id=$1 AND ($3::uuid IS NULL OR c.enrolment_id=$3::uuid)`
	switch selection {
	case selectPending:
		query += ` AND c.state='pending'`
	case selectOne:
		query += ` AND c.id=$4`
	case selectCurrent:
		query += ` AND c.state='current'`
	case selectHeld:
		query += ` AND c.state<>'failed'`
	case selectFailed:
		query += ` AND c.state='failed'`
	}
	query += ` ORDER BY c.requested_at DESC, c.id DESC LIMIT $2`
	if lock {
		query += ` FOR UPDATE OF c`
	}
	bound := pgtype.Int8{Int64: int64(limit), Valid: limit > 0}
	enrolment := pgtype.UUID{Bytes: scope.enrolment, Valid: scope.enrolment != uuid.Nil}
	args := []any{scope.channel, bound, enrolment}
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
		var resolved, firstRevealed pgtype.Timestamptz
		var fullName pgtype.Text
		if err = rows.Scan(&v.id, &v.enrolment, &v.operation, &v.stored, &v.generationCurrent, &v.enrolmentActive, &v.live, &v.requesterClosed, &v.sent,
			&v.account.ShortName, &fullName, &v.account.Hidden, &v.account.PrimaryAccount, &v.rotationDays, &v.requestedAt, &resolved, &firstRevealed); err != nil {
			return nil, err
		}
		if fullName.Valid {
			name := fullName.String
			v.account.FullName = &name
		}
		v.requestedAt = v.requestedAt.UTC()
		if resolved.Valid {
			at := resolved.Time.UTC()
			v.resolvedAt = &at
		}
		if firstRevealed.Valid {
			at := firstRevealed.Time.UTC()
			v.firstRevealedAt = &at
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// newestFirst orders versions as every read does: requested_at, then id,
// both descending.
func newestFirst(versions []version) {
	sort.SliceStable(versions, func(i, j int) bool {
		if !versions[i].requestedAt.Equal(versions[j].requestedAt) {
			return versions[i].requestedAt.After(versions[j].requestedAt)
		}
		return bytes.Compare(versions[i].id[:], versions[j].id[:]) > 0
	})
}

// heldSecret is one sealed password read for a delivery or reveal.
type heldSecret struct {
	id     uuid.UUID
	sealed mdmboundary.EscrowCiphertext
}

// readSealed reads one version's sealed password, bound to the enrolment and
// device channel it belongs to.
func readSealed(ctx context.Context, tx pgx.Tx, id, enrolment uuid.UUID, channel string) (heldSecret, error) {
	held := heldSecret{id: id}
	s := &held.sealed
	err := tx.QueryRow(ctx, `SELECT dek_generation, aad_version, nonce, ciphertext, tag FROM mdm_ade_local_admin_custody
WHERE id=$1 AND enrolment_id=$2 AND device_channel_id=$3`, id, enrolment, channel).Scan(&s.DEKGeneration, &s.AADVersion, &s.Nonce, &s.Ciphertext, &s.Tag)
	return held, err
}
