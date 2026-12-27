// Package rotation is the on-demand Owner FileVault personal recovery key
// rotation (FileVault escrow contract r2.1 section 5, packet P7). A fresh
// native Owner queues RotateFileVaultKey for one device; the queued command is
// only the BREWMDM-SEALED placeholder, and the connect queue builds its body at
// delivery, opening the current personal recovery key (PRK) from FileVault
// custody only then, because Apple requires it as FileVaultUnlock.Password.
// The device's EncryptedNewRecoveryKey reply is escrowed back by
// filevault.IngestService, bound to the rotation row by command id.
//
// Everything here is behind the FileVault escrow switch: with it off nothing
// is queued and a queued placeholder is never materialised.
package rotation

import (
	"context"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/userenrollment"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// RequestType is the one command this package produces and materialises.
const RequestType = "RotateFileVaultKey"

// CommandTTL is the contract's 24-hour rotation lifetime (r2.1 section 5.2
// step 3), not the queue's 7-day default.
const CommandTTL = 24 * time.Hour

// Placeholder is the exact durable command body fragment 1089 admits.
var Placeholder = []byte("BREWMDM-SEALED:" + RequestType)

var (
	ErrDisabled   = errors.New("FileVault escrow is disabled")
	ErrForbidden  = errors.New("FileVault rotation requires a fresh native Owner session")
	ErrNotFound   = errors.New("FileVault rotation device is not actively enrolled")
	ErrIneligible = errors.New("FileVault rotation target is ineligible")
	ErrConflict   = errors.New("FileVault rotation conflicts with current custody")
)

// Receipt is the value-free queued-rotation receipt.
type Receipt struct {
	RotationID      uuid.UUID `json:"rotationId"`
	DeviceChannelID string    `json:"deviceChannelId"`
	EnrolmentID     uuid.UUID `json:"enrolmentId"`
	CommandUUID     uuid.UUID `json:"commandUuid"`
	FromGeneration  int64     `json:"fromGeneration"`
	State           string    `json:"state"`
	RequestedAt     time.Time `json:"requestedAt"`
	ExpiresAt       time.Time `json:"expiresAt"`
}

// Request queues one RotateFileVaultKey for the device's active device-channel
// enrolment. Authority is a fresh native Owner session, re-proved inside the
// transaction after every lock. The r2.1 section 5.2 step 2 preconditions are
// read with the device locked: an escrowed_verified or stale verdict (which
// already requires the FileVault document to be device-effective, FileVault on
// and a personal key reported) holding a current escrow record, no open
// anomaly, no rotation in flight, DeviceLockAndRemovePasscode issued, and a
// target Apple's generated tables allow RotateFileVaultKey on. No key material
// is read here: the command row holds only the placeholder.
func Request(ctx context.Context, pool *pgxpool.Pool, enabled bool, device string, owner, session uuid.UUID) (Receipt, error) {
	if !enabled {
		return Receipt{}, ErrDisabled
	}
	if owner == uuid.Nil {
		return Receipt{}, ErrForbidden
	}
	return request(ctx, pool, device, ownerRequester{owner: owner, session: session})
}

// requester is who a rotation is queued for: the fresh native Owner of the
// on-demand route, or the server acting on an Owner-set schedule. Both reach
// the device through the same locks, preconditions, sealed placeholder and
// materialiser; only the authority and the audit fact differ.
type requester interface {
	origin(context.Context) commandorigin.Origin
	// authorise re-proves the authority with the device locked; it runs
	// after every lock and once more before commit.
	authorise(ctx context.Context, tx pgx.Tx) error
	// admit is the requester's own check on the locked verdict.
	admit(ctx context.Context, tx pgx.Tx, verdict filevault.Verdict, device string, now time.Time) error
	// record writes the rotation row and its value-free audit fact.
	record(ctx context.Context, tx pgx.Tx, row rotationRow) error
}

type rotationRow struct {
	id, enrolment, fromEscrow, replyKey, command uuid.UUID
	device                                       string
	fromGeneration                               int64
	intervalMonths                               int
	now                                          time.Time
}

type ownerRequester struct{ owner, session uuid.UUID }

func (r ownerRequester) authorise(ctx context.Context, tx pgx.Tx) error {
	return requireOwner(ctx, tx, r.owner, r.session)
}

func (ownerRequester) admit(context.Context, pgx.Tx, filevault.Verdict, string, time.Time) error {
	return nil
}

func (r ownerRequester) record(ctx context.Context, tx pgx.Tx, row rotationRow) error {
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_filevault_rotations(id,device_channel_id,enrolment_id,from_escrow_id,from_prk_generation,reply_key_id,command_id,state,requested_by,requested_source,requested_at) VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,'owner',$9)`, row.id, row.device, row.enrolment, row.fromEscrow, row.fromGeneration, row.replyKey, row.command, r.owner, row.now); err != nil {
		return err
	}
	var event uuid.UUID
	if err := tx.QueryRow(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) VALUES('mdm.filevault.rotation-requested',$1,$2,$3,$4::jsonb) RETURNING id`, r.owner, filevault.AuditSubject(row.device), row.now, fmt.Sprintf(`{"schemaVersion":1,"rotationId":%q,"fromGeneration":%d}`, row.id.String(), row.fromGeneration)).Scan(&event); err != nil {
		return err
	}
	return audit.LinkAgentEvent(ctx, tx, event)
}

func request(ctx context.Context, pool *pgxpool.Pool, device string, who requester) (Receipt, error) {
	if pool == nil || device == "" || len(device) > 255 || who == nil {
		return Receipt{}, ErrForbidden
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		return Receipt{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = who.authorise(ctx, tx); err != nil {
		return Receipt{}, err
	}
	var enrolment uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL AND enabled AND NOT checked_out ORDER BY updated_at DESC,id DESC LIMIT 1`, device).Scan(&enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrNotFound
	}
	if err != nil {
		return Receipt{}, err
	}
	if _, err = mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	if err = mdmboundary.LockDeviceChannel(ctx, tx, device); err != nil {
		return Receipt{}, err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, device); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return Receipt{}, ErrConflict
	} else if err != nil {
		return Receipt{}, err
	}
	// The same lock ingestion holds: a rotation is never requested against
	// custody that a concurrent result is changing.
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "filevault-prk:"+device); err != nil {
		return Receipt{}, err
	}
	var rights int64
	err = tx.QueryRow(ctx, `SELECT r.rights_mask FROM mdm_enrolments e JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id WHERE e.id=$1 AND e.device_channel_id=$2 AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out FOR UPDATE OF e`, enrolment, device).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrConflict
	}
	if err != nil {
		return Receipt{}, err
	}
	// Row and advisory locks may outlast the freshness window: re-prove.
	if err = who.authorise(ctx, tx); err != nil {
		return Receipt{}, err
	}
	if err = userenrollment.RefuseCommand(ctx, tx, enrolment, RequestType); errors.Is(err, userenrollment.ErrRefused) {
		return Receipt{}, ErrIneligible
	} else if err != nil {
		return Receipt{}, err
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrIneligible
	}
	if err != nil {
		return Receipt{}, err
	}
	right, err := schema.RequiredAccessRight(RequestType, target)
	if err != nil || right == "" || !schema.AllowsAccessRight(rights, right) {
		return Receipt{}, ErrIneligible
	}
	for _, key := range []string{"KeyType", "FileVaultUnlock", "FileVaultUnlock.Password", "ReplyEncryptionCertificate"} {
		if err = schema.ValidateKey(schema.FamilyCommand, RequestType, key, target); err != nil {
			return Receipt{}, ErrIneligible
		}
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Receipt{}, err
	}
	// An earlier rotation whose command can no longer be answered is settled
	// first, so a lost command never blocks the device forever.
	if err = settleDevice(ctx, tx, device, now); err != nil {
		return Receipt{}, err
	}
	verdict, err := filevault.ReadVerdict(ctx, tx, device, now)
	if err != nil {
		return Receipt{}, err
	}
	if verdict.AnomalyOpen {
		return Receipt{}, ErrConflict
	}
	switch verdict.State {
	case "escrowed_verified", "stale":
	case "rotation_pending", "rotation_awaiting_confirmation", "rotation_unknown_outcome":
		return Receipt{}, ErrConflict
	default:
		return Receipt{}, ErrIneligible
	}
	var open bool
	if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_filevault_rotations WHERE device_channel_id=$1 AND state IN ('queued','in_flight','awaiting_confirmation','unknown_outcome'))`, device).Scan(&open); err != nil {
		return Receipt{}, err
	}
	if open {
		return Receipt{}, ErrConflict
	}
	if err = who.admit(ctx, tx, verdict, device, now); err != nil {
		return Receipt{}, err
	}
	var fromID uuid.UUID
	var fromGeneration int64
	err = tx.QueryRow(ctx, `SELECT p.id,p.prk_generation FROM mdm_filevault_prk_escrow p JOIN mdm_filevault_status s ON s.device_channel_id=p.device_channel_id AND s.current_escrow_id=p.id WHERE p.device_channel_id=$1 AND p.state='current' AND NOT s.anomaly_open FOR SHARE OF p`, device).Scan(&fromID, &fromGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrIneligible
	}
	if err != nil {
		return Receipt{}, err
	}
	var replyKey uuid.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM mdm_filevault_escrow_keys WHERE state='active' FOR SHARE`).Scan(&replyKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return Receipt{}, ErrIneligible
	}
	if err != nil {
		return Receipt{}, err
	}
	rotationID, commandID, commandUUID := uuid.New(), uuid.New(), uuid.New()
	expires := now.Add(CommandTTL)
	queries := mdmdb.New(tx)
	if _, err = queries.LockMDMEnrolmentQueuePosition(ctx, pgconv.UUID(enrolment)); err != nil {
		return Receipt{}, err
	}
	position, err := queries.NextMDMQueuePosition(ctx, pgconv.UUID(enrolment))
	if err != nil {
		return Receipt{}, err
	}
	if err = commandorigin.Insert(ctx, tx, who.origin(ctx), commandID, commandUUID.String(), RequestType, Placeholder, expires); err != nil {
		return Receipt{}, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'queued')`, uuid.New(), enrolment, commandID, int64(position)); err != nil {
		return Receipt{}, err
	}
	row := rotationRow{id: rotationID, enrolment: enrolment, fromEscrow: fromID, replyKey: replyKey, command: commandID, device: device, fromGeneration: fromGeneration, now: now}
	if verdict.RotationIntervalMonths != nil {
		row.intervalMonths = *verdict.RotationIntervalMonths
	}
	if err = who.record(ctx, tx, row); err != nil {
		return Receipt{}, err
	}
	if err = refreshStatus(ctx, tx, device, now); err != nil {
		return Receipt{}, err
	}
	if err = who.authorise(ctx, tx); err != nil {
		return Receipt{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return Receipt{}, err
	}
	return Receipt{RotationID: rotationID, DeviceChannelID: device, EnrolmentID: enrolment, CommandUUID: commandUUID, FromGeneration: fromGeneration, State: "queued", RequestedAt: now, ExpiresAt: expires}, nil
}

// requireOwner is the fresh native Owner predicate, locked through commit.
// auth reports every failure, a database fault included, as one refusal, so
// a refusal is only ErrForbidden while the transaction is still usable: a
// failed statement (lock or statement timeout, lost connection) aborts the
// transaction, and that fault is returned as a dependency failure instead.
func requireOwner(ctx context.Context, tx pgx.Tx, owner, session uuid.UUID) error {
	if session == uuid.Nil {
		err := auth.RequireAgentOperation(ctx, tx, owner, "", true)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		}
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	if err = auth.RequireFreshNativeAdministrativeSession(ctx, tx, owner, session, now); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if _, probe := tx.Exec(ctx, `SELECT 1`); probe != nil {
			return fmt.Errorf("FileVault rotation authority check failed: %w", probe)
		}
		return ErrForbidden
	}
	return nil
}

// refreshStatus persists the recomputed verdict on an existing status row; the
// verdict itself is always derived from custody, never from this column.
func refreshStatus(ctx context.Context, tx pgx.Tx, device string, now time.Time) error {
	verdict, err := filevault.ReadVerdict(ctx, tx, device, now)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_filevault_status SET state=$2,updated_at=$3 WHERE device_channel_id=$1`, device, verdict.State, now)
	return err
}

func (r ownerRequester) origin(ctx context.Context) commandorigin.Origin {
	return commandorigin.Personal(r.owner, auth.AdmittedUse(ctx), "secret-owner")
}
func (scheduledRequester) origin(context.Context) commandorigin.Origin {
	return commandorigin.Automatic("scheduled key rotation")
}
func (revealedRequester) origin(context.Context) commandorigin.Origin {
	return commandorigin.Automatic("rotate after reveal")
}
