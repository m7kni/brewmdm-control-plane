package adesync

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

type PostgresStore struct{ pool *pgxpool.Pool }

func NewPostgresStore(pool *pgxpool.Pool) (*PostgresStore, error) {
	if pool == nil {
		return nil, ErrUnavailable
	}
	return &PostgresStore{pool}, nil
}

// begin opens every store transaction at READ COMMITTED, never the pool
// default. The fragment 1034 eligibility clears run in these transactions
// after their sync-state row lock wait; only READ COMMITTED lets them see an
// activation that committed during that wait (BMC-0338).
func (s *PostgresStore) begin(ctx context.Context) (pgx.Tx, error) {
	return s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
}

type postgresSync struct {
	tx            pgx.Tx
	binding       Binding
	cursor        Cursor
	receiptID     string
	attemptID     int64
	baselineID    *string
	predecessorID *string
	startedAt     time.Time
	lastFullSync  time.Time
	full          bool
	readbackRows  int64
	defaults      map[string]string
}

func (s *PostgresStore) BeginSync(ctx context.Context, b Binding) (SyncTransaction, error) {
	if !validBinding(b) {
		return nil, ErrInvalid
	}
	attemptID, err := s.registerSyncAttempt(ctx, b)
	if err != nil {
		return nil, err
	}
	// Registration has committed and released its connection before acquiring
	// the page transaction. Its attempt survives page failure or cancellation.
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	fail := func() (SyncTransaction, error) { rollback(tx); return nil, ErrUnavailable }
	if err = enterSyncStateWrite(ctx, tx, b.ServerID); err != nil {
		return fail()
	}
	var version string
	var value *string
	var observed *time.Time
	var predecessor, baseline *string
	var lastFullSync *time.Time
	if err = tx.QueryRow(ctx, `SELECT credential_version,cursor_value,cursor_observed_at,bridge_receipt_id::text FROM mdm_ade_sync_state WHERE server_id=$1 FOR UPDATE`, b.ServerID).Scan(&version, &value, &observed, &predecessor); err != nil {
		return fail()
	}
	cursor := Cursor{}
	// A new credential generation never resumes a predecessor's checkpoint. A
	// same-server replacement is safe but still deserves a fresh full fetch.
	if version == b.CredentialVersion && value != nil && observed != nil && predecessor != nil {
		if err = tx.QueryRow(ctx, `SELECT head.baseline_receipt_id::text, baseline.sync_started_at
 FROM mdm_ade_sync_receipts head
 LEFT JOIN mdm_ade_sync_receipts baseline ON baseline.receipt_id=head.baseline_receipt_id
  AND baseline.server_id=head.server_id AND baseline.credential_version=head.credential_version AND baseline.full_fetch
 WHERE head.receipt_id=$1 AND head.server_id=$2 AND head.credential_version=$3`, *predecessor, b.ServerID, b.CredentialVersion).Scan(&baseline, &lastFullSync); err != nil {
			return fail()
		}
		cursor = Cursor{*value, *observed}
	} else {
		predecessor = nil
	}
	var started time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&started); err != nil {
		return fail()
	}
	defaults, err := readDefaults(ctx, tx, b.ServerID)
	if err != nil {
		return fail()
	}
	sync := &postgresSync{tx: tx, binding: b, cursor: cursor, receiptID: uuid.NewString(), attemptID: attemptID, baselineID: baseline, predecessorID: predecessor, startedAt: started, defaults: defaults}
	if lastFullSync != nil {
		sync.lastFullSync = *lastFullSync
	}
	return sync, nil
}

// registerSyncAttempt uses the same state fence as assignment admission and
// page/command writers. First-state creation, the exclusive fence and attempt
// INSERT are one narrow transaction, so no attempt can commit behind a reader's
// retained FOR SHARE lock. Cancellation while waiting publishes neither a new
// state nor an attempt. Only after this separate transaction commits may the
// rollback-able page transaction begin; there is no held-resource pool acquire.
func (s *PostgresStore) registerSyncAttempt(ctx context.Context, b Binding) (int64, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return 0, ErrUnavailable
	}
	defer rollback(tx)
	if err = enterSyncStateWrite(ctx, tx, b.ServerID); err != nil {
		return 0, err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,$2) ON CONFLICT(server_id) DO NOTHING`, b.ServerID, b.CredentialVersion); err != nil {
		return 0, ErrUnavailable
	}
	var server string
	if err = tx.QueryRow(ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id=$1 FOR UPDATE`, b.ServerID).Scan(&server); err != nil {
		return 0, ErrUnavailable
	}
	var attemptID int64
	if err = tx.QueryRow(ctx, `INSERT INTO mdm_ade_sync_attempts(server_id,credential_version) VALUES($1,$2) RETURNING attempt_id`, b.ServerID, b.CredentialVersion).Scan(&attemptID); err != nil {
		return 0, ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return 0, ErrUnavailable
	}
	return attemptID, nil
}

func (s *postgresSync) Cursor() Cursor          { return s.cursor }
func (s *postgresSync) LastFullSync() time.Time { return s.lastFullSync }
func (s *postgresSync) ReadbackRows() int64     { return s.readbackRows }
func (s *postgresSync) Reset(ctx context.Context) error {
	s.full = true
	s.baselineID = &s.receiptID
	s.predecessorID = nil
	if _, err := s.tx.Exec(ctx, `DELETE FROM mdm_ade_devices WHERE server_id=$1`, s.binding.ServerID); err != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *postgresSync) Apply(ctx context.Context, devices []ade.Device, until time.Time) error {
	for _, d := range devices {
		raw, err := json.Marshal(d)
		if err != nil {
			return ErrUnavailable
		}
		effective := until
		deleted := false
		if d.OpType != nil && d.OpDate != nil {
			effective = *d.OpDate
			deleted = *d.OpType == "deleted"
			// The duplicate operation identity is exact UTC nanoseconds. The later
			// appearance replaces its document, including across pages and sync runs.
			if _, err = s.tx.Exec(ctx, `INSERT INTO mdm_ade_device_operations(server_id,serial_number,op_type,op_date,document) VALUES($1,$2,$3,$4,$5) ON CONFLICT(server_id,serial_number,op_type,op_date) DO UPDATE SET document=EXCLUDED.document`, s.binding.ServerID, d.SerialNumber, string(*d.OpType), effective.UTC().Format(time.RFC3339Nano), raw); err != nil {
				return ErrUnavailable
			}
		}
		if _, err = s.tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_observations(receipt_id,serial_number,deleted,profile_uuid,profile_status) VALUES($1,$2,$3,$4,$5)`, s.receiptID, d.SerialNumber, deleted, d.ProfileUUID, d.ProfileStatus); err != nil {
			return ErrUnavailable
		}
		// Chronology, not page order, chooses the serial projection. Equal dates
		// intentionally accept the latest appearance (including a corrected repeat).
		result, err := s.tx.Exec(ctx, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(server_id,serial_number) DO UPDATE SET document=EXCLUDED.document,effective_second=EXCLUDED.effective_second,effective_nanosecond=EXCLUDED.effective_nanosecond,deleted=EXCLUDED.deleted WHERE (EXCLUDED.effective_second,EXCLUDED.effective_nanosecond)>=(mdm_ade_devices.effective_second,mdm_ade_devices.effective_nanosecond)`, s.binding.ServerID, d.SerialNumber, raw, effective.Unix(), effective.Nanosecond(), deleted)
		if err != nil {
			return ErrUnavailable
		}
		if result.RowsAffected() == 1 {
			if _, err = s.tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_readbacks(server_id,serial_number,receipt_id) VALUES($1,$2,$3) ON CONFLICT(server_id,serial_number) DO UPDATE SET receipt_id=EXCLUDED.receipt_id`, s.binding.ServerID, d.SerialNumber, s.receiptID); err != nil {
				return ErrUnavailable
			}
			s.readbackRows++
		}
	}
	return nil
}
func (s *postgresSync) Commit(ctx context.Context, c Cursor) error {
	if !ascii(c.Value, 4096) || c.ObservedAt.IsZero() || s.baselineID == nil {
		return ErrInvalid
	}
	// Use the final projection, not individual page arrivals. An incremental
	// sync can have no rows for a device that was already eligible.
	for _, platform := range []string{"macos", "ios", "ipados"} {
		if profile := s.defaults[platform]; profile != "" {
			if err := QueueDefaultAssignments(ctx, s.tx, s.binding.ServerID, platform, profile); err != nil {
				return ErrUnavailable
			}
		}
	}
	if _, err := s.tx.Exec(ctx, `INSERT INTO mdm_ade_sync_receipts(receipt_id,server_id,credential_version,baseline_receipt_id,predecessor_receipt_id,full_fetch,sync_started_at,sync_completed_at,attempt_id) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp(),$8)`, s.receiptID, s.binding.ServerID, s.binding.CredentialVersion, s.baselineID, s.predecessorID, s.full, s.startedAt, s.attemptID); err != nil {
		return ErrUnavailable
	}
	if _, err := s.tx.Exec(ctx, `UPDATE mdm_ade_sync_state SET credential_version=$2,cursor_value=$3,cursor_observed_at=$4,bridge_receipt_id=$5 WHERE server_id=$1`, s.binding.ServerID, s.binding.CredentialVersion, c.Value, c.ObservedAt, s.receiptID); err != nil {
		return ErrUnavailable
	}
	if s.tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}
func rollback(tx pgx.Tx) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = tx.Rollback(ctx)
}
func (s *postgresSync) Close(context.Context) { rollback(s.tx) }
func (s *PostgresStore) PutProfile(ctx context.Context, b Binding, id string, t Target, p ade.ProfileDefinition) error {
	return s.putProfile(ctx, b, id, t, p, false)
}

// PutDefinedProfile distinguishes a local Define success from a fetched profile.
// Fetching a foreign UUID cannot establish local definition provenance.
func (s *PostgresStore) PutDefinedProfile(ctx context.Context, b Binding, id string, t Target, p ade.ProfileDefinition) error {
	return s.putProfile(ctx, b, id, t, p, true)
}

func (s *PostgresStore) putProfile(ctx context.Context, b Binding, id string, t Target, p ade.ProfileDefinition, defined bool) error {
	if !validBinding(b) || !ade.ValidProfileIdentifier(id) || !profileValid(t, p) {
		return ErrInvalid
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return ErrInvalid
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,$2) ON CONFLICT(server_id) DO NOTHING`, b.ServerID, b.CredentialVersion); err != nil {
		return ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profiles(server_id,profile_uuid,platform,os_major,os_minor,definition,defined_credential_version) VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $7 THEN $8 ELSE NULL END) ON CONFLICT(server_id,profile_uuid) DO UPDATE SET platform=EXCLUDED.platform,os_major=EXCLUDED.os_major,os_minor=EXCLUDED.os_minor,definition=EXCLUDED.definition,defined_credential_version=COALESCE(EXCLUDED.defined_credential_version,mdm_ade_profiles.defined_credential_version)`, b.ServerID, id, t.Platform, t.Major, t.Minor, raw, defined, b.CredentialVersion); err != nil {
		return ErrUnavailable
	}
	if tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}
func (s *PostgresStore) CheckAssignment(ctx context.Context, b Binding, id string, serials []string) error {
	if !validBinding(b) || !ascii(id, 255) {
		return ErrInvalid
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_profiles WHERE server_id=$1 AND profile_uuid=$2)`, b.ServerID, id).Scan(&exists); err != nil {
		return ErrUnavailable
	}
	if !exists {
		return ErrInvalid
	}
	var count int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number=ANY($2::text[]) AND NOT deleted`, b.ServerID, serials).Scan(&count); err != nil {
		return ErrUnavailable
	}
	if count != len(serials) {
		return ErrInvalid
	}
	return nil
}

// SaveAssignment retains the observation-only Store contract. It cannot mint a
// pre-call intent, resolve an uncertain command, or qualify bridge admission.
// Service.Assign uses registerAssignment/completeAssignment for PostgreSQL.
func (s *PostgresStore) SaveAssignment(ctx context.Context, b Binding, id string, results map[string]string, attempt int) error {
	if !validBinding(b) || !ascii(id, 255) || attempt < 1 || attempt > maxAssignAttempts {
		return ErrInvalid
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer rollback(tx)
	// Serialize command receipts with sync-start. A readback must begin after
	// the successful command receipt, not merely finish after it.
	if err = enterSyncStateWrite(ctx, tx, b.ServerID); err != nil {
		return err
	}
	var server string
	if err = tx.QueryRow(ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id=$1 FOR UPDATE`, b.ServerID).Scan(&server); err != nil {
		return ErrUnavailable
	}
	for serial, state := range results {
		if !ascii(serial, 127) {
			return ErrInvalid
		}
		switch state {
		case "SUCCESS", "THROTTLED", "NOT_ACCESSIBLE", "FAILED", "upstream-rejected":
		default:
			return ErrInvalid
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_profile_assignments(server_id,profile_uuid,serial_number,state,attempt,credential_version) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(server_id,profile_uuid,serial_number) DO UPDATE SET state=EXCLUDED.state,attempt=EXCLUDED.attempt,observed_at=clock_timestamp(),credential_version=EXCLUDED.credential_version,intent_id=NULL`, b.ServerID, id, serial, state, attempt, b.CredentialVersion); err != nil {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_assignment_receipts(server_id,credential_version,profile_uuid,serial_number,state) VALUES($1,$2,$3,$4,$5)`, b.ServerID, b.CredentialVersion, id, serial, state); err != nil {
			return ErrUnavailable
		}
	}
	if tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}

// Keep SQL failures private; callers receive only the package's classifications.
var _ Store = (*PostgresStore)(nil)
var _ SyncTransaction = (*postgresSync)(nil)
