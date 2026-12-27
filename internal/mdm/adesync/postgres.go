package adesync

import (
	"context"
	"encoding/json"
	"errors"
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

func (s *PostgresStore) prepareSync(ctx context.Context, b Binding) (preparedSync, error) {
	if !validBinding(b) {
		return preparedSync{}, ErrInvalid
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return preparedSync{}, ErrUnavailable
	}
	defer rollback(tx)
	out := preparedSync{binding: b}
	var version string
	var value *string
	var observed *time.Time
	var receiptID, baseline *string
	var lastFullSync *time.Time
	err = tx.QueryRow(ctx, `SELECT credential_version,cursor_value,cursor_observed_at,bridge_receipt_id::text FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&version, &value, &observed, &receiptID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return preparedSync{}, ErrUnavailable
	default:
		out.exists = true
		out.credentialVersion = version
		out.cursorValue = value
		out.cursorObservedAt = observed
		out.receiptID = receiptID
		// A new credential generation never resumes a predecessor's checkpoint. A
		// same-server replacement is safe but still deserves a fresh full fetch.
		if version == b.CredentialVersion && value != nil && observed != nil && receiptID != nil {
			if err = tx.QueryRow(ctx, `SELECT head.baseline_receipt_id::text, baseline.sync_started_at
 FROM mdm_ade_sync_receipts head
 LEFT JOIN mdm_ade_sync_receipts baseline ON baseline.receipt_id=head.baseline_receipt_id
  AND baseline.server_id=head.server_id AND baseline.credential_version=head.credential_version AND baseline.full_fetch
 WHERE head.receipt_id=$1 AND head.server_id=$2 AND head.credential_version=$3`, *receiptID, b.ServerID, b.CredentialVersion).Scan(&baseline, &lastFullSync); err != nil {
				return preparedSync{}, ErrUnavailable
			}
			out.cursor = Cursor{*value, *observed}
			out.baselineID = baseline
			if lastFullSync != nil {
				out.lastFullSync = *lastFullSync
			}
		}
	}
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&out.startedAt); err != nil {
		return preparedSync{}, ErrUnavailable
	}
	return out, nil
}

func (p preparedSync) matches(exists bool, version string, value *string, observed *time.Time, receiptID *string) bool {
	if !p.exists {
		if !exists {
			return true
		}
		// PutProfile may create an empty sync-state row for the same credential
		// before the first sync commits; any other credential or committed
		// checkpoint means the state changed while pages were being read.
		return version == p.binding.CredentialVersion && value == nil && observed == nil && receiptID == nil
	}
	if !exists {
		return false
	}
	return version == p.credentialVersion &&
		sameStringPtr(value, p.cursorValue) &&
		sameTimePtr(observed, p.cursorObservedAt) &&
		sameStringPtr(receiptID, p.receiptID)
}

func sameStringPtr(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func sameTimePtr(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

// Bound the arrays sent in one statement, independently of Apple page sizes.
const deviceBatchSize = 1000

type deviceBatch struct {
	serials                                  []string
	deleted                                  []bool
	profiles, statuses                       []*string
	opSerials, opTypes, opDates, opDocuments []string
	waves                                    []projectionWave
}

type projectionWave struct {
	serials, documents []string
	seconds            []int64
	nanos              []int
	deleted            []bool
}

func encodeDevices(pages []syncPage) ([]deviceBatch, error) {
	type operation struct{ serial, kind, date string }
	operations := make(map[operation]int)
	occurrences := make(map[string]int)
	var batches []deviceBatch
	var b *deviceBatch
	for _, page := range pages {
		for _, d := range page.devices {
			if b == nil || len(b.serials) == deviceBatchSize {
				batches = append(batches, deviceBatch{})
				b = &batches[len(batches)-1]
				clear(operations)
				clear(occurrences)
			}
			raw, err := json.Marshal(d)
			if err != nil {
				return nil, ErrUnavailable
			}
			document := string(raw)
			effective, deleted := page.until, false
			if d.OpType != nil && d.OpDate != nil {
				effective, deleted = *d.OpDate, *d.OpType == "deleted"
				// Keep the last document per exact UTC instant. Across batches
				// the database upsert performs the same replacement.
				key := operation{d.SerialNumber, string(*d.OpType), effective.UTC().Format(time.RFC3339Nano)}
				if i, ok := operations[key]; ok {
					b.opDocuments[i] = document
				} else {
					operations[key] = len(b.opDocuments)
					b.opSerials = append(b.opSerials, key.serial)
					b.opTypes = append(b.opTypes, key.kind)
					b.opDates = append(b.opDates, key.date)
					b.opDocuments = append(b.opDocuments, document)
				}
			}
			b.serials = append(b.serials, d.SerialNumber)
			b.deleted = append(b.deleted, deleted)
			b.profiles = append(b.profiles, d.ProfileUUID)
			b.statuses = append(b.statuses, (*string)(d.ProfileStatus))

			// PostgreSQL cannot update a conflict target twice in one statement.
			// Apply the nth appearance of each serial in the nth wave, so even
			// equal-time corrections count as separate readback writes.
			n := occurrences[d.SerialNumber]
			occurrences[d.SerialNumber]++
			if n == len(b.waves) {
				b.waves = append(b.waves, projectionWave{})
			}
			w := &b.waves[n]
			w.serials = append(w.serials, d.SerialNumber)
			w.documents = append(w.documents, document)
			w.seconds = append(w.seconds, effective.Unix())
			w.nanos = append(w.nanos, effective.Nanosecond())
			w.deleted = append(w.deleted, deleted)
		}
	}
	return batches, nil
}

func applyEncodedDevices(ctx context.Context, tx pgx.Tx, serverID, receiptID string, batches []deviceBatch) (int64, error) {
	var readbackRows int64
	for _, b := range batches {
		if len(b.opSerials) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_device_operations(server_id,serial_number,op_type,op_date,document)
 SELECT $1,serial,kind,op_date,doc::jsonb FROM unnest($2::text[],$3::text[],$4::text[],$5::text[]) AS ops(serial,kind,op_date,doc)
 ON CONFLICT(server_id,serial_number,op_type,op_date) DO UPDATE SET document=EXCLUDED.document`, serverID, b.opSerials, b.opTypes, b.opDates, b.opDocuments); err != nil {
				return 0, ErrUnavailable
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_bridge_observations(receipt_id,serial_number,deleted,profile_uuid,profile_status)
 SELECT $1::uuid,* FROM unnest($2::text[],$3::boolean[],$4::text[],$5::text[])`, receiptID, b.serials, b.deleted, b.profiles, b.statuses); err != nil {
			return 0, ErrUnavailable
		}
		for _, w := range b.waves {
			tag, err := tx.Exec(ctx, `WITH applied AS (
 INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted)
 SELECT $1,serial,doc::jsonb,secs,nanos,deleted FROM unnest($2::text[],$3::text[],$4::bigint[],$5::integer[],$6::boolean[]) AS devices(serial,doc,secs,nanos,deleted)
 ON CONFLICT(server_id,serial_number) DO UPDATE SET document=EXCLUDED.document,effective_second=EXCLUDED.effective_second,effective_nanosecond=EXCLUDED.effective_nanosecond,deleted=EXCLUDED.deleted
 WHERE (EXCLUDED.effective_second,EXCLUDED.effective_nanosecond)>=(mdm_ade_devices.effective_second,mdm_ade_devices.effective_nanosecond)
 RETURNING server_id,serial_number)
 INSERT INTO mdm_ade_bridge_readbacks(server_id,serial_number,receipt_id) SELECT server_id,serial_number,$7::uuid FROM applied
 ON CONFLICT(server_id,serial_number) DO UPDATE SET receipt_id=EXCLUDED.receipt_id`, serverID, w.serials, w.documents, w.seconds, w.nanos, w.deleted, receiptID)
			if err != nil {
				return 0, ErrUnavailable
			}
			readbackRows += tag.RowsAffected()
		}
	}
	return readbackRows, nil
}

func (s *PostgresStore) commitSync(ctx context.Context, state preparedSync, full bool, pages []syncPage, c Cursor) (int64, error) {
	if !validBinding(state.binding) || !ascii(c.Value, 4096) || c.ObservedAt.IsZero() {
		return 0, ErrInvalid
	}
	receiptID := uuid.NewString()
	var baselineID, predecessorID *string
	if full {
		baselineID = &receiptID
	} else {
		baselineID = state.baselineID
		predecessorID = state.receiptID
		if baselineID == nil || predecessorID == nil {
			return 0, ErrInvalid
		}
	}
	encoded, err := encodeDevices(pages)
	if err != nil {
		return 0, err
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return 0, ErrUnavailable
	}
	defer rollback(tx)
	if err = enterSyncStateWrite(ctx, tx, state.binding.ServerID); err != nil {
		return 0, err
	}
	var exists bool
	var version string
	var value *string
	var observed *time.Time
	var currentReceipt *string
	err = tx.QueryRow(ctx, `SELECT credential_version,cursor_value,cursor_observed_at,bridge_receipt_id::text FROM mdm_ade_sync_state WHERE server_id=$1 FOR UPDATE`, state.binding.ServerID).Scan(&version, &value, &observed, &currentReceipt)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return 0, ErrUnavailable
	default:
		exists = true
	}
	if !state.matches(exists, version, value, observed, currentReceipt) {
		return 0, errSyncStateChanged
	}
	if !exists {
		if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,$2)`, state.binding.ServerID, state.binding.CredentialVersion); err != nil {
			return 0, ErrUnavailable
		}
	}
	var attemptID int64
	if err = tx.QueryRow(ctx, `INSERT INTO mdm_ade_sync_attempts(server_id,credential_version) VALUES($1,$2) RETURNING attempt_id`, state.binding.ServerID, state.binding.CredentialVersion).Scan(&attemptID); err != nil {
		return 0, ErrUnavailable
	}
	defaults, err := readDefaults(ctx, tx, state.binding.ServerID)
	if err != nil {
		return 0, ErrUnavailable
	}
	if full {
		if _, err = tx.Exec(ctx, `DELETE FROM mdm_ade_devices WHERE server_id=$1`, state.binding.ServerID); err != nil {
			return 0, ErrUnavailable
		}
	}
	readbackRows, err := applyEncodedDevices(ctx, tx, state.binding.ServerID, receiptID, encoded)
	if err != nil {
		return 0, ErrUnavailable
	}
	// Use the final projection, not individual page arrivals. An incremental
	// sync can have no rows for a device that was already eligible.
	for _, platform := range []string{"macos", "ios", "ipados"} {
		if profile := defaults[platform]; profile != "" {
			if err := QueueDefaultAssignments(ctx, tx, state.binding.ServerID, platform, profile); err != nil {
				return 0, ErrUnavailable
			}
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_sync_receipts(receipt_id,server_id,credential_version,baseline_receipt_id,predecessor_receipt_id,full_fetch,sync_started_at,sync_completed_at,attempt_id) VALUES($1,$2,$3,$4,$5,$6,$7,clock_timestamp(),$8)`, receiptID, state.binding.ServerID, state.binding.CredentialVersion, baselineID, predecessorID, full, state.startedAt, attemptID); err != nil {
		return 0, ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE mdm_ade_sync_state SET credential_version=$2,cursor_value=$3,cursor_observed_at=$4,bridge_receipt_id=$5 WHERE server_id=$1`, state.binding.ServerID, state.binding.CredentialVersion, c.Value, c.ObservedAt, receiptID); err != nil {
		return 0, ErrUnavailable
	}
	if tx.Commit(ctx) != nil {
		return 0, ErrUnavailable
	}
	return readbackRows, nil
}

func (s *PostgresStore) recordFailedSyncAttempt(ctx context.Context, b Binding) error {
	if !validBinding(b) {
		return ErrInvalid
	}
	_, err := s.registerSyncAttempt(ctx, b)
	return err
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
	encoded, err := encodeDevices([]syncPage{{devices: devices, until: until}})
	if err != nil {
		return err
	}
	readbackRows, err := applyEncodedDevices(ctx, s.tx, s.binding.ServerID, s.receiptID, encoded)
	if err != nil {
		return err
	}
	s.readbackRows += readbackRows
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
var _ detachedSyncStore = (*PostgresStore)(nil)
var _ SyncTransaction = (*postgresSync)(nil)
