package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// lockedReadDeadline is a deadline that passes when the test says so: once the
// read is seen waiting for the lock. A timer would race the server's own limits
// on a busy machine.
type lockedReadDeadline struct {
	context.Context
	passed chan struct{}
}

func (d lockedReadDeadline) Done() <-chan struct{} { return d.passed }

func (d lockedReadDeadline) Err() error {
	select {
	case <-d.passed:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// This is the public source boundary, not compilation or private-key eligibility.
// All observations use real PostgreSQL, read-only transactions and a role that
// can read only the key's public identity and DER, while epoch custody is held.
func TestFileVaultSourceBindingExactHistoricalPublicIdentity(t *testing.T) {
	t.Parallel()
	h := startProfileSchemaWithLedger(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	owner := seedProfileOwner(ctx, t, h)
	exec := func(tx pgx.Tx, sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `REVOKE SELECT ON mdm_filevault_escrow_keys FROM brewmdm_app; GRANT SELECT(id,certificate_der) ON mdm_filevault_escrow_keys TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	// Negative controls establish that the observation's SQL capabilities really
	// exclude private columns and writes (rather than merely counting effects).
	if _, err := h.ApplicationPool().Exec(ctx, `SELECT key_ciphertext FROM mdm_filevault_escrow_keys`); err == nil {
		t.Fatal("private column unexpectedly readable")
	} else {
		var pgerr *pgconn.PgError
		if !errors.As(err, &pgerr) || pgerr.Code != "42501" {
			t.Fatalf("private-column control: %v", err)
		}
	}
	control, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	_, err = control.Exec(ctx, `UPDATE mdm_layer_assignments SET display_name=display_name WHERE false`)
	_ = control.Rollback(ctx)
	var pgerr *pgconn.PgError
	if !errors.As(err, &pgerr) || pgerr.Code != "25006" {
		t.Fatalf("read-only control: %v", err)
	}
	blocker, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	exec(blocker, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.mdm.filevault-escrow-key',0))`)

	type binding struct {
		enrolment, assignment, document, profile, key uuid.UUID
		revision                                      int64
	}
	fixture := func(t *testing.T, scenario string) binding {
		t.Helper()
		f := binding{enrolment: seedProfileDeliveryTarget(ctx, t, h), assignment: uuid.New(), document: uuid.New(), profile: uuid.New(), key: uuid.New(), revision: 1}
		tx, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		cert := []byte("historical-public-certificate")
		newCert := []byte("current-public-certificate")
		newKey, newProfile := uuid.New(), uuid.New()
		for i, key := range []uuid.UUID{f.key, newKey} {
			der := cert
			if i == 1 {
				der = newCert
			}
			digest := sha256.Sum256(der)
			exec(tx, `INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,(SELECT COALESCE(max(epoch),0)+1 FROM mdm_filevault_escrow_keys),'decrypt_only',$2,$3,1,1,$4,$5,$6)`, key, der, digest[:], make([]byte, 12), []byte{1}, make([]byte, 16))
		}
		for i, profile := range []uuid.UUID{f.profile, newProfile} {
			key, der := f.key, cert
			if i == 1 {
				key, der = newKey, newCert
			}
			raw := fileVaultSourceFixture(t, f.document, key, "IT", der)
			digest := sha256.Sum256(raw)
			source := "editor_filevault"
			if scenario == "non-filevault" {
				source = "editor_pppc"
			}
			exec(tx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,'com.example.filevault',$2,'FileVault',$3,$4,ARRAY['com.apple.security.pkcs1','com.apple.security.FDERecoveryKeyEscrow'],$5)`, profile, uuid.NewSHA1(f.document, []byte("profile")), raw, digest[:], source)
		}
		exec(tx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'FileVault',2,$3,clock_timestamp())`, f.assignment, f.enrolment, owner.UserID)
		for i, profile := range []uuid.UUID{f.profile, newProfile} {
			digest := sha256.Sum256([]byte(uuid.NewString()))
			exec(tx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,'claim',$3,$4,$5,$6,$6,clock_timestamp())`, f.assignment, i+1, profile, owner.UserID, owner.ID, digest[:])
		}
		exec(tx, `INSERT INTO mdm_profile_documents(id,enrolment_id,layer_assignment_id,profile_identifier,profile_uuid,payload_uuid,editor_kind) VALUES($1,$2,$3,'com.example.filevault',$4,$5,'filevault')`, f.document, f.enrolment, f.assignment, uuid.NewSHA1(f.document, []byte("profile")), uuid.NewSHA1(f.document, []byte("filevault.escrow")))
		addRevision := func(profile, key, certificate uuid.UUID, role bool) uuid.UUID {
			revision := uuid.New()
			exec(tx, `INSERT INTO mdm_profile_document_revisions(id,document_id,profile_id,canonical_payload,editor_kind) VALUES($1,$2,$3,'{"mode":"escrow_only","location":"IT"}','filevault')`, revision, f.document, profile)
			if role {
				exec(tx, `INSERT INTO mdm_profile_document_payloads(document_id,revision_id,payload_role,payload_uuid,escrow_key_id) VALUES($1,$2,'filevault.escrow-certificate',$3,$4)`, f.document, revision, certificate, key)
			}
			return revision
		}
		certificate := uuid.NewSHA1(f.document, []byte("filevault.escrow-certificate:"+f.key.String()))
		mappedKey, mappedUUID := f.key, certificate
		if scenario == "wrong-role-uuid" {
			mappedUUID = uuid.New()
		}
		if scenario == "wrong-public-der" {
			mappedKey = newKey
		}
		addRevision(f.profile, mappedKey, mappedUUID, scenario != "missing-role" && scenario != "other-profile-role-only")
		current := addRevision(newProfile, newKey, uuid.NewSHA1(f.document, []byte("filevault.escrow-certificate:"+newKey.String())), true)
		switch scenario {
		case "equivalent-history":
			addRevision(f.profile, f.key, certificate, true)
		case "conflicting-history-key":
			addRevision(f.profile, newKey, certificate, true)
		case "conflicting-history-uuid":
			addRevision(f.profile, f.key, uuid.New(), true)
		case "conflicting-history-missing-role":
			addRevision(f.profile, f.key, certificate, false)
		case "other-profile-role-only":
			addRevision(newProfile, f.key, certificate, true)
		case "wrong-revision":
			f.revision = 99
		case "wrong-profile":
			f.profile = newProfile
		case "retracted-revision":
			digest := sha256.Sum256([]byte(uuid.NewString()))
			exec(tx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,3,'retracted',$2,$3,$4,$4,clock_timestamp())`, f.assignment, owner.UserID, owner.ID, digest[:])
			f.revision = 3
		case "wrong-document":
			// The tuple is real, but its assignment has no linked document.
			other := uuid.New()
			exec(tx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'Other',1,$3,clock_timestamp())`, other, f.enrolment, owner.UserID)
			digest := sha256.Sum256([]byte(uuid.NewString()))
			exec(tx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$5,clock_timestamp())`, other, f.profile, owner.UserID, owner.ID, digest[:])
			f.assignment = other
		case "wrong-enrolment":
			f.enrolment = uuid.New()
		case "missing-profile":
			f.profile = uuid.New()
		}
		exec(tx, `UPDATE mdm_profile_documents SET current_revision_id=$2 WHERE id=$1`, f.document, current)
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return f
	}
	const promptLimits = `SET LOCAL lock_timeout='250ms'; SET LOCAL statement_timeout='2s'`
	read := func(t *testing.T, readCtx context.Context, f binding, limits string) (bool, error) {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		exec(tx, limits)
		document, key, bound, err := FileVaultSourceBindingTx(readCtx, tx, f.enrolment, f.assignment, f.profile, f.revision)
		if err == nil && bound && (document != f.document || key != f.key) {
			t.Fatalf("wrong public identity: %s %s", document, key)
		}
		if err == nil {
			var locks int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE pid=pg_backend_pid() AND (locktype IN ('advisory','tuple') OR (locktype='relation' AND mode<>'AccessShareLock'))`).Scan(&locks); err != nil || locks != 0 {
				t.Fatalf("observation authority locks=%d err=%v", locks, err)
			}
		}
		return bound, err
	}
	for _, scenario := range []string{"exact-historical", "equivalent-history", "non-filevault", "wrong-revision", "wrong-profile", "retracted-revision", "wrong-document", "wrong-enrolment", "missing-profile", "missing-role", "wrong-role-uuid", "wrong-public-der", "other-profile-role-only", "conflicting-history-key", "conflicting-history-uuid", "conflicting-history-missing-role"} {
		t.Run(scenario, func(t *testing.T) {
			f := fixture(t, scenario)
			bound, err := read(t, ctx, f, promptLimits)
			switch scenario {
			case "exact-historical", "equivalent-history":
				if err != nil || !bound {
					t.Fatalf("historical public binding=%v err=%v", bound, err)
				}
			case "non-filevault":
				if err != nil || bound {
					t.Fatalf("non-FileVault binding=%v err=%v", bound, err)
				}
			default:
				if !errors.Is(err, ErrInvalidProfile) || bound {
					t.Fatalf("%s must refuse exact identity: bound=%v err=%v", scenario, bound, err)
				}
			}
		})
	}
	t.Run("cancelled-read", func(t *testing.T) {
		f := fixture(t, "exact-historical")
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		bound, err := read(t, cancelled, f, promptLimits)
		if bound || !errors.Is(err, context.Canceled) || errors.Is(err, ErrInvalidProfile) || err.Error() != "FileVault source read unavailable" {
			t.Fatalf("cancelled read changed semantic sentinel: %v %v", bound, err)
		}
	})
	for _, table := range []string{"mdm_layer_assignment_revisions", "mdm_profile_document_revisions", "mdm_profile_document_payloads"} {
		t.Run("cancelled-query-"+table, func(t *testing.T) {
			f := fixture(t, "exact-historical")
			lock, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback(ctx) }()
			exec(lock, `LOCK TABLE `+table+` IN ACCESS EXCLUSIVE MODE`)
			var locker int
			if err := lock.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&locker); err != nil {
				t.Fatal(err)
			}
			deadline := lockedReadDeadline{ctx, make(chan struct{})}
			waited := make(chan error, 1)
			go func() {
				defer close(deadline.passed)
				for waiting := false; !waiting; time.Sleep(5 * time.Millisecond) {
					if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, locker).Scan(&waiting); err != nil {
						waited <- err
						return
					}
				}
				waited <- nil
			}()
			// The server's own limits only end a test that hangs.
			bound, err := read(t, deadline, f, `SET LOCAL lock_timeout=0; SET LOCAL statement_timeout='60s'`)
			if err := <-waited; err != nil {
				t.Fatalf("the read was not seen waiting for the lock: %v", err)
			}
			if bound || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrInvalidProfile) || err.Error() != "FileVault source read unavailable" {
				t.Fatalf("interrupted historical read changed semantic sentinel: %v %v", bound, err)
			}
		})
	}
}
