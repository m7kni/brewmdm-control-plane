//go:build !no_testdb

package command

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"io"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func closedSealedTestFactory(ctx context.Context, t *testing.T, h *testdb.Harness) *brewcrypto.TxCipherFactory {
	t.Helper()
	var instance string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("synthetic closed command fixture wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	return factory
}

func TestClosedSealedMigrationPreservesCustodyAndRefusesPlaintext(t *testing.T) {
	t.Parallel()
	h := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	files := fstest.MapFS{}
	root := os.DirFS("../../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	const fragment = "000000001044_mdm_closed_sealed_commands.sql"
	for _, name := range names {
		if name >= fragment {
			continue
		}
		raw, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	prior, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	step, err := os.ReadFile("../../../db/migrations/075_mdm_closed_sealed_commands.sql")
	if err != nil {
		t.Fatal(err)
	}
	headers := strings.SplitN(string(step), "\n", 4)
	if len(headers) != 4 || headers[1] != "-- from-digest: "+prior.HexDigest() {
		t.Fatal("migration predecessor digest mismatch")
	}
	compressed, err := os.Open("../../../db/migrations/snapshots/" + prior.HexDigest() + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = compressed.Close() }()
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()
	snapshot, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(snapshot, prior.SQL) {
		t.Fatal("migration snapshot differs from exact predecessor")
	}
	body, err := fs.ReadFile(root, fragment)
	if err != nil {
		t.Fatal(err)
	}
	files[fragment] = &fstest.MapFile{Data: body}
	target, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	if headers[2] != "-- to-digest: "+target.HexDigest() || headers[3] != string(body) {
		t.Fatal("migration target/body mismatch")
	}
	if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
		t.Fatal(err)
	}
	enrol := seedQueueEnrolment(ctx, t, h, "migration-custody")
	fetchUUID := uuid.NewString()
	queue := NewPostgresQueue(h.ApplicationPool())
	if err := queue.Enqueue(ctx, QueueCommand{EnrolmentID: enrol, UUID: fetchUUID, RequestType: activationLockBypassCodeKey, Raw: secretFreeActivationLockRequest(fetchUUID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// The prior sealed table and FileVault placeholder must survive unchanged.
	fvUUID := uuid.NewString()
	fv := []byte(`<?xml version="1.0"?><dict><key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict></dict>`)
	if err := queue.Enqueue(ctx, QueueCommand{EnrolmentID: enrol, UUID: fvUUID, RequestType: "RotateFileVaultKey", Raw: fv, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_sealed_command_bodies(queue_id,command_id,dek_generation,aad_version,nonce,ciphertext,tag) SELECT q.id,c.id,1,1,decode(repeat('01',12),'hex'),decode('010203','hex'),decode(repeat('02',16),'hex') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, fvUUID); err != nil {
		t.Fatal(err)
	}
	bad := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SetRecoveryLock',convert_to('unsealed prior body','UTF8'),clock_timestamp()+interval '1 hour')`, bad, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	tx, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, string(step)); err == nil {
		t.Fatal("migration silently retained plaintext")
	}
	_ = tx.Rollback(ctx)
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_commands WHERE id=$1`, bad); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, string(step)); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_sealed_command_bodies WHERE ciphertext=decode('010203','hex')`).Scan(&count); err != nil || count != 1 {
		t.Fatal("existing sealed custody changed", err)
	}

	// The historical upgrade and custody checks above use their own schema.
	// Supply the later connect, push and Setup Assistant tables only for
	// the current poll of the command enqueued before the upgrade.
	if _, err := h.MigrationPool().Exec(ctx, `CREATE TABLE mdm_enrolment_connects (enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE, last_connect_at timestamptz NOT NULL); GRANT SELECT, INSERT, UPDATE (last_connect_at) ON mdm_enrolment_connects TO brewmdm_app; CREATE TABLE mdm_push_observations (enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE, outcome text NOT NULL, reason_class text, observed_at timestamptz NOT NULL); GRANT SELECT, INSERT ON mdm_push_observations TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `CREATE TABLE mdm_setup_assistant_states (enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE, awaiting_configuration boolean NOT NULL, observed_at timestamptz NOT NULL, hold_started_at timestamptz, hold_authentication_generation uuid); GRANT SELECT ON mdm_setup_assistant_states TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	// Queue ordering also reads ADE migration releases. The canonical fragment
	// from step 212 only adds a table referencing the existing bridge and
	// enrolment tables; it neither changes nor copies the historical rows.
	adeMigrationDDL, err := fs.ReadFile(root, "000000001623_ade_managed_migration.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, string(adeMigrationDDL)); err != nil {
		t.Fatalf("install ADE migration schema for current poll: %v", err)
	}
	served, err := queue.ReportAndNext(ctx, enrol, Result{Status: "Idle"})
	if err != nil || served.Command == nil || served.Command.UUID != fetchUUID {
		t.Fatal("existing Activation Lock fetch no longer delivers", err)
	}
}
