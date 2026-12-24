package activationlock_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// This fixture uses inert envelope bytes. It proves database behaviour, not
// cryptography, request admission or the ordering of a production dispatcher.
func TestActivationLockServerCustodySchema(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.MigrationPool()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	wantSQLState := func(label, state string, err error) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != state {
			t.Fatalf("%s: want SQLSTATE %s, got %v", label, state, err)
		}
	}
	refuse := func(label, state, q string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, q, args...)
		wantSQLState(label, state, err)
	}
	enrolment, generation, credential := uuid.New(), uuid.New(), uuid.New()
	otherEnrolment, otherGeneration := uuid.New(), uuid.New()
	owner, session := uuid.New(), uuid.New()
	channel, otherChannel := "inert-iphone", "inert-ipad"
	for _, device := range []struct {
		channel, family       string
		enrolment, generation uuid.UUID
	}{{channel, "iPhone", enrolment, generation}, {otherChannel, "iPad", otherEnrolment, otherGeneration}} {
		exec(`INSERT INTO mdm_devices(device_channel_id, platform, model_family, authentication_generation)
			VALUES ($1, 'ios', $2, $3)`, device.channel, device.family, device.generation)
		exec(`INSERT INTO mdm_enrolments(id, normalised_id, device_channel_id, enrolment_type, supervised)
			VALUES ($1, $2, $2, 'device', true)`, device.enrolment, device.channel)
	}
	nonce, tag := make([]byte, 12), make([]byte, 16)
	serverBytes, deviceBytes, newerDeviceBytes := []byte{1, 2}, []byte{3, 4}, []byte{5, 6}
	exec(`INSERT INTO mdm_ade_token_custody(custody_id, dek_generation, aad_version, nonce, ciphertext, tag)
		VALUES ($1, 1, 1, $2, $3, $4)`, credential, nonce, []byte{7, 8}, tag)

	const insertCode = `INSERT INTO mdm_activation_lock_server_codes
		(id, device_channel_id, enrolment_id, authentication_generation, product_family, ade_server_id,
		ade_credential_version, serial_number, org_device_id, listing_generation, linkage_generation,
		owner_user_id, owner_session_id, owner_authority_sha256, dek_generation, aad_version, nonce,
		ciphertext, tag, sealed_at)
		VALUES ($1,$2,$3,$4,$5,'inert-ade',$6,'inert-serial','inert-org-device',1,1,$7,$8,$9,1,1,$10,$11,$12,clock_timestamp())`
	code, first, retry := uuid.New(), uuid.New(), uuid.New()
	const admit = `INSERT INTO mdm_activation_lock_server_attempts
		(confirmation_id, server_code_id, previous_confirmation_id, admitted_at) VALUES ($1,$2,$3,clock_timestamp())`
	observe := func() ([]byte, error) {
		var payload []byte
		err := pool.QueryRow(ctx, `SELECT c.ciphertext FROM mdm_activation_lock_server_codes c
			JOIN mdm_activation_lock_server_attempts a ON a.server_code_id=c.id
			WHERE c.id=$1 AND a.confirmation_id=$2`, code, first).Scan(&payload)
		return payload, err
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, insertCode, code, channel, enrolment, generation, "iPhone", credential,
		owner, session, make([]byte, 32), nonce, serverBytes, tag); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, admit, first, code, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := observe(); !errors.Is(err, pgx.ErrNoRows) {
		t.Fatalf("uncommitted custody visible to the independent observer: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := observe(); err != nil || !bytes.Equal(got, serverBytes) {
		t.Fatalf("independent observer did not find committed custody and admission: %v", err)
	}

	for _, data := range [][]byte{deviceBytes, newerDeviceBytes} {
		command := uuid.New()
		// Use the inert sealed-body sentinel for the source command FK; nothing is delivered.
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
			VALUES ($1,$2,'ActivationLockBypassCode',convert_to('BREWMDM-SEALED:ActivationLockBypassCode','UTF8'),clock_timestamp())`, command, command.String())
		exec(`INSERT INTO mdm_activation_lock_device_codes
			(id,enrolment_id,authentication_generation,source_command_id,dek_generation,aad_version,nonce,ciphertext,tag,sealed_at)
			VALUES ($1,$2,$3,$4,1,1,$5,$6,$7,clock_timestamp())`, uuid.New(), enrolment, generation, command, nonce, data, tag)
	}
	refuse("device code overwrite", "23514", `UPDATE mdm_activation_lock_device_codes SET ciphertext=$1`, newerDeviceBytes)
	refuse("server code overwrite", "23514", `UPDATE mdm_activation_lock_server_codes SET ciphertext=$1 WHERE id=$2`, newerDeviceBytes, code)
	refuse("binding replacement", "23505", insertCode, uuid.New(), channel, enrolment, uuid.New(), "iPhone", credential,
		owner, session, make([]byte, 32), nonce, newerDeviceBytes, tag)
	refuse("Mac family", "23514", insertCode, uuid.New(), otherChannel, otherEnrolment, otherGeneration, "Mac", credential,
		owner, session, make([]byte, 32), nonce, serverBytes, tag)
	other := uuid.New()
	exec(insertCode, other, otherChannel, otherEnrolment, otherGeneration, "iPad", credential,
		owner, session, make([]byte, 32), nonce, newerDeviceBytes, tag)

	refuse("unresolved attempt retry", "23503", admit, retry, code, first)
	const settle = `UPDATE mdm_activation_lock_server_attempts SET outcome=$1, settled_at=clock_timestamp() WHERE confirmation_id=$2`
	exec(settle, "unknown", first)
	refuse("confirmation replay", "23505", admit, first, code, nil)
	refuse("retry on different binding", "23503", admit, retry, other, first)
	exec(admit, retry, code, first)
	refuse("parallel successor", "23505", admit, uuid.New(), code, first)
	refuse("rewrite unknown", "23514", settle, "enabled", first)
	exec(settle, "enabled", retry)
	refuse("enabled attempt retry", "23503", admit, uuid.New(), code, retry)

	abandoned := uuid.New()
	exec(`INSERT INTO mdm_activation_lock_server_attempts(confirmation_id,server_code_id,admitted_at) VALUES($1,$2,clock_timestamp()-interval '1 hour')`, abandoned, other)
	for range 2 {
		if _, err := activationlock.Sweep(ctx, h.ApplicationPool(), time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	var recovered int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_activation_lock_server_attempts a JOIN audit_events e ON e.data->>'confirmationId'=a.confirmation_id::text WHERE a.confirmation_id=$1 AND a.outcome='unknown' AND e.event_type='mdm.activation-lock.server-code-settled' AND e.data->>'cause'='interrupted' AND e.actor_user_id IS NULL`, abandoned).Scan(&recovered); err != nil || recovered != 1 {
		t.Fatalf("interrupted attempt settled and audited %d times: %v", recovered, err)
	}
	var retainedDeviceCodes int
	if err := pool.QueryRow(ctx, `SELECT count(DISTINCT ciphertext) FROM mdm_activation_lock_device_codes
		WHERE enrolment_id=$1 AND ciphertext IN ($2,$3)`, enrolment, deviceBytes, newerDeviceBytes).Scan(&retainedDeviceCodes); err != nil || retainedDeviceCodes != 2 {
		t.Fatalf("both earlier device envelopes must still exist: count=%d, err=%v", retainedDeviceCodes, err)
	}
	if got, err := observe(); err != nil || !bytes.Equal(got, serverBytes) {
		t.Fatalf("original server envelope lost after device writes and retry: %v", err)
	}
	for _, table := range []string{"mdm_activation_lock_device_codes", "mdm_activation_lock_server_codes", "mdm_activation_lock_server_attempts"} {
		_, err := h.ApplicationPool().Exec(ctx, "SELECT 1 FROM "+table+" LIMIT 1")
		wantSQLState("serving role read", "42501", err)
	}
}
