package schema_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// The ordered upgrade keeps the original channel escrow and the exact
// challenge issuer/binding. The reserved selector does not select a new escrow.
func TestActivationLockRevealSelectorMigrationPreservesBinding(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	const marker = "ADD CONSTRAINT mdm_activation_lock_reveal_challenges_legacy_selector_check"
	index := -1
	for i, step := range current.Steps {
		if !bytes.Contains(step.SQL, []byte(marker)) {
			continue
		}
		if index >= 0 {
			t.Fatal("multiple migrations introduce the legacy Activation Lock selector")
		}
		index = i
	}
	// In the test-only control, exercise the populated predecessor before
	// expecting the selector fence. Missing schema must not mask a bad seed.
	prior, target := current, current
	if index >= 0 {
		if index == 0 {
			t.Fatal("legacy Activation Lock selector step has no predecessor")
		}
		prior = fpSnapshotSource(t, current, index)
		if index+1 < len(current.Steps) {
			target = fpSnapshotSource(t, current, index+1)
		}
		if current.Steps[index-1].ToDigest != prior.HexDigest() || current.Steps[index].FromDigest != prior.HexDigest() || target.HexDigest() != current.Steps[index].ToDigest {
			t.Fatal("legacy Activation Lock selector step does not chain from its exact predecessor")
		}
	}

	ctx := t.Context()
	h := startEmptyParallel(t)
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)

	app, admin := h.ApplicationPool(), h.MigrationPool()
	const device = "synthetic-activation-lock-upgrade"
	enrolment, command, escrow, actor := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	generation, session, challenge := uuid.New(), uuid.New(), uuid.New()
	seed := func(name, sql string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	seed("actor", `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	seed("device", `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
VALUES($1,'ios','iPhone','iOS','26.1',$2)`, device, generation)
	seed("enrolment", `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type) VALUES($1,$2,$2,'device')`, enrolment, device)
	// The exact closed sealed-body sentinel is inert. This is a foreign-key
	// parent only: the fixture creates no command delivery or payload.
	seed("source record", `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
VALUES($1,$2,'ActivationLockBypassCode',convert_to('BREWMDM-SEALED:ActivationLockBypassCode','UTF8'),statement_timestamp()+interval '1 day')`, command, command.String())
	seed("custody", `INSERT INTO mdm_activation_lock_custody(device_channel_id,enrolment_id,authentication_generation,platform,window_started_at,window_ends_at,state,updated_at)
VALUES($1,$2,$3,'ios',statement_timestamp(),statement_timestamp()+interval '15 days','escrowed',statement_timestamp())`, device, enrolment, generation)
	seed("escrow", `INSERT INTO mdm_activation_lock_bypass_escrow(id,device_channel_id,enrolment_id,source_command_id,dek_generation,aad_version,nonce,ciphertext,tag,authentication_generation,escrowed_at)
VALUES($1,$2,$3,$4,1,1,decode(repeat('01',12),'hex'),decode('02','hex'),decode(repeat('03',16),'hex'),$5,statement_timestamp())`, escrow, device, enrolment, command, generation)
	seed("issuing session", `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,'general',sha256('fixture-session'::bytea),sha256('fixture-csrf'::bytea),statement_timestamp(),statement_timestamp()+interval '1 hour',statement_timestamp()+interval '2 hours')`, session, actor)
	seedChallenge := func(id uuid.UUID) {
		t.Helper()
		seed("challenge", `INSERT INTO webauthn_challenges(id,purpose,user_id,subject_user_id,challenge_digest,relying_party_id,relying_party_origin,user_handle,user_verification,session_data,expires_at)
VALUES($1,'mdm_secret_reveal',$2,$2,sha256(uuid_send($1)),'rp.example.test','https://rp.example.test',$3,'required','{}',statement_timestamp()+interval '1 minute')`, id, actor, actor[:])
	}
	seedChallenge(challenge)
	const insertBinding = `INSERT INTO mdm_activation_lock_reveal_challenges(challenge_id,session_id,user_id,enrolment_id,device_channel_id,reason_code,created_at)
VALUES($1,$2,$3,$4,$5,'device_recovery',statement_timestamp())`
	if _, err := app.Exec(ctx, insertBinding, challenge, session, actor, enrolment, device); err != nil {
		t.Fatalf("write the predecessor reveal binding: %v", err)
	}

	snapshot := func(label, sql string, id any) (row string) {
		t.Helper()
		if err := admin.QueryRow(ctx, sql, id).Scan(&row); err != nil {
			t.Fatalf("read %s: %v", label, err)
		}
		return row
	}
	const escrowRow = `SELECT jsonb_build_array(to_jsonb(e),to_jsonb(c),to_jsonb(m))::text
FROM mdm_activation_lock_bypass_escrow e
JOIN mdm_activation_lock_custody c ON c.device_channel_id=e.device_channel_id
JOIN mdm_commands m ON m.id=e.source_command_id
WHERE e.id=$1`
	const bindingRow = `SELECT jsonb_build_array(to_jsonb(b)-'escrow_id', to_jsonb(w), to_jsonb(s))::text
FROM mdm_activation_lock_reveal_challenges b
JOIN webauthn_challenges w ON w.id=b.challenge_id
JOIN sessions s ON s.id=b.session_id
WHERE b.challenge_id=$1`
	beforeEscrow := snapshot("escrow", escrowRow, escrow)
	beforeBinding := snapshot("issuer and reveal binding", bindingRow, challenge)

	fpApply(ctx, t, h, target)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded Activation Lock selector catalog differs from a fresh install")
	}
	if snapshot("escrow", escrowRow, escrow) != beforeEscrow {
		t.Fatal("existing device escrow, custody or source changed")
	}
	if snapshot("issuer and reveal binding", bindingRow, challenge) != beforeBinding {
		t.Fatal("existing issuer or reveal binding changed")
	}
	assertNullSelector := func(id uuid.UUID) {
		t.Helper()
		var isNull bool
		if err := app.QueryRow(ctx, `SELECT escrow_id IS NULL FROM mdm_activation_lock_reveal_challenges WHERE challenge_id=$1`, id).Scan(&isNull); err != nil || !isNull {
			t.Fatalf("device reveal must keep a NULL selector: %v", err)
		}
	}
	anotherChallenge := uuid.New()
	seedChallenge(anotherChallenge)
	_, err = app.Exec(ctx, `INSERT INTO mdm_activation_lock_reveal_challenges(challenge_id,session_id,user_id,enrolment_id,device_channel_id,reason_code,created_at,escrow_id)
VALUES($1,$2,$3,$4,$5,'device_recovery',statement_timestamp(),$6)`, anotherChallenge, session, actor, enrolment, device, escrow)
	var violation *pgconn.PgError
	if !errors.As(err, &violation) || violation.Code != "23514" || violation.ConstraintName != "mdm_activation_lock_reveal_challenges_legacy_selector_check" {
		t.Fatalf("non-NULL selector was not refused by the legacy constraint: %v", err)
	}
	if index < 1 {
		t.Fatal("no immutable migration introduces the legacy Activation Lock selector")
	}
	assertNullSelector(challenge)
	if _, err := app.Exec(ctx, insertBinding, anotherChallenge, session, actor, enrolment, device); err != nil {
		t.Fatalf("write the existing reveal binding shape after upgrade: %v", err)
	}
	assertNullSelector(anotherChallenge)
	for _, sql := range []string{
		`UPDATE mdm_activation_lock_reveal_challenges SET reason_code='other'`,
		`UPDATE mdm_activation_lock_reveal_challenges SET escrow_id=gen_random_uuid()`,
		`DELETE FROM mdm_activation_lock_bypass_escrow`,
		`TRUNCATE mdm_activation_lock_bypass_escrow`,
	} {
		_, err := app.Exec(ctx, sql)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatalf("existing application privilege boundary changed for %q: %v", sql, err)
		}
	}
}
