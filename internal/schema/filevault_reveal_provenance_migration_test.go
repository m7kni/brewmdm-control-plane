package schema_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The FileVault reveal provenance step (#341) is immutable migration 140,
// applied to the exact schema migration 139 (#1131) produced.
const (
	fileVaultRevealMigrationID       = "140"
	fileVaultRevealPredecessorDigest = "4a3653ee7bbb374fe7f8a5db539357fbd354445e7f1dc5b2d12c20564c4893ea"
	fileVaultRevealMigrationMarker   = "ADD CONSTRAINT mdm_filevault_reveal_challenge_bindings_actor_key"
)

// The constraints step 140 adds and drops, by table and name. Every other
// constraint, the shared closed sets (audit_events_event_type_check,
// audit_events_actor_subject_check, audit_events_check, notification and
// command sets) included, must be byte-identical to the predecessor's: a fresh
// install and an upgrade run the same restatement, so the catalog fingerprint
// alone cannot see a clause a restatement dropped.
var (
	fileVaultRevealAddedConstraints = []string{
		"mdm_filevault_prk_escrow.mdm_filevault_prk_escrow_confirmed_generation_check",
		"mdm_filevault_prk_escrow.mdm_filevault_prk_escrow_confirmed_generation_provenance_check",
		"mdm_filevault_prk_escrow.mdm_filevault_prk_escrow_rotation_generation_check",
		"mdm_filevault_prk_escrow.mdm_filevault_prk_escrow_rotation_generation_provenance_check",
		"mdm_filevault_prk_escrow.mdm_filevault_prk_escrow_source_generation_check",
		"mdm_filevault_reveal_challenge_bindings.mdm_filevault_reveal_challenge_bindings_actor_key",
		"mdm_filevault_reveal_challenge_bindings.mdm_filevault_reveal_challenge_bindings_actor_user_id_fkey",
		// PostgreSQL 18 records NOT NULL as a catalogued constraint.
		"mdm_filevault_reveal_challenge_bindings.mdm_filevault_reveal_challenge_bindings_actor_user_id_not_null",
		"mdm_filevault_reveal_challenge_bindings.mdm_filevault_reveal_challenge_bindings_current_only_check",
	}
	fileVaultRevealDroppedConstraints = []string{
		"mdm_filevault_reveal_challenge_bindings.mdm_filevault_reveal_challenge_bindings_device_channel_id_fkey",
		"mdm_filevault_reveal_challenge_bindings.mdm_filevault_reveal_challenge_bindings_session_id_fkey",
	}
	// The shared audit checks the latest steps restate; each must survive 140
	// unchanged and still carry #1131's clause (fragment 000000001137).
	fileVaultRevealSharedAuditChecks = []string{"audit_events_event_type_check", "audit_events_actor_subject_check", "audit_events_check"}
)

const applicationDeliveryAuditClauseLine = "WHEN (event_type = 'mdm.application.delivery-requested'::text) THEN true"

// TestFileVaultRevealProvenanceMigration proves the #341 step: fresh install
// equals the upgrade from its exact predecessor; it changes no constraint
// beyond its own, so every shared closed set keeps every predecessor clause;
// existing bindings are removed while their parent and sibling challenges
// stay; every new CHECK refuses its bad row; and the application role cannot
// update the source stamp.
func TestFileVaultRevealProvenanceMigration(t *testing.T) {
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return step.ID == fileVaultRevealMigrationID
	})
	if index < 1 {
		t.Fatalf("migration %s is missing or has no predecessor", fileVaultRevealMigrationID)
	}
	if step := current.Steps[index]; step.FromDigest != fileVaultRevealPredecessorDigest || current.Steps[index-1].ToDigest != fileVaultRevealPredecessorDigest {
		t.Fatalf("migration %s starts from %s after %s, want %s", step.ID, step.FromDigest, current.Steps[index-1].ToDigest, fileVaultRevealPredecessorDigest)
	}
	for i, step := range current.Steps {
		if carries := bytes.Contains(step.SQL, []byte(fileVaultRevealMigrationMarker)); carries != (i == index) {
			t.Fatalf("migration %s: carries the reveal binding actor key = %t, want %t", step.ID, carries, i == index)
		}
	}
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	if prior.HexDigest() != fileVaultRevealPredecessorDigest || target.HexDigest() != current.Steps[index].ToDigest {
		t.Fatal("reveal provenance migration chain is not contiguous")
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	pool := h.MigrationPool()
	constraints := func() map[string]string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT COALESCE(NULLIF(c.conrelid, 0)::regclass::text, c.contypid::regtype::text) || '.' || c.conname, pg_get_constraintdef(c.oid) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'public'`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var key, definition string
			if err := rows.Scan(&key, &definition); err != nil {
				t.Fatal(err)
			}
			if _, seen := out[key]; seen {
				t.Fatalf("constraint %s is not unique by table and name", key)
			}
			out[key] = definition
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	}
	before := constraints()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor, session, credential, bound, sibling := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	device, enrolment, command, escrowKey, escrow := "migration-mac", uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, actor)
	exec(`INSERT INTO user_credentials(id,user_id,credential_kind,credential_id,public_key,native_owner,state) VALUES($1,$2,'passkey',$3,decode('01','hex'),true,'active')`, credential, actor, credential[:])
	exec(`INSERT INTO sessions(id,user_id,scope,fresh_credential_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,decode(repeat('03',32),'hex'),decode(repeat('04',32),'hex'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, session, actor, credential)
	for _, id := range []uuid.UUID{bound, sibling} {
		exec(`INSERT INTO webauthn_challenges(id,purpose,user_id,subject_user_id,challenge_digest,relying_party_id,relying_party_origin,user_handle,user_verification,session_data,expires_at) VALUES($1,'mdm_secret_reveal',$2,$2,$4,'rp.example.test','https://rp.example.test',$3,'required','{}',clock_timestamp()+interval '1 minute')`, id, actor, actor[:], challengeDigest(id))
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,authentication_generation) VALUES($1,'macos','Mac',gen_random_uuid())`, device)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','00',1)`, enrolment, device)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo','issued',clock_timestamp()+interval '1 hour')`, command, command.String())
	exec(`INSERT INTO mdm_filevault_escrow_keys(id,epoch,state,certificate_der,certificate_digest,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag) VALUES($1,1,'active',decode('01','hex'),decode(repeat('02',32),'hex'),1,1,decode(repeat('03',12),'hex'),decode('04','hex'),decode(repeat('05',16),'hex'))`, escrowKey)
	exec(`INSERT INTO mdm_filevault_prk_escrow(id,device_channel_id,enrolment_id,prk_generation,source,source_command_id,recipient_key_id,cms_digest,dek_generation,aad_version,nonce,ciphertext,tag,state) VALUES($1,$2,$3,1,'security_info',$4,$5,decode(repeat('06',32),'hex'),1,1,decode(repeat('07',12),'hex'),decode('08','hex'),decode(repeat('09',16),'hex'),'current')`, escrow, device, enrolment, command, escrowKey)
	exec(`INSERT INTO mdm_filevault_reveal_challenge_bindings(challenge_id,session_id,device_channel_id,reason_code,include_previous,binding_digest) VALUES($1,$2,$3,'device_recovery',true,decode(repeat('0a',32),'hex'))`, bound, session, device)
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatalf("upgraded catalog differs from fresh: got %x want %x", got, fresh)
	}
	after := constraints()
	var added, dropped, changed []string
	for key, definition := range after {
		if previous, ok := before[key]; !ok {
			added = append(added, key)
		} else if previous != definition {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			dropped = append(dropped, key)
		}
	}
	slices.Sort(added)
	slices.Sort(dropped)
	slices.Sort(changed)
	if len(changed) != 0 {
		for _, key := range changed {
			t.Errorf("%s changed:\nbefore: %.400s\nafter:  %.400s", key, before[key], after[key])
		}
		t.Fatalf("migration %s changes existing constraints it does not own: %v", fileVaultRevealMigrationID, changed)
	}
	if !slices.Equal(added, fileVaultRevealAddedConstraints) || !slices.Equal(dropped, fileVaultRevealDroppedConstraints) {
		t.Fatalf("migration %s constraint delta:\nadded   %v\ndropped %v\nwant added   %v\nwant dropped %v", fileVaultRevealMigrationID, added, dropped, fileVaultRevealAddedConstraints, fileVaultRevealDroppedConstraints)
	}
	for _, name := range fileVaultRevealSharedAuditChecks {
		definition, ok := after["audit_events."+name]
		if !ok {
			t.Fatalf("%s is missing after migration %s", name, fileVaultRevealMigrationID)
		}
		lines := strings.Split(definition, "\n")
		if carried := slices.IndexFunc(lines, func(line string) bool { return strings.TrimSpace(line) == applicationDeliveryAuditClauseLine }); carried < 0 {
			t.Fatalf("%s lost #1131's clause after migration %s: %.300s", name, fileVaultRevealMigrationID, definition)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(`SELECT count(*) FROM mdm_filevault_reveal_challenge_bindings`); n != 0 {
		t.Fatalf("v1 bindings survived: %d", n)
	}
	if n := count(`SELECT count(*) FROM webauthn_challenges WHERE id IN ($1,$2)`, bound, sibling); n != 2 {
		t.Fatalf("parent or sibling challenges removed: %d left", n)
	}
	if n := count(`SELECT count(*) FROM mdm_filevault_prk_escrow WHERE id=$1 AND source_authentication_generation IS NULL AND rotation_confirmation_authentication_generation IS NULL AND confirmed_authentication_generation IS NULL`, escrow); n != 1 {
		t.Fatal("existing escrow was backfilled")
	}
	refused := func(name, code, sql string, args ...any) {
		t.Helper()
		_, err := pool.Exec(ctx, sql, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Fatalf("%s = %v, want SQLSTATE %s", name, err, code)
		}
	}
	refused("nil source stamp", "23514", `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation='00000000-0000-0000-0000-000000000000' WHERE id=$1`, escrow)
	refused("nil confirmation stamp", "23514", `UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation='00000000-0000-0000-0000-000000000000',last_confirmed_at=clock_timestamp(),last_confirmed_command_id=source_command_id,last_confirmed_enrolment_id=enrolment_id WHERE id=$1`, escrow)
	refused("confirmation stamp without confirmation", "23514", `UPDATE mdm_filevault_prk_escrow SET confirmed_authentication_generation=gen_random_uuid() WHERE id=$1`, escrow)
	refused("rotation stamp on a security_info row", "23514", `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=$2,rotation_confirmation_authentication_generation=$2 WHERE id=$1`, escrow, uuid.New())
	stamp := uuid.New()
	exec(`UPDATE mdm_filevault_prk_escrow SET source='rotate_result',state='rotation_candidate',source_authentication_generation=$2 WHERE id=$1`, escrow, stamp)
	refused("rotation stamp on a candidate", "23514", `UPDATE mdm_filevault_prk_escrow SET rotation_confirmation_authentication_generation=$2 WHERE id=$1`, escrow, stamp)
	exec(`UPDATE mdm_filevault_prk_escrow SET state='current' WHERE id=$1`, escrow)
	refused("rotation stamp unequal to the source", "23514", `UPDATE mdm_filevault_prk_escrow SET rotation_confirmation_authentication_generation=gen_random_uuid() WHERE id=$1`, escrow)
	exec(`UPDATE mdm_filevault_prk_escrow SET rotation_confirmation_authentication_generation=$2 WHERE id=$1`, escrow, stamp)
	refused("include previous", "23514", `INSERT INTO mdm_filevault_reveal_challenge_bindings(challenge_id,actor_user_id,session_id,device_channel_id,reason_code,include_previous,binding_digest) VALUES($1,$2,$3,'unknown-channel','device_recovery',true,decode(repeat('0a',32),'hex'))`, bound, actor, session)
	exec(`INSERT INTO mdm_filevault_reveal_challenge_bindings(challenge_id,actor_user_id,session_id,device_channel_id,reason_code,include_previous,binding_digest) VALUES($1,$2,$3,'unknown-channel','device_recovery',false,decode(repeat('0a',32),'hex'))`, bound, actor, uuid.New())
	refused("second ceremony for one actor", "23505", `INSERT INTO mdm_filevault_reveal_challenge_bindings(challenge_id,actor_user_id,session_id,device_channel_id,reason_code,include_previous,binding_digest) VALUES($1,$2,$3,$4,'device_recovery',false,decode(repeat('0a',32),'hex'))`, sibling, actor, session, device)
	exec(`DELETE FROM sessions WHERE id=$1`, session)
	if n := count(`SELECT count(*) FROM mdm_filevault_reveal_challenge_bindings WHERE challenge_id=$1`, bound); n != 1 {
		t.Fatal("collecting a session freed a binding")
	}
	_, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=gen_random_uuid() WHERE id=$1`, escrow)
	var denied *pgconn.PgError
	if !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatalf("application role updated the immutable source stamp: %v", err)
	}
	for _, column := range []string{"rotation_confirmation_authentication_generation", "confirmed_authentication_generation"} {
		var granted bool
		if err := pool.QueryRow(ctx, `SELECT has_column_privilege('brewmdm_app','mdm_filevault_prk_escrow',$1,'UPDATE')`, column).Scan(&granted); err != nil || !granted {
			t.Fatalf("application role lacks the narrow %s grant: %v", column, err)
		}
	}
}

func challengeDigest(id uuid.UUID) []byte {
	digest := sha256.Sum256(id[:])
	return digest[:]
}
