package schema_test

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	retireSignInStep        = "306"
	retireSignInPredecessor = "551e08c287e3974103d27aa995fc4d916993f7922d00ee8c93e5ddf1558483ef"
)

var retiredSignInTables = []string{
	"auth_flow_attempts", "auth_flow_charges", "auth_flow_events",
	"authenticator_loss_recovery_deliveries", "authenticator_loss_recovery_tokens",
	"credential_revocation_receipts",
	"email_magic_link_deliveries", "email_magic_link_tokens",
	"instance_bootstrap",
	"invitation_acceptance_receipts", "invitation_admission_buckets",
	"invitation_creation_receipts", "invitation_email_deliveries", "invitations",
	"maintenance_invitation_admission_cursors", "maintenance_invitation_admission_receipts",
	"mdm_activation_lock_reveal_challenges", "mdm_filevault_reveal_challenge_bindings",
	"nonproduction_oidc_seed",
	"owner_recovery_addresses",
	"recovery_code_sets", "recovery_codes",
	"user_credentials", "webauthn_challenges",
}

// retireSignInSources returns the schema before the step, the schema after it
// and the number of steps up to it.
func retireSignInSources(t *testing.T) (prior, target appschema.Source, steps int) {
	t.Helper()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == retireSignInStep })
	if index < 1 || current.Steps[index].FromDigest != retireSignInPredecessor {
		t.Fatalf("missing local sign-in retirement transition %s", retireSignInStep)
	}
	target = current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	return fingerprinttest.SnapshotSource(t, current, index), target, index + 1
}

// With no local sign-in data the step (#1670) removes the tables, their
// routines and the session column. People, sessions and the recorded movements
// of the FileVault challenge table stay.
func TestRetireLocalSignInStorageMigration(t *testing.T) {
	prior, target, steps := retireSignInSources(t)
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)

	user, session, challenge := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,'general',sha256('t'),sha256('c'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, []any{session, user}},
		{`INSERT INTO webauthn_challenges(id,purpose,user_id,subject_user_id,challenge_digest,relying_party_id,relying_party_origin,user_handle,user_verification,session_data,expires_at)
 VALUES($1,'mdm_secret_reveal',$2,$2,sha256('challenge'),'rp.example.test','https://rp.example.test',$3,'required','{}',clock_timestamp()+interval '1 minute')`, []any{challenge, user, user[:]}},
		{`INSERT INTO mdm_filevault_reveal_challenge_bindings(challenge_id,actor_user_id,session_id,device_channel_id,reason_code,include_previous,binding_digest)
 VALUES($1,$2,$3,'mac','device_recovery',false,sha256('binding'))`, []any{challenge, user, session}},
		{`DELETE FROM mdm_filevault_reveal_challenge_bindings`, nil},
		{`DELETE FROM webauthn_challenges`, nil},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("%v: %s", err, statement.sql)
		}
	}
	const kept = `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(u)) FROM users u),
 (SELECT jsonb_agg(to_jsonb(s)-'fresh_credential_id') FROM sessions s),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY source_name) FROM mdm_cohort_source_registry r),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY id) FROM mdm_cohort_source_movements m WHERE source_name='mdm_filevault_reveal_challenge_bindings'))::text`
	before := chainText(ctx, t, h.MigrationPool(), kept)
	if moved := chainText(ctx, t, h.MigrationPool(), `SELECT count(*)::text FROM mdm_cohort_source_movements WHERE source_name='mdm_filevault_reveal_challenge_bindings'`); moved != "2" {
		t.Fatalf("fixture recorded %s challenge movements, want 2", moved)
	}

	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, steps)
	if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
		t.Fatal("fresh and upgraded catalogues differ")
	}
	if after := chainText(ctx, t, h.MigrationPool(), kept); after != before {
		t.Fatalf("kept rows changed\n got: %s\nwant: %s", after, before)
	}
	for _, table := range retiredSignInTables {
		if chainText(ctx, t, h.MigrationPool(), `SELECT (to_regclass($1) IS NULL)::text`, "public."+table) != "true" {
			t.Errorf("%s is still present", table)
		}
	}
	// A routine body has no catalogue dependency, so search every one left.
	if left := chainText(ctx, t, h.MigrationPool(), `SELECT COALESCE(string_agg(p.proname,', ' ORDER BY p.proname),'') FROM pg_proc p
 WHERE p.pronamespace='public'::regnamespace AND p.prosrc ~ ('\m('||$1||')\M')`, strings.Join(retiredSignInTables, "|")+"|fresh_credential_id"); left != "" {
		t.Errorf("routines still name retired storage: %s", left)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `SELECT lock_mdm_cohort_sources()`); err != nil {
		t.Fatalf("cohort fence after the step: %v", err)
	}
}

// Rows with their real owners stop the step, and it names every table that holds one.
func TestRetireLocalSignInStorageRefusesStoredRows(t *testing.T) {
	const (
		user       = `INSERT INTO users(id,role,state) VALUES('11111111-1111-4111-8111-111111111111','owner','active')`
		credential = `INSERT INTO user_credentials(user_id,credential_kind,credential_id,public_key,native_owner,state) SELECT id,'passkey','credential'::bytea,'key'::bytea,true,'active' FROM users`
		bootstrap  = `INSERT INTO instance_bootstrap(token_digest) VALUES(sha256('bootstrap'))`
	)
	for _, test := range []struct {
		name   string
		seed   []string
		tables string
	}{
		{"credential", []string{user, credential}, "user_credentials"},
		{"bootstrap token", []string{bootstrap}, "instance_bootstrap"},
		{"both", []string{user, credential, bootstrap}, "instance_bootstrap, user_credentials"},
	} {
		t.Run(test.name, func(t *testing.T) {
			prior, target, steps := retireSignInSources(t)
			ctx := t.Context()
			h := startEmptyParallel(t)
			fingerprinttest.Apply(ctx, t, h, prior)
			for _, statement := range test.seed {
				if _, err := h.MigrationPool().Exec(ctx, statement); err != nil {
					t.Fatalf("%v: %s", err, statement)
				}
			}
			catalogue, rows := fingerprinttest.CatalogFingerprint(ctx, t, h), retiredSignInRows(t, h)

			err := appschema.Apply(ctx, h.MigrationPool(), target)
			assertRetiredSignInRefusal(t, err, test.tables)
			assertMigrationState(ctx, t, h, prior, steps-1)
			if !bytes.Equal(catalogue, fingerprinttest.CatalogFingerprint(ctx, t, h)) || retiredSignInRows(t, h) != rows {
				t.Fatal("the refused step changed the schema or the stored rows")
			}
		})
	}
}

// One valid row for each retired table. Foreign keys and triggers are off while
// a row goes in, so each table can be the only one that holds anything.
var retiredSignInSeeds = map[string]string{ // #nosec G101 -- synthetic rows in table definitions, not credentials.
	"auth_flow_attempts": `INSERT INTO auth_flow_attempts(id,instance_id,operation,effect_contract,request_fingerprint,created_at,deadline_at,state)
 VALUES(gen_random_uuid(),gen_random_uuid(),'magic-confirm','admission-only',sha256('f'),now(),now()+interval '1 minute','claimed')`,
	"auth_flow_charges": `INSERT INTO auth_flow_charges(attempt_id,budget_class,charged_units,charged_at,policy_digest)
 VALUES(gen_random_uuid(),'tenant-email-confirm',1,now(),sha256('p'))`,
	"auth_flow_events": `INSERT INTO auth_flow_events(id,attempt_id,transition,reason,occurred_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),'admitted','charged',now())`,
	"authenticator_loss_recovery_deliveries": `INSERT INTO authenticator_loss_recovery_deliveries(token_id,email_identity_id,key_version,recipient_nonce,recipient_ciphertext,recipient_tag,token_nonce,token_ciphertext,token_tag,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),1,'123456789012','sealed','1234567890123456','123456789012','sealed','1234567890123456',now()+interval '1 hour')`,
	"authenticator_loss_recovery_tokens": `INSERT INTO authenticator_loss_recovery_tokens(owner_user_id,email_identity_id,token_key_version,token_digest,created_at,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),1,sha256('t'),now(),now()+interval '1 hour')`,
	"credential_revocation_receipts": `INSERT INTO credential_revocation_receipts(idempotency_digest,request_fingerprint,actor_user_id,credential_id,disabled_at)
 VALUES(sha256('i'),sha256('f'),gen_random_uuid(),gen_random_uuid(),now())`,
	"email_magic_link_deliveries": `INSERT INTO email_magic_link_deliveries(token_id,email_identity_id,key_version,recipient_nonce,recipient_ciphertext,recipient_tag,bearer_nonce,bearer_ciphertext,bearer_tag,correlation_nonce,correlation_ciphertext,correlation_tag,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),1,'123456789012','sealed','1234567890123456','123456789012','sealed','1234567890123456','123456789012','sealed','1234567890123456',now()+interval '1 hour')`,
	"email_magic_link_tokens": `INSERT INTO email_magic_link_tokens(email_identity_id,user_id,token_key_version,token_digest,correlation_key_version,correlation_digest,correlation_expires_at,created_at,expires_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),1,sha256('t'),1,sha256('c'),now()+interval '1 minute',now(),now()+interval '1 hour')`,
	"instance_bootstrap": `INSERT INTO instance_bootstrap(token_digest) VALUES(sha256('b'))`,
	"invitation_acceptance_receipts": `INSERT INTO invitation_acceptance_receipts(idempotency_digest,request_fingerprint,invitation_id,accepted_user_id,accepted_role,accepted_at)
 VALUES(sha256('i'),sha256('f'),gen_random_uuid(),gen_random_uuid(),'auditor',now())`,
	"invitation_admission_buckets": `INSERT INTO invitation_admission_buckets(scope,key_digest,available_tokens,refilled_at,cooldown_until,last_spent_at)
 VALUES('global',sha256('k'),1,now(),now(),now())`,
	"invitation_creation_receipts": `INSERT INTO invitation_creation_receipts(idempotency_digest,request_fingerprint,invitation_id,created_by_owner_user_id,invited_role,created_at,expires_at)
 VALUES(sha256('i'),sha256('f'),gen_random_uuid(),gen_random_uuid(),'auditor',now(),now()+interval '1 hour')`,
	"invitation_email_deliveries": `INSERT INTO invitation_email_deliveries(invitation_id,key_version,recipient_nonce,recipient_ciphertext,recipient_tag,presentation_nonce,presentation_ciphertext,presentation_tag,invited_role,expires_at)
 VALUES(gen_random_uuid(),1,'123456789012','sealed','1234567890123456','123456789012','sealed','1234567890123456','auditor',now()+interval '1 hour')`,
	"invitations": `INSERT INTO invitations(token_digest,invited_role,created_by_owner_user_id,email_identity_id,email_blind_index_version,email_blind_index,email_nonce,email_ciphertext,email_tag,created_at,expires_at)
 VALUES(sha256('t'),'auditor',gen_random_uuid(),gen_random_uuid(),1,sha256('e'),'123456789012','sealed','1234567890123456',now(),now()+interval '1 hour')`,
	"maintenance_invitation_admission_cursors":  `INSERT INTO maintenance_invitation_admission_cursors(domain) VALUES('invitation')`,
	"maintenance_invitation_admission_receipts": `INSERT INTO maintenance_invitation_admission_receipts(run_id,affected_count,completed_at) VALUES(gen_random_uuid(),0,now())`,
	"mdm_activation_lock_reveal_challenges": `INSERT INTO mdm_activation_lock_reveal_challenges(challenge_id,session_id,user_id,enrolment_id,device_channel_id,reason_code,created_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'mac','device_recovery',now())`,
	"mdm_filevault_reveal_challenge_bindings": `INSERT INTO mdm_filevault_reveal_challenge_bindings(challenge_id,actor_user_id,session_id,device_channel_id,reason_code,include_previous,binding_digest)
 VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),'mac','device_recovery',false,sha256('b'))`,
	"nonproduction_oidc_seed": `INSERT INTO nonproduction_oidc_seed(connection_id,identity_id,owner_user_id,connection_digest)
 VALUES(gen_random_uuid(),gen_random_uuid(),gen_random_uuid(),sha256('c'))`,
	"owner_recovery_addresses": `INSERT INTO owner_recovery_addresses(owner_user_id,email_identity_id,registered_at,changed_at)
 VALUES(gen_random_uuid(),gen_random_uuid(),now(),now())`,
	"recovery_code_sets": `INSERT INTO recovery_code_sets(user_id) VALUES(gen_random_uuid())`,
	"recovery_codes":     `INSERT INTO recovery_codes(recovery_set_id,digest) VALUES(gen_random_uuid(),sha256('d'))`,
	"user_credentials":   `INSERT INTO user_credentials(user_id,credential_id,public_key) VALUES(gen_random_uuid(),'credential','key')`,
	"webauthn_challenges": `INSERT INTO webauthn_challenges(purpose,challenge_digest,relying_party_id,relying_party_origin,user_verification,session_data,expires_at)
 VALUES('authentication',sha256('c'),'rp.example.test','https://rp.example.test','required','{}',now()+interval '1 minute')`,
}

// beginUnchecked opens a transaction that skips foreign keys and triggers.
func beginUnchecked(t *testing.T, h *testdb.Harness) pgx.Tx {
	t.Helper()
	tx, err := h.AdminPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.WithoutCancel(t.Context())) })
	if _, err := tx.Exec(t.Context(), `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	return tx
}

func execUnchecked(t *testing.T, h *testdb.Harness, sql string) {
	t.Helper()
	tx := beginUnchecked(t, h)
	if tag, err := tx.Exec(t.Context(), sql); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("%d rows, %v: %s", tag.RowsAffected(), err, sql)
	}
	if err := tx.Commit(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func assertRetiredSignInRefusal(t *testing.T, err error, tables string) {
	t.Helper()
	var refusal *pgconn.PgError
	if !errors.As(err, &refusal) || refusal.Code != "P0001" ||
		refusal.Message != "retired sign-in tables still hold rows, so nothing was changed: "+tables {
		t.Fatalf("upgrade over stored rows = %v, want a refusal that names %s", err, tables)
	}
}

// Each retired table on its own stops the step. A name missing from the row
// check would let its rows be dropped.
func TestRetireLocalSignInStorageRefusesARowInAnyTable(t *testing.T) {
	prior, target, steps := retireSignInSources(t)
	ctx := t.Context()
	h := startEmptyParallel(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	catalogue := fingerprinttest.CatalogFingerprint(ctx, t, h)
	for _, table := range retiredSignInTables {
		t.Run(table, func(t *testing.T) {
			seed, ok := retiredSignInSeeds[table]
			if !ok {
				t.Fatal("no fixture row for this table")
			}
			execUnchecked(t, h, seed)
			before := retiredSignInRows(t, h)
			assertRetiredSignInRefusal(t, appschema.Apply(t.Context(), h.MigrationPool(), target), table)
			assertMigrationState(t.Context(), t, h, prior, steps-1)
			if !bytes.Equal(catalogue, fingerprinttest.CatalogFingerprint(t.Context(), t, h)) || retiredSignInRows(t, h) != before {
				t.Fatal("the refused step changed the schema or the stored rows")
			}
			execUnchecked(t, h, `DELETE FROM `+pgx.Identifier{table}.Sanitize())
		})
	}
	// With every row gone the same database upgrades, so the rows alone refused it.
	fingerprinttest.Apply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, steps)
}

// The step names the tables three times: to lock, to check and to drop.
func TestRetireLocalSignInStorageListsAgree(t *testing.T) {
	_, target, steps := retireSignInSources(t)
	sql := string(target.Steps[steps-1].SQL)
	names := func(list, name string) []string {
		var found []string
		for _, match := range regexp.MustCompile(name).FindAllStringSubmatch(list, -1) {
			found = append(found, match[1])
		}
		slices.Sort(found)
		return found
	}
	section := func(pattern string) string {
		match := regexp.MustCompile(pattern).FindStringSubmatch(sql)
		if match == nil {
			t.Fatalf("the step has no section %s", pattern)
		}
		return match[1]
	}
	want := slices.Sorted(slices.Values(retiredSignInTables))
	for list, got := range map[string][]string{
		"lock":  names(section(`(?s)LOCK TABLE\s(.*?)IN ACCESS EXCLUSIVE MODE;`), `public\.(\w+)`),
		"check": names(section(`(?s)IN ARRAY ARRAY\[(.*?)\] LOOP`), `'(\w+)'`),
		"drop":  names(sql, `(?m)^DROP TABLE public\.(\w+);$`),
	} {
		if !slices.Equal(got, want) {
			t.Errorf("%s list = %v, want %v", list, got, want)
		}
	}
}

// A row that another connection has written but not yet committed still stops
// the step: the table locks wait for that writer before the check reads. Without
// them the check sees an empty table and the row is dropped.
func TestRetireLocalSignInStorageWaitsForAnOpenWriter(t *testing.T) {
	const table = "nonproduction_oidc_seed"
	prior, target, steps := retireSignInSources(t)
	h := startEmptyParallel(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	fingerprinttest.Apply(ctx, t, h, prior)
	writer := beginUnchecked(t, h)
	if _, err := writer.Exec(ctx, retiredSignInSeeds[table]); err != nil {
		t.Fatal(err)
	}
	applied := make(chan error, 1)
	go func() {
		applied <- appschema.ApplyWithBounds(ctx, h.MigrationPool(), target, appschema.Bounds{Lock: time.Minute, Statement: time.Minute, Apply: 2 * time.Minute})
	}()
	const waiting = `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted AND relation=$1::regclass
 AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))::text`
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for chainText(ctx, t, h.AdminPool(), waiting, "public."+table) != "true" {
		select {
		case err := <-applied:
			t.Fatalf("the step finished beside an open writer: %v", err)
		case <-poll.C:
		}
	}
	if err := writer.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	assertRetiredSignInRefusal(t, <-applied, table)
	assertMigrationState(ctx, t, h, prior, steps-1)
}

// retiredSignInRows is every row the refused step must leave alone.
func retiredSignInRows(t *testing.T, h *testdb.Harness) string {
	t.Helper()
	parts := []string{}
	for _, table := range append([]string{"users", "oidc_connections", "oidc_identities"}, retiredSignInTables...) {
		parts = append(parts, `(SELECT jsonb_agg(to_jsonb(r) ORDER BY r::text) FROM `+pgx.Identifier{table}.Sanitize()+` r)`)
	}
	return chainText(t.Context(), t, h.MigrationPool(), `SELECT jsonb_build_array(`+strings.Join(parts, ",")+`)::text`)
}
