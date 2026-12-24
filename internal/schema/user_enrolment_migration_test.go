package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// The user enrolment step (#1574) runs on the exact schema its predecessor
// produced, over a pre-authorisation an Owner minted. It is found by its
// content, so renumbering it at landing needs no edit here. The predecessor
// refuses the page's audit facts; the successor admits only their closed
// shapes, keeps the Owner's pre-authorisation as it was, and never admits one
// that has neither or both of a target group and a sign-in.
func TestUserEnrolmentMigrationBindsSignInsAndKeepsOwnerAuthorizations(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("CREATE TABLE user_enrolment_sign_ins"))
	})
	if index < 1 {
		t.Fatal("the user enrolment step is missing")
	}
	h := startEmptyParallel(t)
	ctx := t.Context()
	prior, target := fpSnapshotSource(t, current, index), current
	if index+1 < len(current.Steps) {
		target = fpSnapshotSource(t, current, index+1)
	}
	fpApply(ctx, t, h, target)
	fresh := fpCatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fpApply(ctx, t, h, prior)
	admin := h.MigrationPool()
	must := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}
	refused := func(stage, constraint string, query string, args ...any) {
		t.Helper()
		_, err := h.ApplicationPool().Exec(ctx, query, args...)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23514" || pgErr.ConstraintName != constraint {
			t.Errorf("%s: error = %v, want %s", stage, err, constraint)
		}
	}
	owner, person, group, instance := uuid.New(), uuid.New(), uuid.New(), uuid.UUID{}
	connection, identity := uuid.New(), uuid.New()
	must("INSERT INTO users(id,role,state) VALUES ($1,'owner','active'),($2,NULL,'active')", owner, person)
	must("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'::bytea),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'::bytea))", connection)
	must("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','subject',$3)", identity, connection, person)
	must("WITH created AS (INSERT INTO device_groups(id,name,created_by_user_id,created_at,updated_at,current_revision) VALUES ($1,'Design',$2,clock_timestamp(),clock_timestamp(),1)) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES ($1,1,'Design',sha256(''::bytea),$2,clock_timestamp())", group, owner)
	if err := admin.QueryRow(ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instance); err != nil {
		t.Fatal(err)
	}
	ownerAuthorization := uuid.New()
	must("INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,endpoint_update_variant,target_group_id,expires_at,created_at) VALUES ($1,gen_random_uuid(),$2,1,sha256('m'::bytea),$3,gen_random_uuid(),'test',$4,clock_timestamp()+interval '1 hour',clock_timestamp())", ownerAuthorization, instance, owner, group)
	const event = "INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,NULL,$3,clock_timestamp(),$4::jsonb)"
	oldSubject := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, event, "session.elevation.ended", owner, oldSubject, `{"schemaVersion":1}`); err != nil {
		t.Fatalf("seed predecessor audit fact: %v", err)
	}
	var predecessorError *pgconn.PgError
	if _, err := h.ApplicationPool().Exec(ctx, event, "user-enrolment.signed-in", person, uuid.New(), `{"schemaVersion":1}`); !errors.As(err, &predecessorError) || predecessorError.Code != "23514" {
		t.Fatalf("the predecessor did not refuse the user enrolment fact by check: %v", err)
	}

	fpApply(ctx, t, h, target)
	assertMigrationState(ctx, t, h, target, index+1)
	if got := fpCatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	var kept int
	if err := admin.QueryRow(ctx, "SELECT count(*) FROM preauthorized_enrollment_authorizations WHERE id=$1 AND target_group_id=$2 AND user_sign_in_id IS NULL", ownerAuthorization, group).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("owner pre-authorisation kept = %d, %v", kept, err)
	}

	if err := admin.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE event_type='session.elevation.ended' AND actor_user_id=$1 AND subject_id=$2 AND data='{\"schemaVersion\":1}'::jsonb", owner, oldSubject).Scan(&kept); err != nil || kept != 1 {
		t.Fatalf("predecessor audit retained = %d, %v", kept, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, event, "session.elevation.ended", owner, uuid.New(), `{"schemaVersion":1}`); err != nil {
		t.Fatalf("predecessor audit fact no longer accepted: %v", err)
	}

	signIn := uuid.New()
	const insertSignIn = "INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at) VALUES ($1,$2,$3,sha256('fixture-authority'::bytea),sha256($4::bytea),clock_timestamp(),clock_timestamp()+interval '30 minutes')"
	must(insertSignIn, signIn, person, identity, []byte("t"))
	// A dormant schema does not grant the app read or write access to sign-ins.
	for _, statement := range []string{"SELECT id FROM user_enrolment_sign_ins", "UPDATE user_enrolment_sign_ins SET ended_at=clock_timestamp()", "DELETE FROM user_enrolment_sign_ins"} {
		_, err := h.ApplicationPool().Exec(ctx, statement)
		var denied *pgconn.PgError
		if !errors.As(err, &denied) || denied.Code != "42501" {
			t.Errorf("app privilege for %q: %v, want permission denied", statement, err)
		}
	}
	var denied *pgconn.PgError
	if _, err := h.ApplicationPool().Exec(ctx, insertSignIn, uuid.New(), person, identity, []byte("app")); !errors.As(err, &denied) || denied.Code != "42501" {
		t.Errorf("app insert on dormant table: %v, want permission denied", err)
	}
	var mismatch *pgconn.PgError
	if _, err := admin.Exec(ctx, insertSignIn, uuid.New(), owner, identity, []byte("u")); !errors.As(err, &mismatch) || mismatch.Code != "23503" || mismatch.ConstraintName != "user_enrolment_sign_ins_identity_fkey" {
		t.Errorf("wrong person bound to a verified identity: %v", err)
	}
	const mint = "INSERT INTO preauthorized_enrollment_authorizations(id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,minted_by_user_id,minted_by_session_id,endpoint_update_variant,target_group_id,user_sign_in_id,expires_at,created_at) VALUES (gen_random_uuid(),gen_random_uuid(),$1,1,sha256($2::bytea),$3,gen_random_uuid(),'test',$4,$5,clock_timestamp()+interval '1 hour',clock_timestamp())"
	const issuance = "preauthorized_enrollment_authorizations_issuance_check"
	refused("neither group nor sign-in", issuance, mint, instance, []byte("a"), person, nil, nil)
	refused("both group and sign-in", issuance, mint, instance, []byte("b"), person, group, signIn)
	if _, err := h.ApplicationPool().Exec(ctx, mint, instance, []byte("c"), person, nil, signIn); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, mint, instance, []byte("d"), person, nil, signIn); err == nil {
		t.Error("one sign-in minted two authorisations")
	}

	for _, admitted := range []struct {
		event          string
		actor, subject any
		data           string
	}{
		{"user-enrolment.signed-in", person, signIn, `{"schemaVersion":1}`},
		{"user-enrolment.profile-issued", person, signIn, `{"schemaVersion":1}`},
		{"user-enrolment.refused", person, person, `{"schemaVersion":1,"stage":"sign-in","reason":"group-not-allowed"}`},
		{"user-enrolment.refused", nil, nil, `{"schemaVersion":1,"stage":"sign-in","reason":"user-unknown"}`},
		{"user-enrolment.refused", nil, nil, `{"schemaVersion":1,"stage":"sign-in","reason":"provider-cancelled"}`},
		{"user-enrolment.refused", nil, nil, `{"schemaVersion":1,"stage":"sign-in","reason":"verification-failed"}`},
	} {
		if _, err := h.ApplicationPool().Exec(ctx, event, admitted.event, admitted.actor, admitted.subject, admitted.data); err != nil {
			t.Errorf("%s %s: %v", admitted.event, admitted.data, err)
		}
	}
	const shape = "audit_events_user_enrolment_check"
	refused("sign-in without an actor", shape, event, "user-enrolment.signed-in", nil, signIn, `{"schemaVersion":1}`)
	refused("sign-in with a subject claim", shape, event, "user-enrolment.signed-in", person, signIn, `{"schemaVersion":1,"subject":"x"}`)
	refused("refusal of one person about another", shape, event, "user-enrolment.refused", person, owner, `{"schemaVersion":1,"stage":"sign-in","reason":"user-inactive"}`)
	refused("refusal with an open reason", shape, event, "user-enrolment.refused", person, person, `{"schemaVersion":1,"stage":"sign-in","reason":"other"}`)
	refused("refusal with an open stage", shape, event, "user-enrolment.refused", person, person, `{"schemaVersion":1,"stage":"other","reason":"user-inactive"}`)
	refused("cancelled with an actor", shape, event, "user-enrolment.refused", person, person, `{"schemaVersion":1,"stage":"sign-in","reason":"provider-cancelled"}`)
	refused("cancelled with the wrong stage", shape, event, "user-enrolment.refused", nil, nil, `{"schemaVersion":1,"stage":"profile","reason":"provider-cancelled"}`)
	refused("cancelled with extra data", shape, event, "user-enrolment.refused", nil, nil, `{"schemaVersion":1,"stage":"sign-in","reason":"provider-cancelled","detail":"not stored"}`)
}
