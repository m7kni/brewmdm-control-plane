package enrol

import (
	"crypto/sha256"
	"crypto/x509"
	"testing"
	"time"

	"github.com/google/uuid"
)

// A profile a person signed in for is accepted only while they are active; a
// profile nobody signed in for is not affected (#1574 AC2).
func TestSCEPRefusesAProfileWhosePersonIsNoLongerActive(t *testing.T) {
	t.Parallel()
	harness := identityTestDatabase(t)
	store := NewPostgresIdentityStore(harness.ApplicationPool())
	connection := uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}
	exec("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", connection)
	signedIn := func(name string) (string, uuid.UUID, uuid.UUID) {
		t.Helper()
		issuance, err := store.NewProfileIssuance(t.Context(), AccessRights)
		if err != nil {
			t.Fatal(err)
		}
		user, identity := uuid.New(), uuid.New()
		digest := sha256.Sum256([]byte(issuance.challenge))
		exec("INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", user)
		exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test',$3,$4)", identity, connection, name, user)
		exec("INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at,profile_challenge_sha256,profile_issued_at) VALUES (gen_random_uuid(),$1,$2,sha256('fixture-authority'),sha256(convert_to($3,'UTF8')),clock_timestamp(),clock_timestamp()+interval '30 minutes',$4,clock_timestamp())", user, identity, name, digest[:])
		return issuance.challenge, user, identity
	}
	consume := func(challenge, name string) bool {
		t.Helper()
		accepted, err := store.ConsumeAndRecord(t.Context(), challenge, &x509.Certificate{Raw: []byte(name), NotAfter: time.Now().Add(time.Hour)})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return accepted
	}
	active, _, _ := signedIn("active")
	disabled, disabledUser, _ := signedIn("disabled")
	deprovisioned, deprovisionedUser, deprovisionedIdentity := signedIn("deprovisioned")
	exec("UPDATE users SET state='disabled' WHERE id=$1", disabledUser)
	exec("INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at,deactivated_at) VALUES (gen_random_uuid(),'x','x',$1,$2,'https://issuer.example.test','deprovisioned',false,clock_timestamp(),clock_timestamp(),clock_timestamp())", deprovisionedUser, deprovisionedIdentity)
	if !consume(active, "active") {
		t.Error("an active person's profile was refused")
	}
	if consume(disabled, "disabled") || consume(deprovisioned, "deprovisioned") {
		t.Error("a profile was accepted for a person who is no longer active")
	}
	var consumed int
	if err := harness.MigrationPool().QueryRow(t.Context(), "SELECT count(*) FROM mdm_scep_challenges WHERE consumed_at IS NOT NULL").Scan(&consumed); err != nil || consumed != 1 {
		t.Errorf("consumed challenges = %d, %v; want the active one", consumed, err)
	}
	for _, user := range []uuid.UUID{disabledUser, deprovisionedUser} {
		var refusals int
		if err := harness.MigrationPool().QueryRow(t.Context(), "SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused' AND actor_user_id=$1 AND data->>'stage'='profile' AND data->>'reason'='user-inactive'", user).Scan(&refusals); err != nil || refusals != 1 {
			t.Errorf("refusal audits = %d, %v; want 1", refusals, err)
		}
	}
	owner, err := store.NewProfileIssuance(t.Context(), AccessRights)
	if err != nil || !consume(owner.challenge, "owner") {
		t.Error("a profile nobody signed in for was refused")
	}
	retired, _, _ := signedIn("retired")
	exec("UPDATE oidc_connections SET state='disabled', disabled_at=clock_timestamp() WHERE id=$1", connection)
	if consume(retired, "retired") {
		t.Error("a retired provider retained profile authority")
	}
}

func TestServingSCEPRefusesAPortalChallengeAfterDeactivation(t *testing.T) {
	t.Parallel()
	f := newIdentityFixture(t)
	issuance, err := f.store.NewProfileIssuance(f.ctx, AccessRights)
	if err != nil {
		t.Fatal(err)
	}
	challenge := sha256.Sum256([]byte(issuance.challenge))
	connection, user, identity := uuid.New(), uuid.New(), uuid.New()
	admin := f.h.MigrationPool()
	for _, step := range []struct {
		query string
		args  []any
	}{
		{`INSERT INTO users(id,role,state) VALUES ($1,NULL,'disabled')`, []any{user}},
		{`INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))`, []any{connection}},
		{`INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','portal-person',$3)`, []any{identity, connection, user}},
		{`INSERT INTO user_enrolment_sign_ins(id,user_id,oidc_identity_id,authority_digest,token_digest,created_at,expires_at,profile_challenge_sha256,profile_issued_at) VALUES (gen_random_uuid(),$1,$2,sha256('fixture-authority'),sha256('fixture-token'),clock_timestamp(),clock_timestamp()+interval '30 minutes',$3,clock_timestamp())`, []any{user, identity, challenge[:]}},
	} {
		if _, err := admin.Exec(f.ctx, step.query, step.args...); err != nil {
			t.Fatal(err)
		}
	}
	accepted, err := f.store.ConsumeAndRecord(f.ctx, issuance.challenge, f.clientCert)
	if err != nil || accepted {
		t.Fatalf("serving SCEP accepted disabled portal identity: %t, %v", accepted, err)
	}
	var unspent bool
	var refusals int
	if err := admin.QueryRow(f.ctx, `SELECT consumed_at IS NULL,
    (SELECT count(*) FROM audit_events WHERE event_type='user-enrolment.refused' AND actor_user_id=$2 AND data->>'reason'='user-inactive')
    FROM mdm_scep_challenges WHERE digest=$1`, challenge[:], user).Scan(&unspent, &refusals); err != nil || !unspent || refusals != 1 {
		t.Fatalf("unspent challenge %t, refusal audits %d, error %v", unspent, refusals, err)
	}
}
