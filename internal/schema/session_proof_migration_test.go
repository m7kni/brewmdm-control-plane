package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

// The session proof step (#1668) runs on the exact schema its predecessor
// produced, over a populated database: live sessions start at the first
// generation, an outstanding sign-in attempt has none and so can never
// elevate, and accepted cohort publications keep the credential that accepted
// them. The step is found by its content, so renumbering it at landing needs
// no edit here.
func TestSessionProofMigrationKeepsSessionsAttemptsAndPublications(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("ALTER TABLE sessions ADD COLUMN proof_generation"))
	})
	if index < 0 {
		t.Fatal("the session proof step is missing")
	}
	h := startEmptyParallel(t)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(t.Context(), t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(t.Context(), t, h)
	h.Reset(t)
	fingerprinttest.Apply(t.Context(), t, h, fingerprinttest.SnapshotSource(t, current, index))
	exec := func(query string, args ...any) error {
		_, err := h.MigrationPool().Exec(t.Context(), query, args...)
		return err
	}
	must := func(query string, args ...any) {
		t.Helper()
		if err := exec(query, args...); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
	}
	owner, credential, session, connection, identity := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	must("INSERT INTO users(id,role,state) VALUES ($1,'owner','active')", owner)
	must("INSERT INTO user_credentials(id,user_id,credential_kind,credential_id,public_key,native_owner,state) VALUES ($1,$2,'passkey','credential','key',true,'active')", credential, owner)
	must("INSERT INTO sessions(id,user_id,scope,fresh_credential_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,sha256('t'),sha256('c'),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')", session, owner, credential)
	must("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", connection)
	must("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','subject',$3)", identity, connection, owner)
	must("INSERT INTO oidc_authorization_attempts(connection_id,connection_config_revision,connection_config_digest,state_digest,browser_correlation_digest,nonce_nonce,nonce_ciphertext,nonce_tag,code_verifier_nonce,code_verifier_ciphertext,code_verifier_tag,expires_at) VALUES ($1,1,sha256('c'),sha256('s'),sha256('b'),substr(sha256('n'),1,12),'x',substr(sha256('g'),1,16),substr(sha256('v'),1,12),'y',substr(sha256('h'),1,16),clock_timestamp()+interval '5 minutes')", connection)
	publish := func(preview, publication uuid.UUID, columns string, args ...any) error {
		if err := exec("INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot) VALUES ($1,$2,$3,'{}',sha256('p'),'{}',clock_timestamp(),clock_timestamp()+interval '1 hour',pg_current_snapshot())", preview, owner, session); err != nil {
			return err
		}
		return exec("INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,published_at,"+columns, append([]any{publication, preview, owner, session}, args...)...)
	}
	accepted := uuid.New()
	if err := publish(uuid.New(), accepted, "credential_id) VALUES ($1,$2,$3,$4,clock_timestamp(),$5)", credential); err != nil {
		t.Fatal(err)
	}

	fingerprinttest.Apply(t.Context(), t, h, target)
	assertMigrationState(t.Context(), t, h, target, index+1)
	if got := fingerprinttest.CatalogFingerprint(t.Context(), t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalog differs from a fresh schema")
	}
	count := func(query string, args ...any) (n int) {
		t.Helper()
		if err := h.MigrationPool().QueryRow(t.Context(), query, args...).Scan(&n); err != nil {
			t.Fatalf("%v: %s", err, query)
		}
		return n
	}
	if count("SELECT count(*) FROM sessions WHERE id=$1 AND proof_generation=1 AND revoked_at IS NULL AND fresh_credential_id=$2", session, credential) != 1 {
		t.Fatal("a live session did not start at the first generation")
	}
	if count("SELECT count(*) FROM oidc_authorization_attempts WHERE step_up_proof_generation IS NULL") != 1 {
		t.Fatal("an outstanding attempt gained a proof generation")
	}
	if count("SELECT count(*) FROM mdm_cohort_publications WHERE id=$1 AND credential_id=$2 AND oidc_identity_id IS NULL", accepted, credential) != 1 {
		t.Fatal("an accepted publication lost its credential")
	}
	// From here a publication names exactly one proof, its actor's own.
	if err := publish(uuid.New(), uuid.New(), "oidc_identity_id) VALUES ($1,$2,$3,$4,clock_timestamp(),$5)", identity); err != nil {
		t.Fatalf("publication by an OIDC identity: %v", err)
	}
	stranger, strangerIdentity := uuid.New(), uuid.New()
	must("INSERT INTO users(id,role,state) VALUES ($1,'owner','active')", stranger)
	must("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','stranger',$3)", strangerIdentity, connection, stranger)
	for name, tc := range map[string]struct {
		err  error
		code string
	}{
		"no proof":           {publish(uuid.New(), uuid.New(), "override_reason) VALUES ($1,$2,$3,$4,clock_timestamp(),NULL)"), "23514"},
		"two proofs":         {publish(uuid.New(), uuid.New(), "credential_id,oidc_identity_id) VALUES ($1,$2,$3,$4,clock_timestamp(),$5,$6)", credential, identity), "23514"},
		"another's proof":    {publish(uuid.New(), uuid.New(), "oidc_identity_id) VALUES ($1,$2,$3,$4,clock_timestamp(),$5)", strangerIdentity), "23503"},
		"zero generation":    {exec("UPDATE sessions SET proof_generation=0 WHERE id=$1", session), "23514"},
		"zero attempt proof": {exec("UPDATE oidc_authorization_attempts SET step_up_proof_generation=0"), "23514"},
	} {
		var pgErr *pgconn.PgError
		if !errors.As(tc.err, &pgErr) || pgErr.Code != tc.code {
			t.Errorf("%s = %v, want SQLSTATE %s", name, tc.err, tc.code)
		}
	}
}
