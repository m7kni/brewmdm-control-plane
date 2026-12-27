package scim

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

// After a deployment replaces the issuer/client namespace (#1666), the
// retired connection row stays for history. SCIM correlation must use the one
// active binding, never a retired row that shares the singleton column.
func TestCorrelationUsesTheActiveConnectionAfterNamespaceReplacement(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := scimHarness(t)
	_, retiredUser, retiredIdentity := seedOIDCIdentityOnly(ctx, t, h, "operator", "same-subject")
	app := h.ApplicationPool()
	credential := uuid.New()
	digest := sha256.Sum256([]byte("namespace-test"))
	if _, err := app.Exec(ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES($1,$2,'active',clock_timestamp())`, credential, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `UPDATE oidc_connections SET state='disabled', disabled_at=clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	var active uuid.UUID
	if err := app.QueryRow(ctx, `
INSERT INTO oidc_connections (issuer, client_id, client_secret_reference, client_secret_version_locator, token_endpoint_auth_method,
    redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint, jwks_uri,
    jit_enabled, config_revision, config_digest)
SELECT issuer, 'replacement-client', client_secret_reference, client_secret_version_locator, token_endpoint_auth_method,
    redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint, token_endpoint, jwks_uri,
    false, 1, config_digest
FROM oidc_connections RETURNING id`).Scan(&active); err != nil {
		t.Fatal(err)
	}
	currentUser, currentIdentity := uuid.New(), uuid.New()
	if _, err := app.Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, currentUser); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id,state,created_at) SELECT $1,id,issuer,'same-subject',$2,'active',clock_timestamp() FROM oidc_connections WHERE id=$3`, currentIdentity, currentUser, active); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(app)
	if err != nil {
		t.Fatal(err)
	}
	// The retired namespace's credential never writes here; its successor does.
	if _, err := service.UpsertUser(ctx, Actor{CredentialID: credential.String()}, User{ExternalID: "same-subject", UserName: "current@example.test", Active: true}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a write with the retired namespace's credential = %v, want ErrForbidden", err)
	}
	successor, successorDigest := uuid.New(), sha256.Sum256([]byte("namespace-successor"))
	if _, err := app.Exec(ctx, `UPDATE scim_bearer_credentials SET state='retired',retired_at=clock_timestamp() WHERE id=$1`, credential); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at,connection_id) VALUES($1,$2,'active',clock_timestamp(),$3)`, successor, successorDigest[:], active); err != nil {
		t.Fatal(err)
	}
	saved, err := service.UpsertUser(ctx, Actor{CredentialID: successor.String()}, User{ExternalID: "same-subject", UserName: "current@example.test", Active: true})
	if err != nil {
		t.Fatalf("correlation after namespace replacement: %v", err)
	}
	var user, identity uuid.UUID
	if err := app.QueryRow(ctx, `SELECT user_id,oidc_identity_id FROM scim_identities WHERE id=$1`, saved.ID).Scan(&user, &identity); err != nil {
		t.Fatal(err)
	}
	if user != currentUser || identity != currentIdentity || user == retiredUser || identity == retiredIdentity {
		t.Fatalf("SCIM bound the retired namespace's identity: user %s identity %s", user, identity)
	}
}
