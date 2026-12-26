package scim

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCorrelationUsesConfiguredSingletonIssuer(t *testing.T) {
	t.Parallel()
	h := scimHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, historicalUser, historicalIdentity := seedOIDCIdentityOnly(ctx, t, h, "owner", "same-subject")
	credential := uuid.New()
	digest := sha256.Sum256([]byte("issuer-test"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES($1,$2,'active',clock_timestamp())`, credential, digest[:]); err != nil {
		t.Fatal(err)
	}
	// Reconfiguration retains the old identity, but does not create a second
	// connection or relax singleton CHECK(true).
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE oidc_connections SET issuer='https://current.example.test',updated_at=clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	currentUser, currentIdentity := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, currentUser); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id,state,created_at) SELECT $1,id,issuer,'same-subject',$2,'active',clock_timestamp() FROM oidc_connections`, currentIdentity, currentUser); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	input := User{ExternalID: "same-subject", UserName: "current@example.test", Active: true}
	saved, err := service.UpsertUser(ctx, Actor{CredentialID: credential.String()}, input)
	if err != nil {
		t.Fatalf("current issuer correlation selected historical owner instead: %v", err)
	}
	var user, identity uuid.UUID
	var issuer string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT user_id,oidc_identity_id,oidc_issuer FROM scim_identities WHERE id=$1`, saved.ID).Scan(&user, &identity, &issuer); err != nil {
		t.Fatal(err)
	}
	if user != currentUser || identity != currentIdentity || issuer != "https://current.example.test" {
		t.Fatalf("wrong current identity: %s %s %s", user, identity, issuer)
	}
	var historicalRole string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT role FROM access_assignments WHERE user_id=$1`, historicalUser).Scan(&historicalRole); err != nil || historicalRole != "owner" {
		t.Fatalf("historical owner mutated: %s %v", historicalRole, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE oidc_connections SET issuer='https://third.example.test'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpsertUser(ctx, Actor{CredentialID: credential.String()}, input); !errors.Is(err, ErrNotFound) {
		t.Fatalf("historical-only subject=%v, want not found", err)
	}
	var retained int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM oidc_identities WHERE id=$1 OR id=$2`, historicalIdentity, currentIdentity).Scan(&retained); err != nil || retained != 2 {
		t.Fatalf("retained identities=%d err=%v", retained, err)
	}
}
