package oidc

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"testing/fstest"
)

func TestOIDCSchemaEnforcesSingleConnectionIdentityKeyAndApplicationPrivilege(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()

	application := harness.ApplicationPool()
	var connectionID, userID string
	if err := application.QueryRow(ctx, `
		INSERT INTO oidc_connections (
			issuer, client_id, client_secret_reference, client_secret_version_locator,
			token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
			token_endpoint, jwks_uri, config_revision, config_digest
		) VALUES (
			'https://issuer.example.test', 'client', 'secret://oidc/client', 'version/1', 'client_secret_basic',
			'https://brewmdm.example.test/api/v1/auth/oidc/callback',
			'https://issuer.example.test/.well-known/openid-configuration', decode(repeat('10', 32), 'hex'),
			'https://issuer.example.test/authorize', 'https://issuer.example.test/token',
			'https://issuer.example.test/keys', 1, decode(repeat('11', 32), 'hex')
		) RETURNING id::text`).Scan(&connectionID); err != nil {
		t.Fatalf("insert OIDC connection: %v", err)
	}
	if err := application.QueryRow(ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'auditor',false FROM person RETURNING user_id::text`).Scan(&userID); err != nil {
		t.Fatalf("insert JIT auditor: %v", err)
	}
	if _, err := application.Exec(ctx, `
		INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
		VALUES ($1, 'https://issuer.example.test', 'subject', $2)`, connectionID, userID); err != nil {
		t.Fatalf("insert OIDC identity: %v", err)
	}
	if _, err := application.Exec(ctx, `
		INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
		VALUES ($1, 'https://issuer.example.test', 'subject', $2)`, connectionID, userID); err == nil {
		t.Fatal("duplicate exact OIDC identity was accepted")
	}
	if _, err := application.Exec(ctx, `UPDATE oidc_connections SET token_endpoint_auth_method = 'client_secret_post' WHERE id = $1`, connectionID); err == nil {
		t.Fatal("unsupported token endpoint authentication method was accepted")
	}
	if _, err := application.Exec(ctx, `UPDATE oidc_connections SET client_secret_reference = 'secret://oidc/client?alias=latest' WHERE id = $1`, connectionID); err == nil {
		t.Fatal("mutable OIDC secret reference alias was accepted")
	}
	if _, err := application.Exec(ctx, `UPDATE oidc_connections SET client_secret_version_locator = 'version/01' WHERE id = $1`, connectionID); err == nil {
		t.Fatal("non-canonical OIDC secret version was accepted")
	}
	if _, err := application.Exec(ctx, `UPDATE oidc_connections SET discovery_document_digest = decode('00', 'hex') WHERE id = $1`, connectionID); err == nil {
		t.Fatal("invalid discovery provenance digest was accepted")
	}
	if _, err := application.Exec(ctx, `
			UPDATE oidc_connections
		SET issuer = 'https://replacement.example.test',
		    config_revision = config_revision + 1,
		    config_digest = decode(repeat('22', 32), 'hex')
		WHERE id = $1`, connectionID); err != nil {
		t.Fatalf("change configured issuer: %v", err)
	}
	var retainedLinkCount int
	if err := application.QueryRow(ctx, `
		SELECT count(*)
		FROM oidc_identities AS identity
		JOIN oidc_connections AS connection ON connection.id = identity.connection_id
		WHERE identity.connection_id = $1
		  AND identity.issuer = connection.issuer
		  AND identity.subject = 'subject'`, connectionID).Scan(&retainedLinkCount); err != nil {
		t.Fatalf("read identity after issuer change: %v", err)
	}
	if retainedLinkCount != 0 {
		t.Fatal("identity remained eligible after configured issuer changed")
	}
	if _, err := application.Exec(ctx, `INSERT INTO oidc_connections (
		issuer, client_id, client_secret_reference, client_secret_version_locator,
		token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest, authorization_endpoint,
		token_endpoint, jwks_uri, config_revision, config_digest
	) VALUES (
		'https://second.example.test', 'client', 'secret://oidc/second', 'version/1', 'client_secret_basic',
		'https://brewmdm.example.test/api/v1/auth/oidc/callback',
		'https://second.example.test/.well-known/openid-configuration', decode(repeat('30', 32), 'hex'),
		'https://second.example.test/authorize', 'https://second.example.test/token',
		'https://second.example.test/keys', 1, decode(repeat('33', 32), 'hex')
	)`); err == nil {
		t.Fatal("second OIDC connection was accepted")
	}
	if _, err := application.Exec(ctx, `ALTER TABLE oidc_connections ADD COLUMN must_be_denied text`); err == nil {
		t.Fatal("application role altered OIDC schema")
	}
}

func schemaFiles(t *testing.T) fs.FS {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatalf("open current schema files: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + entry.Name())
		if err != nil {
			t.Fatalf("read current schema file %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	return files
}
