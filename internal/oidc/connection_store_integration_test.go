package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"net/http"
	"sync"
	"testing"
	"time"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type signInNoNetwork struct{ t *testing.T }

func (transport signInNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	transport.t.Error("discovery contacted provider")
	return nil, ErrUnavailable
}

func TestSignInConfiguredValidatesPersistedConfigurationWithoutProvider(t *testing.T) {
	t.Parallel()
	h := startOIDCSchema(t)
	ctx := context.Background()
	candidate := testConnectionConfig(t, ClientBinding{Issuer: "https://issuer.example.test", ClientID: "client", RedirectURI: "https://brewmdm.example.test/callback"}, "https://issuer.example.test/authorize", "https://issuer.example.test/token", "https://issuer.example.test/keys", false)
	secrets, err := NewStaticClientSecretResolver(ClientSecretBinding{Reference: candidate.ClientSecretReference, VersionLocator: candidate.ClientSecretVersionLocator}, []byte("constructed-test-secret"))
	if err != nil {
		t.Fatal(err)
	}
	factory := NewActiveConnectionAuthenticationFactory(h.ApplicationPool(), testAttemptKeyReference, testAttemptKeyCustody(t), rand.Reader, &http.Client{Transport: signInNoNetwork{t}}, secrets, NewAuthGeneralSessionMinter(rand.Reader), audit.NewPostgresAppender(), rejectAuthorizationStart{err: ErrAdmissionExhausted})
	check := func(want bool, wantError bool) {
		t.Helper()
		got, err := factory.SignInConfigured(ctx)
		if got != want || (err != nil) != wantError {
			t.Fatalf("SignInConfigured()=%v,%v want %v error=%v", got, err, want, wantError)
		}
	}
	check(false, false)
	if _, err := NewConnectionConfigStore(h.ApplicationPool()).Create(ctx, candidate); err != nil {
		t.Fatal(err)
	}
	check(true, false)
	var attempts int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM oidc_authorization_attempts`).Scan(&attempts); err != nil || attempts != 0 {
		t.Fatalf("discovery attempts=%d err=%v", attempts, err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE oidc_connections SET state='disabled', disabled_at=clock_timestamp()`); err != nil {
		t.Fatal(err)
	}
	check(false, false)
	if _, err := h.AdminPool().Exec(ctx, `UPDATE oidc_connections SET state='active', disabled_at=NULL, config_digest=decode(repeat('aa',32),'hex')`); err != nil {
		t.Fatal(err)
	}
	check(false, true)
	factory.sessions = nil
	check(false, true)
}

func TestConnectionConfigStoreOwnsDerivedRevisionDigestAndPostgreSQLTime(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()

	store := NewConnectionConfigStore(harness.ApplicationPool())
	if _, err := store.Get(ctx); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Get() before configuration error = %v, want ErrNotConfigured", err)
	}
	candidate := testConnectionConfig(t,
		ClientBinding{Issuer: "https://issuer.example.test", ClientID: "client", RedirectURI: "https://brewmdm.example.test/callback"},
		"https://issuer.example.test/authorize", "https://issuer.example.test/token", "https://issuer.example.test/keys", false,
	)
	candidate.ConfigRevision = 42
	candidate.ConfigDigest = [sha256.Size]byte{0xff}
	created, err := store.Create(ctx, candidate)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if created.ConfigRevision != 1 || !validPersistedConnectionConfig(created) {
		t.Fatalf("Create() = %#v, want service-derived revision one and digest", created)
	}
	readBack, err := store.Get(ctx)
	if err != nil || !sameConnectionConfig(readBack, created) || !sameConnectionAuthority(readBack, created) {
		t.Fatalf("Get() = %#v, %v; want exact secret-safe created configuration", readBack, err)
	}

	var revision int64
	var digest []byte
	var createdAt, updatedAt, databaseNow time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT config_revision, config_digest, created_at, updated_at, clock_timestamp()
FROM oidc_connections WHERE singleton`).Scan(&revision, &digest, &createdAt, &updatedAt, &databaseNow); err != nil {
		t.Fatalf("read created OIDC connection: %v", err)
	}
	if revision != 1 || len(digest) != sha256.Size || !createdAt.Equal(updatedAt) || updatedAt.After(databaseNow) {
		t.Fatalf("created authority revision=%d digest=%d created=%s updated=%s now=%s", revision, len(digest), createdAt, updatedAt, databaseNow)
	}

	if _, err := store.Rotate(ctx, 1, created); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("no-op Rotate() error = %v, want ErrConfiguration", err)
	}
	rotatedCandidate := created
	rotatedCandidate.ClientSecretVersionLocator = "version/2"
	rotatedCandidate.ConfigRevision = 999
	rotatedCandidate.ConfigDigest = [sha256.Size]byte{0xee}
	rotated, err := store.Rotate(ctx, 1, rotatedCandidate)
	if err != nil {
		t.Fatalf("Rotate() error = %v", err)
	}
	if rotated.ConfigRevision != 2 || !validPersistedConnectionConfig(rotated) {
		t.Fatalf("Rotate() = %#v, want exact next revision and recomputed digest", rotated)
	}
	if _, err := store.Rotate(ctx, 1, rotatedCandidate); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("stale Rotate() error = %v, want ErrConfiguration", err)
	}
}

func TestConnectionConfigStoreRejectsTamperedPersistedDigest(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	store := NewConnectionConfigStore(harness.ApplicationPool())
	created, err := store.Create(ctx, testConnectionConfig(t,
		ClientBinding{Issuer: "https://issuer.example.test", ClientID: "client", RedirectURI: "https://brewmdm.example.test/callback"},
		"https://issuer.example.test/authorize", "https://issuer.example.test/token", "https://issuer.example.test/keys", false,
	))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE oidc_connections SET config_digest = decode(repeat('aa', 32), 'hex') WHERE singleton`); err != nil {
		t.Fatalf("tamper persisted config digest: %v", err)
	}
	candidate := created
	candidate.JITEnabled = true
	if _, err := store.Rotate(ctx, 1, candidate); !errors.Is(err, ErrConfiguration) {
		t.Fatalf("Rotate() with tampered current digest error = %v, want ErrConfiguration", err)
	}
}

func TestConnectionConfigStoreSerializesConcurrentStaleRotations(t *testing.T) {
	t.Parallel()
	harness := startOIDCSchema(t)
	ctx := context.Background()
	store := NewConnectionConfigStore(harness.ApplicationPool())
	created, err := store.Create(ctx, testConnectionConfig(t,
		ClientBinding{Issuer: "https://issuer.example.test", ClientID: "client", RedirectURI: "https://brewmdm.example.test/callback"},
		"https://issuer.example.test/authorize", "https://issuer.example.test/token", "https://issuer.example.test/keys", false,
	))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	candidates := []Connection{created, created}
	candidates[0].ClientSecretVersionLocator = "version/2"
	candidates[1].ClientSecretVersionLocator = "version/3"
	results := make(chan error, len(candidates))
	var group sync.WaitGroup
	for _, candidate := range candidates {
		candidate := candidate
		group.Add(1)
		go func() {
			defer group.Done()
			_, rotateErr := store.Rotate(ctx, 1, candidate)
			results <- rotateErr
		}()
	}
	group.Wait()
	close(results)
	var successes, stale int
	for result := range results {
		switch {
		case result == nil:
			successes++
		case errors.Is(result, ErrConfiguration):
			stale++
		default:
			t.Fatalf("concurrent Rotate() error = %v", result)
		}
	}
	if successes != 1 || stale != 1 {
		t.Fatalf("concurrent Rotate() outcomes success=%d stale=%d", successes, stale)
	}

	var revision int64
	var locator string
	var digest []byte
	if err := harness.ApplicationPool().QueryRow(ctx, `
SELECT config_revision, client_secret_version_locator, config_digest
FROM oidc_connections WHERE singleton`).Scan(&revision, &locator, &digest); err != nil {
		t.Fatalf("read concurrent rotation winner: %v", err)
	}
	if revision != 2 || (locator != "version/2" && locator != "version/3") || len(digest) != sha256.Size {
		t.Fatalf("concurrent winner revision=%d locator=%q digest=%d", revision, locator, len(digest))
	}
}

func startOIDCSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := appschema.Build(schemaFiles(t))
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
