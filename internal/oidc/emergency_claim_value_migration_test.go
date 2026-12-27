package oidc

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestEmergencyExactClaimValueMigrationPreservesLegacyBinding(t *testing.T) {
	t.Parallel()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool { return step.ID == "185" })
	if index < 1 || current.Steps[index-1].ID != "184" || current.Steps[index].FromDigest != current.Steps[index-1].ToDigest {
		t.Fatal("the emergency selector migration must directly follow the canonical step 184")
	}
	predecessor := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	ctx, db := t.Context(), testdb.StartEmpty(t)
	fingerprinttest.Apply(ctx, t, db, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, db)
	db.Reset(t)
	fingerprinttest.Apply(ctx, t, db, predecessor)

	idp := newFakeIdentityProvider(t)
	legacy := startupTrustFor(t, idp, nil)
	empty := startupTrustFor(t, idp, map[string]string{exactEmergencyClaimKey: ""})
	client := idp.server.Client()
	metadata, err := NewDiscoveryAcquirer(client).Acquire(ctx, legacy.Binding, legacy.ClientSecret, false)
	if err != nil {
		t.Fatal(err)
	}
	legacyDigest := legacyEmergencySelectorDigest(legacy, metadata)
	app, auditor := db.ApplicationPool(), audit.NewPostgresAppender()
	owner, identity := uuid.New(), uuid.New()
	const generation int64 = 7
	var connection, session uuid.UUID
	if err := pgx.BeginFunc(ctx, app, func(tx pgx.Tx) error {
		var err error
		connection, err = insertBoundConnection(ctx, tx, metadata, legacyDigest, time.Now().UTC())
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, role, state, role_source) VALUES ($1, 'owner', 'active', 'emergency')`, owner); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_identities (id, connection_id, issuer, subject, user_id) VALUES ($1, $2, $3, $4, $5)`,
			identity, connection, legacy.Binding.Issuer, legacy.EmergencySubject, owner); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO oidc_emergency_selectors
(connection_id, subject, claim_name, generation, protected_user_id, protected_identity_id, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, clock_timestamp())`,
			connection, legacy.EmergencySubject, legacy.EmergencyClaim, generation, owner, identity); err != nil {
			return err
		}
		// Step 184 predates the assignment check in the current auth minter.
		minted, err := (testGeneralSessionMinter{}).MintGeneralSession(ctx, tx, owner, identity)
		clear(minted.SessionToken)
		clear(minted.CSRFToken)
		session = minted.ID
		return err
	}); err != nil {
		t.Fatalf("seed the Boolean-only binding: %v", err)
	}
	// A real preflight on step 184 uses the predecessor-compatible read.
	// It stages a new value but cannot change the active binding or session.
	if planned, err := PreflightStartupBinding(ctx, app, empty, client); err != nil || planned.Change != audit.OIDCBindingSelector || planned.ConnectionID != connection {
		t.Fatalf("preflight on step 184 = %+v, %v; want a staged selector change", planned, err)
	}
	type legacyState struct {
		connection, selector, identity, user, session, candidate string
	}
	readState := func() legacyState {
		t.Helper()
		var state legacyState
		var digest []byte
		if err := app.QueryRow(ctx, `
SELECT to_jsonb(c)::text, (to_jsonb(s) - 'claim_value')::text, to_jsonb(i)::text,
       to_jsonb(u)::text, to_jsonb(b)::text, to_jsonb(p)::text, c.trust_digest
FROM oidc_connections c
JOIN oidc_emergency_selectors s ON s.connection_id = c.id
JOIN oidc_identities i ON i.id = s.protected_identity_id AND i.connection_id = c.id
JOIN users u ON u.id = s.protected_user_id AND u.id = i.user_id
JOIN sessions b ON b.user_id = u.id AND b.oidc_identity_id = i.id
JOIN oidc_binding_candidates p ON p.expected_connection_id = c.id
WHERE c.id = $1 AND i.id = $2 AND b.id = $3 AND b.revoked_at IS NULL`, connection, identity, session).
			Scan(&state.connection, &state.selector, &state.identity, &state.user, &state.session, &state.candidate, &digest); err != nil {
			t.Fatalf("read the existing protected binding, session and candidate: %v", err)
		}
		if !bytes.Equal(digest, legacyDigest[:]) {
			t.Fatal("the independently framed legacy trust digest changed")
		}
		return state
	}
	before := readState()
	fingerprinttest.Apply(ctx, t, db, target)
	if upgraded := fingerprinttest.CatalogFingerprint(ctx, t, db); !bytes.Equal(upgraded, fresh) {
		t.Fatal("the upgraded catalogue differs from a fresh step 185 schema")
	}
	var value *string
	var gotGeneration int64
	if err := app.QueryRow(ctx, `SELECT claim_value, generation FROM oidc_emergency_selectors WHERE singleton`).Scan(&value, &gotGeneration); err != nil || value != nil || gotGeneration != generation {
		t.Fatalf("step 185 did not preserve the omitted selector and its generation: %v", err)
	}
	if after := readState(); after != before {
		t.Fatal("step 185 changed the connection, protected authority, session or staged candidate")
	}

	idp.down.Store(true)
	if binding, err := InitializeStartupBinding(ctx, app, legacy, client, auditor); err != nil || binding.ConnectionID() != connection {
		t.Fatalf("Boolean-only restart during provider outage: %v", err)
	}
	if _, err := InitializeStartupBinding(ctx, app, empty, client, auditor); !errors.Is(err, ErrStartupBindingMismatch) {
		t.Fatalf("restart with a configured empty value before apply = %v; want binding mismatch", err)
	}
	if after := readState(); after != before {
		t.Fatal("restart or refusal changed the migrated binding or staged candidate")
	}
	applied, err := ApplyStartupBinding(ctx, app, empty, auditor)
	if err != nil || applied.AlreadyApplied || applied.Change != audit.OIDCBindingSelector || applied.ConnectionID != connection || applied.Revision != 1 || applied.Generation != generation+1 {
		t.Fatalf("apply of the pre-upgrade candidate = %+v, %v; want the same connection and next generation", applied, err)
	}
	var gotOwner, gotIdentity uuid.UUID
	var revoked, consumed bool
	if err := app.QueryRow(ctx, `
SELECT s.claim_value, s.protected_user_id, s.protected_identity_id, b.revoked_at IS NOT NULL,
       NOT EXISTS (SELECT 1 FROM oidc_binding_candidates)
FROM oidc_emergency_selectors s JOIN sessions b ON b.id = $1 WHERE s.singleton`, session).
		Scan(&value, &gotOwner, &gotIdentity, &revoked, &consumed); err != nil || value == nil || *value != "" || gotOwner != owner || gotIdentity != identity || !revoked || !consumed {
		t.Fatalf("apply did not bind the empty value, keep the identity, revoke the session and consume the candidate: %v", err)
	}
	if binding, err := InitializeStartupBinding(ctx, app, empty, client, auditor); err != nil || binding.ConnectionID() != connection {
		t.Fatalf("restart after applying the configured empty value: %v", err)
	}
}

// Frame the step 184 v1 fields independently. The candidate implementation
// cannot generate both the seeded old digest and the expected restart result.
func legacyEmergencySelectorDigest(trust StartupTrust, metadata Connection) [sha256.Size]byte {
	var wire []byte
	for _, frame := range []string{
		"brewmdm.oidc-startup-trust/v1",
		trust.Binding.Issuer, trust.Binding.ClientID, trust.Binding.RedirectURI,
		metadata.DiscoveryDocumentURI, string(metadata.DiscoveryDocumentDigest[:]),
		metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.JWKSURI, "client_secret_basic",
		trust.ClientSecret.Reference, trust.ClientSecret.VersionLocator, string(trust.secretVerifier[:]),
		trust.AttemptKeyReference, string(trust.attemptKeyVerifier[:]),
		trust.EmergencySubject, trust.EmergencyClaim,
	} {
		wire = binary.BigEndian.AppendUint32(wire, uint32(min(len(frame), math.MaxUint32))) // #nosec G115 -- bounded above.
		wire = append(wire, frame...)
	}
	return sha256.Sum256(wire)
}
