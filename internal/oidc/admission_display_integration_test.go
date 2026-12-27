package oidc

import (
	"crypto/sha256"
	"errors"
	"testing"
)

// With display claims, the startup-bound composition decides just-in-time
// admission by the admission policy, never by the legacy connection flag
// (#1667). The legacy composition's roleless JIT user is covered by
// TestOIDCDisplaySnapshotJITUserHasNoRoleAndNoSession.
func TestStartupBoundJITWithDisplayClaimsFollowsTheAdmissionPolicy(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	app := f.harness.ApplicationPool()
	current, err := NewConnectionConfigStore(app).Get(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	legacyOff := nextTestConnectionConfig(t, current, func(changed *Connection) { changed.JITEnabled = false })
	if err := updateTestConnectionConfig(f.ctx, app, legacyOff); err != nil {
		t.Fatal(err)
	}
	trustDigest := sha256.Sum256([]byte("display admission fixture trust"))
	if _, err := app.Exec(f.ctx, `UPDATE oidc_connections SET trust_digest = $2 WHERE id = $1`, f.connectionID, trustDigest[:]); err != nil {
		t.Fatal(err)
	}
	f.service.startupBinding = &StartupBinding{connectionID: f.connectionID, trustDigest: trustDigest}
	claims := map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true}

	// The legacy connection flag is off; the policy is off too, so the unknown
	// subject is refused and nothing persists.
	if session, err := f.signIn(t, "fixture-policy-off", claims); !errors.Is(err, ErrUnavailable) || len(session.SessionToken) != 0 {
		t.Fatalf("policy off: %#v, %v; want a refusal with no session", session, err)
	}
	var users, identities int
	if err := app.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM oidc_identities)`).Scan(&users, &identities); err != nil || users != 0 || identities != 0 {
		t.Fatalf("policy off provisioned users=%d identities=%d, %v", users, identities, err)
	}

	if _, err := app.Exec(f.ctx, `UPDATE oidc_admission_policy SET jit_enabled = true, provider_assignment_restricted = true, revision = revision + 1`); err != nil {
		t.Fatal(err)
	}
	// Policy on, legacy flag still off: the policy alone admits.
	session, err := f.signIn(t, "fixture-policy-on", claims)
	if err != nil || len(session.SessionToken) == 0 {
		t.Fatalf("policy on: %v", err)
	}
	var role, source string
	if err := app.QueryRow(f.ctx, `SELECT role, role_source FROM access_assignments WHERE user_id = $1 AND NOT limited`, session.UserID).Scan(&role, &source); err != nil || role != "auditor" || source != "jit" {
		t.Fatalf("JIT user role %q source %q, %v; want an Auditor admitted by JIT", role, source, err)
	}
	f.assertDisplay(t, session, `{"name":"Synthetic Display","email":"Display@fixture.example.test","emailVerified":true}`)
}
