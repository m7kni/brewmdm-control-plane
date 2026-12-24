package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"maps"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// #1669 AC4: old and new processes cannot serve overlapping trust modes at
// cutover. Before offline apply on a populated pre-cutover database, the new
// OIDC-only process refuses to start without altering the old process's
// sessions or connection. Preflight leaves the pre-cutover state live; apply
// commits the startup binding, forces JIT off and revokes pre-cutover sessions
// atomically; afterwards replayed pre-cutover cookies are rejected, a competing
// process with drifted trust inputs is refused, and no overlapping local minter
// or retired auth input can be loaded into the serving composition.
func TestCutoverPreventsOverlappingTrustModes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness, idp := startLedgerSchemaHarness(t), newFixtureIdentityProvider(t)
	pool, client := harness.ApplicationPool(), idp.server.Client()

	// Seed a populated pre-cutover database: an ordinary Owner, an unbound
	// legacy OIDC connection with JIT enabled, and an active pre-cutover browser
	// session as an older process would serve before cutover.
	// JIT is part of the persisted connection digest, so set it before creation.
	ordinaryOwnerID := seedOrdinaryOIDCOwnerWithJIT(ctx, t, harness, idp, true)
	preCutoverCreds, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(domain string, value []byte) []byte {
		sum := sha256.Sum256(append(append([]byte(domain), 0), value...))
		return sum[:]
	}
	preCutoverSessionID := uuid.New()
	if _, err := pool.Exec(ctx, `
INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`,
		preCutoverSessionID, ordinaryOwnerID,
		digest("brewmdm.session-token/v1", preCutoverCreds.SessionToken),
		digest("brewmdm.session-csrf/v1", preCutoverCreds.CSRFToken),
	); err != nil {
		t.Fatal(err)
	}

	values := oidcOnlyEnvironment(idp.server.URL)

	// Before offline apply, the new OIDC-only serving process refuses to start
	// against the unbound populated database and changes nothing in Postgres.
	if started, err := startOIDCOnly(ctx, t, harness, values, client); !errors.Is(err, oidc.ErrStartupBindingMismatch) || started.handler != nil {
		t.Fatalf("new process start before apply = %v (handler=%t), want startup binding mismatch with no router", err, started.handler != nil)
	}
	var preCutoverLive, unboundJIT bool
	if err := pool.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NULL),
		EXISTS (SELECT 1 FROM oidc_connections WHERE state = 'active' AND trust_digest IS NULL AND jit_enabled = true)`,
		preCutoverSessionID).Scan(&preCutoverLive, &unboundJIT); err != nil {
		t.Fatal(err)
	}
	if !preCutoverLive || !unboundJIT {
		t.Fatalf("refused pre-apply start mutated pre-cutover state: sessionLive=%t unboundJIT=%t", preCutoverLive, unboundJIT)
	}

	// Clean serving configuration succeeds, and any retired local-auth input is
	// refused before the process can compose a second trust mode.
	cleanServing := servingEnvironment(idp.server.URL)
	if _, _, err := loadServingConfiguration(environmentLookup(cleanServing)); err != nil {
		t.Fatalf("clean serving configuration failed: %v", err)
	}
	for _, retiredKey := range []string{
		"BREWMDM_DEV_AUTH_ENABLED",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED",
		"BREWMDM_MAGIC_LINK_DELIVERY_DATABASE_URL",
		"BREWMDM_MAGIC_LINK_DELIVERY_KEY",
		"BREWMDM_MAGIC_LINK_ROOT_KEY",
	} {
		overlapping := maps.Clone(cleanServing)
		overlapping[retiredKey] = "1"
		if _, _, err := loadServingConfiguration(environmentLookup(overlapping)); err == nil {
			t.Errorf("serving configuration accepted retired trust input %s", retiredKey)
		}
	}

	// Preflight validates the candidate trust while leaving the pre-cutover
	// session live for the still-running old process.
	trustConfig, err := config.LoadOIDCStartupTrust(environmentLookup(values))
	if err != nil {
		t.Fatal(err)
	}
	trust, err := oidc.NewStartupTrust(trustConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oidc.PreflightStartupBinding(ctx, pool, trust, client); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NULL)`, preCutoverSessionID).Scan(&preCutoverLive); err != nil || !preCutoverLive {
		t.Fatalf("preflight revoked live pre-cutover session: live=%t err=%v", preCutoverLive, err)
	}

	// Offline apply commits the startup binding atomically: trust_digest is set,
	// JIT is forced off, and pre-cutover browser sessions are revoked.
	if _, err := oidc.ApplyStartupBinding(ctx, pool, trust, audit.NewPostgresAppender()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	var sessionRevoked, boundJITOff bool
	if err := pool.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM sessions WHERE id = $1 AND revoked_at IS NOT NULL),
		EXISTS (SELECT 1 FROM oidc_connections WHERE state = 'active' AND trust_digest IS NOT NULL AND jit_enabled = false)`,
		preCutoverSessionID).Scan(&sessionRevoked, &boundJITOff); err != nil {
		t.Fatal(err)
	}
	if !sessionRevoked || !boundJITOff {
		t.Fatalf("cutover apply did not fence pre-cutover trust: sessionRevoked=%t boundJITOff=%t", sessionRevoked, boundJITOff)
	}

	// The new OIDC-only process now starts and serves against the bound DB.
	serving, err := startOIDCOnly(ctx, t, harness, values, client)
	if err != nil {
		t.Fatalf("start after apply: %v", err)
	}

	// Even with valid startup-bound OIDC services, newServingRouter refuses any
	// overlapping local authentication minter.
	deps := oidcOnlyFixtureDependencies(ctx, t, harness, values, client)
	for name, mutate := range map[string]func(*httpapi.RouterConfig){
		"local origin": func(cfg *httpapi.RouterConfig) { cfg.BrowserOrigin = deps.process.PublicOrigin },
	} {
		routes := httpapi.RouterConfig{ReleaseVersion: deps.process.ReleaseVersion, Ready: readyStub{}, BrowserSessions: deps.sessions}
		mutate(&routes)
		if router, err := newServingRouter(routes, serving.services); err == nil || router != nil {
			t.Errorf("newServingRouter accepted overlapping %s minter", name)
		}
	}

	// Replaying the pre-cutover session cookies against the new process is
	// rejected as anonymous; a fresh OIDC sign-in establishes the expected Owner.
	console := &firstOwnerConsole{t: t, idp: idp, handler: serving.handler}
	cookies, err := http.ParseCookie("__Host-brewmdm-session=" + base64.RawURLEncoding.EncodeToString(preCutoverCreds.SessionToken) +
		"; __Host-brewmdm-csrf=" + base64.RawURLEncoding.EncodeToString(preCutoverCreds.CSRFToken))
	if err != nil || len(cookies) != 2 {
		t.Fatalf("parse pre-cutover request cookies: count=%d err=%v", len(cookies), err)
	}
	replayed := consoleAccount{session: cookies[0], csrf: cookies[1]}
	var sessionView struct {
		Authenticated bool      `json:"authenticated"`
		UserID        uuid.UUID `json:"userId"`
		Role          string    `json:"role"`
	}
	if status := console.call(replayed, http.MethodGet, "/api/v1/session", "", &sessionView); status != http.StatusOK || sessionView.Authenticated {
		t.Fatalf("pre-cutover cookie survived cutover: status=%d authenticated=%t", status, sessionView.Authenticated)
	}
	owner := console.signIn(ordinaryOIDCOwnerSubject)
	if status := console.call(owner, http.MethodGet, "/api/v1/session", "", &sessionView); status != http.StatusOK || !sessionView.Authenticated || sessionView.UserID != ordinaryOwnerID || sessionView.Role != "owner" {
		t.Fatalf("post-cutover OIDC sign-in failed: status=%d authenticated=%t user=%s role=%q", status, sessionView.Authenticated, sessionView.UserID, sessionView.Role)
	}

	// A competing process with drifted trust inputs refuses to start against the
	// committed database and leaves the live serving session intact.
	for name, drift := range map[string]map[string]string{
		"different client ID":         {config.OIDCClientIDKey: "other-console-client"},
		"different emergency subject": {config.OIDCBreakGlassSubjectKey: "other-emergency-subject"},
	} {
		drifted := maps.Clone(values)
		maps.Copy(drifted, drift)
		if started, err := startOIDCOnly(ctx, t, harness, drifted, client); !errors.Is(err, oidc.ErrStartupBindingMismatch) || started.handler != nil {
			t.Errorf("process with %s started beside committed binding: err=%v handler=%t", name, err, started.handler != nil)
		}
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/session", "", &sessionView); status != http.StatusOK || !sessionView.Authenticated {
		t.Fatalf("refused competing start disrupted active session: status=%d authenticated=%t", status, sessionView.Authenticated)
	}
}

// #1669 AC4: validate operator CLI and deployment entry points expose only the
// OIDC startup-binding procedure and no retired human bootstrap/recovery paths.
func TestCutoverOperatorEntryPointsAndComposeContract(t *testing.T) {
	ctx := t.Context()
	for _, retired := range []string{"bootstrap", "bootstrap-owner", "dev-auth", "magic-link", "recovery", "invitation"} {
		var stdout bytes.Buffer
		err := run(ctx, []string{retired}, &stdout)
		if err == nil || err.Error() != "unsupported brewmdmd command" || stdout.Len() != 0 {
			t.Errorf("retired CLI command %q: err=%v stdout=%q, want unsupported brewmdmd command", retired, err, stdout.String())
		}
	}
	var stdout bytes.Buffer
	if err := run(ctx, []string{"oidc-config", "rollback"}, &stdout); err == nil || err.Error() != "oidc-config requires preflight or apply" || stdout.Len() != 0 {
		t.Errorf("invalid oidc-config subcommand: err=%v stdout=%q", err, stdout.String())
	}

	composeBytes, err := os.ReadFile("../../compose.yaml")
	if err != nil {
		t.Fatalf("read compose.yaml: %v", err)
	}
	compose := string(composeBytes)
	_, controlPlane, ok := strings.Cut(compose, "\n  control-plane:\n")
	if !ok {
		t.Fatal("compose.yaml missing control-plane service")
	}
	for _, required := range []string{ // #nosec G101 -- environment variable names, not credentials.
		config.OIDCIssuerKey,
		config.OIDCClientIDKey,
		config.OIDCRedirectURIKey,
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL",
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE",
		"BREWMDM_OIDC_ATTEMPT_KEY",
		config.MailQuotaKeyVersionKey,
		config.MailQuotaKeyKey,
	} {
		if !strings.Contains(controlPlane, required+":") {
			t.Errorf("compose.yaml control-plane service missing %s", required)
		}
	}
	for _, retired := range []string{
		"BREWMDM_DEV_AUTH_",
		"BREWMDM_NONPRODUCTION_OIDC_SEED_",
		"BREWMDM_MAGIC_LINK_",
		"BREWMDM_BOOTSTRAP_",
	} {
		if strings.Contains(controlPlane, retired) {
			t.Errorf("compose.yaml control-plane service still declares retired %s", retired)
		}
	}
}
