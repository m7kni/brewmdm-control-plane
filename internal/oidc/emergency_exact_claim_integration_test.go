package oidc

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

const exactEmergencyClaimKey = "BREWMDM_OIDC_BREAK_GLASS_CLAIM_VALUE"

func TestEmergencyExactClaimSignsInThroughBoundSelector(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	// The quotes, spaces and Unicode are all part of the configured string.
	const exact = ` "FixtureÉntitlement" `
	trust := startupTrustFor(t, h.idp, map[string]string{exactEmergencyClaimKey: exact})
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name  string
		value any
	}{{"exact string", exact}, {"exact singleton", []string{exact}}, {"boolean true", true}} {
		reply := h.signIn(emergencyClaims(emergencyTestSubject, fixture.value))
		if reply.Code != http.StatusSeeOther || sessionCookie(reply) == "" {
			t.Fatalf("%s through the bound selector = %d, want a session", fixture.name, reply.Code)
		}
		h.assertNotElevated(reply)
		if strings.Contains(reply.Body.String(), exact) || strings.Contains(reply.Header().Get("Location"), exact) {
			t.Fatal("sign-in response exposed the configured value")
		}
	}
	owner := h.protectedOwner()
	generation := h.selector().generation
	for _, fixture := range []struct {
		name  string
		value any
	}{
		{"trimmed", strings.TrimSpace(exact)}, {"unquoted", "FixtureÉntitlement"},
		{"different case", strings.ToLower(exact)}, {"multiple values", []string{exact, exact}},
		{"encoded array text", `["FixtureÉntitlement"]`}, {"object", map[string]string{"value": exact}},
	} {
		reply := h.signIn(emergencyClaims(emergencyTestSubject, fixture.value))
		if reply.Code != http.StatusUnauthorized || sessionCookie(reply) != "" {
			t.Fatalf("%s through the bound selector = %d, want refusal", fixture.name, reply.Code)
		}
	}
	if h.selector().generation != generation || h.liveSessions(owner) != 3 || h.count(`SELECT count(*) FROM users`) != 1 ||
		h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.emergency.signed-in' AND actor_user_id = $1 AND subject_id = $1`, owner) != 3 {
		t.Fatal("accepted or ambiguous claims changed authority or attribution unexpectedly")
	}
	// A claim with another name is not this entitlement. The existing
	// verified-missing outcome still revokes authority for the reserved subject.
	reply := h.signIn(map[string]any{"sub": emergencyTestSubject, "other_entitlement": exact})
	if reply.Code != http.StatusUnauthorized || sessionCookie(reply) != "" || h.selector().generation != generation+1 || h.liveSessions(owner) != 0 {
		t.Fatal("wrong claim name did not take the verified-missing path")
	}
	if _, err := PreflightStartupBinding(h.ctx, h.db.ApplicationPool(), trust, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	if h.count(`SELECT count(*) FROM audit_events WHERE strpos(data::text, 'FixtureÉntitlement') > 0`) != 0 ||
		h.count(`SELECT count(*) FROM outbox_events WHERE strpos(payload::text, 'FixtureÉntitlement') > 0`) != 0 ||
		h.count(`SELECT count(*) FROM oidc_binding_candidates c WHERE strpos(row_to_json(c)::text, 'FixtureÉntitlement') > 0`) != 0 {
		t.Fatal("audit, outbox or candidate state exposed the configured value")
	}
}

func TestEmergencyExactClaimStepUpStillRequiresFreshAuthTime(t *testing.T) {
	t.Parallel()
	h := &elevationHarness{emergencyHarness: newEmergencyHarness(t)}
	const exact = "FixtureStepUp"
	if err := h.boot(startupTrustFor(t, h.idp, map[string]string{exactEmergencyClaimKey: exact})); err != nil {
		t.Fatal(err)
	}
	// Bootstrap with the unchanged Boolean path so the red test reaches
	// elevation even before exact-value sign-in is available.
	reply := h.signIn(emergencyClaims(emergencyTestSubject, true))
	h.assertNotElevated(reply)
	session := consoleSession{user: h.protectedOwner()}
	for _, cookie := range reply.Result().Cookies() {
		switch cookie.Name {
		case "__Host-brewmdm-session":
			session.token = cookie.Value
		case "__Host-brewmdm-csrf":
			session.csrf = cookie.Value
		}
	}
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT id FROM sessions WHERE user_id = $1`, session.user).Scan(&session.id); err != nil {
		t.Fatal(err)
	}
	proof, generation := h.proof(session), h.selector().generation
	for _, fixture := range []struct {
		name, outcome string
		authTime      any
		value         any
	}{
		{"missing auth_time", string(StepUpAuthTimeMissing), nil, exact},
		{"stale auth_time", string(StepUpFailed), time.Now().Add(-time.Hour).Unix(), exact},
		{"future auth_time", string(StepUpFailed), time.Now().Add(time.Hour).Unix(), exact},
		{"wrong entitlement", string(StepUpFailed), time.Now().Unix(), strings.ToLower(exact)},
	} {
		claims := emergencyClaims(emergencyTestSubject, fixture.value)
		claims["auth_time"] = fixture.authTime
		if result := h.answer(h.beginStepUp(session), claims, nil); result != fixture.outcome || !h.proof(session).Equal(proof) ||
			h.selector().generation != generation || h.liveSessions(session.user) != 1 {
			t.Fatalf("%s step-up = %q or changed authority, want %q without a new proof", fixture.name, result, fixture.outcome)
		}
	}
	if result := h.answer(h.beginStepUp(session), emergencyClaims(emergencyTestSubject, []string{exact}), nil); result != string(StepUpConfirmed) ||
		!h.proof(session).After(proof) || h.count(`SELECT count(*) FROM sessions`) != 1 ||
		h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.emergency.elevated' AND actor_user_id = $1`, session.user) != 1 {
		t.Fatalf("fresh exact step-up = %q, want proof on the initiating session only", result)
	}
}

func TestEmergencyExactClaimChangeRequiresApplyAndEndsOldAuthority(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	app, auditor := h.db.ApplicationPool(), audit.NewPostgresAppender()
	legacy := startupTrustFor(t, h.idp, nil)
	empty := startupTrustFor(t, h.idp, map[string]string{exactEmergencyClaimKey: ""})
	const wrongValue = "FixtureUnstagedValue"
	wrong := startupTrustFor(t, h.idp, map[string]string{exactEmergencyClaimKey: wrongValue})
	if err := h.boot(legacy); err != nil {
		t.Fatal(err)
	}
	if err := h.boot(empty); !errors.Is(err, ErrStartupBindingMismatch) {
		t.Fatalf("adding a present empty value at restart = %v, want a binding mismatch", err)
	}
	if reply := h.signIn(emergencyClaims(emergencyTestSubject, true)); reply.Code != http.StatusSeeOther || sessionCookie(reply) == "" {
		t.Fatal("Boolean bootstrap failed")
	}
	first := h.selector()
	owner := h.protectedOwner()
	grant := h.mintToken(owner)
	pending, status := h.begin()
	if status != http.StatusSeeOther {
		t.Fatalf("start before apply = %d", status)
	}
	oldFactory := h.factory
	if change, err := PreflightStartupBinding(h.ctx, app, empty, h.idp.server.Client()); err != nil || change.Change != audit.OIDCBindingSelector {
		t.Fatalf("preflight of a value-only change = %+v, %v", change, err)
	}
	if _, err := ApplyStartupBinding(h.ctx, app, wrong, auditor); !errors.Is(err, ErrBindingCandidateMismatch) || h.selector().generation != first.generation ||
		h.liveSessions(owner) != 1 || h.tokenRevoked(grant) {
		t.Fatal("the unstaged value was not refused without changing authority")
	}
	assertApply := func(next StartupTrust, previousGeneration int64) {
		t.Helper()
		applied, err := ApplyStartupBinding(h.ctx, app, next, auditor)
		selector := h.selector()
		if err != nil || applied.AlreadyApplied || applied.Change != audit.OIDCBindingSelector || applied.ConnectionID != first.connectionID ||
			applied.Generation != previousGeneration+1 || selector.generation != applied.Generation || h.protectedOwner() != owner ||
			!sameOptionalUUID(selector.protectedIdentityID, first.protectedIdentityID) || h.liveSessions(owner) != 0 {
			t.Fatalf("selector-only apply = %+v, %v, want existing identity, next generation and no live sessions", applied, err)
		}
		if got := h.count(`SELECT count(*) FROM oidc_connections WHERE id = $1 AND config_revision = 1`, first.connectionID); got != 1 {
			t.Fatal("a selector-only apply advanced the connection revision")
		}
	}
	assertApply(empty, first.generation)
	if !h.tokenRevoked(grant) {
		t.Fatal("the selector-only apply left a minted grant active")
	}
	if current, err := oldFactory.SignInConfigured(h.ctx); err != nil || current {
		t.Fatal("the old process binding is still current after value-only apply")
	}
	if err := h.boot(legacy); !errors.Is(err, ErrStartupBindingMismatch) {
		t.Fatalf("omitting the bound empty value at restart = %v, want a binding mismatch", err)
	}
	h.idp.down.Store(true)
	if err := h.boot(empty); err != nil {
		t.Fatalf("matching restart while provider is down: %v", err)
	}
	h.idp.down.Store(false)
	if reply := h.signIn(emergencyClaims(emergencyTestSubject, "")); reply.Code != http.StatusSeeOther || sessionCookie(reply) == "" {
		t.Fatal("the explicitly configured empty string did not sign in")
	}
	if reply := h.complete(pending, emergencyTestClient, emergencyClaims(emergencyTestSubject, false), nil); reply.Code != http.StatusUnauthorized ||
		h.liveSessions(owner) != 1 || h.selector().generation != first.generation+1 {
		t.Fatal("a callback begun before apply changed current authority")
	}
	if change, err := PreflightStartupBinding(h.ctx, app, legacy, h.idp.server.Client()); err != nil || change.Change != audit.OIDCBindingSelector {
		t.Fatalf("preflight of removing the value = %+v, %v", change, err)
	}
	assertApply(legacy, first.generation+1)
	if err := h.boot(legacy); err != nil {
		t.Fatal(err)
	}
	if reply := h.signIn(emergencyClaims(emergencyTestSubject, "")); reply.Code != http.StatusUnauthorized || sessionCookie(reply) != "" {
		t.Fatal("omitting the key still accepted an empty claim")
	}
	if reply := h.signIn(emergencyClaims(emergencyTestSubject, true)); reply.Code != http.StatusSeeOther || sessionCookie(reply) == "" {
		t.Fatal("Boolean sign-in was not preserved after removal")
	}
}
