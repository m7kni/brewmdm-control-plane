package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestFirstEverydayOwnerDoesNotRearmAfterAccessDemotion(t *testing.T) {
	t.Parallel()
	h := &elevationHarness{emergencyHarness: newEmergencyHarness(t)}
	trust := startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	connection := h.binding.connectionID
	assertInstallState := func(stage, want string) {
		t.Helper()
		if h.count(`SELECT count(*) FROM oidc_first_owner_install WHERE singleton AND connection_id = $1 AND state = $2`, connection, want) != 1 {
			t.Fatalf("first everyday Owner setup %s: want %s on the original connection", stage, want)
		}
	}

	// The configured emergency Owner is the distinct actor that can make an
	// ordinary assignment and later change it without removing the last Owner.
	claims := emergencyClaims(emergencyTestSubject, true)
	session, actor := h.firstOwnerLifecycleActor(claims)
	assertInstallState("after emergency use, before preassignment", "pending")

	lifecycle := access.NewService(h.db.ApplicationPool(), audit.NewPostgresAppender())
	const subject = "assigned-everyday-owner"
	assigned, err := lifecycle.Preassign(h.ctx, session, access.PreassignRequest{Subject: subject, Role: authz.Auditor, Scope: access.Scope{Kind: "fleet"}})
	if err != nil || !assigned.Created {
		t.Fatalf("ordinary preassignment = %+v, %v", assigned, err)
	}
	assertInstallState("after ordinary Auditor preassignment", "pending")
	if err := changePreset(h.ctx, h.db.ApplicationPool(), lifecycle, session, assigned.UserID, authz.Owner); err != nil {
		t.Fatalf("promote assigned ordinary user: %v", err)
	}
	assertInstallState("immediately after ordinary Owner promotion", "closed")
	if ordinary := h.signIn(map[string]any{"sub": subject}); ordinary.Code != http.StatusSeeOther || sessionCookie(ordinary) == "" {
		t.Fatalf("established ordinary Owner sign-in = %d, want a session", ordinary.Code)
	}
	if h.count(`SELECT count(*) FROM users u JOIN oidc_identities i ON i.user_id = u.id
JOIN access_assignments a ON a.user_id=u.id
WHERE u.id=$1 AND a.role=$2 AND u.state='active' AND a.role_source=$3 AND NOT a.limited
  AND i.subject = $4 AND i.connection_id = $5 AND i.state = 'active'`,
		assigned.UserID, authz.Owner, access.RoleSourceLocal, subject, connection) != 1 {
		t.Fatal("the assigned subject was not established as an active ordinary Owner on the current binding")
	}

	// Demotion leaves no ordinary Owner row to mask a loss of setup history.
	if err := changePreset(h.ctx, h.db.ApplicationPool(), lifecycle, session, assigned.UserID, authz.Auditor); err != nil {
		t.Fatalf("demote established ordinary Owner: %v", err)
	}
	if h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND a.role=$2 AND u.state='active'`, assigned.UserID, authz.Auditor) != 1 ||
		h.count(`SELECT count(*) FROM access_assignments WHERE role=$1 AND user_id<>$2`, authz.Owner, actor.user) != 0 {
		t.Fatal("the lifecycle did not leave the emergency Owner as the only Owner")
	}
	assertInstallState("after demotion", "closed")

	if err := h.boot(trust); err != nil {
		t.Fatalf("restart on the current binding: %v", err)
	}
	if h.binding.connectionID != connection {
		t.Fatal("restart changed the active connection")
	}
	assertInstallState("after same-binding restart", "closed")

	pending, status := h.begin()
	if status != http.StatusSeeOther {
		t.Fatalf("setup sign-in start after restart = %d, want redirect", status)
	}
	sessions := h.count(`SELECT count(*) FROM sessions`)
	authenticated := h.auditCount("user.authenticated")
	denied, causes := h.completeFirstOwnerLifecycleSignIn(pending, map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress})
	if denied.Code != http.StatusUnauthorized || sessionCookie(denied) != "" {
		t.Fatalf("setup sign-in after demotion and restart = %d with session %t, want 401 and no session", denied.Code, sessionCookie(denied) != "")
	}
	if got := onlyCause(t, causes()); got != string(obs.CauseJITProvisioningDisabled) {
		t.Fatalf("setup sign-in refusal cause = %q, want ordinary JIT-disabled admission refusal", got)
	}
	if after := h.count(`SELECT count(*) FROM sessions`); after != sessions {
		t.Fatalf("the refused setup sign-in changed stored sessions from %d to %d", sessions, after)
	}
	if h.auditCount("user.authenticated") != authenticated || h.auditCount(firstOwnerGrantedEvent) != 0 ||
		h.count(`SELECT count(*) FROM oidc_identities WHERE subject = $1`, firstOwnerTestSubject) != 0 {
		t.Fatal("the refused setup sign-in recorded an authentication or grant, or provisioned the new subject")
	}
	assertInstallState("after refused callback", "closed")

	liveEmergencySessions := h.liveSessions(actor.user)
	if again := h.signIn(claims); again.Code != http.StatusSeeOther || sessionCookie(again) == "" ||
		h.protectedOwner() != actor.user || h.liveSessions(actor.user) != liveEmergencySessions+1 {
		t.Fatal("restart did not preserve the configured emergency Owner's access")
	}
}

func TestFirstEverydayOwnerDoesNotRearmAfterGrantedOwnerLifecycle(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		action  string
		removed bool
	}{
		{name: "disable", action: "disable"},
		{name: "remove", action: "remove", removed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := &elevationHarness{emergencyHarness: newEmergencyHarness(t)}
			trust := startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})
			if err := h.boot(trust); err != nil {
				t.Fatal(err)
			}
			connection := h.binding.connectionID
			assertGranted := func(stage string) {
				t.Helper()
				if h.count(`SELECT count(*) FROM oidc_first_owner_install WHERE singleton AND connection_id = $1 AND state = 'granted'`, connection) != 1 {
					t.Fatalf("consumed first everyday Owner grant %s: want granted on the original connection", stage)
				}
			}
			claims := map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress}
			if first := h.signIn(claims); first.Code != http.StatusSeeOther || sessionCookie(first) == "" {
				t.Fatalf("first everyday Owner sign-in = %d, want a session", first.Code)
			}
			assertGranted("after setup sign-in")
			if h.auditCount(firstOwnerGrantedEvent) != 1 {
				t.Fatal("setup sign-in did not record exactly one grant audit")
			}
			app := h.db.ApplicationPool()
			var owner, identity uuid.UUID
			if err := app.QueryRow(h.ctx, `SELECT u.id, i.id FROM users u JOIN oidc_identities i ON i.user_id = u.id
JOIN access_assignments a ON a.user_id=u.id
WHERE i.connection_id=$1 AND i.subject=$2 AND i.state='active'
  AND a.role=$3 AND a.role_source=$4 AND u.state='active'`,
				connection, firstOwnerTestSubject, authz.Owner, access.RoleSourceLocal).Scan(&owner, &identity); err != nil {
				t.Fatalf("read the granted ordinary Owner: %v", err)
			}

			// A separate stepped-up Owner can make either real Access transition.
			session, actor := h.firstOwnerLifecycleActor(emergencyClaims(emergencyTestSubject, true))
			lifecycle := access.NewService(app, audit.NewPostgresAppender())
			if err := lifecycle.ChangeLifecycle(h.ctx, session, owner.String(), tc.action); err != nil {
				t.Fatalf("%s granted ordinary Owner: %v", tc.action, err)
			}
			// Access removal is a terminal tombstone, not deletion of the identity or account.
			assertInactive := func(stage string) {
				t.Helper()
				if h.count(`SELECT count(*) FROM users u JOIN oidc_identities i ON i.user_id = u.id
LEFT JOIN access_assignments a ON a.user_id=u.id
WHERE u.id=$1 AND i.id=$2 AND i.state='active'
  AND CASE WHEN $4 THEN a.id IS NULL ELSE a.role=$3 END AND u.state='disabled' AND (u.removed_at IS NOT NULL)=$4`, owner, identity, authz.Owner, tc.removed) != 1 ||
					h.liveSessions(owner) != 0 {
					t.Fatalf("granted ordinary Owner %s: want retained inactive account and binding, removed=%t, without a live session", stage, tc.removed)
				}
			}
			assertInactive("after Access transition")
			assertGranted("after Access transition")

			if err := h.boot(trust); err != nil {
				t.Fatalf("restart on the current binding: %v", err)
			}
			if h.binding.connectionID != connection {
				t.Fatal("restart changed the active connection")
			}
			assertGranted("after same-binding restart")
			pending, status := h.begin()
			if status != http.StatusSeeOther || pending.scope != "openid" {
				t.Fatalf("ordinary sign-in start after restart = %d with scope %q, want 303 and openid", status, pending.scope)
			}
			sessions := h.count(`SELECT count(*) FROM sessions`)
			authenticated := h.auditCount("user.authenticated")
			denied, causes := h.completeFirstOwnerLifecycleSignIn(pending, claims)
			if denied.Code != http.StatusUnauthorized || sessionCookie(denied) != "" {
				t.Fatalf("inactive Owner sign-in after restart = %d with session %t, want 401 and no session", denied.Code, sessionCookie(denied) != "")
			}
			if got := onlyCause(t, causes()); got != string(obs.CauseUserInactive) {
				t.Fatalf("inactive Owner sign-in refusal cause = %q, want ordinary inactive-user refusal", got)
			}
			assertGranted("after refused callback")
			assertInactive("after refused callback")
			if h.count(`SELECT count(*) FROM sessions`) != sessions || h.auditCount("user.authenticated") != authenticated {
				t.Fatal("inactive Owner sign-in created a session or authentication audit")
			}
			if h.auditCount(firstOwnerGrantedEvent) != 1 {
				t.Fatal("inactive Owner sign-in changed the one grant audit")
			}
			if h.count(`SELECT count(*) FROM access_assignments WHERE role=$1 AND user_id NOT IN ($2,$3)`, authz.Owner, owner, actor.user) != 0 {
				t.Fatal("inactive Owner sign-in created another Owner")
			}
		})
	}
}

func (h *elevationHarness) firstOwnerLifecycleActor(claims map[string]any) (auth.Session, consoleSession) {
	h.t.Helper()
	emergency := h.signIn(claims)
	if emergency.Code != http.StatusSeeOther || sessionCookie(emergency) == "" {
		h.t.Fatalf("configured emergency sign-in = %d, want a session", emergency.Code)
	}
	h.assertNotElevated(emergency)
	actor := consoleSession{user: h.protectedOwner(), token: sessionCookie(emergency)}
	for _, cookie := range emergency.Result().Cookies() {
		if cookie.Name == "__Host-brewmdm-csrf" {
			actor.csrf = cookie.Value
		}
	}
	if err := h.db.ApplicationPool().QueryRow(h.ctx, `SELECT id FROM sessions WHERE user_id = $1`, actor.user).Scan(&actor.id); err != nil {
		h.t.Fatalf("read emergency session: %v", err)
	}
	if result := h.answer(h.beginStepUp(actor), claims, nil); result != string(StepUpConfirmed) {
		h.t.Fatalf("configured emergency step-up = %q, want confirmed", result)
	}
	return auth.Session{ID: actor.id.String(), UserID: actor.user.String(), Scope: authz.GeneralSession}, actor
}

func (h *elevationHarness) completeFirstOwnerLifecycleSignIn(pending pendingSignIn, claims map[string]any) (*httptest.ResponseRecorder, func() []string) {
	code := uuid.NewString()
	h.idp.grants.Store(code, fakeGrant{
		clientID: emergencyTestClient, nonce: pending.nonce, challenge: pending.challenge, claims: claims,
	})
	// The public 401 hides the cause. Capture the existing callback diagnostic
	// to show that this was ordinary admission refusal, not a broken exchange.
	logContext, causes := captureAuthenticationCauses(h.t)
	request := httptest.NewRequest(http.MethodGet, emergencyTestOrigin+"/api/v1/auth/oidc/callback?state="+url.QueryEscape(pending.state)+"&code="+code, nil)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: pending.correlation, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	denied := httptest.NewRecorder()
	h.router.ServeHTTP(denied, request.WithContext(obs.WithLogger(h.ctx, obs.Logger(logContext))))
	return denied, causes
}
