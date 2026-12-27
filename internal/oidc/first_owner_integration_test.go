package oidc

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

const (
	firstOwnerEmailKey     = "BREWMDM_OIDC_FIRST_OWNER_EMAIL"
	firstOwnerTestAddress  = "first-owner@example.test"
	firstOwnerTestSubject  = "everyday-owner-subject"
	firstOwnerGrantedEvent = "oidc.first-owner.granted"
)

func TestFirstEverydayOwnerUsesOnlyTheNamedOIDCEmail(t *testing.T) {
	t.Parallel()
	for _, verification := range []struct {
		name  string
		value any
	}{
		{name: "omitted"},
		{name: "false", value: false},
	} {
		t.Run(verification.name, func(t *testing.T) {
			h := newEmergencyHarness(t)
			if err := h.boot(startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})); err != nil {
				t.Fatal(err)
			}
			for _, address := range []any{nil, "someone-else@example.test", "not-an-address"} {
				denied := h.signIn(map[string]any{"sub": firstOwnerTestSubject, "email": address})
				if denied.Code != http.StatusUnauthorized || sessionCookie(denied) != "" {
					t.Fatalf("nonmatching or unusable address: sign-in = %d", denied.Code)
				}
			}
			if h.count(`SELECT count(*) FROM users`) != 0 || h.auditCount(firstOwnerGrantedEvent) != 0 {
				t.Fatal("refusals created a user or recorded a grant")
			}
			pending, status := h.begin()
			if status != http.StatusSeeOther || pending.scope != "openid email" {
				t.Fatalf("pending first everyday Owner sign-in start = %d with scope %q, want 303 and openid email", status, pending.scope)
			}
			first := h.complete(pending, emergencyTestClient, map[string]any{
				"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress, "email_verified": verification.value,
			}, nil)
			if first.Code != http.StatusSeeOther || sessionCookie(first) == "" {
				t.Fatalf("first everyday Owner sign-in = %d, want a session", first.Code)
			}
			h.assertNotElevated(first)
			if h.count(`SELECT count(*) FROM users u JOIN oidc_identities i ON i.user_id = u.id
JOIN oidc_connections c ON c.id = i.connection_id
JOIN access_assignments a ON a.user_id=u.id
WHERE a.role='owner' AND u.state='active' AND a.role_source='local' AND NOT a.limited
  AND i.subject = $1 AND i.issuer = c.issuer AND c.state = 'active' AND NOT c.jit_enabled`, firstOwnerTestSubject) != 1 ||
				h.count(`SELECT count(*) FROM oidc_admission_policy WHERE singleton AND NOT jit_enabled`) != 1 ||
				h.count(`SELECT count(*) FROM users`) != 1 {
				t.Fatal("sign-in did not create exactly one active ordinary Owner with JIT off")
			}
			if h.count(`SELECT count(*) FROM audit_events a JOIN oidc_identities i ON i.user_id = a.subject_id
WHERE a.event_type = $1 AND a.actor_user_id = i.user_id AND i.subject = $2`, firstOwnerGrantedEvent, firstOwnerTestSubject) != 1 ||
				h.auditCount("oidc.emergency.bootstrapped") != 0 {
				t.Fatal("grant audit is missing, wrongly attributed, or marked as emergency access")
			}
			ordinary, status := h.begin()
			if status != http.StatusSeeOther || ordinary.scope != "openid" {
				t.Fatalf("ordinary sign-in start after grant = %d with scope %q, want 303 and openid", status, ordinary.scope)
			}
			later := h.complete(ordinary, emergencyTestClient, map[string]any{"sub": firstOwnerTestSubject}, nil)
			if later.Code != http.StatusSeeOther || sessionCookie(later) == "" || h.auditCount(firstOwnerGrantedEvent) != 1 {
				t.Fatal("later sign-in did not use the established subject without another grant")
			}
		})
	}
}

func TestFirstEverydayOwnerRequiresConfiguredIssuerAndAudience(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})); err != nil {
		t.Fatal(err)
	}
	beginPending := func() pendingSignIn {
		t.Helper()
		pending, status := h.begin()
		if status != http.StatusSeeOther || pending.scope != "openid email" {
			t.Fatalf("first everyday Owner grant not pending: start = %d, scope %q", status, pending.scope)
		}
		return pending
	}
	matchingClaims := func() map[string]any {
		return map[string]any{
			"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress, "email_verified": true,
		}
	}
	for _, mismatch := range []struct {
		name, claim, value string
	}{
		{name: "issuer", claim: "iss", value: "https://another-issuer.example.test"},
		{name: "audience", claim: "aud", value: "another-console-client"},
	} {
		claims := matchingClaims()
		claims[mismatch.claim] = mismatch.value
		denied := h.complete(beginPending(), emergencyTestClient, claims, nil)
		if denied.Code != http.StatusUnauthorized || sessionCookie(denied) != "" || h.auditCount(firstOwnerGrantedEvent) != 0 {
			t.Fatalf("mismatched %s: callback = %d, want refusal without a session or grant", mismatch.name, denied.Code)
		}
	}
	accepted := h.complete(beginPending(), emergencyTestClient, matchingClaims(), nil)
	if accepted.Code != http.StatusSeeOther || sessionCookie(accepted) == "" || h.auditCount(firstOwnerGrantedEvent) != 1 {
		t.Fatalf("matching issuer and audience: callback = %d, want a session and one grant", accepted.Code)
	}
}

func TestFirstEverydayOwnerDoesNotNeedAnEmergencyAccount(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	lookup := startupEnvironment(h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})
	process, err := config.LoadOIDCStartupTrust(func(key string) (string, bool) {
		switch key {
		case config.OIDCBreakGlassSubjectKey, config.OIDCBreakGlassClaimKey, config.OIDCBreakGlassClaimValueKey:
			return "", false
		default:
			return lookup(key)
		}
	})
	if err != nil {
		t.Fatalf("initial trust without a reserved account: %v", err)
	}
	trust, err := NewStartupTrust(process)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	first := h.signIn(map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress})
	if first.Code != http.StatusSeeOther || sessionCookie(first) == "" || h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE a.role='owner' AND u.state='active'`) != 1 {
		t.Fatal("the ordinary Owner could not sign in without an emergency account")
	}
}

func TestFirstEverydayOwnerRestoreFollowsRecordedHistory(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	trust := startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	unspent := &emergencyHarness{t: t, ctx: h.ctx, db: h.db.RestoredCopy(t), idp: h.idp}
	claims := map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress}
	if source := h.signIn(claims); source.Code != http.StatusSeeOther || sessionCookie(source) == "" || h.auditCount(firstOwnerGrantedEvent) != 1 {
		t.Fatal("the original installation did not consume its pending grant")
	}
	spent := &emergencyHarness{t: t, ctx: h.ctx, db: h.db.RestoredCopy(t), idp: h.idp}
	if err := spent.boot(trust); err != nil {
		t.Fatal(err)
	}
	if denied := spent.signIn(map[string]any{"sub": "different-subject", "email": firstOwnerTestAddress}); denied.Code != http.StatusUnauthorized || sessionCookie(denied) != "" {
		t.Fatalf("used grant at restore: sign-in = %d, want refusal", denied.Code)
	}
	if spent.count(`SELECT count(*) FROM users`) != 1 || spent.auditCount(firstOwnerGrantedEvent) != 1 {
		t.Fatal("a restored spent grant changed grant history")
	}
	if err := unspent.boot(trust); err != nil {
		t.Fatal(err)
	}
	if first := unspent.signIn(claims); first.Code != http.StatusSeeOther || sessionCookie(first) == "" || unspent.auditCount(firstOwnerGrantedEvent) != 1 {
		t.Fatal("a restore from before any grant did not allow first setup")
	}
}

func TestFirstEverydayOwnerConcurrentCallbacksCreateOneGrant(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})); err != nil {
		t.Fatal(err)
	}
	var pending [2]pendingSignIn
	for i := range pending {
		attempt, status := h.begin()
		if status != http.StatusSeeOther {
			t.Fatalf("start = %d", status)
		}
		pending[i] = attempt
	}
	start := make(chan struct{})
	var complete sync.WaitGroup
	var signedIn [2]bool
	for i, attempt := range pending {
		complete.Go(func() {
			<-start
			response := h.complete(attempt, emergencyTestClient, map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress}, nil)
			signedIn[i] = response.Code == http.StatusSeeOther && sessionCookie(response) != ""
		})
	}
	close(start)
	complete.Wait()
	if !signedIn[0] || !signedIn[1] || h.auditCount(firstOwnerGrantedEvent) != 1 ||
		h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE a.role='owner' AND u.state='active'`) != 1 ||
		h.count(`SELECT count(*) FROM oidc_identities WHERE subject = $1`, firstOwnerTestSubject) != 1 {
		t.Fatal("concurrent sign-ins did not converge on one grant and the same ordinary identity")
	}
}

type failSecondFirstOwnerAudit struct {
	first bool
}

func (failure *failSecondFirstOwnerAudit) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if failure.first {
		return errors.New("fixture grant audit unavailable")
	}
	failure.first = true
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}

func TestFirstEverydayOwnerRollsBackWhenGrantAuditFails(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	trust := startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	h.factory.auditor = &failSecondFirstOwnerAudit{}
	claims := map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress}
	if refused := h.signIn(claims); refused.Code != http.StatusUnauthorized || sessionCookie(refused) != "" {
		t.Fatal("failed audit produced a browser session")
	}
	if h.count(`SELECT count(*) FROM users`) != 0 || h.count(`SELECT count(*) FROM oidc_identities`) != 0 ||
		h.count(`SELECT count(*) FROM sessions`) != 0 || h.auditCount("user.authenticated") != 0 || h.auditCount(firstOwnerGrantedEvent) != 0 {
		t.Fatal("failed grant audit left account, identity, session or audit state behind")
	}
	// Read the changed address on normal restart. The failed transaction did
	// not spend the grant, and changing the input does not require a command.
	const otherAddress = "another-owner@example.test"
	if err := h.boot(startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: otherAddress})); err != nil {
		t.Fatal(err)
	}
	if refused := h.signIn(claims); refused.Code != http.StatusUnauthorized || sessionCookie(refused) != "" {
		t.Fatal("the pre-restart address still grants")
	}
	if accepted := h.signIn(map[string]any{"sub": "another-everyday-owner", "email": otherAddress}); accepted.Code != http.StatusSeeOther || sessionCookie(accepted) == "" || h.auditCount(firstOwnerGrantedEvent) != 1 {
		t.Fatal("the unused grant did not follow the current startup input")
	}
}

func TestFirstEverydayOwnerDoesNotRearmAfterAnotherOwnerWasEstablished(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	trust := startupTrustFor(t, h.idp, map[string]string{firstOwnerEmailKey: firstOwnerTestAddress})
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	if emergency := h.signIn(emergencyClaims(emergencyTestSubject, true)); emergency.Code != http.StatusSeeOther || sessionCookie(emergency) == "" {
		t.Fatal("configured emergency sign-in stopped working while setup was pending")
	}
	// Model a separate ordinary assignment followed by demotion. At the next
	// sign-in, the protected Owner is the only current Owner, but the history
	// must not be mistaken for first setup.
	ordinary := h.ordinaryUser("previous-ordinary-owner", "owner")
	if _, err := h.db.ApplicationPool().Exec(h.ctx, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, ordinary); err != nil {
		t.Fatal(err)
	}
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	denied := h.signIn(map[string]any{"sub": firstOwnerTestSubject, "email": firstOwnerTestAddress})
	if denied.Code != http.StatusUnauthorized || sessionCookie(denied) != "" || h.auditCount(firstOwnerGrantedEvent) != 0 {
		t.Fatal("demotion of a previously established ordinary Owner reopened the grant")
	}
}
