package oidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The elevation journey of the OIDC-only composition (#1668): real start,
// callback and sensitive-action routes under OIDC session authority, against a
// provider that signs real ID tokens. The sensitive action is the admission
// policy write, an elevated structural Owner mutation.

type elevationHarness struct {
	*emergencyHarness
	store *authpkg.Store
}

type consoleSession struct {
	id, user    uuid.UUID
	token, csrf string
}

func newElevationHarness(t *testing.T) *elevationHarness {
	t.Helper()
	h := &elevationHarness{emergencyHarness: newEmergencyHarness(t)}
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	h.store = authpkg.NewStore(h.db.ApplicationPool())
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPRoutesConfig{
		Sessions: h.store, Configuration: unavailableOIDCRoutesMarker, Authentication: h.factory, ExpectedOrigin: emergencyTestOrigin,
		Admission: NewPostgresAdmission(h.db.ApplicationPool(), audit.NewPostgresAppender()),
	}); err != nil {
		t.Fatal(err)
	}
	h.router = router
	return h
}

// signInAs signs an assigned user in through the real routes and ages the
// session by age.
func (h *elevationHarness) signInAs(subject, role string, age time.Duration) consoleSession {
	h.t.Helper()
	user := h.ordinaryUser(subject, role)
	recorder := h.signIn(map[string]any{"sub": subject})
	h.assertNotElevated(recorder)
	session := consoleSession{user: user}
	for _, cookie := range recorder.Result().Cookies() {
		switch cookie.Name {
		case "__Host-brewmdm-session":
			session.token = cookie.Value
		case "__Host-brewmdm-csrf":
			session.csrf = cookie.Value
		}
	}
	if session.token == "" || session.csrf == "" {
		h.t.Fatalf("sign-in of %s = %d without session cookies", subject, recorder.Code)
	}
	if err := h.db.AdminPool().QueryRow(h.ctx, `UPDATE sessions SET created_at = created_at - make_interval(secs => $2), fresh_at = clock_timestamp() - make_interval(secs => $2) WHERE user_id = $1 RETURNING id`, user, age.Seconds()).Scan(&session.id); err != nil {
		h.t.Fatal(err)
	}
	return session
}

func (h *elevationHarness) request(session consoleSession, method, path, body string) (*httptest.ResponseRecorder, bool) {
	request := httptest.NewRequest(method, emergencyTestOrigin+path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", emergencyTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", session.csrf)
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session.token, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: session.csrf, Path: "/", Secure: true, HttpOnly: false, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- request Cookie headers contain only name and value.
	ctx := authpkg.WithStepUpSignal(request.Context())
	recorder := httptest.NewRecorder()
	h.router.ServeHTTP(recorder, request.WithContext(ctx))
	return recorder, authpkg.StepUpRequired(ctx)
}

// sensitive runs the sensitive action at the current policy revision.
func (h *elevationHarness) sensitive(session consoleSession) (int, bool) {
	h.t.Helper()
	revision := h.policyRevision()
	body, err := json.Marshal(map[string]any{"jitEnabled": false, "expectedRevision": revision, "providerAssignmentRestricted": false})
	if err != nil {
		h.t.Fatal(err)
	}
	recorder, marked := h.request(session, http.MethodPut, "/api/v1/oidc/admission", string(body))
	if changed := h.policyRevision() != revision; changed != (recorder.Code == http.StatusOK) {
		h.t.Fatalf("sensitive action = %d, policy changed=%t", recorder.Code, changed)
	}
	return recorder.Code, marked
}

func (h *elevationHarness) policyRevision() int {
	return h.count(`SELECT revision FROM oidc_admission_policy WHERE singleton`)
}

type pendingStepUp struct {
	state, nonce, challenge string
	cookie                  *http.Cookie
}

func (h *elevationHarness) beginStepUp(session consoleSession) pendingStepUp {
	h.t.Helper()
	recorder, _ := h.request(session, http.MethodPost, "/api/v1/session/step-up/identity-provider/start", `{"returnNonce":"return-nonce-0123456789ab"}`)
	var answer struct {
		AuthorizationURL string `json:"authorizationUrl"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &answer); recorder.Code != http.StatusOK || err != nil {
		h.t.Fatalf("step-up start = %d %q", recorder.Code, recorder.Body.String())
	}
	parsed, err := url.Parse(answer.AuthorizationURL)
	if err != nil {
		h.t.Fatal(err)
	}
	query := parsed.Query()
	if query.Get("prompt") != "login" || query.Get("max_age") != strconv.FormatInt(int64(authz.FreshnessWindow/time.Second), 10) {
		h.t.Fatalf("step-up request %v does not force re-authentication", query)
	}
	pending := pendingStepUp{state: query.Get("state"), nonce: query.Get("nonce"), challenge: query.Get("code_challenge")}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == stepUpCookieName(pending.state) && cookie.MaxAge > 0 {
			pending.cookie = cookie
		}
		if cookie.Name == "__Host-brewmdm-session" {
			h.t.Fatal("a step-up start reissued the session cookie")
		}
	}
	if pending.cookie == nil {
		h.t.Fatal("step-up start set no attempt cookie")
	}
	return pending
}

// answer completes the attempt at the provider and drives the real callback,
// which carries the attempt cookie and, as a browser would, no session cookie.
func (h *elevationHarness) answer(pending pendingStepUp, claims map[string]any, raw func(map[string]any) []byte) string {
	h.t.Helper()
	code := uuid.NewString()
	h.idp.grants.Store(code, fakeGrant{clientID: emergencyTestClient, nonce: pending.nonce, challenge: pending.challenge, claims: claims, raw: raw})
	return h.callback(pending, pending.cookie, code)
}

func (h *elevationHarness) callback(pending pendingStepUp, cookie *http.Cookie, code string) string {
	h.t.Helper()
	request := httptest.NewRequest(http.MethodGet, emergencyTestOrigin+"/api/v1/auth/oidc/callback?state="+url.QueryEscape(pending.state)+"&code="+code, nil)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	if cookie != nil {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	h.router.ServeHTTP(recorder, request)
	if sessionCookie(recorder) != "" {
		h.t.Fatal("a step-up callback minted a session")
	}
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil || recorder.Code != http.StatusSeeOther || location.Path != StepUpCompletePath {
		return "not-a-step-up"
	}
	return location.Query().Get("result")
}

func (h *elevationHarness) proof(session consoleSession) (at time.Time) {
	h.t.Helper()
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT fresh_at FROM sessions WHERE id = $1`, session.id).Scan(&at); err != nil {
		h.t.Fatal(err)
	}
	return at
}

func (h *elevationHarness) endNow(session consoleSession) error {
	token, err := base64.RawURLEncoding.DecodeString(session.token)
	if err != nil {
		return err
	}
	csrf, err := base64.RawURLEncoding.DecodeString(session.csrf)
	if err != nil {
		return err
	}
	_, err = h.store.EndSessionElevation(h.ctx, token, csrf)
	return err
}

func freshClaims(subject string) map[string]any { return map[string]any{"sub": subject} }

// A session signed in half an hour ago does routine work, is asked once for a
// sensitive action, and the same session, cookies and request then succeed for
// the rest of the window.
func TestAgedSensitiveActionPromptsOnceAndSucceedsInTheSameSession(t *testing.T) {
	t.Parallel()
	h := newElevationHarness(t)
	owner := h.signInAs("owner-subject", "owner", 30*time.Minute)
	sessions := h.count(`SELECT count(*) FROM sessions`)
	if code, marked := h.sensitive(owner); code != http.StatusForbidden || !marked {
		t.Fatalf("aged sensitive action = %d marked=%t, want a step-up refusal", code, marked)
	}
	if result := h.answer(h.beginStepUp(owner), freshClaims("owner-subject"), nil); result != "confirmed" {
		t.Fatalf("step-up = %q", result)
	}
	for attempt := range 2 {
		if code, marked := h.sensitive(owner); code != http.StatusOK || marked {
			t.Fatalf("sensitive action %d after the step-up = %d marked=%t", attempt, code, marked)
		}
	}
	if h.count(`SELECT count(*) FROM sessions`) != sessions || h.liveSessions(owner.user) != 1 {
		t.Fatal("the step-up minted or ended a session")
	}
	if err := h.endNow(owner); err != nil {
		t.Fatal(err)
	}
	if code, marked := h.sensitive(owner); code != http.StatusForbidden || !marked {
		t.Fatalf("sensitive action after End now = %d marked=%t", code, marked)
	}
}

// A role that may not do it is refused as ever, without being asked to
// re-authenticate, elevated or not. An Admin now holds admission management
// and is prompted when aged and admitted after step-up.
func TestDeniedCapabilityIsNeverPrompted(t *testing.T) {
	t.Parallel()
	h := newElevationHarness(t)
	for _, role := range []string{"operator", "auditor"} {
		session := h.signInAs(role+"-subject", role, 30*time.Minute)
		if code, marked := h.sensitive(session); code != http.StatusForbidden || marked {
			t.Fatalf("%s aged = %d marked=%t, want an unprompted refusal", role, code, marked)
		}
		if result := h.answer(h.beginStepUp(session), freshClaims(role+"-subject"), nil); result != "confirmed" {
			t.Fatalf("%s step-up = %q", role, result)
		}
		if code, marked := h.sensitive(session); code != http.StatusForbidden || marked {
			t.Fatalf("%s elevated = %d marked=%t, want an unprompted refusal", role, code, marked)
		}
	}
	admin := h.signInAs("admin-subject", "admin", 30*time.Minute)
	if code, marked := h.sensitive(admin); code != http.StatusForbidden || !marked {
		t.Fatalf("admin aged = %d marked=%t, want a step-up refusal", code, marked)
	}
	if result := h.answer(h.beginStepUp(admin), freshClaims("admin-subject"), nil); result != "confirmed" {
		t.Fatalf("admin step-up = %q", result)
	}
	if code, marked := h.sensitive(admin); code != http.StatusOK || marked {
		t.Fatalf("admin elevated = %d marked=%t, want 200", code, marked)
	}
}

// Every other answer leaves the proof exactly where it was.
func TestStepUpRefusalsNeverMoveTheProof(t *testing.T) {
	t.Parallel()
	h := newElevationHarness(t)
	owner := h.signInAs("owner-subject", "owner", 30*time.Minute)
	other := h.signInAs("other-subject", "owner", 30*time.Minute)
	withAuthTime := func(at any) map[string]any {
		claims := freshClaims("owner-subject")
		claims["auth_time"] = at
		return claims
	}
	now := time.Now()
	for _, tc := range []struct {
		name, want string
		run        func(pending pendingStepUp) string
	}{
		{"another assigned user", "failed", func(p pendingStepUp) string { return h.answer(p, freshClaims("other-subject"), nil) }},
		{"unknown subject", "failed", func(p pendingStepUp) string { return h.answer(p, freshClaims("stranger"), nil) }},
		{"reserved emergency subject", "failed", func(p pendingStepUp) string { return h.answer(p, emergencyClaims(emergencyTestSubject, true), nil) }},
		{"wrong issuer", "failed", func(p pendingStepUp) string {
			claims := freshClaims("owner-subject")
			claims["iss"] = "https://another-issuer.example.test"
			return h.answer(p, claims, nil)
		}},
		{"stale auth_time", "failed", func(p pendingStepUp) string { return h.answer(p, withAuthTime(now.Add(-time.Hour).Unix()), nil) }},
		{"missing auth_time", "auth-time-missing", func(p pendingStepUp) string { return h.answer(p, withAuthTime(nil), nil) }},
		{"future auth_time", "failed", func(p pendingStepUp) string { return h.answer(p, withAuthTime(now.Add(time.Hour).Unix()), nil) }},
		{"fractional auth_time", "auth-time-missing", func(p pendingStepUp) string { return h.answer(p, withAuthTime(float64(now.Unix())+0.5), nil) }},
		{"provider timeout", "failed", func(p pendingStepUp) string {
			h.idp.down.Store(true)
			defer h.idp.down.Store(false)
			return h.answer(p, freshClaims("owner-subject"), nil)
		}},
		{"expired attempt", "failed", func(p pendingStepUp) string {
			h.exec(`UPDATE oidc_authorization_attempts SET expires_at = created_at + interval '1 microsecond' WHERE consumed_at IS NULL`)
			return h.answer(p, freshClaims("owner-subject"), nil)
		}},
		{"another session's attempt", "failed", func(p pendingStepUp) string {
			forged := *p.cookie // #nosec G124 -- a copy of the server's own cookie, never sent to a browser.
			forged.Value = strings.Replace(forged.Value, owner.id.String(), other.id.String(), 1)
			p.cookie = &forged
			return h.answer(p, freshClaims("owner-subject"), nil)
		}},
		{"attempt without a generation", "failed", func(p pendingStepUp) string {
			h.exec(`UPDATE oidc_authorization_attempts SET step_up_proof_generation = NULL WHERE consumed_at IS NULL`)
			return h.answer(p, freshClaims("owner-subject"), nil)
		}},
		{"End now before the callback", "failed", func(p pendingStepUp) string {
			if err := h.endNow(owner); err != nil {
				t.Fatal(err)
			}
			return h.answer(p, freshClaims("owner-subject"), nil)
		}},
		{"End now during the exchange", "failed", func(p pendingStepUp) string {
			return h.answer(p, nil, func(base map[string]any) []byte {
				if err := h.endNow(owner); err != nil {
					t.Error(err)
				}
				base["sub"] = "owner-subject"
				payload, err := json.Marshal(base)
				if err != nil {
					t.Error(err)
				}
				return payload
			})
		}},
	} {
		before, otherBefore := h.proof(owner), h.proof(other)
		if result := tc.run(h.beginStepUp(owner)); result != tc.want {
			t.Errorf("%s = %q, want %q", tc.name, result, tc.want)
		}
		if !h.proof(owner).Equal(before) || !h.proof(other).Equal(otherBefore) {
			t.Errorf("%s moved a proof", tc.name)
		}
		if code, marked := h.sensitive(owner); code != http.StatusForbidden || !marked {
			t.Errorf("%s: sensitive action = %d marked=%t, want still step-up-required", tc.name, code, marked)
		}
	}

	// Wrong purpose, both ways: a sign-in callback cannot spend a step-up
	// attempt, and a step-up cookie cannot make a sign-in attempt a step-up.
	before := h.proof(owner)
	pending := h.beginStepUp(owner)
	code := uuid.NewString()
	h.idp.grants.Store(code, fakeGrant{clientID: emergencyTestClient, nonce: pending.nonce, challenge: pending.challenge, claims: freshClaims("owner-subject")})
	if result := h.callback(pending, nil, code); result != "not-a-step-up" {
		t.Errorf("step-up attempt at the sign-in callback = %q", result)
	}
	signIn, _ := h.begin()
	forged := &http.Cookie{Name: stepUpCookieName(signIn.state), Value: owner.id.String() + "." + signIn.correlation} // #nosec G124 -- request Cookie headers contain only name and value.
	if result := h.answer(pendingStepUp{state: signIn.state, nonce: signIn.nonce, challenge: signIn.challenge, cookie: forged}, freshClaims("owner-subject"), nil); result != "failed" {
		t.Errorf("sign-in attempt as a step-up = %q", result)
	}
	if !h.proof(owner).Equal(before) {
		t.Error("a wrong-purpose callback moved the proof")
	}
	// The unspent step-up attempt still completes, once; its replay does not.
	if result := h.answer(pending, freshClaims("owner-subject"), nil); result != "confirmed" {
		t.Errorf("step-up after the wrong-purpose attempts = %q", result)
	}
	before = h.proof(owner)
	hits := h.idp.tokenHits.Load()
	if result := h.answer(pending, freshClaims("owner-subject"), nil); result != "failed" || !h.proof(owner).Equal(before) || h.idp.tokenHits.Load() != hits {
		t.Errorf("replay = %q, moved=%t, reached the provider=%t", result, !h.proof(owner).Equal(before), h.idp.tokenHits.Load() != hits)
	}

	// A revoked session cannot be elevated by an attempt it began while live.
	pending = h.beginStepUp(owner)
	h.exec(`UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, owner.id)
	before = h.proof(owner)
	if result := h.answer(pending, freshClaims("owner-subject"), nil); result != "failed" || !h.proof(owner).Equal(before) {
		t.Errorf("revoked session step-up = %q", result)
	}
	if recorder, _ := h.request(owner, http.MethodPost, "/api/v1/session/step-up/identity-provider/start", "{}"); recorder.Code != http.StatusUnauthorized {
		t.Errorf("step-up start on a revoked session = %d", recorder.Code)
	}
}

func TestAttemptKeyReplacementRequiresNewSignInAndStepUpAttempts(t *testing.T) {
	t.Parallel()
	h := newElevationHarness(t)
	const subject = "rotation-subject"
	owner := h.signInAs(subject, "owner", 30*time.Minute)
	claims := freshClaims(subject)
	oldSignIn, status := h.begin()
	if status != http.StatusSeeOther {
		t.Fatalf("sign-in start before replacement = %d", status)
	}
	oldStepUp := h.beginStepUp(owner)
	proofBefore, sessionsBefore := h.proof(owner), h.liveSessions(owner.user)
	revisionBefore := h.count(`SELECT config_revision FROM oidc_connections WHERE state = 'active'`)

	// Only the attempt-key inputs change. The synthetic provider and the
	// ordinary Owner's session stay the same across the simulated restart.
	replacement := startupTrustFor(t, h.idp, map[string]string{
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE": "attempt-key://oidc/console/version/2",
		"BREWMDM_OIDC_ATTEMPT_KEY":           base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("r", DefaultLimits().AuthorizationAttemptKeyBytes))),
	})
	app := h.db.ApplicationPool()
	if _, err := PreflightStartupBinding(h.ctx, app, replacement, h.idp.server.Client()); err != nil {
		t.Fatalf("preflight replacement: %v", err)
	}
	applied, err := ApplyStartupBinding(h.ctx, app, replacement, audit.NewPostgresAppender())
	if err != nil || applied.Change != audit.OIDCBindingTrust || applied.Revision <= int64(revisionBefore) {
		t.Fatalf("apply replacement = %+v, %v; want trust change advancing revision %d", applied, err, revisionBefore)
	}
	if err := h.boot(replacement); err != nil {
		t.Fatalf("restart with applied binding: %v", err)
	}

	hitsBefore := h.idp.tokenHits.Load()
	if got := h.complete(oldSignIn, emergencyTestClient, claims, nil); got.Code != http.StatusUnauthorized || sessionCookie(got) != "" {
		t.Fatalf("old sign-in callback = %d; want refusal without a session cookie", got.Code)
	}
	if got := h.answer(oldStepUp, claims, nil); got != "failed" {
		t.Fatalf("old step-up callback = %q; want failed", got)
	}
	if h.idp.tokenHits.Load() != hitsBefore || h.liveSessions(owner.user) != sessionsBefore || !h.proof(owner).Equal(proofBefore) {
		t.Fatal("old attempts reached the provider, changed the session count or moved the step-up proof")
	}

	if got := h.answer(h.beginStepUp(owner), claims, nil); got != "confirmed" || !h.proof(owner).After(proofBefore) {
		t.Fatalf("fresh step-up callback = %q; want confirmation and newer proof in the same session", got)
	}
	if got := h.signIn(claims); got.Code != http.StatusSeeOther || sessionCookie(got) == "" || h.liveSessions(owner.user) != sessionsBefore+1 {
		t.Fatalf("fresh sign-in callback = %d; want a new session", got.Code)
	}
}

// Two tabs of one session step up at once: each attempt is its own, both
// confirm, and a third tab ending the window stops only the attempts begun
// before it ended.
func TestParallelTabsStepUpIndependently(t *testing.T) {
	t.Parallel()
	h := newElevationHarness(t)
	owner := h.signInAs("owner-subject", "owner", 30*time.Minute)
	tabs := []pendingStepUp{h.beginStepUp(owner), h.beginStepUp(owner)}
	results := make([]string, len(tabs))
	var group sync.WaitGroup
	for index, tab := range tabs {
		group.Go(func() { results[index] = h.answer(tab, freshClaims("owner-subject"), nil) })
	}
	group.Wait()
	if results[0] != "confirmed" || results[1] != "confirmed" {
		t.Fatalf("parallel step-ups = %v", results)
	}
	if code, marked := h.sensitive(owner); code != http.StatusOK || marked {
		t.Fatalf("sensitive action = %d marked=%t", code, marked)
	}
	early := h.beginStepUp(owner)
	if err := h.endNow(owner); err != nil {
		t.Fatal(err)
	}
	late := h.beginStepUp(owner)
	if result := h.answer(early, freshClaims("owner-subject"), nil); result != "failed" {
		t.Fatalf("attempt begun before End now = %q", result)
	}
	if code, marked := h.sensitive(owner); code != http.StatusForbidden || !marked {
		t.Fatalf("the ended window reopened: %d marked=%t", code, marked)
	}
	if result := h.answer(late, freshClaims("owner-subject"), nil); result != "confirmed" {
		t.Fatalf("attempt begun after End now = %q", result)
	}
	before := h.proof(owner)
	// A spent earlier attempt cannot extend the newer window either.
	if result := h.answer(early, freshClaims("owner-subject"), nil); result != "failed" || !h.proof(owner).Equal(before) {
		t.Fatalf("earlier attempt after a newer step-up = %q", result)
	}
}

// The emergency Owner's elevation is bound to the same generation.
func TestEmergencyStepUpBegunBeforeEndNowIsRefused(t *testing.T) {
	t.Parallel()
	h := newElevationHarness(t)
	recorder := h.signIn(emergencyClaims(emergencyTestSubject, true))
	session := consoleSession{user: h.protectedOwner()}
	for _, cookie := range recorder.Result().Cookies() {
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
	if code, marked := h.sensitive(session); code != http.StatusForbidden || !marked {
		t.Fatalf("emergency sign-in elevated itself: %d marked=%t", code, marked)
	}
	pending := h.beginStepUp(session)
	if err := h.endNow(session); err != nil {
		t.Fatal(err)
	}
	if result := h.answer(pending, emergencyClaims(emergencyTestSubject, true), nil); result != "failed" || h.auditCount("oidc.emergency.elevated") != 0 {
		t.Fatalf("emergency step-up begun before End now = %q", result)
	}
	if result := h.answer(h.beginStepUp(session), emergencyClaims(emergencyTestSubject, true), nil); result != "confirmed" {
		t.Fatalf("emergency step-up = %q", result)
	}
	if code, _ := h.sensitive(session); code != http.StatusOK {
		t.Fatalf("elevated emergency Owner = %d", code)
	}
}

func (h *elevationHarness) exec(query string, args ...any) {
	h.t.Helper()
	if _, err := h.db.AdminPool().Exec(context.WithoutCancel(h.ctx), query, args...); err != nil {
		h.t.Fatalf("%v: %s", err, query)
	}
}
