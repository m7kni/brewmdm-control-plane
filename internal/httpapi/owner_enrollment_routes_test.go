package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const ownerEnrollmentTestOrigin = "https://control.example.test"

type ownerEnrollmentSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn ownerEnrollmentSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

type ownerEnrollmentServiceStub struct {
	authorize func(context.Context, auth.Session) error
	lookup    func(context.Context, auth.Session, endpoint.LocatorDigest) (endpoint.ClaimProjection, error)
	decide    func(context.Context, auth.Session, ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error)
}

func (stub ownerEnrollmentServiceStub) AuthorizeOwner(ctx context.Context, session auth.Session) error {
	return stub.authorize(ctx, session)
}

func (stub ownerEnrollmentServiceStub) Lookup(ctx context.Context, session auth.Session, locator endpoint.LocatorDigest) (endpoint.ClaimProjection, error) {
	return stub.lookup(ctx, session, locator)
}

func (stub ownerEnrollmentServiceStub) Decide(ctx context.Context, session auth.Session, decision ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
	return stub.decide(ctx, session, decision)
}

func TestOwnerEnrollmentRoutesDispatchOnlyAfterStrictSchemaAndOwnerAuthorization(t *testing.T) {
	t.Parallel()

	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var authorizeCalls, ownerCalls, lookupCalls, decisionCalls int
	service := ownerEnrollmentServiceStub{
		authorize: func(_ context.Context, got auth.Session) error {
			ownerCalls++
			if got != session {
				t.Fatalf("owner session = %#v, want %#v", got, session)
			}
			return nil
		},
		lookup: func(_ context.Context, got auth.Session, locator endpoint.LocatorDigest) (endpoint.ClaimProjection, error) {
			lookupCalls++
			if got != session {
				t.Fatalf("lookup session = %#v, want %#v", got, session)
			}
			want := sha256.Sum256([]byte("0123ABCD"))
			if !bytes.Equal(locator, want[:]) {
				t.Fatalf("locator digest = %x, want %x", locator, want)
			}
			return endpoint.ClaimProjection{
				ClaimID: "33333333-3333-4333-8333-333333333333", Status: "proof_verified", KeyFingerprint: bytes.Repeat([]byte{0x33}, sha256.Size), ProposedName: "Test Mac",
			}, nil
		},
		decide: func(_ context.Context, got auth.Session, decision ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
			decisionCalls++
			if got != session || decision.ClaimID != "33333333-3333-4333-8333-333333333333" || decision.Decision != "approved" {
				t.Fatalf("decision = %#v session=%#v", decision, got)
			}
			wantKey := sha256.Sum256([]byte("brewmdm.owner-enrollment.idempotency/v1\x00decision-key"))
			if !bytes.Equal(decision.IdempotencyDigest, wantKey[:]) {
				t.Fatalf("idempotency digest = %x, want %x", decision.IdempotencyDigest, wantKey)
			}
			wantRequest := sha256.Sum256([]byte("brewmdm.owner-enrollment.decision/v1\x00approved\x0033333333-3333-4333-8333-333333333333"))
			if !bytes.Equal(decision.RequestFingerprint, wantRequest[:]) {
				t.Fatalf("request fingerprint = %x, want %x", decision.RequestFingerprint, wantRequest)
			}
			return endpoint.ApprovalReceipt{ClaimID: decision.ClaimID, Decision: decision.Decision}, nil
		},
	}
	router := ownerEnrollmentTestRouter(t, ownerEnrollmentRouteConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSessionToken, gotCSRFToken []byte, scope authz.SessionScope) (auth.Session, error) {
			authorizeCalls++
			if !bytes.Equal(gotSessionToken, sessionToken) || !bytes.Equal(gotCSRFToken, csrfToken) || scope != auth.GeneralSession {
				t.Fatalf("credentials/scope were not the paired general browser session")
			}
			return session, nil
		}),
		Service:        service,
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})

	lookup := ownerEnrollmentRequest(http.MethodPost, "/api/v1/device-enrollment/claims/lookup", `{"locatorCode":"0123ABCD"}`, sessionToken, csrfToken)
	lookupResponse := httptest.NewRecorder()
	router.ServeHTTP(lookupResponse, lookup)
	if lookupResponse.Code != http.StatusOK || lookupResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("lookup = %d cache-control=%q body=%s", lookupResponse.Code, lookupResponse.Header().Get("Cache-Control"), lookupResponse.Body.String())
	}
	if got, want := lookupResponse.Body.String(), `{"claimId":"33333333-3333-4333-8333-333333333333","status":"proof_verified","keyFingerprint":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM","proposedDeviceName":"Test Mac","proposedPlacement":null}`+"\n"; got != want {
		t.Fatalf("lookup body = %s, want %s", got, want)
	}

	decision := ownerEnrollmentRequest(http.MethodPost, "/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/approve", `{}`, sessionToken, csrfToken)
	decision.Header.Set("Idempotency-Key", "decision-key")
	decisionResponse := httptest.NewRecorder()
	router.ServeHTTP(decisionResponse, decision)
	if decisionResponse.Code != http.StatusOK || decisionResponse.Body.String() != `{"claimId":"33333333-3333-4333-8333-333333333333","status":"approved"}`+"\n" {
		t.Fatalf("decision = %d %s", decisionResponse.Code, decisionResponse.Body.String())
	}
	if authorizeCalls != 2 || ownerCalls != 2 || lookupCalls != 1 || decisionCalls != 1 {
		t.Fatalf("calls auth=%d owner=%d lookup=%d decision=%d", authorizeCalls, ownerCalls, lookupCalls, decisionCalls)
	}
}

func TestInteractivePairApprovalDispatch(t *testing.T) {
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	const claim = "33333333-3333-4333-8333-333333333333"
	const occurrence = "44444444-4444-4444-8444-444444444444"
	const choice = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	var decisions []ownerEnrollmentDecision
	router := ownerEnrollmentTestRouter(t, ownerEnrollmentRouteConfig{ExpectedOrigin: ownerEnrollmentTestOrigin, Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
	}), Service: ownerEnrollmentServiceStub{authorize: func(context.Context, auth.Session) error { return nil }, decide: func(_ context.Context, _ auth.Session, d ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
		decisions = append(decisions, d)
		return endpoint.ApprovalReceipt{ClaimID: d.ClaimID, Decision: d.Decision}, nil
	}}})
	post := func(action, body string, want int) {
		t.Helper()
		req := ownerEnrollmentRequest(http.MethodPost, "/api/v1/device-enrollment/claims/"+claim+"/"+action, body, sessionToken, csrfToken)
		req.Header.Set("Idempotency-Key", "same-key")
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		if resp.Code != want {
			t.Fatalf("%s: status %d want %d", action, resp.Code, want)
		}
	}
	post("approve", `{"readerSelection":"`+choice+`"}`, 200)
	post("approve", `{"withdrawOccurrence":"`+occurrence+`"}`, 200)
	post("reject", `{"readerSelection":"`+choice+`"}`, 400)
	post("approve", `{"readerSelection":"`+choice+`","withdrawOccurrence":"`+occurrence+`"}`, 400)
	post("approve", `{"readerSelection":""}`, 400)
	if len(decisions) != 2 || decisions[0].ReaderSelection != choice || decisions[1].WithdrawOccurrence != occurrence || bytes.Equal(decisions[0].RequestFingerprint, decisions[1].RequestFingerprint) {
		t.Fatal("approval and withdrawal not bound to distinct selections")
	}
}

func TestOwnerEnrollmentRoutesValidateSchemaBeforeCredentials(t *testing.T) {
	t.Parallel()

	authCalls := 0
	serviceCalls := 0
	router := ownerEnrollmentTestRouter(t, ownerEnrollmentRouteConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{}, nil
		}),
		Service: ownerEnrollmentServiceStub{
			authorize: func(context.Context, auth.Session) error { serviceCalls++; return nil },
			lookup: func(context.Context, auth.Session, endpoint.LocatorDigest) (endpoint.ClaimProjection, error) {
				serviceCalls++
				return endpoint.ClaimProjection{}, nil
			},
			decide: func(context.Context, auth.Session, ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
				serviceCalls++
				return endpoint.ApprovalReceipt{}, nil
			},
		},
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})

	for _, candidate := range []struct {
		name, path, body string
		mutate           func(*http.Request)
	}{
		{name: "unknown lookup field", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"0123ABCD","organizationId":"forged"}`},
		{name: "invalid locator", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"not-valid"}`},
		{name: "invalid UTF-8", path: "/api/v1/device-enrollment/claims/lookup", body: string([]byte{'{', 0xff, '}'})},
		{name: "duplicate field", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"0123ABCD","locatorCode":"0123ABCD"}`},
		{name: "unpaired surrogate", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"\ud800"}`},
		{name: "invalid claim ID", path: "/api/v1/device-enrollment/claims/not-a-uuid/approve", body: `{}`},
		{name: "organization selector", path: "/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/approve", body: `{"organizationId":"forged"}`},
		{name: "missing idempotency", path: "/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/approve", body: `{}`},
		{name: "duplicate idempotency", path: "/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/reject", body: `{}`, mutate: func(request *http.Request) {
			request.Header.Set("Idempotency-Key", "first-key")
			request.Header.Add("Idempotency-Key", "other-key")
		}},
		{name: "combined idempotency", path: "/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/reject", body: `{}`, mutate: func(request *http.Request) { request.Header.Set("Idempotency-Key", "first-key,other-key") }},
		{name: "cross origin", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"0123ABCD"}`, mutate: func(request *http.Request) { request.Header.Set("Origin", "https://attacker.invalid") }},
		{name: "cross site fetch", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"0123ABCD"}`, mutate: func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{name: "navigate fetch", path: "/api/v1/device-enrollment/claims/lookup", body: `{"locatorCode":"0123ABCD"}`, mutate: func(request *http.Request) { request.Header.Set("Sec-Fetch-Mode", "navigate") }},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := ownerEnrollmentRequest(http.MethodPost, candidate.path, candidate.body, []byte("bad"), []byte("bad"))
			if candidate.mutate != nil {
				candidate.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("response = %d %q cache-control=%q", response.Code, response.Body.String(), response.Header().Get("Cache-Control"))
			}
			assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
		})
	}
	if authCalls != 0 || serviceCalls != 0 {
		t.Fatalf("schema failures reached credentials or service: auth=%d service=%d", authCalls, serviceCalls)
	}
}

func TestOwnerEnrollmentRoutesPreserveAuthenticationAuthorizationAndDomainFailureClasses(t *testing.T) {
	t.Parallel()

	for _, candidate := range []struct {
		name       string
		authorize  error
		owner      error
		lookup     error
		decision   error
		path       string
		wantStatus int
		wantError  string
	}{
		{name: "session unavailable", authorize: auth.ErrSessionUnavailable, path: "/api/v1/device-enrollment/claims/lookup", wantStatus: http.StatusUnauthorized, wantError: "unauthorized"},
		{name: "owner forbidden", owner: ErrOwnerEnrollmentForbidden, path: "/api/v1/device-enrollment/claims/lookup", wantStatus: http.StatusForbidden, wantError: "forbidden"},
		{name: "lookup absent", lookup: ErrOwnerEnrollmentNotFound, path: "/api/v1/device-enrollment/claims/lookup", wantStatus: http.StatusNotFound, wantError: "not-found"},
		{name: "lookup unavailable", lookup: errors.New("database secret"), path: "/api/v1/device-enrollment/claims/lookup", wantStatus: http.StatusServiceUnavailable, wantError: "unavailable"},
		{name: "replay conflict", decision: ErrOwnerEnrollmentInvalidState, path: "/api/v1/device-enrollment/claims/33333333-3333-4333-8333-333333333333/reject", wantStatus: http.StatusConflict, wantError: "invalid-state"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			router := ownerEnrollmentTestRouter(t, ownerEnrollmentRouteConfig{
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, candidate.authorize
				}),
				Service: ownerEnrollmentServiceStub{
					authorize: func(context.Context, auth.Session) error { return candidate.owner },
					lookup: func(context.Context, auth.Session, endpoint.LocatorDigest) (endpoint.ClaimProjection, error) {
						return endpoint.ClaimProjection{}, candidate.lookup
					},
					decide: func(context.Context, auth.Session, ownerEnrollmentDecision) (endpoint.ApprovalReceipt, error) {
						return endpoint.ApprovalReceipt{}, candidate.decision
					},
				},
				ExpectedOrigin: ownerEnrollmentTestOrigin,
			})
			request := ownerEnrollmentRequest(http.MethodPost, candidate.path, map[bool]string{true: `{}`, false: `{"locatorCode":"0123ABCD"}`}[candidate.decision != nil], bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
			if candidate.decision != nil {
				request.Header.Set("Idempotency-Key", "decision-key")
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.wantStatus || bytes.Contains(response.Body.Bytes(), []byte("secret")) {
				t.Fatalf("response = %d %q", response.Code, response.Body.String())
			}
			assertPublicFailure(t, response, candidate.wantStatus, candidate.wantError)
		})
	}
}

func ownerEnrollmentTestRouter(t *testing.T, config ownerEnrollmentRouteConfig) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := mountOwnerEnrollmentRoutesForTest(router, config); err != nil {
		t.Fatalf("mount owner enrollment routes: %v", err)
	}
	return router
}

func ownerEnrollmentRequest(method, path, body string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return request
}
