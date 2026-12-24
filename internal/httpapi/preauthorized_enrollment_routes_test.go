package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const preauthorizedEnrollmentTestOrigin = "https://control.example.test"

const (
	preauthorizedEnrollmentFixtureRequestID = "fixture-request-id"
	preauthorizedEnrollmentFixtureUpdateEnv = "UPDATE_PREAUTHORIZED_ENROLLMENT_RESPONSE_FIXTURES"
)

type preauthorizedEnrollmentSessionAuthorizerFunc func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)

func (fn preauthorizedEnrollmentSessionAuthorizerFunc) AuthorizeSession(ctx context.Context, sessionToken, csrfToken []byte, scope authz.SessionScope) (auth.Session, error) {
	return fn(ctx, sessionToken, csrfToken, scope)
}

type preauthorizedEnrollmentServiceStub struct {
	mint        func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error)
	list        func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error)
	revoke      func(context.Context, auth.Session, string) (endpoint.PreauthorizedEnrollmentRevokeResult, error)
	mintCalls   int
	listCalls   int
	revokeCalls int
}

func (stub *preauthorizedEnrollmentServiceStub) Mint(ctx context.Context, session auth.Session, request endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
	stub.mintCalls++
	if stub.mint == nil {
		return endpoint.PreauthorizedEnrollmentMintResult{}, errors.New("unexpected Mint")
	}
	return stub.mint(ctx, session, request)
}

func (stub *preauthorizedEnrollmentServiceStub) List(ctx context.Context, session auth.Session, request endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
	stub.listCalls++
	if stub.list == nil {
		return endpoint.PreauthorizedEnrollmentListResult{}, errors.New("unexpected List")
	}
	return stub.list(ctx, session, request)
}

func (stub *preauthorizedEnrollmentServiceStub) Revoke(ctx context.Context, session auth.Session, authorizationID string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
	stub.revokeCalls++
	if stub.revoke == nil {
		return endpoint.PreauthorizedEnrollmentRevokeResult{}, errors.New("unexpected Revoke")
	}
	return stub.revoke(ctx, session, authorizationID)
}

func TestPreauthorizedEnrollmentMintRejectsUnauthorizedBeforeService(t *testing.T) {
	t.Parallel()
	var sessionCalls int
	service := &preauthorizedEnrollmentServiceStub{
		mint: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
			t.Fatal("Mint service called for unauthenticated request")
			return endpoint.PreauthorizedEnrollmentMintResult{}, nil
		},
	}
	router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		sessionCalls++
		return auth.Session{}, auth.ErrSessionUnavailable
	}), service)
	request := preauthorizedEnrollmentRequest(http.MethodPost, "/api/v1/device-enrollment/preauthorizations", preauthorizedMintBody())
	request.Header.Del("X-CSRF-Token")
	request.Header.Del("Cookie")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	assertPublicFailure(t, response, http.StatusUnauthorized, "unauthorized")
	if sessionCalls != 0 || service.mintCalls != 0 {
		t.Fatalf("calls session=%d mint=%d, want 0/0", sessionCalls, service.mintCalls)
	}
}

func TestPreauthorizedEnrollmentMutationRejectsForceQueryBeforeService(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var sessionCalls int
	service := &preauthorizedEnrollmentServiceStub{
		mint: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
			t.Fatal("Mint service called for force-query request")
			return endpoint.PreauthorizedEnrollmentMintResult{}, nil
		},
		revoke: func(context.Context, auth.Session, string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
			t.Fatal("Revoke service called for force-query request")
			return endpoint.PreauthorizedEnrollmentRevokeResult{}, nil
		},
	}
	router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		sessionCalls++
		return validSession, nil
	}), service)
	for _, candidate := range []struct {
		name, path, body string
	}{
		{name: "mint", path: "/api/v1/device-enrollment/preauthorizations?", body: preauthorizedMintBody()},
		{name: "revoke", path: "/api/v1/device-enrollment/preauthorizations/33333333-3333-4333-8333-333333333333/revoke?", body: `{}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := preauthorizedEnrollmentRequest(http.MethodPost, candidate.path, candidate.body)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
		})
	}
	if sessionCalls != 0 || service.mintCalls != 0 || service.revokeCalls != 0 {
		t.Fatalf("force-query requests reached auth/service: session=%d mint=%d revoke=%d", sessionCalls, service.mintCalls, service.revokeCalls)
	}
}

func TestPreauthorizedEnrollmentListAcceptsBrowserGETWithoutOriginOnlyWithSameOriginProof(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	cases := []struct {
		name, method string
		mutate       func(*http.Request)
		status       int
		code         string
	}{
		{name: "GET absent Origin", method: http.MethodGet, mutate: func(request *http.Request) { request.Header.Del("Origin") }, status: http.StatusOK},
		{name: "GET expected Origin", method: http.MethodGet, status: http.StatusOK},
		{name: "GET wrong Origin", method: http.MethodGet, mutate: func(request *http.Request) { request.Header.Set("Origin", "https://other.example.test") }, status: http.StatusBadRequest, code: "invalid-request"},
		{name: "GET duplicate Origin", method: http.MethodGet, mutate: func(request *http.Request) { request.Header.Add("Origin", preauthorizedEnrollmentTestOrigin) }, status: http.StatusBadRequest, code: "invalid-request"},
		{name: "GET absent Origin and missing site", method: http.MethodGet, mutate: func(request *http.Request) { request.Header.Del("Origin"); request.Header.Del("Sec-Fetch-Site") }, status: http.StatusBadRequest, code: "invalid-request"},
		{name: "GET absent Origin and cross site", method: http.MethodGet, mutate: func(request *http.Request) {
			request.Header.Del("Origin")
			request.Header.Set("Sec-Fetch-Site", "cross-site")
		}, status: http.StatusBadRequest, code: "invalid-request"},
		{name: "GET absent Origin and missing mode", method: http.MethodGet, mutate: func(request *http.Request) { request.Header.Del("Origin"); request.Header.Del("Sec-Fetch-Mode") }, status: http.StatusBadRequest, code: "invalid-request"},
		{name: "GET absent Origin and wrong mode", method: http.MethodGet, mutate: func(request *http.Request) {
			request.Header.Del("Origin")
			request.Header.Set("Sec-Fetch-Mode", "navigate")
		}, status: http.StatusBadRequest, code: "invalid-request"},
		{name: "GET absent Origin and missing CSRF", method: http.MethodGet, mutate: func(request *http.Request) { request.Header.Del("Origin"); request.Header.Del("X-CSRF-Token") }, status: http.StatusUnauthorized, code: "unauthorized"},
		{name: "POST absent Origin", method: http.MethodPost, mutate: func(request *http.Request) { request.Header.Del("Origin") }, status: http.StatusBadRequest, code: "invalid-request"},
	}
	for _, candidate := range cases {
		t.Run(candidate.name, func(t *testing.T) {
			listCalls := 0
			service := &preauthorizedEnrollmentServiceStub{list: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
				listCalls++
				return endpoint.PreauthorizedEnrollmentListResult{Items: []endpoint.PreauthorizedEnrollmentAuthorization{}}, nil
			}}
			router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return validSession, nil
			}), service)
			body := ""
			if candidate.method == http.MethodPost {
				body = preauthorizedMintBody()
			}
			request := preauthorizedEnrollmentRequest(candidate.method, "/api/v1/device-enrollment/preauthorizations", body)
			if candidate.mutate != nil {
				candidate.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.status {
				t.Fatalf("status=%d body=%s, want %d", response.Code, response.Body, candidate.status)
			}
			if candidate.code != "" {
				assertPublicFailure(t, response, candidate.status, candidate.code)
			}
			wantCalls := 0
			if candidate.status == http.StatusOK {
				wantCalls = 1
			}
			if listCalls != wantCalls {
				t.Fatalf("list calls=%d, want %d", listCalls, wantCalls)
			}
		})
	}
}

func TestPreauthorizedEnrollmentPayloadAndHeadersAreClosed(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var sessionCalls int
	service := &preauthorizedEnrollmentServiceStub{
		mint: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
			t.Fatal("Mint service called for malformed request")
			return endpoint.PreauthorizedEnrollmentMintResult{}, nil
		},
		list: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
			t.Fatal("List service called for malformed request")
			return endpoint.PreauthorizedEnrollmentListResult{}, nil
		},
		revoke: func(context.Context, auth.Session, string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
			t.Fatal("Revoke service called for malformed request")
			return endpoint.PreauthorizedEnrollmentRevokeResult{}, nil
		},
	}
	sessions := preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		sessionCalls++
		return validSession, nil
	})
	router := preauthorizedEnrollmentTestRouter(t, sessions, service)

	validMint := preauthorizedMintBody()
	cases := []struct {
		name, method, path, body string
		mutate                   func(*http.Request)
		parameter                string
	}{
		{name: "unknown field", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: validMint[:len(validMint)-1] + `,"unexpected":true}`},
		{name: "client supplied instance", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: validMint[:len(validMint)-1] + `,"instanceId":"88888888-8888-4888-8888-888888888888"}`},
		{name: "duplicate field", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":1,"count":1,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`},
		{name: "invalid UTF-8", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: string([]byte{'{', '"', 'c', 'o', 'u', 'n', 't', '"', ':', 0xff, '}'})},
		{name: "unpaired surrogate", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":1,"endpointUpdateVariant":"test","placement":"\ud800","targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`},
		{name: "noncanonical time", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":1,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00+00:00"}`, parameter: "expiresAt"},
		{name: "zero millisecond fraction", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":1,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2099-12-01T09:00:00.000Z"}`, parameter: "expiresAt"},
		{name: "count zero", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":0,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`, parameter: "count"},
		{name: "count over bound", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":501,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`, parameter: "count"},
		{name: "future variant", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":1,"endpointUpdateVariant":"future","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`, parameter: "endpointUpdateVariant"},
		{name: "unknown platform", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: preauthorizedMintBodyFor(`"ios"`), parameter: "platform"},
		{name: "empty platform", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: preauthorizedMintBodyFor(`""`), parameter: "platform"},
		{name: "query on mint", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations?force=true", body: validMint},
		{name: "encoding", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: validMint, mutate: func(request *http.Request) { request.Header.Set("Content-Encoding", "gzip") }},
		{name: "idempotency", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: validMint, mutate: func(request *http.Request) { request.Header.Set("Idempotency-Key", "new") }},
		{name: "duplicate content type", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: validMint, mutate: func(request *http.Request) { request.Header.Add("Content-Type", "application/json") }},
		{name: "list content type", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations", body: "", mutate: func(request *http.Request) { request.Header.Set("Content-Type", "application/json") }},
		{name: "list body", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations", body: "x"},
		{name: "list duplicate query", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations?limit=1&limit=2", body: "", parameter: "limit"},
		{name: "list bad cursor", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations?afterAuthorizationId=not-a-uuid", body: "", parameter: "afterAuthorizationId"},
		{name: "list bad state", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations?state=future", body: "", parameter: "state"},
		{name: "list bad target group", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations?targetGroupId=not-a-uuid", body: "", parameter: "targetGroupId"},
		{name: "revoke unknown body field", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/33333333-3333-4333-8333-333333333333/revoke", body: `{"unexpected":true}`},
		{name: "revoke noncanonical ID", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/A3333333-3333-4333-8333-333333333333/revoke", body: `{}`},
	}
	for _, candidate := range cases {
		candidate := candidate
		t.Run(candidate.name, func(t *testing.T) {
			request := preauthorizedEnrollmentRequest(candidate.method, candidate.path, candidate.body)
			if candidate.mutate != nil {
				candidate.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
			var failure struct {
				Parameter string `json:"parameter"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
				t.Fatalf("decode failure: %v", err)
			}
			if failure.Parameter != candidate.parameter {
				t.Fatalf("failure parameter=%q, want %q", failure.Parameter, candidate.parameter)
			}
		})
	}
	if sessionCalls != 0 || service.mintCalls != 0 || service.listCalls != 0 || service.revokeCalls != 0 {
		t.Fatalf("malformed requests reached auth/service: session=%d mint=%d list=%d revoke=%d", sessionCalls, service.mintCalls, service.listCalls, service.revokeCalls)
	}
}

func TestPreauthorizedEnrollmentRoutesMapAuthorityAndDependencyFailures(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	cases := []struct {
		name        string
		method      string
		path, body  string
		mintError   error
		listError   error
		revokeError error
		status      int
		code        string
		parameter   string
	}{
		{name: "mint expiry rejected", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: preauthorizedMintBody(), mintError: endpoint.ErrPreauthorizedEnrollmentInvalid, status: http.StatusBadRequest, code: "invalid-request", parameter: "expiresAt"},
		{name: "mint forbidden", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: preauthorizedMintBody(), mintError: endpoint.ErrPreauthorizedEnrollmentForbidden, status: http.StatusForbidden, code: "forbidden"},
		{name: "list forbidden", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations", listError: endpoint.ErrPreauthorizedEnrollmentForbidden, status: http.StatusForbidden, code: "forbidden"},
		{name: "revoke missing", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/33333333-3333-4333-8333-333333333333/revoke", body: `{}`, revokeError: endpoint.ErrPreauthorizedEnrollmentNotFound, status: http.StatusNotFound, code: "not-found"},
		{name: "revoke conflict", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/33333333-3333-4333-8333-333333333333/revoke", body: `{}`, revokeError: endpoint.ErrPreauthorizedEnrollmentConflict, status: http.StatusConflict, code: "invalid-state"},
		{name: "dependency", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations", listError: endpoint.ErrPreauthorizedEnrollmentUnavailable, status: http.StatusServiceUnavailable, code: "unavailable"},
	}
	for _, candidate := range cases {
		candidate := candidate
		t.Run(candidate.name, func(t *testing.T) {
			service := &preauthorizedEnrollmentServiceStub{
				mint: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
					return endpoint.PreauthorizedEnrollmentMintResult{}, candidate.mintError
				},
				list: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
					return endpoint.PreauthorizedEnrollmentListResult{}, candidate.listError
				},
				revoke: func(context.Context, auth.Session, string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
					return endpoint.PreauthorizedEnrollmentRevokeResult{}, candidate.revokeError
				},
			}
			router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return validSession, nil
			}), service)
			request := preauthorizedEnrollmentRequest(candidate.method, candidate.path, candidate.body)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			assertPublicFailure(t, response, candidate.status, candidate.code)
			var failure struct {
				Parameter string `json:"parameter"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &failure); err != nil {
				t.Fatalf("decode failure: %v", err)
			}
			if failure.Parameter != candidate.parameter {
				t.Fatalf("failure parameter=%q, want %q", failure.Parameter, candidate.parameter)
			}
		})
	}
}

func TestPreauthorizedEnrollmentRoutesReturnClosedSuccessShapes(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	created := time.Date(2026, time.September, 14, 12, 0, 0, 0, time.UTC)
	expires := created.Add(time.Hour)
	base := endpoint.PreauthorizedEnrollmentAuthorization{
		ID: "33333333-3333-4333-8333-333333333333", MintBatchID: "44444444-4444-4444-8444-444444444444",
		Platform: endpoint.PreauthorizedEnrollmentPlatform, DeviceIdentityCustody: endpoint.PreauthorizedEnrollmentDeviceCustody,
		InstanceID:            "88888888-8888-4888-8888-888888888888",
		EndpointUpdateVariant: "test", TargetGroupID: "33333333-3333-4333-8333-333333333333", TargetGroupName: "Engineering", BatchSize: 3, ExpiresAt: expires,
		Generation: 1, MaximumUses: 1, UseCount: 0, State: "active", CreatedAt: created,
		Capability: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x12}, 32)),
	}
	service := &preauthorizedEnrollmentServiceStub{
		mint: func(_ context.Context, got auth.Session, request endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
			if got != validSession || request.Count != 1 || request.TargetGroupID != base.TargetGroupID || !request.ExpiresAt.Equal(time.Date(2099, time.December, 1, 9, 0, 0, 0, time.UTC)) {
				t.Fatalf("mint call session=%#v request=%#v", got, request)
			}
			return endpoint.PreauthorizedEnrollmentMintResult{Authorizations: []endpoint.PreauthorizedEnrollmentAuthorization{base}}, nil
		},
		list: func(_ context.Context, got auth.Session, request endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
			if got != validSession || request.Limit != 2 || request.AfterAuthorizationID != "" || request.State != "active" || request.TargetGroupID != base.TargetGroupID {
				t.Fatalf("list call session=%#v request=%#v", got, request)
			}
			listed := base
			listed.Capability = ""
			return endpoint.PreauthorizedEnrollmentListResult{Items: []endpoint.PreauthorizedEnrollmentAuthorization{listed}, NextAuthorizationID: base.ID, Total: 3}, nil
		},
		revoke: func(_ context.Context, got auth.Session, id string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
			if got != validSession || id != base.ID {
				t.Fatalf("revoke call session=%#v id=%q", got, id)
			}
			return endpoint.PreauthorizedEnrollmentRevokeResult{ID: base.ID, State: "revoked", Generation: 2, RevokedAt: expires, UseCount: 0}, nil
		},
	}
	router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return validSession, nil
	}), service)

	mintResponse := httptest.NewRecorder()
	router.ServeHTTP(mintResponse, preauthorizedEnrollmentRequest(http.MethodPost, "/api/v1/device-enrollment/preauthorizations", `{"count":1,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2099-12-01T09:00:00Z"}`))
	if mintResponse.Code != http.StatusCreated || mintResponse.Header().Get("Cache-Control") != "no-store" || mintResponse.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("mint response status=%d headers=%v body=%s", mintResponse.Code, mintResponse.Header(), mintResponse.Body)
	}
	assertJSONKeys(t, mintResponse.Body.Bytes(), []string{"authorizations", "schemaVersion"})
	if bytes.Contains(mintResponse.Body.Bytes(), []byte(base.MintBatchID)) {
		t.Fatal("mint response disclosed internal batch identifier")
	}

	listRequest := preauthorizedEnrollmentRequest(http.MethodGet, "/api/v1/device-enrollment/preauthorizations?limit=2&state=active&targetGroupId="+base.TargetGroupID, "")
	listResponse := httptest.NewRecorder()
	router.ServeHTTP(listResponse, listRequest)
	if listResponse.Code != http.StatusOK || listResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("list response status=%d headers=%v body=%s", listResponse.Code, listResponse.Header(), listResponse.Body)
	}
	assertJSONKeys(t, listResponse.Body.Bytes(), []string{"items", "nextAuthorizationId", "schemaVersion", "total"})
	if bytes.Contains(listResponse.Body.Bytes(), []byte(base.Capability)) || bytes.Contains(listResponse.Body.Bytes(), []byte("lookupMac")) || bytes.Contains(listResponse.Body.Bytes(), []byte("lookupKeyVersion")) {
		t.Fatal("list response disclosed secret-derived material")
	}
	var listEnvelope map[string]json.RawMessage
	if err := json.Unmarshal(listResponse.Body.Bytes(), &listEnvelope); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	var listItems []map[string]json.RawMessage
	if err := json.Unmarshal(listEnvelope["items"], &listItems); err != nil {
		t.Fatalf("decode list items: %v", err)
	}
	if len(listItems) != 1 {
		t.Fatalf("list item count=%d, want 1", len(listItems))
	}
	assertJSONMapKeys(t, listItems[0], []string{
		"id", "mintBatchId", "batchSize", "platform", "deviceIdentityCustody", "endpointUpdateVariant", "placement", "targetGroupId", "targetGroupName", "expiresAt",
		"state", "generation", "maximumUses", "useCount", "boundDeviceKeyFingerprint", "reservedAt", "consumedAt",
		"revokedAt", "expiredAt", "createdAt",
	})
	if got := string(listEnvelope["total"]); got != "3" {
		t.Fatalf("list total=%s, want 3", got)
	}

	revokePath := "/api/v1/device-enrollment/preauthorizations/" + base.ID + "/revoke"
	revokeResponse := httptest.NewRecorder()
	router.ServeHTTP(revokeResponse, preauthorizedEnrollmentRequest(http.MethodPost, revokePath, `{}`))
	if revokeResponse.Code != http.StatusOK || revokeResponse.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("revoke response status=%d headers=%v body=%s", revokeResponse.Code, revokeResponse.Header(), revokeResponse.Body)
	}
	assertJSONKeys(t, revokeResponse.Body.Bytes(), []string{"authorization", "schemaVersion"})
	if got, want := revokeResponse.Body.String(), `{"authorization":{"alreadyRevoked":false,"generation":2,"id":"33333333-3333-4333-8333-333333333333","revokedAt":"2026-09-14T13:00:00Z","state":"revoked","useCount":0},"schemaVersion":1}`+"\n"; got != want {
		t.Fatalf("revoke body=%s, want %s", got, want)
	}
}

func TestPreauthorizedEnrollmentRevokeTerminalStatesRemainConflict(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	for _, state := range []string{"consumed", "expired"} {
		t.Run(state, func(t *testing.T) {
			service := &preauthorizedEnrollmentServiceStub{revoke: func(context.Context, auth.Session, string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
				return endpoint.PreauthorizedEnrollmentRevokeResult{}, endpoint.ErrPreauthorizedEnrollmentConflict
			}}
			router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return validSession, nil
			}), service)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, preauthorizedEnrollmentRequest(http.MethodPost, "/api/v1/device-enrollment/preauthorizations/33333333-3333-4333-8333-333333333333/revoke", `{}`))
			assertPublicFailure(t, response, http.StatusConflict, "invalid-state")
		})
	}
}

func TestPreauthorizedEnrollmentResponseFixturesMatchHandlers(t *testing.T) {
	t.Parallel()
	validSession := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	created := time.Date(2026, time.September, 14, 12, 0, 0, 0, time.UTC)
	expires := created.Add(time.Hour)
	revokedAt := created.Add(2 * time.Hour)
	base := endpoint.PreauthorizedEnrollmentAuthorization{
		ID: "33333333-3333-4333-8333-333333333333", MintBatchID: "44444444-4444-4444-8444-444444444444",
		Platform: endpoint.PreauthorizedEnrollmentPlatform, DeviceIdentityCustody: endpoint.PreauthorizedEnrollmentDeviceCustody,
		InstanceID:            "88888888-8888-4888-8888-888888888888",
		EndpointUpdateVariant: "test", TargetGroupID: "55555555-5555-4555-8555-555555555555", TargetGroupName: "Engineering", BatchSize: 3,
		ExpiresAt: expires, Generation: 1, MaximumUses: 1, UseCount: 0, State: "active", CreatedAt: created,
		Capability: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x12}, 32)),
	}
	second := base
	second.ID = "66666666-6666-4666-8666-666666666666"
	second.State = "revoked"
	second.Generation = 2
	second.RevokedAt = &revokedAt
	third := base
	third.ID = "77777777-7777-4777-8777-777777777777"
	service := &preauthorizedEnrollmentServiceStub{
		mint: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
			return endpoint.PreauthorizedEnrollmentMintResult{Authorizations: []endpoint.PreauthorizedEnrollmentAuthorization{base}}, nil
		},
		list: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
			return endpoint.PreauthorizedEnrollmentListResult{Items: []endpoint.PreauthorizedEnrollmentAuthorization{base, second}, NextAuthorizationID: third.ID, Total: 3}, nil
		},
		revoke: func(_ context.Context, _ auth.Session, id string) (endpoint.PreauthorizedEnrollmentRevokeResult, error) {
			generation := int64(2)
			if id == second.ID {
				generation = 7
			}
			return endpoint.PreauthorizedEnrollmentRevokeResult{ID: id, State: "revoked", Generation: generation, RevokedAt: revokedAt, UseCount: 0, AlreadyRevoked: id == second.ID}, nil
		},
	}
	router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return validSession, nil
	}), service)
	fixtures := []struct {
		name, method, path, body string
		status                   int
	}{
		{name: "list-mixed-states-multi-page.json", method: http.MethodGet, path: "/api/v1/device-enrollment/preauthorizations?limit=2", status: http.StatusOK},
		{name: "mint-201.json", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: preauthorizedMintBody(), status: http.StatusCreated},
		{name: "revoke-200.json", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/" + base.ID + "/revoke", body: `{}`, status: http.StatusOK},
		{name: "mint-400.json", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations", body: `{"count":0,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`, status: http.StatusBadRequest},
		{name: "already-revoked-200.json", method: http.MethodPost, path: "/api/v1/device-enrollment/preauthorizations/" + second.ID + "/revoke", body: `{}`, status: http.StatusOK},
	}
	for _, fixture := range fixtures {
		fixture := fixture
		t.Run(fixture.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			response.Header().Set(requestIDHeader, preauthorizedEnrollmentFixtureRequestID)
			router.ServeHTTP(response, preauthorizedEnrollmentRequest(fixture.method, fixture.path, fixture.body))
			if response.Code != fixture.status {
				t.Fatalf("fixture status=%d body=%s, want %d", response.Code, response.Body, fixture.status)
			}
			path := filepath.Join("testdata", "preauthorized-enrollment", fixture.name)
			if os.Getenv(preauthorizedEnrollmentFixtureUpdateEnv) == "1" {
				if err := os.WriteFile(path, response.Body.Bytes(), 0o600); err != nil {
					t.Fatalf("write fixture %s: %v", path, err)
				}
			}
			want, err := os.ReadFile(path) // #nosec G304 -- fixture.name comes from the closed table above.
			if err != nil {
				t.Fatalf("read fixture %s: %v", path, err)
			}
			if !bytes.Equal(response.Body.Bytes(), want) {
				t.Fatalf("fixture %s drifted; regenerate with %s=1", fixture.name, preauthorizedEnrollmentFixtureUpdateEnv)
			}
		})
	}
}

func preauthorizedEnrollmentTestRouter(t *testing.T, sessions OwnerEnrollmentSessions, service *preauthorizedEnrollmentServiceStub) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountPreauthorizedEnrollmentRoutes(router, PreauthorizedEnrollmentRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: preauthorizedEnrollmentTestOrigin}); err != nil {
		t.Fatalf("mount preauthorized enrollment routes: %v", err)
	}
	return router
}

func preauthorizedEnrollmentRequest(method, path, body string) *http.Request {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	request.Header.Set("Origin", preauthorizedEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
	}
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	//nolint:gosec // The CSRF cookie is intentionally script-readable by the browser contract.
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Secure: true, SameSite: http.SameSiteStrictMode})
	return request
}

func preauthorizedMintBody() string {
	return `{"count":1,"endpointUpdateVariant":"test","placement":null,"targetGroupId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-09-15T01:00:00Z"}`
}

func preauthorizedMintBodyFor(platform string) string {
	return strings.Replace(preauthorizedMintBody(), `{"count":1,`, `{"count":1,"platform":`+platform+`,`, 1)
}

func assertJSONKeys(t *testing.T, body []byte, want []string) {
	t.Helper()
	var value map[string]json.RawMessage
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatalf("decode JSON: %v body=%s", err, body)
	}
	assertJSONMapKeys(t, value, want)
}

func assertJSONMapKeys(t *testing.T, value map[string]json.RawMessage, want []string) {
	t.Helper()
	if len(value) != len(want) {
		t.Fatalf("JSON keys=%v want=%v", value, want)
	}
	for _, key := range want {
		if _, ok := value[key]; !ok {
			t.Fatalf("JSON keys=%v missing %q", value, key)
		}
	}
}

// A token carries its platform and that platform's own custody. The routes
// publish no other pair, and no platform the caller did not ask for.
func TestPreauthorizedEnrollmentRoutesPairEachPlatformWithItsCustody(t *testing.T) {
	t.Parallel()
	const macOSCustody, linuxCustody = "system-keychain-root-helper/v1", "root-key-file-root-signer/v1"
	created := time.Date(2026, time.September, 14, 12, 0, 0, 0, time.UTC)
	for _, candidate := range []struct {
		name, body, asked, platform, custody string
		mint, list                           int
	}{
		{"macOS by default", preauthorizedMintBody(), "macos", "macos", macOSCustody, http.StatusCreated, http.StatusOK},
		{"macOS", preauthorizedMintBodyFor(`"macos"`), "macos", "macos", macOSCustody, http.StatusCreated, http.StatusOK},
		{"Linux", preauthorizedMintBodyFor(`"linux"`), "linux", "linux", linuxCustody, http.StatusCreated, http.StatusOK},
		{"Linux with the macOS custody", preauthorizedMintBodyFor(`"linux"`), "linux", "linux", macOSCustody, http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{"macOS with the Linux custody", preauthorizedMintBody(), "macos", "macos", linuxCustody, http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{"macOS for a Linux request", preauthorizedMintBodyFor(`"linux"`), "linux", "macos", macOSCustody, http.StatusServiceUnavailable, http.StatusOK},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			t.Parallel()
			token := endpoint.PreauthorizedEnrollmentAuthorization{
				ID: "33333333-3333-4333-8333-333333333333", MintBatchID: "44444444-4444-4444-8444-444444444444", InstanceID: "88888888-8888-4888-8888-888888888888",
				Platform: candidate.platform, DeviceIdentityCustody: candidate.custody, EndpointUpdateVariant: "test",
				TargetGroupID: "55555555-5555-4555-8555-555555555555", TargetGroupName: "Engineering", BatchSize: 1,
				ExpiresAt: created.Add(time.Hour), Generation: 1, MaximumUses: 1, State: "active", CreatedAt: created,
				Capability: base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x12}, 32)),
			}
			var asked string
			service := &preauthorizedEnrollmentServiceStub{
				mint: func(_ context.Context, _ auth.Session, request endpoint.PreauthorizedEnrollmentMintRequest) (endpoint.PreauthorizedEnrollmentMintResult, error) {
					asked = request.Platform
					return endpoint.PreauthorizedEnrollmentMintResult{Authorizations: []endpoint.PreauthorizedEnrollmentAuthorization{token}}, nil
				},
				list: func(context.Context, auth.Session, endpoint.PreauthorizedEnrollmentListRequest) (endpoint.PreauthorizedEnrollmentListResult, error) {
					return endpoint.PreauthorizedEnrollmentListResult{Items: []endpoint.PreauthorizedEnrollmentAuthorization{token}, Total: 1}, nil
				},
			}
			router := preauthorizedEnrollmentTestRouter(t, preauthorizedEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
				return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
			}), service)
			for _, call := range []struct {
				method, body string
				want         int
			}{{http.MethodPost, candidate.body, candidate.mint}, {http.MethodGet, "", candidate.list}} {
				response := httptest.NewRecorder()
				router.ServeHTTP(response, preauthorizedEnrollmentRequest(call.method, "/api/v1/device-enrollment/preauthorizations", call.body))
				if response.Code != call.want {
					t.Errorf("%s = %d %s, want %d", call.method, response.Code, response.Body, call.want)
				}
				if call.want < http.StatusBadRequest && !strings.Contains(response.Body.String(), `"deviceIdentityCustody":"`+candidate.custody+`"`) {
					t.Errorf("%s body = %s, want custody %s", call.method, response.Body, candidate.custody)
				}
			}
			if asked != candidate.asked {
				t.Errorf("service was asked for %q, want %q", asked, candidate.asked)
			}
		})
	}
}
