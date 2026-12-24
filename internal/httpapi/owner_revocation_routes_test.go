package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type ownerRevocationServiceFunc func(context.Context, device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error)

func (fn ownerRevocationServiceFunc) Revoke(ctx context.Context, request device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error) {
	return fn(ctx, request)
}

func TestOwnerRevocationRouteDispatchesStrictAuthorizedRequest(t *testing.T) {
	t.Parallel()

	const deviceID = "33333333-3333-4333-8333-333333333333"
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var serviceCalls int
	router := ownerRevocationTestRouter(t, OwnerRevocationRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSessionToken, gotCSRFToken []byte, scope authz.SessionScope) (auth.Session, error) {
			if !bytes.Equal(gotSessionToken, sessionToken) || !bytes.Equal(gotCSRFToken, csrfToken) || scope != auth.GeneralSession {
				t.Fatalf("credentials/scope were not the paired general browser session")
			}
			return session, nil
		}),
		Service: ownerRevocationServiceFunc(func(_ context.Context, request device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error) {
			serviceCalls++
			if request.OwnerUserID != session.UserID || request.SessionID != session.ID || request.DeviceID != deviceID {
				t.Fatalf("request = %#v", request)
			}
			wantIdempotency := sha256.Sum256([]byte("brewmdm.owner-revocation.idempotency/v1\x00revoke-key"))
			wantRequest := sha256.Sum256([]byte("brewmdm.owner-revocation.request/v1\x00" + deviceID))
			if !bytes.Equal(request.IdempotencyDigest, wantIdempotency[:]) || !bytes.Equal(request.RequestFingerprint, wantRequest[:]) {
				t.Fatalf("derived digests do not bind the fixed operation and device")
			}
			return device.OwnerRevocationReceipt{
				InstanceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
				DeviceID:   deviceID, KeyID: "44444444-4444-4444-8444-444444444444",
				Generation: 3, AuthorityVersion: 7, State: "revoked",
				RevokedAt: time.Unix(1785753950, 0).UTC(),
			}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})
	request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/devices/"+deviceID+"/revoke", `{}`, sessionToken, csrfToken)
	request.Header.Set("Idempotency-Key", "revoke-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d cache-control=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	want := `{"messageType":"device-revocation-result","protocolVersion":1,"receipt":{"schemaVersion":1,"deviceId":"33333333-3333-4333-8333-333333333333","oldKeyId":"44444444-4444-4444-8444-444444444444","generation":3,"authorityVersion":7,"committedAt":1785753950,"publicState":"revoked"}}` + "\n"
	if response.Body.String() != want || serviceCalls != 1 || bytes.Contains(response.Body.Bytes(), []byte("instanceId")) {
		t.Fatalf("body = %s calls=%d", response.Body.String(), serviceCalls)
	}
}

func TestOwnerRevocationRouteRejectsSchemaBeforeCredentials(t *testing.T) {
	t.Parallel()

	authCalls, serviceCalls := 0, 0
	router := ownerRevocationTestRouter(t, OwnerRevocationRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{}, nil
		}),
		Service: ownerRevocationServiceFunc(func(context.Context, device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error) {
			serviceCalls++
			return device.OwnerRevocationReceipt{}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
	})
	for _, candidate := range []struct {
		name, path, body string
		idempotency      bool
	}{
		{name: "invalid device", path: "/api/v1/devices/not-a-uuid/revoke", body: `{}`, idempotency: true},
		{name: "body selector", path: "/api/v1/devices/33333333-3333-4333-8333-333333333333/revoke", body: `{"ownerUserId":"forged"}`, idempotency: true},
		{name: "missing idempotency", path: "/api/v1/devices/33333333-3333-4333-8333-333333333333/revoke", body: `{}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := ownerEnrollmentRequest(http.MethodPost, candidate.path, candidate.body, []byte("bad"), []byte("bad"))
			if candidate.idempotency {
				request.Header.Set("Idempotency-Key", "revoke-key")
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			assertPublicFailure(t, response, http.StatusBadRequest, "invalid-request")
		})
	}
	if authCalls != 0 || serviceCalls != 0 {
		t.Fatalf("schema failures reached authority: auth=%d service=%d", authCalls, serviceCalls)
	}
}

func TestOwnerRevocationRoutePreservesFailureClasses(t *testing.T) {
	t.Parallel()

	for _, candidate := range []struct {
		name                    string
		authError, serviceError error
		wantStatus              int
		wantError               string
	}{
		{name: "session unavailable", authError: auth.ErrSessionUnavailable, wantStatus: http.StatusUnauthorized, wantError: "unauthorized"},
		{name: "owner forbidden", serviceError: device.ErrDeviceRevocationForbidden, wantStatus: http.StatusForbidden, wantError: "forbidden"},
		{name: "device absent", serviceError: device.ErrDeviceRevocationNotFound, wantStatus: http.StatusNotFound, wantError: "not-found"},
		{name: "state conflict", serviceError: device.ErrDeviceRevocationConflict, wantStatus: http.StatusConflict, wantError: "invalid-state"},
		{name: "dependency unavailable", serviceError: device.ErrDeviceRevocationUnavailable, wantStatus: http.StatusServiceUnavailable, wantError: "unavailable"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			router := ownerRevocationTestRouter(t, OwnerRevocationRoutesConfig{
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, candidate.authError
				}),
				Service: ownerRevocationServiceFunc(func(context.Context, device.OwnerRevocationRequest) (device.OwnerRevocationReceipt, error) {
					return device.OwnerRevocationReceipt{}, candidate.serviceError
				}),
				ExpectedOrigin: ownerEnrollmentTestOrigin,
			})
			request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/devices/33333333-3333-4333-8333-333333333333/revoke", `{}`, bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
			request.Header.Set("Idempotency-Key", "revoke-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.wantStatus {
				t.Fatalf("response = %d %q", response.Code, response.Body.String())
			}
			assertPublicFailure(t, response, candidate.wantStatus, candidate.wantError)
		})
	}
}

func ownerRevocationTestRouter(t *testing.T, config OwnerRevocationRoutesConfig) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerRevocationRoutes(router, config); err != nil {
		t.Fatalf("mount owner revocation routes: %v", err)
	}
	return router
}
