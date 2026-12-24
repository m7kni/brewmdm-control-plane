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

type ownerRetirementServiceFunc func(context.Context, device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error)

func (fn ownerRetirementServiceFunc) Retire(ctx context.Context, request device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error) {
	return fn(ctx, request)
}

func TestOwnerRetirementRouteCanonicalizesAndReturnsClosedReceipt(t *testing.T) {
	t.Parallel()

	const firstID = "33333333-3333-4333-8333-333333333333"
	const secondID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	sessionToken := bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrfToken := bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	var serviceCalls int
	router := ownerRetirementTestRouter(t, OwnerRetirementRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSessionToken, gotCSRFToken []byte, scope authz.SessionScope) (auth.Session, error) {
			if !bytes.Equal(gotSessionToken, sessionToken) || !bytes.Equal(gotCSRFToken, csrfToken) || scope != auth.GeneralSession {
				t.Fatalf("credentials/scope were not the paired general browser session")
			}
			return session, nil
		}),
		Service: ownerRetirementServiceFunc(func(_ context.Context, request device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error) {
			serviceCalls++
			if request.OwnerUserID != session.UserID || request.SessionID != session.ID || len(request.DeviceIDs) != 2 || request.DeviceIDs[0] != firstID || request.DeviceIDs[1] != secondID {
				t.Fatalf("request = %#v", request)
			}
			wantIdempotency := sha256.Sum256([]byte("brewmdm.device-retirement.idempotency/v1\x00retire-key"))
			wantRequest := sha256.Sum256([]byte("brewmdm.device-retirement.request/v1\x00" + firstID + "\x00" + secondID))
			if !bytes.Equal(request.IdempotencyDigest, wantIdempotency[:]) || !bytes.Equal(request.RequestFingerprint, wantRequest[:]) {
				t.Fatalf("digests did not bind the idempotency key and sorted exact list")
			}
			return device.OwnerRetirementReceipt{
				ReceiptID:            "44444444-4444-4444-8444-444444444444",
				RetiredByOwnerUserID: session.UserID,
				RetiredAt:            time.Unix(1785753950, 0).UTC(),
				Members: []device.OwnerRetirementMember{
					{DeviceID: firstID, KeyID: "55555555-5555-4555-8555-555555555555", Generation: 3, AuthorityVersion: 7},
					{DeviceID: secondID, KeyID: "66666666-6666-4666-8666-666666666666", Generation: 4, AuthorityVersion: 8},
				},
			}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
		MaximumDevices: 2,
	})
	request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/device-retirements", `{"deviceIds":["aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","33333333-3333-4333-8333-333333333333"]}`, sessionToken, csrfToken)
	request.Header.Set("Idempotency-Key", "retire-key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d cache-control=%q body=%s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	want := `{"messageType":"device-retirement-result","protocolVersion":1,"receipt":{"schemaVersion":1,"retirementId":"44444444-4444-4444-8444-444444444444","retiredByOwnerUserId":"22222222-2222-4222-8222-222222222222","committedAt":1785753950,"publicState":"retired","members":[{"deviceId":"33333333-3333-4333-8333-333333333333","authorityVersion":7},{"deviceId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","authorityVersion":8}]}}` + "\n"
	if response.Body.String() != want || serviceCalls != 1 || bytes.Contains(response.Body.Bytes(), []byte("oldKeyId")) || bytes.Contains(response.Body.Bytes(), []byte("generation")) {
		t.Fatalf("body = %s calls=%d", response.Body.String(), serviceCalls)
	}
}

func TestOwnerRetirementRouteRejectsSchemaBeforeCredentials(t *testing.T) {
	t.Parallel()

	authCalls, serviceCalls := 0, 0
	router := ownerRetirementTestRouter(t, OwnerRetirementRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			authCalls++
			return auth.Session{}, nil
		}),
		Service: ownerRetirementServiceFunc(func(context.Context, device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error) {
			serviceCalls++
			return device.OwnerRetirementReceipt{}, nil
		}),
		ExpectedOrigin: ownerEnrollmentTestOrigin,
		MaximumDevices: 1,
	})
	for _, candidate := range []struct {
		name, body string
		key        string
	}{
		{name: "missing device IDs", body: `{}`, key: "retire-key"},
		{name: "unknown selector", body: `{"deviceIds":["33333333-3333-4333-8333-333333333333"],"state":"stale"}`, key: "retire-key"},
		{name: "noncanonical device ID", body: `{"deviceIds":["33333333-3333-4333-8333-333333333333 "]}`, key: "retire-key"},
		{name: "duplicate device IDs", body: `{"deviceIds":["33333333-3333-4333-8333-333333333333","33333333-3333-4333-8333-333333333333"]}`, key: "retire-key"},
		{name: "over limit", body: `{"deviceIds":["33333333-3333-4333-8333-333333333333","aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"]}`, key: "retire-key"},
		{name: "missing idempotency", body: `{"deviceIds":["33333333-3333-4333-8333-333333333333"]}`},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/device-retirements", candidate.body, []byte("bad"), []byte("bad"))
			if candidate.key != "" {
				request.Header.Set("Idempotency-Key", candidate.key)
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

func TestOwnerRetirementRoutePreservesFailureClasses(t *testing.T) {
	t.Parallel()

	for _, candidate := range []struct {
		name, wantError string
		err             error
		wantStatus      int
	}{
		{name: "owner forbidden", err: device.ErrDeviceRetirementForbidden, wantStatus: http.StatusForbidden, wantError: "forbidden"},
		{name: "device absent", err: device.ErrDeviceRetirementNotFound, wantStatus: http.StatusNotFound, wantError: "not-found"},
		{name: "state conflict", err: device.ErrDeviceRetirementConflict, wantStatus: http.StatusConflict, wantError: "invalid-state"},
		{name: "dependency unavailable", err: device.ErrDeviceRetirementUnavailable, wantStatus: http.StatusServiceUnavailable, wantError: "unavailable"},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			router := ownerRetirementTestRouter(t, OwnerRetirementRoutesConfig{
				Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
					return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}, nil
				}),
				Service: ownerRetirementServiceFunc(func(context.Context, device.OwnerRetirementRequest) (device.OwnerRetirementReceipt, error) {
					return device.OwnerRetirementReceipt{}, candidate.err
				}),
				ExpectedOrigin: ownerEnrollmentTestOrigin,
				MaximumDevices: 1,
			})
			request := ownerEnrollmentRequest(http.MethodPost, "/api/v1/device-retirements", `{"deviceIds":["33333333-3333-4333-8333-333333333333"]}`, bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)), bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
			request.Header.Set("Idempotency-Key", "retire-key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.wantStatus {
				t.Fatalf("response = %d %q", response.Code, response.Body.String())
			}
			assertPublicFailure(t, response, candidate.wantStatus, candidate.wantError)
		})
	}
}

func ownerRetirementTestRouter(t *testing.T, config OwnerRetirementRoutesConfig) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountOwnerRetirementRoutes(router, config); err != nil {
		t.Fatalf("mount owner retirement routes: %v", err)
	}
	return router
}
