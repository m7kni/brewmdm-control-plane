package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

type fleetDepthStub struct {
	diff           func(context.Context, auth.Session, string, string, string, ownerread.DepthQuery) (ownerread.InventoryHistoryDiff, error)
	currentPackage func(context.Context, auth.Session, string, string, ownerread.DepthQuery) (ownerread.PackageCurrentDevicePage, error)
	packageHistory func(context.Context, auth.Session, string, string, ownerread.DepthQuery) (ownerread.PackageHistoryEventPage, error)
	adoption       func(context.Context, auth.Session, string) (ownerread.PackageAdoptionPage, error)
}

func (stub fleetDepthStub) InventoryHistoryQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.InventoryHistoryPage, error) {
	return ownerread.InventoryHistoryPage{}, ownerread.ErrUnavailable
}
func (stub fleetDepthStub) InventoryHistoryDiffQuery(ctx context.Context, session auth.Session, deviceID, fromID, toID string, query ownerread.DepthQuery) (ownerread.InventoryHistoryDiff, error) {
	return stub.diff(ctx, session, deviceID, fromID, toID, query)
}
func (stub fleetDepthStub) PackageCurrentDevicesQuery(ctx context.Context, session auth.Session, kind, identity string, query ownerread.DepthQuery) (ownerread.PackageCurrentDevicePage, error) {
	return stub.currentPackage(ctx, session, kind, identity, query)
}
func (stub fleetDepthStub) PackageHistoryQuery(ctx context.Context, session auth.Session, kind, identity string, query ownerread.DepthQuery) (ownerread.PackageHistoryEventPage, error) {
	return stub.packageHistory(ctx, session, kind, identity, query)
}
func (stub fleetDepthStub) ComplianceHistoryQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.ComplianceHistoryPage, error) {
	return ownerread.ComplianceHistoryPage{}, ownerread.ErrUnavailable
}
func (stub fleetDepthStub) TimelineQuery(context.Context, auth.Session, string, ownerread.DepthQuery) (ownerread.TimelinePage, error) {
	return ownerread.TimelinePage{}, ownerread.ErrUnavailable
}
func (stub fleetDepthStub) PackageAdoption(ctx context.Context, session auth.Session, deviceID string) (ownerread.PackageAdoptionPage, error) {
	if stub.adoption == nil {
		return ownerread.PackageAdoptionPage{}, ownerread.ErrUnavailable
	}
	return stub.adoption(ctx, session, deviceID)
}

func TestFleetDepthRoutesExposeBoundedDiffAndSplitPackageReads(t *testing.T) {
	t.Parallel()
	sessionToken, csrfToken := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}
	deviceID := "33333333-3333-4333-8333-333333333333"
	fromID := "44444444-4444-4444-8444-444444444444"
	toID := "55555555-5555-4555-8555-555555555555"
	observedAt := time.Date(2026, time.August, 8, 0, 0, 0, 0, time.UTC)
	calls := map[string]int{}
	reads := fleetDepthStub{
		diff: func(_ context.Context, got auth.Session, gotDevice, gotFrom, gotTo string, query ownerread.DepthQuery) (ownerread.InventoryHistoryDiff, error) {
			calls["diff"]++
			if got != session || gotDevice != deviceID || gotFrom != fromID || gotTo != toID || query.Cursor != "" {
				t.Fatalf("diff input = %#v %q %q %q %#v", got, gotDevice, gotFrom, gotTo, query)
			}
			return ownerread.InventoryHistoryDiff{DeviceID: deviceID, FromObservationID: fromID, ToObservationID: toID, Changes: []ownerread.InventoryPackageChange{}}, nil
		},
		currentPackage: func(_ context.Context, got auth.Session, kind, identity string, query ownerread.DepthQuery) (ownerread.PackageCurrentDevicePage, error) {
			calls["current"]++
			if got != session || kind != "formula" || identity != "homebrew/core/hello" || query.Cursor != "" {
				t.Fatalf("current package input = %#v %q %q %#v", got, kind, identity, query)
			}
			return ownerread.PackageCurrentDevicePage{Kind: kind, Identity: identity, Items: []ownerread.PackageCurrentDevice{{DeviceID: deviceID, DeviceName: "<Mac>", FirstObservedAt: observedAt}}}, nil
		},
		packageHistory: func(_ context.Context, got auth.Session, kind, identity string, query ownerread.DepthQuery) (ownerread.PackageHistoryEventPage, error) {
			calls["history"]++
			if got != session || kind != "formula" || identity != "homebrew/core/hello" || query.Cursor != "" {
				t.Fatalf("package history input = %#v %q %q %#v", got, kind, identity, query)
			}
			return ownerread.PackageHistoryEventPage{Kind: kind, Identity: identity, Items: []ownerread.PackageHistoryEvent{}}, nil
		},
	}
	router := chi.NewRouter()
	if err := MountFleetDepthRoutes(router, FleetDepthRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(_ context.Context, gotSession, gotCSRF []byte, scope authz.SessionScope) (auth.Session, error) {
			if !bytes.Equal(gotSession, sessionToken) || !bytes.Equal(gotCSRF, csrfToken) || scope != authz.GeneralSession {
				t.Fatal("unexpected browser authority")
			}
			return session, nil
		}),
		Reads: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 128, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}

	for _, candidate := range []struct {
		path string
		call string
	}{
		{path: "/api/v1/devices/" + deviceID + "/inventory/homebrew/history/diff?fromObservationId=" + fromID + "&toObservationId=" + toID, call: "diff"},
		{path: "/api/v1/inventory/homebrew/packages?kind=formula&identity=homebrew%2Fcore%2Fhello", call: "current"},
		{path: "/api/v1/inventory/homebrew/packages/history?kind=formula&identity=homebrew%2Fcore%2Fhello", call: "history"},
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, fleetDepthGET(candidate.path, sessionToken, csrfToken))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || calls[candidate.call] != 1 {
			t.Fatalf("%s response=%d headers=%v calls=%v body=%s", candidate.path, response.Code, response.Header(), calls, response.Body.String())
		}
		if candidate.call == "current" && !bytes.Contains(response.Body.Bytes(), []byte(`"deviceName":"<Mac>"`)) {
			t.Fatalf("current package response used expanding HTML escapes: %s", response.Body.String())
		}
	}

	bad := httptest.NewRecorder()
	router.ServeHTTP(bad, fleetDepthGET("/api/v1/inventory/homebrew/packages?kind=formula", sessionToken, csrfToken))
	if bad.Code != http.StatusBadRequest || calls["current"] != 1 {
		t.Fatalf("invalid package response=%d calls=%v body=%s", bad.Code, calls, bad.Body.String())
	}
	bad = httptest.NewRecorder()
	router.ServeHTTP(bad, fleetDepthGET("/api/v1/inventory/homebrew/packages/history?kind=formula&identity=homebrew%2Fcore%2Fhello&versionsComplete=true", sessionToken, csrfToken))
	if bad.Code != http.StatusBadRequest || calls["history"] != 1 {
		t.Fatalf("response-only versionsComplete filter response=%d calls=%v body=%s", bad.Code, calls, bad.Body.String())
	}
}

func TestPackageAdoptionRouteReturnsProvenanceAndRefusesQueries(t *testing.T) {
	t.Parallel()
	sessionToken, csrfToken := bytes.Repeat([]byte{0x41}, 32), bytes.Repeat([]byte{0x42}, 32)
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}
	deviceID := "33333333-3333-4333-8333-333333333333"
	at := time.Date(2026, time.November, 26, 0, 0, 0, 0, time.UTC)
	conflict := "wrong-tap"
	calls := 0
	reads := fleetDepthStub{adoption: func(_ context.Context, got auth.Session, gotDevice string) (ownerread.PackageAdoptionPage, error) {
		calls++
		if got != session || gotDevice != deviceID {
			t.Fatalf("adoption input = %#v %q", got, gotDevice)
		}
		return ownerread.PackageAdoptionPage{DeviceID: deviceID, Items: []ownerread.PackageAdoptionItem{
			{Kind: "formula", Identity: "homebrew/core/jq", State: "adopted", ObservedVersions: []string{"1.7.1"}, ObservedTaps: []string{"homebrew/core"}, EffectiveRevision: 3, DecidedAt: at, ConfirmedAt: at},
			{Kind: "formula", Identity: "homebrew/core/wget", State: "conflict", Conflict: &conflict, ObservedVersions: []string{}, ObservedTaps: []string{"other/tools"}, EffectiveRevision: 3, DecidedAt: at, ConfirmedAt: at},
		}}, nil
	}}
	router := chi.NewRouter()
	if err := MountFleetDepthRoutes(router, FleetDepthRoutesConfig{
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return session, nil
		}),
		Reads: reads, ExpectedOrigin: ownerEnrollmentTestOrigin, CursorUTF8Bytes: 128, ResponseBytes: 4096,
	}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, fleetDepthGET("/api/v1/devices/"+deviceID+"/packages/adoption", sessionToken, csrfToken))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || calls != 1 {
		t.Fatalf("adoption response=%d calls=%d body=%s", response.Code, calls, response.Body.String())
	}
	for _, want := range []string{`"state":"adopted"`, `"installExecutionId":null`, `"state":"conflict","conflict":"wrong-tap"`, `"stale":false`} {
		if !bytes.Contains(response.Body.Bytes(), []byte(want)) {
			t.Fatalf("adoption body lacks %s: %s", want, response.Body.String())
		}
	}
	for _, path := range []string{"/api/v1/devices/" + deviceID + "/packages/adoption?cursor=x", "/api/v1/devices/not-a-uuid/packages/adoption"} {
		bad := httptest.NewRecorder()
		router.ServeHTTP(bad, fleetDepthGET(path, sessionToken, csrfToken))
		if bad.Code != http.StatusBadRequest || calls != 1 {
			t.Fatalf("%s response=%d calls=%d", path, bad.Code, calls)
		}
	}
}

func fleetDepthGET(path string, sessionToken, csrfToken []byte) *http.Request {
	request := httptest.NewRequest(http.MethodGet, ownerEnrollmentTestOrigin+path, nil)
	request.Header.Set("Origin", ownerEnrollmentTestOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF proof must remain script-readable; Secure and Strict are set.
	return request
}
