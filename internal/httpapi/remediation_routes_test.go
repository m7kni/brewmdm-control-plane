package httpapi

import (
	"bytes"
	"context"
	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/remediation"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type remediationServiceStub struct {
	settings    remediation.Settings
	globalCalls int
	ringCalls   int
}

func (s *remediationServiceStub) List(context.Context, auth.Session) (remediation.Settings, error) {
	return s.settings, nil
}
func (s *remediationServiceStub) SetGlobal(context.Context, auth.Session, remediation.GlobalControls) error {
	s.globalCalls++
	return nil
}
func (s *remediationServiceStub) SetRing(context.Context, auth.Session, remediation.Ring, bool, uint64, uint64, int64) error {
	s.ringCalls++
	return nil
}
func (s *remediationServiceStub) ClearFailureHalt(context.Context, auth.Session) error { return nil }
func (s *remediationServiceStub) SetPromotion(context.Context, auth.Session, remediation.Ring, bool, string) error {
	return nil
}
func (s *remediationServiceStub) SetPackageExcluded(context.Context, auth.Session, string, bool) error {
	return nil
}
func (s *remediationServiceStub) SetGroupExcluded(context.Context, auth.Session, string, bool) error {
	return nil
}
func remediationRouter(t *testing.T, service *remediationServiceStub) http.Handler {
	t.Helper()
	r := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	if e := MountRemediationRoutes(r, &RemediationRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Service: service, ExpectedOrigin: "https://control.example.test"}); e != nil {
		t.Fatal(e)
	}
	return r
}
func TestRemediationRoutesExposeAuditedSettingsAndRequireBrowserSchema(t *testing.T) {
	t.Parallel()
	service := &remediationServiceStub{settings: remediation.Settings{Items: []remediation.RingView{{Ring: remediation.RingCanary, WaveLimit: 1, ChangedAt: time.Date(2026, 8, 12, 0, 0, 0, 0, time.UTC)}}}}
	router := remediationRouter(t, service)
	get := httptest.NewRequest(http.MethodGet, "/api/v1/remediation", nil)
	addOwnerWaveTwoCredentials(get)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !bytes.Contains(response.Body.Bytes(), []byte(`"globalEnabled":false`)) {
		t.Fatalf("list=%d %s", response.Code, response.Body.String())
	}
	for _, emptyCollection := range []string{
		`"promotedRings":[]`,
		`"excludedPackages":[]`,
		`"excludedGroupIds":[]`,
	} {
		if !bytes.Contains(response.Body.Bytes(), []byte(emptyCollection)) {
			t.Fatalf("list response must encode empty collection %s: %s", emptyCollection, response.Body.String())
		}
	}
	put := httptest.NewRequest(http.MethodPut, "/api/v1/remediation/rings/canary", bytes.NewBufferString(`{"enabled":true,"waveLimit":1,"rateWindowSeconds":86400,"expectedRevision":0}`))
	addOwnerWaveTwoCredentials(put)
	put.Header.Set("Origin", "https://control.example.test")
	put.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, put)
	if response.Code != http.StatusNoContent || service.ringCalls != 1 {
		t.Fatalf("ring=%d calls=%d", response.Code, service.ringCalls)
	}
}
func TestRemediationRoutesRejectMalformedMutationBeforeService(t *testing.T) {
	t.Parallel()
	service := &remediationServiceStub{}
	router := remediationRouter(t, service)
	request := httptest.NewRequest(http.MethodPut, "/api/v1/remediation/global", bytes.NewBufferString(`{"enabled":true,"extra":true}`))
	addOwnerWaveTwoCredentials(request)
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || service.globalCalls != 0 {
		t.Fatalf("global=%d calls=%d", response.Code, service.globalCalls)
	}
}
