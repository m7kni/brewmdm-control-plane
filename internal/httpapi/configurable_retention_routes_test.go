package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
)

type configurableRetentionServiceStub struct {
	reads, updates int
}

func (stub *configurableRetentionServiceStub) CurrentForOwner(_ context.Context, _ auth.Session) (retentionpolicy.OwnerView, error) {
	stub.reads++
	return retentionpolicy.OwnerView{Policy: retentionpolicy.Policy{Revision: 1, Items: []retentionpolicy.Item{}, UpdatedAt: time.Date(2026, time.August, 28, 0, 0, 0, 0, time.UTC)}}, nil
}
func (stub *configurableRetentionServiceStub) Update(_ context.Context, _ retentionpolicy.UpdateRequest) (retentionpolicy.Policy, error) {
	stub.updates++
	return retentionpolicy.Policy{Revision: 2, Items: []retentionpolicy.Item{}, UpdatedAt: time.Date(2026, time.August, 28, 0, 1, 0, 0, time.UTC)}, nil
}

func TestConfigurableRetentionRoutesUseAuthenticatedOwnerSessionForReadAndMutation(t *testing.T) {
	t.Parallel()
	service := &configurableRetentionServiceStub{}
	router := chi.NewRouter()
	if err := MountConfigurableRetentionRoutes(router, ConfigurableRetentionRoutesConfig{
		Sessions: ownerWaveTwoSessionsStub{session: auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: "general"}},
		Service:  service, ExpectedOrigin: "https://control.example.test",
	}); err != nil {
		t.Fatal(err)
	}
	read := httptest.NewRequest(http.MethodGet, "/api/v1/governance/retention-policy", nil)
	addOwnerWaveTwoCredentials(read)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, read)
	if response.Code != http.StatusOK || service.reads != 1 {
		t.Fatalf("read response=%d calls=%d body=%s", response.Code, service.reads, response.Body.String())
	}

	var readBody struct {
		WriteAvailable *bool `json:"writeAvailable"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &readBody); err != nil || readBody.WriteAvailable == nil || *readBody.WriteAvailable {
		t.Fatalf("read must explicitly project unavailable writes: %s, %v", response.Body.String(), err)
	}

	update := httptest.NewRequest(http.MethodPut, "/api/v1/governance/retention-policy", strings.NewReader(`{"expectedRevision":1,"reason":"Governance review","confirmShortening":true,"changes":{"raw-inventory-evidence":14}}`))
	addOwnerWaveTwoCredentials(update)
	update.Header.Set("Origin", "https://control.example.test")
	update.Header.Set("Content-Type", "application/json")
	update.Header.Set("Idempotency-Key", "retention-update-0001")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, update)
	if response.Code != http.StatusOK || service.updates != 1 {
		t.Fatalf("update response=%d calls=%d body=%s", response.Code, service.updates, response.Body.String())
	}
}
