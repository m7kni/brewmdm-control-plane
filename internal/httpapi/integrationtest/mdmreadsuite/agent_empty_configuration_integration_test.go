package mdmreadsuite

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

const (
	brewAcknowledgements = "/agent/v1/brew-configuration/acknowledgements"
	brewEffective        = "/agent/v1/brew-configuration/effective"
	agentAttributes      = "/api/v1/agent/custom-attributes"
)

func agentReads(t *testing.T, router http.Handler, token []byte, path, contentType string) []byte {
	t.Helper()
	request := httptest.NewRequest(http.MethodGet, path, strings.NewReader(""))
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("GET %s status=%d, want 200", path, response.Code)
	}
	return response.Body.Bytes()
}

func brewReceipt(revision int, document []byte) []byte {
	return fmt.Appendf(nil, `{"revision":%d,"digest":"%x"}`, revision, sha256.Sum256(document))
}

func TestAgentReportsThatNoBrewConfigurationApplies(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startQ1SchemaHarness(t)
	id, token := q1SeedAgent(ctx, t, h, "active")
	admin, _ := seedOwnerEnrollmentSession(ctx, t, h, "admin")
	service := brewconfiguration.NewService(h.ApplicationPool())
	router := chi.NewRouter()
	if err := httpapi.MountAgentBrewConfigurationRoutes(router, httpapi.AgentBrewConfigurationRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(h.ApplicationPool()), Resolver: service, Reporter: service}); err != nil {
		t.Fatal(err)
	}
	// expect reads what the console shows; revision 0 stands for nothing.
	expect := func(when string, intended, acknowledged, effective uint64) {
		t.Helper()
		states, err := service.EndpointStates(ctx, admin)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range states {
			if s.EndpointID != id {
				continue
			}
			var got [3]uint64
			if s.Intended != nil {
				got[0] = s.Intended.Revision
			}
			if s.AcknowledgedRevision != nil {
				got[1] = *s.AcknowledgedRevision
			}
			if s.Effective != nil {
				got[2] = s.Effective.Revision
			}
			if want := [3]uint64{intended, acknowledged, effective}; got != want || (s.AcknowledgedAt != nil) != (acknowledged != 0) || (s.EffectiveAt != nil) != (effective != 0) {
				t.Fatalf("%s: intended, acknowledged, effective = %v, want %v", when, got, want)
			}
			return
		}
		t.Fatalf("%s: the device is not listed", when)
	}

	empty := agentReads(t, router, token, brewEffective, "")
	q1RequireRawStatus(t, router, token, brewAcknowledgements, brewReceipt(0, empty), http.StatusNoContent)
	q1RequireRawStatus(t, router, token, brewEffective, empty, http.StatusNoContent)
	expect("never configured", 0, 0, 0)
	setting := []byte(strings.Replace(string(empty), `"settings":[]`, `"settings":[{"name":"HOMEBREW_NO_ANALYTICS","value":true}]`, 1))
	q1RequireRawStatus(t, router, token, brewAcknowledgements, brewReceipt(0, setting), http.StatusBadRequest)
	q1RequireRawStatus(t, router, token, brewEffective, setting, http.StatusBadRequest)

	configured := []byte(`{"hashRevision":"brewmdm.brew-configuration/v1","revision":7,"issuedAt":"2026-08-14T10:00:00Z","settings":[]}`)
	digest := sha256.Sum256(configured)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO brew_configuration_sets(id,revision,canonical_document,document_digest,created_by_user_id,created_at) VALUES($1,7,$2,$3,$4,clock_timestamp())`, uuid.New(), configured, digest[:], admin.UserID); err != nil {
		t.Fatal(err)
	}
	q1RequireRawStatus(t, router, token, brewAcknowledgements, brewReceipt(7, configured), http.StatusNoContent)
	q1RequireRawStatus(t, router, token, brewEffective, configured, http.StatusNoContent)
	expect("configured", 7, 7, 7)
	// Late answers from before the configuration was published.
	q1RequireRawStatus(t, router, token, brewAcknowledgements, brewReceipt(0, empty), http.StatusBadRequest)
	q1RequireRawStatus(t, router, token, brewEffective, empty, http.StatusBadRequest)
	expect("after stale answers", 7, 7, 7)

	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM brew_configuration_sets`); err != nil {
		t.Fatal(err)
	}
	expect("removed, not yet reported", 0, 7, 7)
	q1RequireRawStatus(t, router, token, brewAcknowledgements, brewReceipt(0, empty), http.StatusNoContent)
	expect("removal acknowledged", 0, 0, 7)
	q1RequireRawStatus(t, router, token, brewEffective, empty, http.StatusNoContent)
	expect("removal reported", 0, 0, 0)
}

// With no attribute defined, a Mac still reads the empty set and reports no
// values. A refusal makes it publish its whole inventory again.
func TestAgentReportsThatNoCustomAttributeIsDefined(t *testing.T) {
	t.Parallel()
	h := startQ1SchemaHarness(t)
	_, token := q1SeedAgent(t.Context(), t, h, "active")
	service := customattribute.NewService(h.ApplicationPool())
	router := chi.NewRouter()
	if err := httpapi.MountAgentCustomAttributeRoutes(router, httpapi.AgentCustomAttributeRoutesConfig{Authority: httpapi.NewAgentSessionAuthorizer(h.ApplicationPool()), Resolver: service, Reporter: service}); err != nil {
		t.Fatal(err)
	}
	if status := q1PostStatus(router, token, agentAttributes, []byte(`{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-14T10:01:00Z","values":[]}`)); status != http.StatusOK {
		t.Errorf("empty report status=%d, want 200", status)
	}
	q1RequireRawStatus(t, router, token, agentAttributes, []byte(`{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-14T10:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","valueType":"string","value":"unknown"}]}`), http.StatusBadRequest)
	if raw := agentReads(t, router, token, agentAttributes, "application/json"); !strings.Contains(string(raw), `"definitions":[]`) {
		t.Fatalf("definitions = %s", raw)
	}
}
