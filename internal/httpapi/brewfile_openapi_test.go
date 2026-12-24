package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
)

const (
	brewfileRevisePattern = "/api/v1/brewfiles/{brewfileId}"
	brewfileRevisePath    = "/api/v1/brewfiles/33333333-3333-4333-8333-333333333333"
	brewfileReviseBody    = `{"name":"team","source":"brew \"jq\"","authoritative":false,"expectedConfigurationRevision":1}`
)

type brewfileReviseRecorder struct {
	emptyBrewfileService
	sessions []auth.Session
}

func (r *brewfileReviseRecorder) Revise(_ context.Context, session auth.Session, _ brewfile.ReviseInput) (brewfile.Set, error) {
	r.sessions = append(r.sessions, session)
	return brewfile.Set{}, nil
}

type brewfileAgentAdmission func(context.Context, string, string) (apitoken.Actor, error)

func (f brewfileAgentAdmission) AdmitAgent(ctx context.Context, presented, operation string) (apitoken.Actor, error) {
	return f(ctx, presented, operation)
}

// The served revise description, its security metadata and the handler are
// three statements of one contract: exactly one of a browser session or an
// agent bearer, never both. They are compared here so none can drift alone.
func TestBrewfileReviseServedContractMatchesHandler(t *testing.T) {
	t.Parallel()
	service := &brewfileReviseRecorder{}
	router := chi.NewRouter()
	tokenID, useID, userID := uuid.New(), uuid.New(), uuid.New()
	var admitted []string
	admission := brewfileAgentAdmission(func(_ context.Context, presented, operation string) (apitoken.Actor, error) {
		admitted = append(admitted, operation)
		if presented != "fixture-brewmdm-bearer" {
			t.Fatal("unexpected bearer presented")
		}
		return apitoken.Actor{TokenID: tokenID.String(), MintedByUserID: userID.String(), Scope: apitoken.AgentOperations, UseID: useID}, nil
	})
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentAuthorityKey{}, agentAuthority(admission))))
		})
	})
	config := &BrewfileRoutesConfig{Sessions: endpointSecretSessions{}, Service: service, ExpectedOrigin: endpointTestOrigin}
	if err := MountBrewfileRoutes(router, config); err != nil {
		t.Fatal(err)
	}

	// Assemble the served document the way NewRouter does: the route walk
	// feeds the agent-operation overlay.
	operations := map[string]authz.Capability{}
	if err := chi.Walk(router, func(method, pattern string, handler http.Handler, _ ...func(http.Handler) http.Handler) error {
		if op, ok := handler.(registeredAgentOperation); ok {
			operations[method+" "+pattern] = op.agentCapability()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	document := completeOpenAPIDocumentForTest()
	addAgentOperationsOpenAPI(document, operations)
	rendered, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var served struct {
		Operations map[string]string `json:"x-agent-credential-operations"`
		Paths      map[string]map[string]struct {
			Description string           `json:"description"`
			Security    []map[string]any `json:"security"`
			Capability  string           `json:"x-agent-credential-capability"`
			Parameters  []struct {
				Name     string `json:"name"`
				Required bool   `json:"required"`
				Browser  bool   `json:"x-required-with-browser-session"`
			} `json:"parameters"`
		} `json:"paths"`
	}
	if err := json.Unmarshal(rendered, &served); err != nil {
		t.Fatal(err)
	}
	put, ok := served.Paths[brewfileRevisePattern]["put"]
	if !ok {
		t.Fatal("revise operation is not served")
	}

	// The description names both modes and the mixed-framing refusal, and no
	// longer carries the pre-agent-credential statements.
	for _, wanted := range []string{"Accepts exactly one of two credential modes", "Browser mode", "session and CSRF cookies", "X-CSRF-Token", "Agent mode", "Authorization bearer", "brewfiles.manage", "A request that mixes the two", "is refused with 400", "Idempotency-Key headers are refused"} {
		if !strings.Contains(put.Description, wanted) {
			t.Errorf("served description lacks %q: %s", wanted, put.Description)
		}
	}
	for _, stale := range []string{"bearer credentials alone do not authenticate", "Authorization header is ignored"} {
		if strings.Contains(put.Description, stale) {
			t.Errorf("served description still says %q", stale)
		}
	}

	// Security metadata: a browser alternative and a bearer alternative.
	var browserMode, bearerMode bool
	for _, mode := range put.Security {
		_, cookie := mode["BrowserSessionCookie"]
		_, csrf := mode["BrowserCSRFCookie"]
		_, bearer := mode["APITokenBearer"]
		switch {
		case cookie && csrf && !bearer && len(mode) == 2:
			browserMode = true
		case bearer && !cookie && !csrf && len(mode) == 1:
			bearerMode = true
		}
	}
	if len(put.Security) != 2 || !browserMode || !bearerMode {
		t.Fatalf("served security = %v, want one browser and one bearer alternative", put.Security)
	}
	if put.Capability != string(authz.BrewfilesManage) || served.Operations["PUT "+brewfileRevisePattern] != put.Capability {
		t.Fatalf("served capability = %q, operations entry = %q", put.Capability, served.Operations["PUT "+brewfileRevisePattern])
	}
	for _, parameter := range put.Parameters {
		if parameter.Name == "X-CSRF-Token" && (parameter.Required || !parameter.Browser) {
			t.Fatalf("X-CSRF-Token must be required only with a browser session: %+v", parameter)
		}
	}

	serve := func(request *http.Request) *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	bearerRequest := func() *http.Request {
		request := httptest.NewRequest(http.MethodPut, brewfileRevisePath, strings.NewReader(brewfileReviseBody))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer fixture-brewmdm-bearer")
		return request
	}

	// Browser mode alone is accepted.
	if response := serve(endpointSecretOwnerRequest(http.MethodPut, brewfileRevisePath, brewfileReviseBody)); response.Code != http.StatusOK {
		t.Fatalf("browser mode: HTTP %d %s", response.Code, response.Body.String())
	}
	if len(service.sessions) != 1 || service.sessions[0].AgentGrant != nil || len(admitted) != 0 {
		t.Fatalf("browser mode reached the agent path: %+v admitted=%v", service.sessions, admitted)
	}

	// Agent mode alone is accepted, admitted for exactly the served operation
	// and capability.
	if response := serve(bearerRequest()); response.Code != http.StatusOK {
		t.Fatalf("agent mode: HTTP %d %s", response.Code, response.Body.String())
	}
	if len(service.sessions) != 2 || len(admitted) != 1 || admitted[0] != "PUT "+brewfileRevisePattern {
		t.Fatalf("agent mode: sessions=%d admitted=%v", len(service.sessions), admitted)
	}
	grant := service.sessions[1].AgentGrant
	if grant == nil || string(grant.Capability) != put.Capability || grant.TokenID != tokenID || grant.UseID != useID {
		t.Fatalf("agent grant = %+v, served capability %q", grant, put.Capability)
	}

	// Every mixed framing is refused before admission or the service.
	mixers := map[string]func(*http.Request){
		"session cookie": func(r *http.Request) { r.Header.Add("Cookie", "__Host-brewmdm-session=x") },
		"csrf header":    func(r *http.Request) { r.Header.Set("X-CSRF-Token", "x") },
		"origin":         func(r *http.Request) { r.Header.Set("Origin", endpointTestOrigin) },
		"fetch site":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") },
		"fetch mode":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") },
	}
	for name, mix := range mixers {
		request := bearerRequest()
		mix(request)
		if response := serve(request); response.Code != http.StatusBadRequest {
			t.Errorf("bearer plus %s: HTTP %d, want 400", name, response.Code)
		}
	}
	browserWithBearer := endpointSecretOwnerRequest(http.MethodPut, brewfileRevisePath, brewfileReviseBody)
	browserWithBearer.Header.Set("Authorization", "Bearer fixture-brewmdm-bearer")
	if response := serve(browserWithBearer); response.Code != http.StatusBadRequest {
		t.Errorf("browser plus Authorization: HTTP %d, want 400 (the header is not ignored)", response.Code)
	}
	if len(service.sessions) != 2 || len(admitted) != 1 {
		t.Fatalf("a mixed request reached admission or the service: sessions=%d admitted=%v", len(service.sessions), admitted)
	}

	// The description's last sentence: an Idempotency-Key is refused in either
	// mode, after admission in agent mode, and never reaches the service.
	withKey := bearerRequest()
	withKey.Header.Set("Idempotency-Key", "1234567890abcdef")
	if response := serve(withKey); response.Code != http.StatusBadRequest || len(service.sessions) != 2 {
		t.Fatalf("agent mode with Idempotency-Key: HTTP %d, sessions=%d", response.Code, len(service.sessions))
	}
	browserWithKey := endpointSecretOwnerRequest(http.MethodPut, brewfileRevisePath, brewfileReviseBody)
	browserWithKey.Header.Set("Idempotency-Key", "1234567890abcdef")
	if response := serve(browserWithKey); response.Code != http.StatusBadRequest || len(service.sessions) != 2 {
		t.Fatalf("browser mode with Idempotency-Key: HTTP %d, sessions=%d", response.Code, len(service.sessions))
	}
}
