package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
)

// outcomeLatestService answers View and Set as the plain stub does and
// Resolve with a result it was given, so the route's encoding of per-cohort
// outcomes is tested without a database.
type outcomeLatestService struct {
	updateLatestRouteService
	result softwareupdate.LatestResolveResult
}

func (s *outcomeLatestService) Resolve(context.Context, auth.Session, softwareupdate.LatestResolveRequest) (softwareupdate.LatestResolveResult, error) {
	return s.result, nil
}

// A late loss of authority commits one cohort and refuses the other. The route
// returns 200 with each cohort's own outcome: the refusal never replaces the
// cohort that committed, and a refused cohort never reads as committed.
func TestUpdateLatestResolveReportsEachCohortOutcome(t *testing.T) {
	t.Parallel()
	committed := softwareupdate.RoleLatestResolution{Role: "laptop", Resolution: softwareupdate.LatestResolution{State: softwareupdate.LatestResolved}, Groups: []softwareupdate.LatestGroup{}, HeldDevices: []softwareupdate.LatestHeldDevice{}}
	refused := softwareupdate.RoleLatestResolution{Role: "server", Resolution: softwareupdate.LatestResolution{State: softwareupdate.LatestUnresolved, Reason: "this cohort could not be re-resolved"}, Groups: []softwareupdate.LatestGroup{}, HeldDevices: []softwareupdate.LatestHeldDevice{}, Error: "the session is no longer permitted to re-resolve this cohort"}
	service := &outcomeLatestService{result: softwareupdate.LatestResolveResult{
		AsOf: time.Date(2026, 10, 30, 0, 0, 0, 0, time.UTC), Catalogue: softwareupdate.CatalogueState{State: "current"},
		Roles: []softwareupdate.LatestCohortResult{
			{RoleLatestResolution: committed, Outcome: softwareupdate.LatestOutcomeCommitted},
			{RoleLatestResolution: refused, Outcome: softwareupdate.LatestOutcomeRefused},
		},
	}}
	router := chi.NewRouter()
	user, session := uuid.NewString(), uuid.NewString()
	if err := MountMDMUpdateLatestRoutes(router, MDMUpdateLatestRoutesConfig{
		ExpectedOrigin: ownerEnrollmentTestOrigin, Service: service,
		Sessions: ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
			return auth.Session{ID: session, UserID: user, Scope: auth.GeneralSession}, nil
		}),
	}); err != nil {
		t.Fatal(err)
	}
	request := updateLatestRequest(http.MethodPost, mdmUpdateLatestResolvePath, `{"acknowledgements":{}}`, true)
	request.Header.Set("Idempotency-Key", updateLatestKey)
	response := updateLatestServe(router, request)
	if response.Code != http.StatusOK {
		t.Fatalf("a mixed result is not a refusal: %d %s", response.Code, response.Body.String())
	}
	var body struct {
		Roles []struct {
			Role    string `json:"role"`
			Outcome string `json:"outcome"`
			Error   string `json:"error"`
		} `json:"roles"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || len(body.Roles) != 2 {
		t.Fatalf("body = %s (%v)", response.Body.String(), err)
	}
	if got := body.Roles[0]; got.Role != "laptop" || got.Outcome != "committed" || got.Error != "" {
		t.Fatalf("committed cohort = %+v", got)
	}
	if got := body.Roles[1]; got.Role != "server" || got.Outcome != "refused" || got.Error == "" {
		t.Fatalf("refused cohort = %+v", got)
	}
}

func TestUpdateLatestOpenAPIPublishesCohortOutcomesAndTheByteBoundOfTheReason(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	addMDMUpdateLatestOpenAPI(document, limits)
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	cohort := schemas["MDMUpdateLatestResolveCohort"].(map[string]any)
	outcome := cohort["properties"].(map[string]any)["outcome"].(map[string]any)
	if values, ok := outcome["enum"].([]string); !ok || len(values) != 2 || values[0] != "committed" || values[1] != "refused" {
		t.Fatalf("outcome enum = %v", outcome["enum"])
	}
	required, _ := cohort["required"].([]string)
	found := false
	for _, name := range required {
		found = found || name == "outcome"
	}
	if !found {
		t.Fatalf("outcome is not required: %v", required)
	}
	cohortLimits, err := adminapi.CohortLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	reason := schemas["MDMUpdateLatestAcknowledgement"].(map[string]any)["properties"].(map[string]any)["reason"].(map[string]any)
	description, _ := reason["description"].(string)
	if reason["maxLength"] != cohortLimits.ReasonUTF8Bytes || !strings.Contains(description, "encoded bytes") || !strings.Contains(description, "upper bound on characters") {
		t.Fatalf("the reason bound does not say it is bytes, with maxLength only an upper bound on characters: %v", reason)
	}
}

// The route hands the validated Idempotency-Key to the service, which replays
// by it; a key reused for another request comes back as the conflict it is.
func TestUpdateLatestResolvePassesTheIdempotencyKeyAndMapsAKeyReuseToAConflict(t *testing.T) {
	t.Parallel()
	service := &updateLatestRouteService{}
	router := updateLatestRouter(t, service)
	request := updateLatestRequest(http.MethodPost, mdmUpdateLatestResolvePath, `{"acknowledgements":{}}`, true)
	request.Header.Set("Idempotency-Key", updateLatestKey)
	if response := updateLatestServe(router, request); response.Code != http.StatusOK || len(service.resolves) != 1 || service.resolves[0].Key != updateLatestKey {
		t.Fatalf("the key did not reach the service: %d %+v", response.Code, service.resolves)
	}
	reused := &updateLatestRouteService{err: fmt.Errorf("%w: the Idempotency-Key was already used for a different request", softwareupdate.ErrLatestConflict)}
	request = updateLatestRequest(http.MethodPost, mdmUpdateLatestResolvePath, `{"acknowledgements":{}}`, true)
	request.Header.Set("Idempotency-Key", updateLatestKey)
	if response := updateLatestServe(updateLatestRouter(t, reused), request); response.Code != http.StatusConflict {
		t.Fatalf("a reused key = %d %s", response.Code, response.Body.String())
	}
}

// The Idempotency-Key documentation says what a 503 means: it can follow
// cohorts that already committed, so it is not a promise that nothing happened.
func TestUpdateLatestOpenAPIKeyDescriptionSaysAServiceFailureCanFollowCommittedCohorts(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	addMDMUpdateLatestOpenAPI(document, limits)
	post := document["paths"].(map[string]any)[mdmUpdateLatestResolvePath].(map[string]any)["post"].(map[string]any)
	for _, parameter := range post["parameters"].([]map[string]any) {
		if parameter["name"] != "Idempotency-Key" {
			continue
		}
		description, _ := parameter["description"].(string)
		for _, want := range []string{"503 can follow cohorts that already committed", "retry with the same key", "disconnects mid-call"} {
			if !strings.Contains(description, want) {
				t.Fatalf("the Idempotency-Key description lacks %q: %s", want, description)
			}
		}
		if strings.Contains(description, "(400, 401, 403, 409, 503) stores nothing") {
			t.Fatal("the description still says a 503 stores nothing")
		}
		return
	}
	t.Fatal("no Idempotency-Key parameter on the POST")
}
