package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func cohortHTTPFixture(t *testing.T) (agentRouteFixture, *cohort.Service, *declarative.PostgresEngine, uuid.UUID, func(string, string, any, bool) *httptest.ResponseRecorder) {
	t.Helper()
	f := newAgentRouteFixture(t, "owner")
	ctx := f.ctx
	pool := f.h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Bind the already-produced signed query fixture identity to a classified
	// issuance; the test does not replace authentication with a session stub.
	certificate := []byte("cohort route synthetic certificate")
	cert := sha256.Sum256(certificate)
	challenge := sha256.Sum256([]byte("cohort route challenge"))
	issuance := uuid.New()
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at)VALUES($1,clock_timestamp()+interval '1 hour')`, challenge[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask)VALUES($1,8191)`, challenge[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id)VALUES($1,$2,clock_timestamp()+interval '1 year','agent-route-device')`, cert[:], certificate)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256)VALUES($1,$2)`, cert[:], challenge[:])
	exec(`DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id='agent-route-device'`)
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES('agent-route-device',$1)`, cert[:])
	exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,$7::timestamptz,$7::timestamptz+interval '15 minutes')`, issuance, challenge[:], f.session.UserID, uuid.New(), uuid.New(), uuid.New(), time.Now().UTC())
	if err := cohort.AnnotateProfileRole(ctx, pool, f.session, issuance, "server"); err != nil {
		t.Fatal(err)
	}
	endpoint, observation := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(observation.String()))
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,'HTTP cohort Mac','test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, f.session.UserID)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,'agent-route-device',$2,'verified','verified','{}',$3,clock_timestamp())`, uuid.New(), endpoint, digest[:])
	collected := time.Now().UTC().Add(-time.Minute)
	exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$3,$4,'{"operatingSystem":{"version":"26.0"}}')`, observation, endpoint, collected, digest[:])
	exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$3)`, endpoint, observation, collected)
	engine := declarative.NewPostgresEngine(pool, false)
	declaration, sourceRevision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'activation','com.apple.activation.simple','com.example.cohort-http')`, declaration)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,'{"StandardConfigurations":[]}')`, sourceRevision, declaration)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, declaration, sourceRevision)
	var err error
	service, err := cohort.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	service.WithMaterializer(cohort.Materializer{Declarations: engine})
	return f, service, engine, declaration, cohortHTTPCaller(t, f, service)
}

func cohortHTTPCaller(t *testing.T, f agentRouteFixture, service *cohort.Service) func(string, string, any, bool) *httptest.ResponseRecorder {
	t.Helper()
	pool := f.h.ApplicationPool()
	router := chi.NewRouter()
	if err := httpapi.MountMDMCohortRoutes(router, httpapi.MDMCohortRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path string, body any, credentials bool) *httptest.ResponseRecorder {
		t.Helper()
		var raw []byte
		if body != nil {
			raw, _ = json.Marshal(body)
		}
		request := httptest.NewRequest(method, path, bytes.NewReader(raw))
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Idempotency-Key", uuid.NewString())
		}
		if credentials {
			csrf := base64.RawURLEncoding.EncodeToString(f.csrf)
			request.Header.Set("Cookie", "__Host-brewmdm-session="+base64.RawURLEncoding.EncodeToString(f.token)+"; __Host-brewmdm-csrf="+csrf)
			request.Header.Set("X-CSRF-Token", csrf)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	return call
}

func TestCohortAuthenticatedHTTPPreviewPublishAndReconcile(t *testing.T) {
	t.Parallel()
	_, _, _, declaration, call := cohortHTTPFixture(t)
	var err error
	capture := func(name string, response *httptest.ResponseRecorder) {
		t.Helper()
		directory := os.Getenv("BREWMDM_COHORT_FIXTURE_DIR")
		if directory == "" {
			return
		}
		if !filepath.IsAbs(directory) || !json.Valid(response.Body.Bytes()) {
			t.Fatal("invalid fixture output")
		}
		// #nosec G703 -- opt-in test destination is an explicitly supplied absolute directory; filenames are fixed constants and bodies exclude browser credentials.
		if err := os.WriteFile(filepath.Join(directory, name), response.Body.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	proposal := cohort.Request{Workloads: []cohort.Proposal{{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}}}
	if response := call(http.MethodPost, "/api/v1/mdm/cohorts/previews", proposal, false); response.Code != 401 {
		t.Fatalf("unauthenticated=%d body=%s", response.Code, response.Body.String())
	}
	response := call(http.MethodPost, "/api/v1/mdm/cohorts/previews", proposal, true)
	if response.Code != 200 {
		t.Fatalf("preview=%d body=%s", response.Code, response.Body.String())
	}
	capture("preview.fixture.json", response)
	var preview cohort.Preview
	if err = json.Unmarshal(response.Body.Bytes(), &preview); err != nil || !preview.Publishable || preview.Counts.Included != 1 {
		t.Fatalf("preview=%+v err=%v", preview, err)
	}
	response = call(http.MethodGet, "/api/v1/mdm/cohorts/previews/"+preview.ID, nil, true)
	if response.Code != 200 {
		t.Fatalf("page=%d body=%s", response.Code, response.Body.String())
	}
	capture("page.fixture.json", response)
	var page cohort.Page
	if err = json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 || page.Items[0].Delta != cohort.Add {
		t.Fatalf("page=%+v err=%v", page, err)
	}
	response = call(http.MethodPost, "/api/v1/mdm/cohorts/previews/"+preview.ID+"/publish", map[string]string{"overrideReason": ""}, true)
	if response.Code != 200 {
		t.Fatalf("publish=%d body=%s", response.Code, response.Body.String())
	}
	capture("accepted.fixture.json", response)
	var publication cohort.Publication
	if err = json.Unmarshal(response.Body.Bytes(), &publication); err != nil {
		t.Fatal(err)
	}
	response = call(http.MethodPost, "/api/v1/mdm/cohorts/publications/"+publication.ID+"/reconcile", map[string]string{}, true)
	if response.Code != 200 {
		t.Fatalf("reconcile=%d body=%s", response.Code, response.Body.String())
	}
	if err = json.Unmarshal(response.Body.Bytes(), &publication); err != nil || publication.Materialised != 1 || publication.Observed != 0 || publication.ObservationUnknown != 1 {
		t.Fatalf("publication=%+v err=%v", publication, err)
	}
	capture("reconciled.fixture.json", response)
	response = call(http.MethodGet, "/api/v1/mdm/cohorts/publications/"+publication.ID+"/targets", nil, true)
	if response.Code != 200 {
		t.Fatalf("publication target page=%d body=%s", response.Code, response.Body.String())
	}
	capture("publication-page.fixture.json", response)

	response = call(http.MethodGet, "/api/v1/mdm/cohorts/sources", nil, true)
	if response.Code != 200 {
		t.Fatalf("sources=%d body=%s", response.Code, response.Body.String())
	}
	capture("choices.fixture.json", response)
	// Keep a server-shaped receipt for browser fixtures; no credential is emitted.
	t.Logf("real owner HTTP accepted publication: included=%d materialised=%d observed=%d", preview.Counts.Included, publication.Materialised, publication.Observed)
	if response = call(http.MethodGet, fmt.Sprintf("/api/v1/mdm/cohorts/publications/%s", publication.ID), nil, false); response.Code != 401 {
		t.Fatalf("unauthenticated read=%d", response.Code)
	}
}
