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
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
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
	seedCohortHTTPDevice(t, f, "agent-route-device")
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

func seedCohortHTTPDevice(t *testing.T, f agentRouteFixture, channel string) uuid.UUID {
	t.Helper()
	pool, ctx := f.h.ApplicationPool(), f.ctx
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Bind the already-produced signed query fixture identity to a classified
	// issuance; the test does not replace authentication with a session stub.
	certificate := []byte("cohort route synthetic certificate " + channel)
	cert := sha256.Sum256(certificate)
	challenge := sha256.Sum256([]byte("cohort route challenge " + channel))
	issuance := uuid.New()
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at)VALUES($1,clock_timestamp()+interval '1 hour')`, challenge[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask)VALUES($1,8191)`, challenge[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id)VALUES($1,$2,clock_timestamp()+interval '1 year',$3)`, cert[:], certificate, channel)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256)VALUES($1,$2)`, cert[:], challenge[:])
	exec(`DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1`, channel)
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, cert[:])
	exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,$7::timestamptz,$7::timestamptz+interval '15 minutes')`, issuance, challenge[:], f.session.UserID, uuid.New(), uuid.New(), uuid.New(), time.Now().UTC())
	if err := cohort.AnnotateProfileRole(ctx, pool, f.session, issuance, "server"); err != nil {
		t.Fatal(err)
	}
	endpoint, observation := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(observation.String()))
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,$3,'test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, f.session.UserID, "HTTP cohort Mac "+channel)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:])
	collected := time.Now().UTC().Add(-time.Minute)
	exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$3,$4,'{"operatingSystem":{"version":"26.0"}}')`, observation, endpoint, collected, digest[:])
	exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$3)`, endpoint, observation, collected)
	return endpoint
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
	f, _, _, declaration, call := cohortHTTPFixture(t)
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
	var wantRevision string
	if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, declaration).Scan(&wantRevision); err != nil {
		t.Fatal(err)
	}
	var revision struct {
		ID string `json:"sourceRevisionId"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &revision); err != nil || revision.ID != wantRevision {
		t.Fatalf("declaration preview revision %q, want %q: %v", revision.ID, wantRevision, err)
	}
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
	var choices struct {
		Sources []struct {
			ID        string    `json:"id"`
			Revision  string    `json:"revisionId"`
			UpdatedAt time.Time `json:"updatedAt"`
		} `json:"sources"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &choices); err != nil || len(choices.Sources) != 1 || choices.Sources[0].ID != declaration.String() || choices.Sources[0].Revision != wantRevision || choices.Sources[0].UpdatedAt.IsZero() {
		t.Fatalf("source choice does not identify the current declaration revision: %+v, %v", choices, err)
	}
	// Keep a server-shaped receipt for browser fixtures; no credential is emitted.
	t.Logf("real owner HTTP accepted publication: included=%d materialised=%d observed=%d", preview.Counts.Included, publication.Materialised, publication.Observed)
	if response = call(http.MethodGet, fmt.Sprintf("/api/v1/mdm/cohorts/publications/%s", publication.ID), nil, false); response.Code != 401 {
		t.Fatalf("unauthenticated read=%d", response.Code)
	}
}

func TestMountedConfigurationRolloutStartsAndReportsCanaryFailure(t *testing.T) {
	t.Parallel()
	f, service, _, declaration, call := cohortHTTPFixture(t)
	ctx, pool := f.ctx, f.h.ApplicationPool()
	channel := "rollout-expansion-" + uuid.NewString()
	expansion, generation := uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
		VALUES($1,'macos','Mac','macOS','27.0',$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)
		VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, expansion, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, expansion)
	seedCohortHTTPDevice(t, f, channel)

	var canary, endpoint uuid.UUID
	err := pool.QueryRow(ctx, `SELECT e.id,c.agent_device_id FROM mdm_enrolments e
		JOIN mdm_agent_device_correlations c USING(device_channel_id) WHERE e.device_channel_id='agent-route-device'`).Scan(&canary, &endpoint)
	if err != nil {
		t.Fatal(err)
	}
	groupsService := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
	digest := sha256.Sum256([]byte("mounted rollout canary"))
	group, err := groupsService.Create(ctx, groups.CreateInput{UserID: f.session.UserID, SessionID: f.session.ID,
		Name: "Mounted canary", EndpointIDs: []string{endpoint.String()}, IdempotencyDigest: digest[:], RequestFingerprint: digest[:]})
	if err != nil {
		t.Fatal(err)
	}
	var pilot, final cohort.Preview
	preview := func(includes, excludes []string, target *cohort.Preview) {
		t.Helper()
		input := cohort.Request{Workloads: []cohort.Proposal{{Workload: cohort.Workload{
			ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, IncludeGroups: includes, ExcludeGroups: excludes,
		}, SourceID: declaration.String()}}}
		response := call(http.MethodPost, "/api/v1/mdm/cohorts/previews", input, true)
		if err := json.Unmarshal(response.Body.Bytes(), target); response.Code != 200 || err != nil || !target.Publishable || target.Counts.Included != 1 {
			t.Fatalf("preview HTTP %d: %v; included=%d publishable=%t", response.Code, err, target.Counts.Included, target.Publishable)
		}
	}
	preview([]string{group.Group.ID}, nil, &pilot)
	preview([]string{groups.AllMacOSDevices}, []string{group.Group.ID}, &final)
	const path = "/api/v1/mdm/configuration-rollouts"
	input := cohort.RolloutStart{PilotPreviewID: pilot.ID, FinalPreviewID: final.ID, WaitMinutes: 1, Progression: "approval"}
	if response := call(http.MethodPost, path, input, false); response.Code != 401 {
		t.Fatalf("anonymous start HTTP %d", response.Code)
	}
	var rollout cohort.Rollout
	response := call(http.MethodPost, path, input, true)
	if err := json.Unmarshal(response.Body.Bytes(), &rollout); response.Code != 200 || err != nil || rollout.Status != "monitoring" {
		t.Fatalf("start HTTP %d: %v, status %s", response.Code, err, rollout.Status)
	}
	if response := call(http.MethodPost, path+"/"+rollout.ID+"/approve", struct{}{}, true); response.Code != 409 {
		t.Fatalf("early approval HTTP %d", response.Code)
	}
	// An existing native right is lost after approval. The actual reconciliation
	// adapter records a blocked canary and the mounted late read lists the halt.
	exec(`DELETE FROM mdm_issued_access_rights WHERE enrolment_id=$1`, canary)
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	response = call(http.MethodGet, path+"?status=halted", nil, true)
	var page cohort.RolloutPage
	if err := json.Unmarshal(response.Body.Bytes(), &page); response.Code != 200 || err != nil ||
		page.HaltedCount != 1 || len(page.Items) != 1 || page.Items[0].HaltReason != "failure-rate" {
		t.Fatalf("halted HTTP %d count %d: %v", response.Code, page.HaltedCount, err)
	}
	response = call(http.MethodGet, path+"/"+rollout.ID, nil, true)
	var view cohort.RolloutView
	if err := json.Unmarshal(response.Body.Bytes(), &view); response.Code != 200 || err != nil ||
		len(view.Targets) != 2 || view.Targets[0].Status != "failed" || view.Targets[1].Status != "waiting" ||
		view.FinalPublicationID != "" {
		t.Fatalf("read progress HTTP %d targets %d: %v", response.Code, len(view.Targets), err)
	}
}
