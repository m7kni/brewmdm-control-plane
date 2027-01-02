package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestCohortHTTPProfilePreviewRequiresIssuedInstallRight(t *testing.T) {
	t.Parallel()
	ctx, h := t.Context(), startMDMDeclarationSyncHarness(t)
	owner, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	bindPushStatusBrowser(ctx, t, h, owner)
	f := agentRouteFixture{ctx: ctx, h: h, session: owner}
	// Keep the current and issued profile masks in agreement for both Macs.
	// Only the Apple AllowInstallationRemoval bit (0x0002) differs.
	granted := cohortHTTPMacTarget(t, f, 8191)
	ungranted := cohortHTTPMacTarget(t, f, 8191&^0x0002)

	pool := h.ApplicationPool()
	validator, err := profiles.NewValidator(len(layerHTTPProfile))
	if err != nil {
		t.Fatal(err)
	}
	profile, err := validator.ValidateForLayer([]byte(layerHTTPProfile))
	if err != nil {
		t.Fatal(err)
	}
	profileID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes); err != nil {
		t.Fatal(err)
	}
	service, err := cohort.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	service.WithMaterializer(cohort.Materializer{Profiles: layercompose.NewAuthoring(pool, validator, nil)})
	router := chi.NewRouter()
	if err := httpapi.MountMDMCohortRoutes(router, httpapi.MDMCohortRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}

	workload := cohort.Workload{ID: uuid.NewString(), Kind: cohort.ProfileWorkload, Roles: []string{"server"}}
	body, err := json.Marshal(cohort.Request{Workloads: []cohort.Proposal{{Workload: workload, SourceID: profileID.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/mdm/cohorts/previews"
	response := layerHTTPWrite(t, router, http.MethodPost, path, string(body), uuid.NewString(), true)
	var preview cohort.Preview
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &preview) != nil {
		t.Fatalf("preview HTTP %d: %s", response.Code, response.Body.String())
	}
	var revision struct {
		ID string `json:"sourceRevisionId"`
	}
	if err = json.Unmarshal(response.Body.Bytes(), &revision); err != nil || revision.ID != profileID.String() {
		t.Fatalf("profile preview revision %q, want %q: %v", revision.ID, profileID, err)
	}
	request := httptest.NewRequest(http.MethodGet, path+"/"+preview.ID, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addOnboardingBrowserCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	var page cohort.Page
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != 2 {
		t.Fatalf("preview page HTTP %d: %s", response.Code, response.Body.String())
	}

	byEnrolment := make(map[string]cohort.Decision, len(page.Items))
	for _, item := range page.Items {
		if item.WorkloadID != workload.ID {
			t.Fatalf("unexpected preview workload %q", item.WorkloadID)
		}
		byEnrolment[item.EnrolmentID] = item
	}
	if item := byEnrolment[granted.String()]; item.Class != cohort.Included || item.Delta != cohort.Add || item.DesiredRevision == "" {
		t.Fatalf("Mac with the issued install right: class=%q delta=%q reasons=%+v", item.Class, item.Delta, item.Reasons)
	}
	item := byEnrolment[ungranted.String()]
	if item.Class != cohort.Unknown || item.Delta != cohort.Unchanged || item.DesiredRevision != "" {
		t.Fatalf("Mac without the issued install right: class=%q delta=%q, want unknown and unchanged", item.Class, item.Delta)
	}
	if !slices.ContainsFunc(item.Reasons, func(reason cohort.Reason) bool {
		return reason.Code == "workload-target-unavailable" && reason.SourceID == workload.ID && strings.Contains(reason.Detail, "install configuration profiles")
	}) {
		t.Fatalf("missing target-unavailable reason for the workload: %+v", item.Reasons)
	}
	if preview.Publishable || preview.Counts.Included != 1 || preview.Counts.Unknown != 1 {
		t.Fatalf("preview summary: publishable=%t counts=%+v", preview.Publishable, preview.Counts)
	}
	var deliveryEffects bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_commands) OR EXISTS(SELECT 1 FROM mdm_enrolment_queue) OR EXISTS(SELECT 1 FROM mdm_cohort_outbox)`).Scan(&deliveryEffects); err != nil || deliveryEffects {
		t.Fatalf("preview delivery effects=%t err=%v", deliveryEffects, err)
	}
}
