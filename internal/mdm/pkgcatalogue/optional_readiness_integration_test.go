package pkgcatalogue_test

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

func TestOptionalPackageSystemViewReadiness(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	selected := f.mac(t, 8191)
	withoutDDM := f.mac(t, 8191)
	f.setOptionalMacVersion(t, withoutDDM, "26.4")
	pool := f.h.ApplicationPool()
	engine := declarative.NewPostgresEngine(pool, false)
	device := f.optionalDevice(t, engine, selected)
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), credentials.CSRFToken...))
	f.exec(t, `UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, f.auditor.ID, token[:], csrf[:])
	encode := base64.RawURLEncoding.EncodeToString
	csrfCookie := encode(credentials.CSRFToken)
	const origin = "https://console.example.test"
	router := chi.NewRouter()
	if err := httpapi.MountMDMPackageCatalogueRoutes(router, httpapi.MDMPackageCatalogueRoutesConfig{
		Sessions: auth.NewStore(pool), Service: f.service, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/package-catalogue/items/" + f.item.String() + "/self-service-offers"
	probe := "?systemViewEnrolmentId=" + selected.String()
	get := func(query string, pairedCSRF bool, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(f.ctx, http.MethodGet, path+query, nil)
		req.Header.Set("Cookie", "__Host-brewmdm-session="+encode(credentials.SessionToken)+"; __Host-brewmdm-csrf="+csrfCookie)
		if pairedCSRF {
			req.Header.Set("X-CSRF-Token", csrfCookie)
		}
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != want {
			t.Fatalf("GET offers %s: %d %s; want %d", query, response.Code, response.Body, want)
		}
		return response
	}
	wantApp := "not-configured"
	assertReadiness := func(query, eligibility string) {
		t.Helper()
		response := get(query, true, http.StatusOK)
		var offers struct {
			Items     []json.RawMessage `json:"items"`
			Readiness *struct {
				TargetEligibility string `json:"targetEligibility"`
				ManagementApp     string `json:"managementApp"`
			} `json:"systemViewReadiness"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &offers); err != nil || len(offers.Items) != 0 {
			t.Fatalf("invalid empty offer list %s: %v", response.Body, err)
		}
		if eligibility == "" {
			if offers.Readiness != nil {
				t.Fatal("unqualified offer list includes a target assessment")
			}
			return
		}
		if offers.Readiness == nil || offers.Readiness.TargetEligibility != eligibility || offers.Readiness.ManagementApp != wantApp {
			t.Fatalf("want target %s and management app %s, got %s", eligibility, wantApp, response.Body)
		}
	}
	const commandCount = `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`
	const declarationCount = `SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$1`
	commands, declarations := f.count(t, commandCount, selected), f.count(t, declarationCount, selected)
	unchanged := func() {
		t.Helper()
		if got := f.count(t, commandCount, selected); got != commands {
			t.Fatalf("readiness changed the queue: before=%d, after=%d", commands, got)
		}
		if got := f.count(t, declarationCount, selected); got != declarations {
			t.Fatalf("readiness changed declaration assignments: before=%d, after=%d", declarations, got)
		}
	}
	assertReadiness("", "")
	assertReadiness(probe, "eligible")

	// Name a management app in Settings, then report managed apps from the
	// selected Mac. Constructed from the pinned app.managed.list schema. Only the
	// named app in the managed state counts as installed.
	const managementApp = "com.example.selfservice"
	f.exec(t, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES('mdm.managementApp.bundleId',to_jsonb($1::text),1,$2,$3,clock_timestamp())`, managementApp, f.owner.UserID, f.owner.ID)
	wantApp = "not-reported"
	assertReadiness(probe, "eligible")
	unchanged()
	// The typed managed app list is stored only while status subscriptions are on.
	reporter := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	reportApps := func(apps string) {
		t.Helper()
		report := device
		report.Data = []byte(`{"StatusItems":{"app.managed.list":` + apps + `},"Errors":[]}`)
		if _, err := reporter.Serve(f.ctx, report); err != nil {
			t.Fatalf("report managed apps: %v", err)
		}
	}
	reportApps(`[{"identifier":"com.example.other","state":"managed"},{"identifier":"` + managementApp + `","state":"optional"}]`)
	assertReadiness(probe, "eligible")
	reportApps(`[{"identifier":"` + managementApp + `","state":"managed"}]`)
	// A device report may change the queue; a readiness read never does.
	commands, declarations = f.count(t, commandCount, selected), f.count(t, declarationCount, selected)
	wantApp = "installed"
	assertReadiness(probe, "eligible")
	wantApp = "not-reported"
	assertReadiness("?systemViewEnrolmentId="+withoutDDM.String(), "declaration-unavailable")
	wantApp = "installed"
	f.setOptionalMacVersion(t, selected, "26.3")
	assertReadiness(probe, "system-view-unsupported")
	f.setOptionalMacVersion(t, selected, "26.4")
	const setGeneration = `UPDATE mdm_devices SET authentication_generation=$2
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`
	f.exec(t, setGeneration, selected, uuid.New())
	wantApp = "not-reported"
	assertReadiness(probe, "declaration-unavailable")
	f.exec(t, setGeneration, selected, nil)
	assertReadiness(probe, "declaration-unavailable")
	get(probe, false, http.StatusUnauthorized)
	get("?systemViewEnrolmentId="+uuid.NewString(), true, http.StatusNotFound)
	get("?systemViewEnrolmentId="+uuid.Nil.String(), true, http.StatusBadRequest)
	get(probe+"&systemViewEnrolmentId="+selected.String(), true, http.StatusBadRequest)
	get(probe+"&unexpected=%zz", true, http.StatusBadRequest)
	assertReadiness("", "")
	unchanged()
}
