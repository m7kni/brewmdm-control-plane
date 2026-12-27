package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

type s1cEmailAvailability struct{}

func (s1cEmailAvailability) ReportEmailAvailability(context.Context) (bool, string) {
	return true, ""
}

// Exercise mounted handlers with the actual paired-session store, persisted
// role changes and domain services, not a route-session adapter that decides
// permission in place of the implementation under test.
func TestS1cMountedPresetAuthorityAndFieldFiltering(t *testing.T) {
	t.Parallel()
	f := newFacts2HTTP(t)
	limits := report.Limits{
		MaximumWindowSeconds:          reportlimits.ReportV1MaximumWindowSeconds,
		DefaultWindowSeconds:          reportlimits.ReportV1DefaultWindowSeconds,
		MaximumRowsPerReport:          reportlimits.ReportV1MaximumRowsPerReport,
		MaximumExportBytes:            reportlimits.ReportV1MaximumExportBytes,
		ScheduleCadenceMinimumSeconds: reportlimits.ReportV1ScheduleCadenceMinimumSeconds,
		DefaultScheduleCadenceSeconds: reportlimits.ReportV1DefaultScheduleCadenceSeconds,
		MaximumRecipientsPerSchedule:  reportlimits.ReportV1MaximumRecipientsPerSchedule,
	}
	schedules, err := report.NewScheduleService(f.h.ApplicationPool(), limits, s1cEmailAvailability{})
	if err != nil {
		t.Fatal(err)
	}
	generator, err := report.NewPostgreSQLGenerator(f.h.ApplicationPool(), 1)
	if err != nil {
		t.Fatal(err)
	}
	r := chi.NewRouter()
	if err := mountBrowserSessionRoutesForTest(r, browserSessionRoutesTestConfig{Store: f.store, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	r.Mount("/", f.router(t, 4<<20))
	if err := report.MountHTTPRoutes(r, report.HTTPConfig{Sessions: f.reports, Generator: generator, Limits: limits, Schedules: schedules, ExpectedOrigin: ownerEnrollmentTestOrigin, GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now().UTC(), nil }}); err != nil {
		t.Fatal(err)
	}
	if err := MountOwnerDashboardRoutes(r, OwnerDashboardRoutesConfig{Sessions: f.store, Reads: f.reads, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 4 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE managed_endpoints SET update_ring='broad' WHERE id=$1`, f.endpoint); err != nil {
		t.Fatal(err)
	}
	identity := uuid.New()
	blind := sha256.Sum256([]byte("s1c-email-" + identity.String()))
	// The verified address of the provider identity the person signed in with.
	provider := testdb.EnsureIdentity(f.ctx, t, f.h.ApplicationPool(), f.session.UserID)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO user_email_identities(id,user_id,blind_index_version,blind_index,nonce,ciphertext,tag,state,source,oidc_identity_id,created_at) VALUES($1,$2,1,$3,$4,$5,$6,'verified','oidc',$7,clock_timestamp())`, identity, f.session.UserID, blind[:], make([]byte, 12), []byte("constructed-ciphertext"), make([]byte, 16), provider); err != nil {
		t.Fatal(err)
	}
	input := report.ScheduleInput{Types: []report.Type{report.SoftwareInventory}, WindowSeconds: limits.DefaultWindowSeconds, CadenceSeconds: limits.DefaultScheduleCadenceSeconds, RecipientEmailIdentityIDs: []string{identity.String()}}
	body, err := json.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		role                    string
		readStatus, writeStatus int
		ring                    bool
	}{
		{"owner", 200, 200, true}, {"admin", 200, 200, true}, {"operator", 401, 403, false}, {"auditor", 200, 403, true},
	} {
		t.Run(tc.role, func(t *testing.T) {
			if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, f.session.UserID, tc.role); err != nil {
				t.Fatal(err)
			}
			projection := f.request(t, r, http.MethodGet, "/api/v1/session", "")
			var session struct {
				Role         authz.Role         `json:"role"`
				Capabilities []authz.Capability `json:"capabilities"`
			}
			if projection.Code != http.StatusOK || json.Unmarshal(projection.Body.Bytes(), &session) != nil || session.Role != authz.Role(tc.role) {
				t.Fatalf("persisted session projection: %d %s", projection.Code, projection.Body.String())
			}
			canEditTerms := false
			for _, capability := range session.Capabilities {
				if capability == "policy.terms.manage" || capability == authz.ManageAuthenticators {
					t.Fatalf("ordinary session projects retired/recovery capability %q", capability)
				}
				canEditTerms = canEditTerms || capability == authz.PolicyActivate
			}
			if canEditTerms != (tc.role == "owner" || tc.role == "admin") {
				t.Fatalf("%s terms edit visibility drifted", tc.role)
			}
			for _, path := range []string{"/api/v1/reports", "/api/v1/report-schedules", "/api/v1/report-schedules/next-run?scheduleKind=weekly&localTime=09:00&localWeekday=1&timeZone=Europe/London"} {
				response := f.request(t, r, http.MethodGet, path, "")
				if response.Code != tc.readStatus {
					t.Fatalf("GET %s: %d %s", path, response.Code, response.Body.String())
				}
			}
			request := httptest.NewRequest(http.MethodPost, "/api/v1/report-schedules", bytes.NewReader(body)).WithContext(f.ctx)
			request.AddCookie(testBrowserSessionCookie(browserauth.BrowserAuthGeneralSessionTokenBytes, 0x41))
			request.AddCookie(testBrowserCSRFCookie(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
			request.Header.Set("X-CSRF-Token", testBrowserHeader(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes, 0x42))
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", "s1c-mounted-schedule-"+tc.role)
			response := httptest.NewRecorder()
			r.ServeHTTP(response, request)
			if response.Code != tc.writeStatus {
				t.Fatalf("POST schedule: %d %s", response.Code, response.Body.String())
			}
			// The domain must independently refuse a captured session after a
			// persisted role change, even without the outer HTTP capability gate.
			_, err := schedules.Create(f.ctx, f.session.UserID, f.session.ID, "s1c-domain-schedule-"+tc.role, input)
			if tc.writeStatus == 200 && err != nil || tc.writeStatus != 200 && !errors.Is(err, report.ErrForbidden) {
				t.Fatalf("domain Create: %v", err)
			}
			for _, path := range []string{"/api/v1/devices", "/api/v1/devices/" + f.endpoint.String()} {
				response := f.request(t, r, http.MethodGet, path, "")
				if response.Code != 200 {
					t.Fatalf("GET %s: %d %s", path, response.Code, response.Body.String())
				}
				var row map[string]json.RawMessage
				if path == "/api/v1/devices" {
					var page struct {
						Items []map[string]json.RawMessage `json:"items"`
					}
					if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
						t.Fatalf("device page: %v %s", err, response.Body.String())
					}
					row = page.Items[0]
				} else if err := json.Unmarshal(response.Body.Bytes(), &row); err != nil {
					t.Fatal(err)
				}
				if got := string(row["updateRing"]); tc.ring && got != `"broad"` || !tc.ring && got != "" {
					t.Fatalf("%s ring projection: %s", path, got)
				}
			}
			// A list filter discloses what the dashboard tile it drills into
			// does, so the operator, whose tile is withheld below, is refused it.
			wantFilter := http.StatusOK
			if !tc.ring {
				wantFilter = http.StatusForbidden
			}
			for _, filter := range []string{"agentReleaseMismatch=true", "ring=broad"} {
				response := f.request(t, r, http.MethodGet, "/api/v1/devices?"+filter, "")
				if response.Code != wantFilter {
					t.Fatalf("devices with %s: %d %s, want %d", filter, response.Code, response.Body.String(), wantFilter)
				}
			}
			response = f.request(t, r, http.MethodGet, "/api/v1/dashboard", "")
			if response.Code != 200 {
				t.Fatalf("dashboard: %d %s", response.Code, response.Body.String())
			}
			var dashboard map[string]json.RawMessage
			if err := json.Unmarshal(response.Body.Bytes(), &dashboard); err != nil {
				t.Fatal(err)
			}
			_, present := dashboard["agentReleaseMismatch"]
			if present != tc.ring {
				t.Fatalf("endpoint-update dashboard field visible=%t", present)
			}
		})
	}
	var count int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM report_schedules`).Scan(&count); err != nil || count != 4 {
		t.Fatalf("committed schedules=%d err=%v; refused roles must not write", count, err)
	}
}
