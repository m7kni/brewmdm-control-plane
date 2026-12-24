package filevault_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

func TestFileVaultKeysStayOutOfEnrolmentReadAndComplianceExport(t *testing.T) {
	t.Parallel()
	// Both values are inert fixture sentinels. Only the real CMS ingest paths
	// see them: nothing is seeded into ordinary inventory or export fields.
	const escrowed, rotated = "5A5A-6B6B-7C7C-8D8D-9E9E-0F0F", "1A2B-3C4D-5E6F-7A8B-9C0D-1E2F"
	rig := newProvRig(t)
	rig.authenticate(rig.newIdentity())
	rig.securityInfo(true, rig.cms(escrowed))
	rig.rotate(rotated)
	rig.securityInfo(true, rig.cms(rotated))
	requireStamp(t, "rotation confirmation", rig.current().rotation, rig.generation())

	const origin = "https://console.example.test"
	pool := rig.h.ApplicationPool()
	sessions := auth.NewStore(pool)
	reader, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	reportSessions, err := httpapi.NewReportBrowserSessions(sessions, pool)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := export.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: reader, ExpectedOrigin: origin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if err := export.MountHTTPRoutes(router, export.HTTPConfig{Sessions: reportSessions, Service: exports, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body string, wantStatus int) []byte {
		t.Helper()
		r := httptest.NewRequestWithContext(rig.ctx, method, path, strings.NewReader(body))
		csrf := base64.RawURLEncoding.EncodeToString(rig.csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(rig.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Origin", origin)
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "cors")
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Idempotency-Key", "fixture-filevault-export")
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		for _, key := range []string{escrowed, rotated} {
			if bytes.Contains(w.Body.Bytes(), []byte(key)) {
				t.Fatalf("%s %s returned a synthetic recovery key in its body", method, path)
			}
			for name, values := range w.Header() {
				if strings.Contains(name, key) || strings.Contains(strings.Join(values, "\n"), key) {
					t.Fatalf("%s %s returned a synthetic recovery key in its headers", method, path)
				}
			}
		}
		if w.Code != wantStatus {
			t.Fatalf("%s %s status = %d, want %d", method, path, w.Code, wantStatus)
		}
		return w.Body.Bytes()
	}

	enrolmentID := rig.enrolment.String()
	var detail deviceread.EnrolmentDetail
	body := request(http.MethodGet, "/api/v1/mdm/enrolments/"+enrolmentID, "", http.StatusOK)
	if err := json.Unmarshal(body, &detail); err != nil || detail.Enrolment.EnrolmentID != enrolmentID ||
		detail.Enrolment.State != "active" || detail.Enrolment.SerialNumber == nil || *detail.Enrolment.SerialNumber != provSerial {
		t.Fatal("ordinary enrolment response did not retain the active Mac's identity and serial number")
	}

	// The compliance export includes MDM-only Mac enrolments. The general
	// Devices export starts from agent endpoints and would omit this Mac.
	var job export.Job
	body = request(http.MethodPost, "/api/v1/exports", `{"model":"compliance-posture-devices"}`, http.StatusCreated)
	if err := json.Unmarshal(body, &job); err != nil || job.ID == "" || job.Model != export.CompliancePostureDevices || job.RowCount != 1 {
		t.Fatal("compliance export did not materialise the fixture enrolment")
	}
	path := "/api/v1/exports/" + job.ID + "/"
	var document struct {
		Rows []report.ComplianceDeviceRow `json:"rows"`
	}
	body = request(http.MethodGet, path+"json", "", http.StatusOK)
	if err := json.Unmarshal(body, &document); err != nil || len(document.Rows) != 1 ||
		document.Rows[0].EnrolmentID != enrolmentID || document.Rows[0].Platform != "macos" {
		t.Fatal("JSON export did not retain the fixture Mac's enrolment and platform")
	}
	measured := false
	for _, rule := range document.Rows[0].Rules {
		if rule.RuleID == "storage-encryption" {
			for _, evidence := range rule.Evidence {
				measured = measured || evidence.Source == posture.SourceSecurityInfo && evidence.Observed != nil && *evidence.Observed
			}
		}
	}
	if !measured {
		t.Fatal("JSON export omitted the positive SecurityInfo encryption observation")
	}
	body = request(http.MethodGet, path+"csv", "", http.StatusOK)
	for _, metadata := range []string{enrolmentID, "storage-encryption", posture.SourceSecurityInfo} {
		if !bytes.Contains(body, []byte(metadata)) {
			t.Fatal("CSV export omitted enrolment or storage encryption metadata")
		}
	}
}
