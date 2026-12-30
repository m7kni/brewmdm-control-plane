package report_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/export"
	"github.com/m7kni/brewmdm-control-plane/internal/report"
)

func (f *scopedReportsFixture) AuthorizeReportRequest(_ *http.Request, _ authz.Capability) (auth.Session, error) {
	return f.limited, nil
}

func TestScopedEnrolmentReaders(t *testing.T) {
	t.Parallel()
	f := newScopedReportsFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	const apps = `{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"com.example.managed","Name":"Managed","ShortVersion":"1.0","Source":"Declarative Device Management"}]}`
	inside := report.SeedIOSAppDevice(f.ctx, t, f.h, "phone-in", "iPhone", "acknowledged", "Acknowledged", apps)
	outside := report.SeedIOSAppDevice(f.ctx, t, f.h, "phone-out", "iPhone", "acknowledged", "Acknowledged", apps)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, f.groupA, inside)
	// Both Macs now point to permitted endpoints, but only one link is verified.
	exec(`UPDATE mdm_agent_device_correlations SET agent_device_id=$1,status='high',confidence='high' WHERE device_channel_id='chan-hidden'`, f.macOnlyA)
	for _, enrolment := range []uuid.UUID{f.enrolOverlap, f.enrolHidden} {
		command, queue := uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstalledApplicationList','command',now()+interval '1 hour')`, command, command.String())
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
		exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged','result')`, queue, enrolment, command)
		exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at)
			SELECT $1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/0/'||key,value,now()
			FROM jsonb_each($3::jsonb->'items'->0)`, enrolment, command, apps)
	}
	exec(`INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version)
		SELECT r.id,i.enrolment_id,i.command_id,'mdm-app','',i.bundle_key,i.version_key,'findings','Example','managed','curated','fixture','v1'
		FROM advisory_refreshes r CROSS JOIN advisory_current_mdm_apps i`)
	exec(`INSERT INTO advisory_findings(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,advisory_id,severity,affected_range,fixed_version,source,mapping_confidence)
		SELECT refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,'CVE-2099-1234','high','[]','2.0','osv.dev','curated'
		FROM advisory_package_assessments WHERE kind='mdm-app'`)

	reader := advisory.NewReadService(f.db, 50)
	full, err := reader.Overview(f.ctx, f.unrestricted)
	if err != nil || full.AppAssessments == nil || len(full.AppAssessments.Items) != 4 {
		t.Fatalf("fleet app assessments = %+v, err=%v", full.AppAssessments, err)
	}
	limited, err := reader.Overview(f.ctx, f.limited)
	if err != nil || limited.AppAssessments == nil {
		t.Fatalf("scoped app assessments: %v", err)
	}
	var ids []string
	for _, item := range limited.AppAssessments.Items {
		ids = append(ids, item.EnrolmentID)
	}
	if len(ids) != 2 || !slices.Contains(ids, inside.String()) || !slices.Contains(ids, f.enrolOverlap.String()) {
		t.Fatalf("scoped app assessments = %v, want direct and verified members", ids)
	}
	generator, err := report.NewPostgreSQLGenerator(f.db, 100)
	if err != nil {
		t.Fatal(err)
	}
	ctx := devicescope.WithNarrowed(report.WithReportSession(f.ctx, f.limited))
	rows, _ := collectAllPages(ctx, t, generator, report.Inputs{Type: report.TitlePatch, Window: report.Window{Start: f.now.Add(-time.Hour), End: f.now.Add(time.Hour)}, GeneratedAt: f.now}, 50)
	if countKind(rows, "ios-app-device") != 1 || findKind(t, rows, "ios-app-device")["enrolmentId"] != inside.String() {
		t.Fatalf("scoped title patch = %+v, want only the permitted phone", rows)
	}

	service, err := export.NewService(f.db)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	const origin = "https://control.example.test"
	if err := export.MountHTTPRoutes(router, export.HTTPConfig{Service: service, Sessions: f, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	for _, model := range []export.Model{export.VulnerabilityFindings, export.CompliancePostureDevices} {
		t.Run(string(model), func(t *testing.T) {
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/exports", strings.NewReader(`{"model":"`+string(model)+`"}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Idempotency-Key", uuid.NewString())
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			var job export.Job
			if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &job) != nil {
				t.Fatalf("create export: %d %s", response.Code, response.Body)
			}
			var devices []string
			if err := f.db.QueryRow(f.ctx, `SELECT array_agg(device_id::text) FROM materialized_export_devices WHERE export_id=$1`, job.ID).Scan(&devices); err != nil {
				t.Fatal(err)
			}
			for _, id := range []uuid.UUID{inside, f.enrolOverlap, f.macOverlap, f.macOnlyA} {
				if !slices.Contains(devices, id.String()) {
					t.Errorf("missing %s from %v", id, devices)
				}
			}
			for _, id := range []uuid.UUID{outside, f.enrolHidden, f.macHidden} {
				if slices.Contains(devices, id.String()) {
					t.Errorf("unexpected %s in %v", id, devices)
				}
			}
		})
	}
}
