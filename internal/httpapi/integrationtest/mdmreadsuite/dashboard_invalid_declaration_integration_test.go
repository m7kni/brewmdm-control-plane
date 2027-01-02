package mdmreadsuite

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
)

func TestDashboardInvalidDeclarationEvidenceRoundTrip(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	pool := f.h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	role := uuid.New()
	exec(`INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at)
VALUES($1,'Declaration reader',1,$2,now(),$2,now())`, role, f.session.UserID)
	exec(`INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,'fleet.read')`, role)
	exec(`UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, f.session.UserID, role)

	const target = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	const channel = "declaration-evidence-fixture"
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex)
VALUES($1,$2,$2,'device',true,1,'topic','magic','aa')`, target, channel)
	at := time.Date(2026, 11, 1, 10, 0, 0, 123456000, time.UTC)
	seed := func(enrolment, path, body string, observedAt time.Time) string {
		t.Helper()
		report := uuid.NewString()
		exec(`WITH report AS (
 INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation)
 SELECT $1,e.id,jsonb_build_object('StatusItems',jsonb_build_object($3::text,$4::jsonb),'Errors','[]'::jsonb),
 sha256(($1::uuid)::text::bytea),d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id=$2 RETURNING id,enrolment_id
) INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
 SELECT enrolment_id,$3,$3,$4::jsonb,id,$5 FROM report
 ON CONFLICT (enrolment_id,path) DO UPDATE SET value=excluded.value,report_id=excluded.report_id,observed_at=excluded.observed_at`, report, enrolment, path, body, observedAt)
		return report
	}
	const declarationPath = "management.declarations"
	const observation = `{"configurations":[{"identifier":"test.invalid","valid":"invalid","server-token":"fixture-token-marker","reasons":[{"code":"fixture-reason-marker"}]}],"assets":[{"identifier":"test.invalid","valid":"invalid"}]}`
	originalReport := seed(target, declarationPath, observation, at)
	later := at.Add(time.Minute)
	seed(agentRouteEnrolment, declarationPath, `{"configurations":[{"identifier":"test.invalid","valid":"invalid"},{"identifier":"`+strings.Repeat("x", 129)+`","valid":"invalid"}]}`, at.Add(-time.Minute))
	// A newer, counted item can be longer than the legacy representative bound.
	const longEnrolment = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)
VALUES('long-declaration-fixture','macos','Mac','macOS','26.0',gen_random_uuid())`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex)
VALUES($1,'long-declaration-fixture','long-declaration-fixture','device',true,1,'topic','magic','aa')`, longEnrolment)
	seed(longEnrolment, declarationPath, `{"activations":[{"identifier":"`+strings.Repeat("x", 129)+`","valid":"invalid"}]}`, later)

	sessions := auth.NewStore(pool)
	// The requests use f's seeded browser session, whose routes mount on the
	// router's browser origin.
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.PageItems = 1
	postureLimits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	postureLimits.FleetDevices = 1
	postureService, err := posture.NewService(pool, postureLimits)
	if err != nil {
		t.Fatal(err)
	}
	enrolments, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "test.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	mount := func(dashboardBytes, postureBytes uint64) http.Handler {
		t.Helper()
		router, err := httpapi.NewRouter(httpapi.RouterConfig{
			ReleaseVersion: "declaration-evidence-test", Ready: mdmProfileOpenAPIReadiness{}, BrowserSessions: sessions, BrowserOrigin: ownerEnrollmentTestOrigin,
			OwnerDashboard: &httpapi.OwnerDashboardRoutesConfig{Sessions: sessions, Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes), ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: dashboardBytes},
			Posture:        &httpapi.PostureRoutesConfig{Sessions: sessions, Service: postureService, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: postureLimits, ResponseBytes: postureBytes},
			MDMDevices:     &httpapi.MDMDeviceRoutesConfig{Sessions: sessions, Service: enrolments, ExpectedOrigin: ownerEnrollmentTestOrigin, Limits: limits, ResponseBytes: limits.ResponseBytes},
		})
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	f.router = mount(limits.ResponseBytes, 0)
	read := func(path string, dst any) string {
		t.Helper()
		r := f.get(path, nil)
		if r.Code != http.StatusOK || r.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(r.Body.Bytes(), dst) != nil {
			t.Fatalf("GET %s = %d %s", path, r.Code, r.Body)
		}
		return r.Body.String()
	}
	const dashboard = "/api/v1/dashboard"
	const postureDetail = "/api/v1/posture/devices/" + target
	type pointer struct {
		EnrolmentID string
		FocusKey    string
		ObservedAt  time.Time
	}
	readDashboard := func() (string, *pointer, int, time.Time, string) {
		var response struct {
			MDMDeclarations struct {
				FirstInvalid    *pointer
				FirstIdentifier string
				Invalid         int
				ObservedAt      time.Time
			}
		}
		body := read(dashboard, &response)
		tile := response.MDMDeclarations
		return body, tile.FirstInvalid, tile.Invalid, tile.ObservedAt, tile.FirstIdentifier
	}
	type evidence struct {
		Class, Identifier, FocusKey string
		ObservedAt                  time.Time
	}
	readEvidence := func() (string, *evidence) {
		var response struct {
			Device             struct{ EnrolmentID string }
			InvalidDeclaration *evidence
		}
		body := read(postureDetail, &response)
		if response.Device.EnrolmentID != target {
			t.Fatalf("detail resolved to %q, want %s", response.Device.EnrolmentID, target)
		}
		return body, response.InvalidDeclaration
	}
	// A status investigation includes every invalid item, even when it does
	// not belong to an operator-authored configuration or exceeds the label bound.
	const reports = dashboard + "?invalidDeclarations="
	checkReports := func(want []string) {
		t.Helper()
		for offset, wantRow := range want {
			var page ownerread.InvalidDeclarationPage
			body := read(reports+strconv.Itoa(offset), &page)
			if page.Total != int64(len(want)) || len(page.Items) != 1 || page.Items[0].EnrolmentID+"/"+page.Items[0].Class != wantRow || page.Items[0].Device == "" || page.Items[0].Name == "" {
				t.Fatalf("invalid declaration page %d: %+v", offset, page)
			}
			for _, secret := range []string{originalReport, "fixture-token-marker", "fixture-reason-marker", channel} {
				if strings.Contains(body, secret) {
					t.Fatal("status investigation disclosed a private input")
				}
			}
		}
	}
	active := []string{longEnrolment + "/activation", target + "/configuration", target + "/asset", agentRouteEnrolment + "/configuration", agentRouteEnrolment + "/configuration"}
	checkReports(active)
	checkFocus := func(offset int, expected string) {
		t.Helper()
		var page struct{ Items []struct{ FocusKey string } }
		read(reports+strconv.Itoa(offset), &page)
		if len(page.Items) != 1 || page.Items[0].FocusKey != expected {
			t.Fatalf("report page %d does not match the addressable observation", offset)
		}
	}
	body, link, invalid, aggregateAt, identifier := readDashboard()
	if invalid != 5 || !aggregateAt.Equal(later) || identifier != "test.invalid" {
		t.Fatalf("legacy aggregate changed: %d, %s, %q", invalid, aggregateAt, identifier)
	}
	if link == nil || link.EnrolmentID != target || !link.ObservedAt.Equal(at) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(link.FocusKey) {
		t.Fatalf("missing or incorrect firstInvalid for the earlier addressable observation: %+v", link)
	}
	checkFocus(0, "") // The long identifier is a display label only.
	checkFocus(1, link.FocusKey)
	checkFocus(2, "") // Same identifier in a different class.
	detailBody, item := readEvidence()
	if item == nil || item.Class != "configuration" || item.Identifier != identifier || !item.ObservedAt.Equal(at) || item.FocusKey != link.FocusKey {
		t.Fatalf("detail does not confirm Dashboard observation: %+v", item)
	}
	for _, secret := range []string{originalReport, "fixture-token-marker", "fixture-reason-marker", channel} {
		if strings.Contains(body, secret) || strings.Contains(detailBody, secret) {
			t.Fatal("declaration projection disclosed a private input")
		}
	}

	var page struct {
		Enrolments []struct{ EnrolmentID string }
		NextCursor *string
	}
	read("/api/v1/mdm/enrolments", &page)
	if len(page.Enrolments) != 1 || page.Enrolments[0].EnrolmentID != agentRouteEnrolment || page.NextCursor == nil || *page.NextCursor == "" {
		t.Fatalf("unexpected first enrolment page: %+v", page)
	}
	var record struct{ Enrolment struct{ EnrolmentID string } }
	read("/api/v1/mdm/enrolments/"+target, &record)
	if record.Enrolment.EnrolmentID != target {
		t.Fatalf("direct read did not resolve off-page enrolment: %+v", record)
	}
	var fleet struct {
		Complete bool
		Devices  []map[string]json.RawMessage
	}
	read("/api/v1/posture/devices", &fleet)
	if fleet.Complete || len(fleet.Devices) != 1 || fleet.Devices[0]["invalidDeclaration"] != nil {
		t.Fatalf("unexpected bounded posture response: %+v", fleet)
	}

	// The budget excludes the evidence but retains the rest of each response.
	// Leave room for fractional-second timestamp lengths to change on readback.
	originalRouter := f.router
	var reportedPage ownerread.InvalidDeclarationPage
	fullPage := read(reports+"1", &reportedPage)
	f.router = mount(uint64(len(fullPage))-1, 0)
	checkFocus(1, "")
	f.router = mount(uint64(len(body))-32, uint64(len(strings.TrimSpace(detailBody)))-32)
	for _, comparison := range []struct{ path, full, optional string }{
		{dashboard, body, "firstInvalid"}, {postureDetail, detailBody, "invalidDeclaration"},
	} {
		var original, bounded map[string]json.RawMessage
		if err := json.Unmarshal([]byte(comparison.full), &original); err != nil {
			t.Fatal(err)
		}
		trimmed := read(comparison.path, &bounded)
		if strings.Contains(trimmed, `"`+comparison.optional+`"`) {
			t.Fatalf("%s budget retained the optional evidence", comparison.path)
		}
		delete(original, comparison.optional)
		for key := range original {
			if bounded[key] == nil {
				t.Fatalf("budget removed existing %s member %s", comparison.path, key)
			}
		}
	}
	f.router = originalRouter

	seed(target, "test.unrelated", `true`, later.Add(time.Minute))
	if _, item := readEvidence(); item == nil || item.FocusKey != link.FocusKey {
		t.Fatalf("unrelated partial report displaced evidence: %+v", item)
	}
	seed(target, declarationPath, observation, at)
	_, replacement := readEvidence()
	_, replacementLink, _, _, _ := readDashboard()
	if replacement == nil || replacementLink == nil || replacement.FocusKey != replacementLink.FocusKey || replacement.FocusKey == link.FocusKey {
		t.Fatalf("same-time replacement did not change the paired key: %+v / %+v", replacement, replacementLink)
	}

	checkFocus(1, replacement.FocusKey)
	for _, test := range []struct{ name, value string }{
		{"duplicate within class", `{"configurations":[{"identifier":"test.invalid","valid":"valid"},{"identifier":"test.invalid","valid":"invalid"}]}`},
		{"non-string identifier", `{"configurations":[{"identifier":123,"valid":"invalid"}]}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			seed(target, declarationPath, test.value, at)
			body, got, count, _, _ := readDashboard()
			if got != nil || strings.Contains(body, `"firstInvalid"`) || count != 4 {
				t.Fatalf("unsafe representative promoted or legacy count changed: %s", body)
			}
			checkFocus(1, "")
			body, gotItem := readEvidence()
			if gotItem != nil || strings.Contains(body, `"invalidDeclaration"`) {
				t.Fatalf("unqualified detail leaked: %s", body)
			}
		})
	}

	// The list includes malformed items for investigation. JSON text extraction
	// gives these two different values the same display label.
	seed(target, declarationPath, `{"configurations":[{"identifier":"123","valid":"invalid"},{"identifier":123,"valid":"invalid"}]}`, at)
	_, exact := readEvidence()
	if exact == nil {
		t.Fatal("missing evidence for the string identifier")
	}
	checkFocus(1, exact.FocusKey)
	checkFocus(2, "")

	assertScope := func(reason string, expected []string, representative string) {
		t.Helper()
		checkReports(expected)
		body, got, count, _, _ := readDashboard()
		if count != len(expected) || (representative == "" && got != nil) || (representative != "" && (got == nil || got.EnrolmentID != representative)) {
			t.Fatalf("%s aggregate and investigation disagree: %s", reason, body)
		}
	}
	withoutTarget := []string{active[0], active[3], active[4]}
	seed(target, declarationPath, observation, at)
	exec(`UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, target)
	assertScope("disabled", withoutTarget, agentRouteEnrolment)
	exec(`UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='topic',push_magic='magic',token_hex='aa',checked_out=true WHERE id=$1`, target)
	assertScope("checked-out", withoutTarget, agentRouteEnrolment)
	exec(`UPDATE mdm_enrolments SET checked_out=false WHERE id=$1`, target)
	exec(`UPDATE mdm_devices SET platform='tvos',model_family='Apple TV',operating_system='tvOS' WHERE device_channel_id=$1`, channel)
	assertScope("unsupported platform", active, "")
	checkFocus(1, "")
	exec(`UPDATE mdm_devices SET platform='macos',model_family='Mac',operating_system='macOS' WHERE device_channel_id=$1`, channel)

	userEnrolment := uuid.NewString()
	exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('fixture-user-channel',$1)`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex)
VALUES($1,$2 || ':fixture-user-channel',$2,'fixture-user-channel','user',true,1,'topic','magic','aa')`, userEnrolment, channel)
	seed(userEnrolment, declarationPath, observation, later)
	assertScope("user channel", active, target)
	exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1`, userEnrolment)

	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	if body, item := readEvidence(); item != nil || strings.Contains(body, `"invalidDeclaration"`) {
		t.Fatalf("earlier generation still returned exact evidence: %s", body)
	}
	seed(target, declarationPath, observation, at)
	// Retirement membership wins even if a retained device row is enabled.
	retirement := uuid.New()
	exec(`INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
VALUES($1,decode(repeat('11',32),'hex'),$2,decode(repeat('22',32),'hex'),$3,$4,now(),1,1,1,0)`, retirement, f.session.UserID, target, channel)
	exec(`INSERT INTO mdm_retirement_enrolments(retirement_id,enrolment_id) VALUES($1,$2)`, retirement, target)
	assertScope("retired", withoutTarget, agentRouteEnrolment)
	if body, item := readEvidence(); item != nil || strings.Contains(body, `"invalidDeclaration"`) {
		t.Fatalf("retirement membership still returned exact evidence: %s", body)
	}

	exec(`UPDATE custom_role_capabilities SET capability='audit.read' WHERE role_id=$1`, role)
	requestID := regexp.MustCompile(`"requestId":"[^"]*"`)
	var refusal string
	for _, path := range []string{postureDetail, "/api/v1/posture/devices/" + uuid.NewString(), dashboard, reports + "0"} {
		r := f.get(path, nil)
		if r.Code != http.StatusForbidden || strings.Contains(r.Body.String(), target) || strings.Contains(r.Body.String(), "test.invalid") {
			t.Fatalf("under-scoped GET %s = %d %s", path, r.Code, r.Body)
		}
		body := requestID.ReplaceAllString(r.Body.String(), "")
		if refusal != "" && body != refusal {
			t.Fatalf("different refusal discloses resource presence: %s", body)
		}
		refusal = body
	}
}
