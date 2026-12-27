package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestMDMEnrolmentReadRejectsMalformedCursorAndCrossOrigin(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: &mdmDeviceRouteService{}, ExpectedOrigin: "https://console.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	for _, url := range []string{
		"/api/v1/mdm/enrolments?cursor=",
		"/api/v1/mdm/enrolments?cursor=11111111-1111-4111-8111-111111111111&cursor=11111111-1111-4111-8111-111111111111",
		"/api/v1/mdm/enrolments?other=1",
		"/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111?",
		"/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111?view=",
		"/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111?view=other",
		"/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111?view=eligibility&view=eligibility",
		"/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111?other=1",
		"/api/v1/mdm/enrolment-rebind-refusals?cursor=",
		"/api/v1/mdm/enrolment-rebind-refusals?cursor=bad",
		"/api/v1/mdm/enrolment-rebind-refusals?state=all",
		"/api/v1/mdm/enrolment-rebind-refusals?cursor=aa&cursor=bb",
	} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, url))
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s status=%d, want 400", url, response.Code)
		}
	}
}

func TestMountedScopedMDMEnrolmentReads(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := h.ApplicationPool()
	operator, owner := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH people AS (INSERT INTO users(id,state) VALUES($1,'active'),($2,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,CASE WHEN id=$1 THEN 'operator' ELSE 'owner' END,false FROM people`, operator, owner); err != nil {
		t.Fatal(err)
	}
	identity := testdb.EnsureIdentity(ctx, t, pool, operator)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, query, args...); err != nil {
			t.Fatalf("seed scoped enrolment fixture: %v", err)
		}
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, operator, identity, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(minted.Credentials.SessionToken)
	defer clear(minted.Credentials.CSRFToken)
	seedEnrolment := func(channel string) string {
		t.Helper()
		id := uuid.NewString()
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES ($1,'macOS','26.0','macos','Mac')`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally)
VALUES ($1,$2,$2,'device','com.example.scoped-enrolment','magic','aa',true,1)`, id, channel)
		return id
	}
	directIn, directOut := seedEnrolment("direct-in"), seedEnrolment("direct-out")
	verifiedIn, highIn := seedEnrolment("verified-in"), seedEnrolment("high-in")
	verifiedOut, conflict := seedEnrolment("verified-out"), seedEnrolment("conflict")
	verifiedEndpointIn, highEndpointIn, endpointOut := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix)
VALUES ($1,'Inside verified Mac','test','active',$4,now(),'macos','/opt/homebrew'),
       ($2,'Inside high-confidence Mac','test','active',$4,now(),'macos','/opt/homebrew'),
       ($3,'Outside verified Mac','test','active',$4,now(),'macos','/opt/homebrew')`, verifiedEndpointIn, highEndpointIn, endpointOut, owner)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)
VALUES (gen_random_uuid(),'verified-in',$1,'verified','verified','{}',sha256('verified-in'),now()),
       (gen_random_uuid(),'high-in',$2,'high','high','{}',sha256('high-in'),now()),
       (gen_random_uuid(),'verified-out',$3,'verified','verified','{}',sha256('verified-out'),now()),
       (gen_random_uuid(),'conflict',NULL,'conflict','none','{}',sha256('conflict'),now())`, verifiedEndpointIn, highEndpointIn, endpointOut)
	groupIn, groupOut := uuid.New(), uuid.New()
	exec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES ($1,'Inside',1,$3,now(),now()), ($2,'Outside',1,$3,now(),now())`, groupIn, groupOut, owner)
	exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,name,sha256(convert_to(name,'UTF8')),$3::uuid,now() FROM device_groups WHERE id IN ($1,$2)`, groupIn, groupOut, owner)
	exec(`INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES ($1,1,$3), ($1,1,$4), ($2,1,$5)`, groupIn, groupOut, verifiedEndpointIn, highEndpointIn, endpointOut)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES ($1,1,$3), ($2,1,$4)`, groupIn, groupOut, directIn, directOut)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	oidcConfig := *oidcOnlyManifestConfig(t).OIDC
	oidcConfig.Sessions = sessions
	oidcConfig.ExpectedOrigin = ownerEnrollmentTestOrigin
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "scoped-enrolment-test", Ready: mdmDeclarationRouterReady{}, OIDCSessionAuthority: true,
		OIDC: &oidcConfig, BrowserSessions: sessions, DeviceGroupScopes: sessions,
		MDMDevices: &MDMDeviceRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: limits.ResponseBytes, Limits: limits},
	})
	if err != nil {
		t.Fatal(err)
	}
	const path = "/api/v1/mdm/enrolments"
	get := func(target string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, ownerEnrollmentTestOrigin+target, nil)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		addBrowserSessionCredentials(req, minted.Credentials.SessionToken, minted.Credentials.CSRFToken)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
	assertList := func(label string, want ...string) {
		t.Helper()
		// Every fixture matches this search. A suggestion stays in the MDM list.
		response := get(path + "?search=26.0")
		var page deviceread.EnrolmentPage
		if err := json.Unmarshal(response.Body.Bytes(), &page); response.Code != http.StatusOK || err != nil {
			t.Fatalf("%s list: HTTP %d, decode %v, body %s", label, response.Code, err, response.Body)
		}
		var got []string
		for _, item := range page.Enrolments {
			got = append(got, item.EnrolmentID)
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) || page.NextCursor != nil {
			t.Fatalf("%s MDM-only list: got %v, want %v on one page", label, got, want)
		}
	}
	assertDetail := func(id, correlation string) {
		t.Helper()
		response := get(path + "/" + id)
		var detail deviceread.EnrolmentDetail
		if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil || detail.Enrolment.EnrolmentID != id || detail.Enrolment.Correlation != correlation {
			t.Fatalf("detail %s: HTTP %d, decode %v, got %s/%s, want %s/%s", id, response.Code, err, detail.Enrolment.EnrolmentID, detail.Enrolment.Correlation, id, correlation)
		}
		eligResponse := get(path + "/" + id + "?view=eligibility")
		var elig deviceread.EnrolmentEligibility
		if err := json.Unmarshal(eligResponse.Body.Bytes(), &elig); eligResponse.Code != http.StatusOK || err != nil || !reflect.DeepEqual(elig.Enrolment, detail.Enrolment) || !reflect.DeepEqual(elig.Actions, detail.Actions) {
			t.Fatalf("eligibility %s: HTTP %d, decode %v, got %+v, want %+v", id, eligResponse.Code, err, elig, detail.Enrolment)
		}
	}

	assertList("unscoped", directIn, directOut, conflict, highIn)
	assertDetail(directOut, "pending")
	assertDetail(verifiedOut, "verified")
	assertDetail(highIn, "high")
	assertDetail(conflict, "conflict")

	// Change only the persisted scope of the same authenticated Operator.
	if _, err := pool.Exec(ctx, `WITH assignment AS (
    UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1 RETURNING id
)
INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$3::uuid FROM assignment`, operator, owner, groupIn); err != nil {
		t.Fatal(err)
	}
	assertList("scoped", directIn)
	assertDetail(verifiedIn, "verified")
	// A suggested link does not bring an enrolment into the scope of its agent (#4899).
	for _, id := range []string{directOut, verifiedOut, highIn, conflict} {
		for _, suffix := range []string{"", "?view=eligibility"} {
			response := get(path + "/" + id + suffix)
			if response.Code != http.StatusNotFound || strings.Contains(response.Body.String(), id) {
				t.Errorf("out-of-scope detail %s%s: HTTP %d, want 404 without the enrolment: %s", id, suffix, response.Code, response.Body)
			}
		}
	}
}

func TestMDMEnrolmentReadAgentlessHTTP(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	ids := []string{"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"}
	for index, id := range ids {
		channel := fmt.Sprintf("private-channel-%d", index)
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number) VALUES($1,'ios','iPhone','iOS','26.1','SERIAL-MDM-READ')`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,false,'private-topic','private-magic','aa',1)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
	}
	for index, id := range ids {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := audit.NewMDMEnrolmentRebindRefused(audit.Server(), uuid.MustParse(id), audit.MDMRebindSubjectEnrolment, sha256.Sum256([]byte(fmt.Sprint("private-refused-", index))), time.Now().UTC())
		if err == nil {
			err = audit.NewPostgresAppender().Append(ctx, tx, entry)
		}
		if err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	command, q := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, q, ids[0], command)
	var acknowledgedAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',decode('01','hex')) RETURNING received_at`, q, ids[0], command).Scan(&acknowledgedAt); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/IsMDMLostModeEnabled','false',clock_timestamp())`, ids[0], command)
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/ServiceSubscriptions','{"schemaVersion":1,"state":"reported","items":[{"CurrentCarrierNetwork":"Lab carrier","IsRoaming":false,"IMEI":"private-subscriber","PhoneNumber":"private-phone"}]}',clock_timestamp())`, ids[0], command)
	// Same command id under another UUID cannot donate facts to its neighbour.
	exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/IsMDMLostModeEnabled','true',clock_timestamp())`, ids[1], command)
	service, err := deviceread.NewService(h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	service.WithEnrolmentRuntime(true, true)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	limits.PageItems = 2
	config := MDMDeviceRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: limits.ResponseBytes, Limits: limits}
	router := chi.NewRouter()
	if err := MountMDMDeviceRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	get := func(url string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, url))
		return response
	}
	refusals := get("/api/v1/mdm/enrolment-rebind-refusals")
	if refusals.Code != http.StatusOK || refusals.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("refusal list=%d %s", refusals.Code, refusals.Body)
	}
	var refusalPage deviceread.EnrolmentRebindRefusalPage
	if err := json.Unmarshal(refusals.Body.Bytes(), &refusalPage); err != nil || len(refusalPage.Refusals) != 2 || refusalPage.NextCursor == nil || strings.Contains(refusals.Body.String(), "private-") || strings.Contains(refusals.Body.String(), "certificate") {
		t.Fatalf("unsafe or unbounded refusal page=%s err=%v", refusals.Body, err)
	}
	continuation := get("/api/v1/mdm/enrolment-rebind-refusals?cursor=" + *refusalPage.NextCursor)
	var lastRefusals deviceread.EnrolmentRebindRefusalPage
	if err := json.Unmarshal(continuation.Body.Bytes(), &lastRefusals); continuation.Code != 200 || err != nil || len(lastRefusals.Refusals) != 1 || lastRefusals.NextCursor != nil || lastRefusals.Refusals[0].SubjectID == refusalPage.Refusals[0].SubjectID || lastRefusals.Refusals[0].SubjectID == refusalPage.Refusals[1].SubjectID {
		t.Fatalf("refusal continuation=%d %s err=%v", continuation.Code, continuation.Body, err)
	}
	firstChannel := ""
	for index, id := range ids {
		if id == refusalPage.Refusals[0].SubjectID {
			firstChannel = fmt.Sprintf("private-channel-%d", index)
		}
	}
	firstScanCursor := fmt.Sprintf("%x", sha256.Sum256([]byte(firstChannel)))
	oneRefusal, err := json.Marshal(deviceread.EnrolmentRebindRefusalPage{Refusals: refusalPage.Refusals[:1], NextCursor: &firstScanCursor})
	if err != nil {
		t.Fatal(err)
	}
	refusalConfig := config
	refusalConfig.ResponseBytes = uint64(len(oneRefusal))
	refusalRouter := chi.NewRouter()
	if err := MountMDMDeviceRoutes(refusalRouter, refusalConfig); err != nil {
		t.Fatal(err)
	}
	cutRefusal := httptest.NewRecorder()
	refusalRouter.ServeHTTP(cutRefusal, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolment-rebind-refusals"))
	var cutRefusalPage deviceread.EnrolmentRebindRefusalPage
	if err := json.Unmarshal(cutRefusal.Body.Bytes(), &cutRefusalPage); cutRefusal.Code != 200 || err != nil || len(cutRefusalPage.Refusals) != 1 || cutRefusalPage.NextCursor == nil || *cutRefusalPage.NextCursor != firstScanCursor || cutRefusal.Body.Len() > len(oneRefusal) {
		t.Fatalf("refusal adaptive cutting=%d %s err=%v", cutRefusal.Code, cutRefusal.Body, err)
	}
	refusalConfig.ResponseBytes = 1
	refusingRefusalRouter := chi.NewRouter()
	if err := MountMDMDeviceRoutes(refusingRefusalRouter, refusalConfig); err != nil {
		t.Fatal(err)
	}
	unfitRefusal := httptest.NewRecorder()
	refusingRefusalRouter.ServeHTTP(unfitRefusal, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolment-rebind-refusals"))
	if unfitRefusal.Code != 503 {
		t.Fatalf("unfit refusal status=%d", unfitRefusal.Code)
	}
	list := get("/api/v1/mdm/enrolments")
	if list.Code != 200 {
		t.Fatalf("list=%d %s", list.Code, list.Body)
	}
	var page deviceread.EnrolmentPage
	if err := json.Unmarshal(list.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	if len(page.Enrolments) != 2 || page.Enrolments[0].EnrolmentID != ids[0] || page.Enrolments[0].Correlation != "pending" || page.NextCursor == nil || *page.NextCursor != ids[1] {
		t.Fatalf("page=%+v", page)
	}

	// The seeded row is a device enrolment that reported unsupervised, is not ADE
	// and has no escrowed bootstrap token.
	if first := page.Enrolments[0]; first.EnrolmentType != "device" || first.Supervised == nil || *first.Supervised || first.ADE || first.BootstrapEscrow != deviceread.BootstrapEscrowAbsent {
		t.Fatalf("list evidence = %+v", first)
	}
	// The serial the device reported is a listed fact; the channel identifiers
	// stay private (the "private-" check on the bodies below).
	if first := page.Enrolments[0]; first.SerialNumber == nil || *first.SerialNumber != "SERIAL-MDM-READ" {
		t.Fatalf("list serial = %v", first.SerialNumber)
	}

	firstCursor := ids[0]
	single, err := json.Marshal(deviceread.EnrolmentPage{Enrolments: page.Enrolments[:1], NextCursor: &firstCursor})
	if err != nil {
		t.Fatal(err)
	}
	smallConfig := config
	smallConfig.ResponseBytes = uint64(len(single))
	smallRouter := chi.NewRouter()
	if err := MountMDMDeviceRoutes(smallRouter, smallConfig); err != nil {
		t.Fatal(err)
	}
	cut := httptest.NewRecorder()
	smallRouter.ServeHTTP(cut, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments"))
	var cutPage deviceread.EnrolmentPage
	if err := json.Unmarshal(cut.Body.Bytes(), &cutPage); cut.Code != 200 || err != nil || len(cutPage.Enrolments) != 1 || cutPage.NextCursor == nil || *cutPage.NextCursor != ids[0] || cut.Body.Len() > len(single) {
		t.Fatalf("adaptive page=%d %s err=%v", cut.Code, cut.Body, err)
	}
	smallConfig.ResponseBytes = 1
	refusingRouter := chi.NewRouter()
	if err := MountMDMDeviceRoutes(refusingRouter, smallConfig); err != nil {
		t.Fatal(err)
	}
	overflow := httptest.NewRecorder()
	refusingRouter.ServeHTTP(overflow, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments"))
	if overflow.Code != 503 {
		t.Fatalf("unfittable row status=%d", overflow.Code)
	}
	next := get("/api/v1/mdm/enrolments?cursor=" + *page.NextCursor)
	if next.Code != 200 {
		t.Fatalf("next=%d %s", next.Code, next.Body)
	}
	if err := json.Unmarshal(next.Body.Bytes(), &page); err != nil || len(page.Enrolments) != 1 || page.Enrolments[0].EnrolmentID != ids[2] || page.NextCursor != nil {
		t.Fatalf("next page=%+v err=%v", page, err)
	}
	detailResponse := get("/api/v1/mdm/enrolments/" + ids[0])
	if detailResponse.Code != 200 {
		t.Fatalf("detail=%d %s", detailResponse.Code, detailResponse.Body)
	}
	var detail deviceread.EnrolmentDetail
	if err := json.Unmarshal(detailResponse.Body.Bytes(), &detail); err != nil {
		t.Fatal(err)
	}
	if detail.Enrolment.EnrolmentID != ids[0] || detail.Inventory.Status != "observed" || len(detail.Inventory.Items) != 2 || string(detail.Inventory.Items[0].Value) != "false" || detail.Inventory.Items[0].ObservedAt == nil || detail.DeclarativeStatus != "unavailable" {
		t.Fatalf("detail=%+v", detail)
	}
	readChannel := func(response *httptest.ResponseRecorder) *deviceread.MDMDeclarativeChannel {
		t.Helper()
		var wire struct {
			Channel *deviceread.MDMDeclarativeChannel `json:"declarativeChannel"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &wire); response.Code != http.StatusOK || err != nil || wire.Channel == nil || wire.Channel.Channel != "device" {
			t.Fatalf("exact declarative channel missing from HTTP %d: %v", response.Code, err)
		}
		return wire.Channel
	}
	if channel := readChannel(detailResponse); channel.EnrolmentID != ids[0] || channel.Enabled || !channel.PreSyncRefusal.Refused || channel.PreSyncRefusal.Reason == nil || *channel.PreSyncRefusal.Reason != "not-enabled" {
		t.Fatalf("incorrect channel before enablement: %+v", channel)
	}
	if !bytes.Contains(detail.Inventory.Items[1].Value, []byte(`"IsRoaming":false`)) || bytes.Contains(detail.Inventory.Items[1].Value, []byte("IMEI")) || bytes.Contains(detail.Inventory.Items[1].Value, []byte("PhoneNumber")) {
		t.Fatalf("unsafe subscription projection: %s", detail.Inventory.Items[1].Value)
	}
	for _, action := range detail.Actions {
		if action.Action == "inventory" && !action.Available {
			t.Fatalf("inventory unexpectedly unavailable: %+v", action)
		}
		if action.Action != "inventory" && action.Available {
			t.Fatalf("unsupported action enabled: %+v", action)
		}
	}
	second := get("/api/v1/mdm/enrolments/" + ids[1])
	if err := json.Unmarshal(second.Body.Bytes(), &detail); err != nil || detail.Inventory.Status != "unavailable" || len(detail.Inventory.Items) != 0 {
		t.Fatalf("foreign command donation: %s err=%v", second.Body, err)
	}
	for _, response := range []*httptest.ResponseRecorder{list, detailResponse} {
		if response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), "private-") {
			t.Fatalf("unsafe public read: %s", response.Body)
		}
	}
	var endpoints int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM managed_endpoints`).Scan(&endpoints); err != nil || endpoints != 0 {
		t.Fatalf("fabricated agent endpoint: count=%d err=%v", endpoints, err)
	}

	// Current typed facts reach the MDM-only Fleet HTTP detail through real ingest.
	// This current-authenticated fixture supplies its explicit durable generation.
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='private-channel-0'`)
	signerDER := seedCanonicalStatusSigner(ctx, t, h, "private-channel-0")
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	enrolmentID := uuid.MustParse(ids[0])
	if err := engine.Enable(ctx, enrolmentID, user.String()); err != nil {
		t.Fatal(err)
	}
	var enabledAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT enabled_at FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, enrolmentID).Scan(&enabledAt); err != nil {
		t.Fatal(err)
	}
	if _, err := engine.Serve(ctx, declarative.Request{SignerCertificateDER: signerDER, EnrolmentID: enrolmentID, Channel: mdmboundary.EnrolmentChannel{NormalisedID: "private-channel-0", DeviceChannelID: "private-channel-0", Type: "device"}, Endpoint: "status", Data: []byte(`{"StatusItems":{"passcode.is-present":true},"Errors":[]}`)}); err != nil {
		t.Fatal(err)
	}
	current := get("/api/v1/mdm/enrolments/" + ids[0])
	detail = deviceread.EnrolmentDetail{}
	if err := json.Unmarshal(current.Body.Bytes(), &detail); current.Code != 200 || err != nil || detail.DeclarativeStatus != "observed" {
		t.Fatalf("current typed HTTP detail=%d %s %v", current.Code, current.Body, err)
	}
	channel := readChannel(current)
	if channel.EnrolmentID != ids[0] || !channel.Enabled || channel.PreSyncRefusal.Refused || channel.LastReportAt == nil {
		t.Fatalf("current channel after enablement and device report: %+v", channel)
	}
	if channel.EnabledAt == nil || enabledAt.IsZero() || !channel.EnabledAt.Equal(enabledAt) || channel.EnabledBy == nil || *channel.EnabledBy != user.String() {
		t.Fatal("declarative enablement lost its recorded clock or actor")
	}
	if current.Header().Get("Cache-Control") != "no-store" || strings.Contains(current.Body.String(), "private-") {
		t.Fatal("current declarative detail returned cacheable or private evidence")
	}
	if channel := readChannel(get("/api/v1/mdm/enrolments/" + ids[1])); channel.EnrolmentID != ids[1] || channel.Enabled || channel.LastReportAt != nil {
		t.Fatalf("a neighbouring enrolment inherited DDM evidence: %+v", channel)
	}
	// This enrolment is an iPhone, subscribed to the passcode facts alone, so the
	// item it can truthfully report is a passcode one; an operating-system version
	// it volunteered would be dropped at ingest.
	found := false
	for _, item := range detail.DeviceFacts.Items {
		if item.StatusItem == "passcode.is-present" {
			found = item.State == "reported" && string(item.Value) == `true` && item.ObservedAt != nil && !item.ObservedAt.IsZero() && channel.LastReportAt.Equal(*item.ObservedAt) && item.ReportID != nil
		}
		if item.StatusItem == "device.operating-system.version" && item.State != "unreported" {
			t.Fatalf("an iPhone's unsubscribed operating-system version was stored: %+v", item)
		}
	}
	if !found {
		t.Fatal("current typed HTTP detail lost value/freshness/provenance")
	}
	// Retain the real application-pool/ingest/HTTP response for browser proof.
	// Normalise generated times and report identity after checking provenance.
	fixtureAt := time.Date(2026, 10, 13, 12, 0, 0, 0, time.UTC)
	fixtureReportID := "55555555-5555-4555-8555-555555555555"
	fixtureActorID := "66666666-6666-4666-8666-666666666666"
	channel.EnabledAt = &fixtureAt
	channel.LastReportAt = &fixtureAt
	channel.EnabledBy = &fixtureActorID
	detail.DeclarativeChannel = channel
	if answer := detail.InventoryAnswers["DeviceInformation"]; answer == nil || answer.IsZero() || !answer.Equal(acknowledgedAt) {
		t.Fatal("DeviceInformation answer time does not match the acknowledged result")
	}
	detail.InventoryAnswers["DeviceInformation"] = &fixtureAt
	detail.Enrolment.LastSeenAt = fixtureAt
	detail.Enrolment.CreatedAt = fixtureAt
	for i := range detail.Inventory.Items {
		if detail.Inventory.Items[i].ObservedAt != nil {
			detail.Inventory.Items[i].ObservedAt = &fixtureAt
		}
	}
	for i := range detail.DeviceFacts.Items {
		if detail.DeviceFacts.Items[i].ObservedAt != nil {
			detail.DeviceFacts.Items[i].ObservedAt = &fixtureAt
		}
		if detail.DeviceFacts.Items[i].ReportID != nil {
			detail.DeviceFacts.Items[i].ReportID = &fixtureReportID
		}
	}
	for i := range detail.StatusFacts {
		if detail.StatusFacts[i].ObservedAt.IsZero() {
			t.Fatal("raw DDM HTTP detail lost observation time")
		}
		detail.StatusFacts[i].ObservedAt = fixtureAt
	}
	fixtureBody, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join("testdata", "mdm-enrolment-read", "current-ddm.json")
	if os.Getenv("UPDATE_MDM_ENROLMENT_READ_FIXTURES") == "1" {
		if err := os.WriteFile(filename, append(fixtureBody, '\n'), 0600); err != nil {
			t.Fatal(err)
		}
	}
	fixture, err := os.ReadFile(filename) // #nosec G304 -- Fixed test fixture path.
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(fixture), fixtureBody) {
		t.Fatal("current DDM public fixture differs")
	}
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id='private-channel-0'`)
	stale := get("/api/v1/mdm/enrolments/" + ids[0])
	if err := json.Unmarshal(stale.Body.Bytes(), &detail); stale.Code != 200 || err != nil || detail.DeclarativeStatus != "unavailable" {
		t.Fatalf("old typed HTTP detail=%d %s %v", stale.Code, stale.Body, err)
	}
	if channel := readChannel(stale); !channel.Enabled || channel.LastReportAt != nil || channel.LastFullReportAt != nil {
		t.Fatal("the channel either lost enablement or treated an old generation report as current")
	}
	for _, item := range detail.DeviceFacts.Items {
		if item.State != "unreported" {
			t.Fatal("old generation typed facts remained current in HTTP detail")
		}
	}

	// Only confirmation takes the suggested enrolment out of the list.
	correlated := "44444444-4444-4444-8444-444444444444"
	agent := uuid.New()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'explicit test agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, user)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('correlated-channel','macos','Mac','macOS','27.0')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'correlated-channel','correlated-channel','device',true,'topic','magic','aa',1)`, correlated)
	evidence := []byte(`{"basis":"complete-current-tuple","tuple":"complete"}`)
	digest := sha256.Sum256(evidence)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'correlated-channel',$2,'high','high',$3,$4,clock_timestamp())`, uuid.New(), agent, evidence, digest[:])
	suggested := get("/api/v1/mdm/enrolments?cursor=" + ids[2])
	var pageWithSuggestion deviceread.EnrolmentPage
	if err := json.Unmarshal(suggested.Body.Bytes(), &pageWithSuggestion); suggested.Code != 200 || err != nil || len(pageWithSuggestion.Enrolments) != 1 || pageWithSuggestion.Enrolments[0].EnrolmentID != correlated || pageWithSuggestion.Enrolments[0].Correlation != "high" {
		t.Fatalf("suggested enrolment missing: %d %s err=%v", suggested.Code, suggested.Body, err)
	}
	exec("UPDATE mdm_agent_device_correlations SET status='verified',confidence='verified' WHERE device_channel_id='correlated-channel'")
	excluded := get("/api/v1/mdm/enrolments?cursor=" + ids[2])
	var excludedPage deviceread.EnrolmentPage
	if err := json.Unmarshal(excluded.Body.Bytes(), &excludedPage); excluded.Code != 200 || err != nil || len(excludedPage.Enrolments) != 0 {
		t.Fatalf("verified correlation not excluded: %d %s err=%v", excluded.Code, excluded.Body, err)
	}
	for _, target := range []string{"/api/v1/mdm/enrolments", "/api/v1/mdm/enrolments/" + ids[0]} {
		request := mdmDeviceRouteRequest(http.MethodGet, target)
		request.Header.Del("X-CSRF-Token")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != 401 {
			t.Fatalf("missing CSRF status=%d", response.Code)
		}
		request = mdmDeviceRouteRequest(http.MethodGet, target)
		request.Header.Set("Sec-Fetch-Site", "cross-site")
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != 400 {
			t.Fatalf("cross-site status=%d", response.Code)
		}
	}
	t.Run("acknowledged storage", func(t *testing.T) {
		const total = "DeviceInformation/QueryResponses/DeviceCapacity"
		const free = "DeviceInformation/QueryResponses/AvailableDeviceCapacity"
		observedAt := time.Date(2026, 10, 13, 11, 0, 0, 0, time.UTC)
		for _, fact := range []struct{ id, path, value string }{
			{ids[0], total, `128.25`}, {ids[0], free, `0`},
			{ids[1], total, `256`}, // A reply on the first enrolment's queue cannot supply the second.
		} {
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation',$3,$4::jsonb,$5)`, fact.id, command, fact.path, fact.value, observedAt); err != nil {
				t.Fatal(err)
			}
		}
		read := func(id string) deviceread.EnrolmentInventory {
			t.Helper()
			response := get("/api/v1/mdm/enrolments/" + id)
			var record deviceread.EnrolmentDetail
			if err := json.Unmarshal(response.Body.Bytes(), &record); response.Code != http.StatusOK || err != nil {
				t.Fatalf("detail status=%d err=%v", response.Code, err)
			}
			return record.Inventory
		}
		storage := func(inventory deviceread.EnrolmentInventory) map[string]deviceread.EnrolmentInventoryItem {
			items := make(map[string]deviceread.EnrolmentInventoryItem)
			for _, item := range inventory.Items {
				if item.Name == "DeviceCapacity" || item.Name == "AvailableDeviceCapacity" {
					items[item.Name] = item
				}
			}
			return items
		}
		items := storage(read(ids[0]))
		for name, value := range map[string]string{"DeviceCapacity": "128.25", "AvailableDeviceCapacity": "0"} {
			item, ok := items[name]
			if !ok || item.Kind != "gigabytes" || item.State != "reported" || string(item.Value) != value || item.ObservedAt == nil || !item.ObservedAt.Equal(observedAt) {
				t.Errorf("storage %s = %+v (%s), want %s GB observed at %s", name, item, item.Value, value, observedAt)
			}
		}
		if items := storage(read(ids[1])); len(items) != 0 {
			t.Errorf("storage without a matching acknowledged queue was served: %v", items)
		}
		for _, invalid := range []string{`null`, `"0"`, `-1`} {
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_inventory_facts SET value=$3::jsonb WHERE enrolment_id=$1 AND path=$2`, ids[0], free, invalid); err != nil {
				t.Fatal(err)
			}
			inventory := read(ids[0])
			items := storage(inventory)
			if _, ok := items["AvailableDeviceCapacity"]; ok || inventory.Status != "observed" || string(items["DeviceCapacity"].Value) != "128.25" {
				t.Errorf("invalid storage %s should not hide the valid reading or appear as a value: %+v", invalid, inventory)
			}
		}
	})
	t.Run("acknowledged_mac_device_name", func(t *testing.T) {
		const namePath = "DeviceInformation/QueryResponses/DeviceName"
		const capacityPath = "DeviceInformation/QueryResponses/DeviceCapacity"
		mac, command, queue := uuid.NewString(), uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('name-test-channel','macos','Mac','macOS','27.0')`)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,'name-test-channel','name-test-channel','device',true,'topic','magic','aa',1)`, mac)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, mac)
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'DeviceInformation',decode('01','hex'),clock_timestamp()+interval '1 hour')`, command, uuid.NewString())
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, mac, command)
		exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',decode('01','hex'))`, queue, mac, command)
		observedAt := time.Date(2026, 10, 13, 11, 0, 0, 0, time.UTC)
		exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES
			($1,$2,'DeviceInformation',$3,'128.25',$5), ($1,$2,'DeviceInformation',$4,'"Example Mac"',$5)`, mac, command, capacityPath, namePath, observedAt)
		read := func(t *testing.T) deviceread.EnrolmentInventory {
			t.Helper()
			response := get("/api/v1/mdm/enrolments/" + mac)
			if response.Code != http.StatusOK {
				t.Fatalf("Mac enrolment detail status=%d, want 200", response.Code)
			}
			var record deviceread.EnrolmentDetail
			if err := json.Unmarshal(response.Body.Bytes(), &record); err != nil {
				t.Fatal(err)
			}
			if record.Enrolment.EnrolmentID != mac || record.Enrolment.State != "active" || record.Inventory.Status != "observed" {
				t.Fatal("Mac enrolment detail lost the active record or its observed inventory")
			}
			return record.Inventory
		}
		t.Run("valid_name", func(t *testing.T) {
			inventory := read(t)
			for _, item := range inventory.Items {
				if item.Name == "DeviceName" && item.Kind == "string" && item.State == "reported" && string(item.Value) == `"Example Mac"` && item.ObservedAt != nil && item.ObservedAt.Equal(observedAt) {
					return
				}
			}
			t.Fatalf("valid DeviceName not reported with its value and observation time: %+v", inventory.Items)
		})
		t.Run("malformed_name", func(t *testing.T) {
			// The legacy Mac projector allows a boolean scalar for DeviceName.
			if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_inventory_facts SET value='true' WHERE enrolment_id=$1 AND path=$2`, mac, namePath); err != nil {
				t.Fatal(err)
			}
			inventory := read(t)
			if len(inventory.Items) != 1 {
				t.Fatalf("expected only the unaffected capacity fact, got %+v", inventory.Items)
			}
			item := inventory.Items[0]
			if item.Name != "DeviceCapacity" || item.Kind != "gigabytes" || item.State != "reported" || string(item.Value) != "128.25" || item.ObservedAt == nil || !item.ObservedAt.Equal(observedAt) {
				t.Fatalf("valid capacity lost after omitting the malformed DeviceName: %+v (%s)", item, item.Value)
			}
		})
	})
	// Clearing the current queue is the existing Authenticate epoch boundary.
	if _, err := h.MigrationPool().Exec(ctx, `DELETE FROM mdm_enrolment_queue WHERE id=$1`, q); err != nil {
		t.Fatal(err)
	}
	reset := get("/api/v1/mdm/enrolments/" + ids[0])
	if err := json.Unmarshal(reset.Body.Bytes(), &detail); err != nil || detail.Inventory.Status != "unavailable" {
		t.Fatalf("prior epoch facts exposed: %s err=%v", reset.Body, err)
	}

	exec(`UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, ids[0])
	inactive := get("/api/v1/mdm/enrolments/" + ids[0])
	if err := json.Unmarshal(inactive.Body.Bytes(), &detail); inactive.Code != 200 || err != nil || detail.Enrolment.State != "disabled" {
		t.Fatalf("inactive detail=%d %s err=%v", inactive.Code, inactive.Body, err)
	}
	for _, action := range detail.Actions {
		if action.Available || action.Reason == nil {
			t.Fatalf("inactive mutation enabled: %+v", action)
		}
	}
	// A demoted/revoked principal cannot retain FleetRead through a stale session.
	exec(`UPDATE users SET state='disabled' WHERE id=$1`, user)
	if _, err := service.Enrolment(ctx, auth.Session{ID: sid.String(), UserID: user.String(), Scope: "general"}, ids[0]); !errors.Is(err, deviceread.ErrForbidden) {
		t.Fatalf("transaction reauthorization err=%v", err)
	}
	if _, err := service.RebindRefusals(ctx, auth.Session{ID: sid.String(), UserID: user.String(), Scope: "general"}, "", limits); !errors.Is(err, deviceread.ErrForbidden) {
		t.Fatalf("refusal read retained revoked FleetRead: %v", err)
	}
	if deniedRefusals := get("/api/v1/mdm/enrolment-rebind-refusals"); deniedRefusals.Code != 401 {
		t.Fatalf("revoked refusal HTTP=%d", deniedRefusals.Code)
	}
	denied := get("/api/v1/mdm/enrolments/" + ids[0])
	if denied.Code != 401 {
		t.Fatalf("demoted read=%d %s", denied.Code, denied.Body)
	}
}

type mdmEnrolmentFixtureService struct{ mdmDeviceRouteService }

func (mdmEnrolmentFixtureService) SearchEnrolments(context.Context, auth.Session, string, deviceread.EnrolmentListState, string, adminapi.Limits) (deviceread.EnrolmentPage, error) {
	detail := mdmEnrolmentFixtureDetail()
	return deviceread.EnrolmentPage{Enrolments: []deviceread.EnrolmentSummary{detail.Enrolment}}, nil
}
func (mdmEnrolmentFixtureService) RebindRefusals(context.Context, auth.Session, string, adminapi.Limits) (deviceread.EnrolmentRebindRefusalPage, error) {
	at := time.Date(2026, 10, 25, 16, 1, 0, 0, time.UTC)
	until := at.Add(14 * time.Minute)
	id := "11111111-1111-4111-8111-111111111111"
	return deviceread.EnrolmentRebindRefusalPage{Refusals: []deviceread.EnrolmentRebindRefusal{
		{SubjectKind: "enrolment", SubjectID: id, EnrolmentID: &id, Reason: "foreign-lineage-held-channel", LastRefusedAt: at, ChannelHold: &deviceread.EnrolmentChannelHold{State: "held"}},
		{SubjectKind: "device-channel", SubjectID: "55555555-5555-5555-8555-555555555555", Reason: "foreign-lineage-held-channel", LastRefusedAt: at.Add(time.Minute), ChannelHold: &deviceread.EnrolmentChannelHold{State: "awaiting-token-update", HeldUntil: &until}},
	}}, nil
}
func (mdmEnrolmentFixtureService) Enrolment(context.Context, auth.Session, string) (deviceread.EnrolmentDetail, error) {
	return mdmEnrolmentFixtureDetail(), nil
}
func (mdmEnrolmentFixtureService) EnrolmentEligibilityWithRuntime(context.Context, auth.Session, string, deviceread.EnrolmentRuntime) (deviceread.EnrolmentEligibility, error) {
	detail := mdmEnrolmentFixtureDetail()
	return deviceread.EnrolmentEligibility{
		Enrolment: detail.Enrolment,
		Actions:   detail.Actions,
		LostMode:  detail.LostMode,
	}, nil
}
func mdmEnrolmentFixtureDetail() deviceread.EnrolmentDetail {
	platform, family, version, serial := "ios", "iPhone", "26.1", "SYNTHETIC-SERIAL"
	at := time.Date(2026, 10, 13, 10, 0, 0, 0, time.UTC)
	reason := "This action is not supported by this enrolment console."
	actions := []deviceread.EnrolmentAction{{Action: "inventory", Available: true}}
	for _, action := range []string{"declarative-sync", "restart", "shutdown", "lock", "erase", "return-to-service"} {
		actions = append(actions, deviceread.EnrolmentAction{Action: action, Reason: &reason})
	}
	return deviceread.EnrolmentDetail{Enrolment: deviceread.EnrolmentSummary{EnrolmentID: "11111111-1111-4111-8111-111111111111", Platform: &platform, ModelFamily: &family, OSVersion: &version, State: "active", Correlation: "pending", LastSeenAt: at, CreatedAt: at, EnrolmentType: "device", Supervised: nil, ADE: true, BootstrapEscrow: deviceread.BootstrapEscrowPresent, SerialNumber: &serial}, Inventory: deviceread.EnrolmentInventory{Status: "observed", Items: []deviceread.EnrolmentInventoryItem{{Name: "IsMDMLostModeEnabled", Kind: "boolean", State: "reported", Value: json.RawMessage("false"), ObservedAt: &at}, {Name: "ServiceSubscriptions", Kind: "subscriptions", State: "reported", Value: json.RawMessage(`{"schemaVersion":1,"state":"reported","items":[{"CurrentCarrierNetwork":"Lab carrier","IsRoaming":false}]}`), ObservedAt: &at}}}, DeclarativeStatus: "unavailable", DeviceFacts: statusfacts.Unreported(), Actions: actions, ChannelHold: &deviceread.EnrolmentChannelHold{State: deviceread.ChannelHoldHeld}, InstalledApplications: &deviceread.EnrolmentInstalledApplications{Status: "observed", ObservedAt: &at, ObservedCount: 2, Items: []map[string]any{{"Identifier": "com.example.managed", "Name": "Example Managed", "ShortVersion": "1.0", "Version": "100", "Source": "Declarative Device Management"}, {"Identifier": "com.example.unmanaged", "Name": "Example Unmanaged", "ShortVersion": "3.2", "AppStoreVendable": true, "DynamicSize": int64(4096)}}}, Certificates: mdmEnrolmentFixtureCertificates(at)}
}

// mdmEnrolmentFixtureCertificates is one certificate in each expiry state the
// console shows, and one the device sent but nobody could parse.
func mdmEnrolmentFixtureCertificates(at time.Time) deviceread.EnrolmentCertificates {
	text := func(value string) *string { return &value }
	moment := func(value time.Time) *time.Time { return &value }
	yes, no := true, false
	return deviceread.EnrolmentCertificates{Status: "observed", ExpiryWarningSeconds: 2592000, EvaluatedAt: moment(at), Items: []deviceread.EnrolmentCertificate{
		{Source: "declarative", Identifier: "wifi-identity", State: "parsed", CommonName: text("Example Wi-Fi identity"), Subject: text("CN=Example Wi-Fi identity,O=Example Org"), Issuer: text("CN=Example Issuing CA,O=Example Org"), SerialNumber: text("1597"), NotBefore: moment(at.AddDate(-1, 0, 0)), NotAfter: moment(at.Add(-time.Hour)), IsIdentity: &yes, SHA256: text("1111111111111111111111111111111111111111111111111111111111111111"), DeclarationIdentifier: text("com.example.wifi"), Expiry: "expired", ObservedAt: at},
		{Source: "certificate-list", Identifier: "0", State: "parsed", CommonName: text("Example VPN identity"), Subject: text("CN=Example VPN identity"), Issuer: text("CN=Example Issuing CA,O=Example Org"), SerialNumber: text("0A"), NotBefore: moment(at.AddDate(0, -11, 0)), NotAfter: moment(at.AddDate(0, 0, 7)), IsIdentity: &yes, SHA256: text("2222222222222222222222222222222222222222222222222222222222222222"), Expiry: "expiring", ObservedAt: at},
		{Source: "certificate-list", Identifier: "1", State: "parsed", CommonName: text("Example Root"), Subject: text("CN=Example Root,O=Example Org"), Issuer: text("CN=Example Root,O=Example Org"), SerialNumber: text("01"), NotBefore: moment(at.AddDate(-2, 0, 0)), NotAfter: moment(at.AddDate(8, 0, 0)), IsIdentity: &no, SHA256: text("3333333333333333333333333333333333333333333333333333333333333333"), Expiry: "valid", ObservedAt: at},
		{Source: "certificate-list", Identifier: "2", State: "unreadable", CommonName: text("Example unreadable"), IsIdentity: &no, SHA256: text("4444444444444444444444444444444444444444444444444444444444444444"), Expiry: "unknown", ObservedAt: at},
	}}
}
func TestMDMEnrolmentReadPublicHandlerFixtures(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	service := &mdmEnrolmentFixtureService{}
	if err := MountMDMDeviceRoutes(router, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{"refusals.json": "/api/v1/mdm/enrolment-rebind-refusals", "list.json": "/api/v1/mdm/enrolments", "detail.json": "/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, target))
		if response.Code != 200 {
			t.Fatalf("%s status=%d %s", target, response.Code, response.Body)
		}
		filename := filepath.Join("testdata", "mdm-enrolment-read", name)
		if os.Getenv("UPDATE_MDM_ENROLMENT_READ_FIXTURES") == "1" {
			if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filename, append(response.Body.Bytes(), '\n'), 0600); err != nil {
				t.Fatal(err)
			}
		}
		fixture, err := os.ReadFile(filename) // #nosec G304 -- Path comes only from the fixed fixture map above.
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.TrimSpace(fixture), response.Body.Bytes()) {
			t.Fatalf("public fixture differs: %s", name)
		}
	}
}
func TestMDMEnrolmentOpenAPIPaths(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMEnrolmentReadOpenAPI(document, false)
	paths := document["paths"].(map[string]any)
	schemes := document["components"].(map[string]any)["securitySchemes"].(map[string]any)
	for _, path := range []string{"/api/v1/mdm/enrolment-rebind-refusals", "/api/v1/mdm/enrolments", "/api/v1/mdm/enrolments/{enrolmentId}"} {
		if paths[path] == nil {
			t.Errorf("public OpenAPI missing operation %s", path)
		}
		if schemes[path] != nil {
			t.Errorf("operation %s incorrectly registered as authentication scheme", path)
		}
	}
	var state map[string]any
	for _, parameter := range paths["/api/v1/mdm/enrolments"].(map[string]any)["get"].(map[string]any)["parameters"].([]map[string]any) {
		if parameter["name"] == "state" {
			state = parameter
		}
	}
	if state == nil || state["in"] != "query" || state["required"] != false {
		t.Fatalf("list state parameter = %v", state)
	}
	// The installed-application list has no item cap.
	detail := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMFleetEnrolmentDetail"].(map[string]any)
	applications := detail["properties"].(map[string]any)["installedApplications"].(map[string]any)["oneOf"].([]any)[0].(map[string]any)
	if items := applications["properties"].(map[string]any)["items"].(map[string]any); items["maxItems"] != nil {
		t.Fatalf("installedApplications maxItems = %v, want none", items["maxItems"])
	}
	// The summary schema carries the enrolment evidence as required, closed fields.
	summary := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMFleetEnrolment"].(map[string]any)
	properties := summary["properties"].(map[string]any)
	required, _ := summary["required"].([]string)
	for _, field := range []string{"createdAt", "enrolmentType", "supervised", "ade", "bootstrapEscrow", "serialNumber", "apns"} {
		if properties[field] == nil || !slices.Contains(required, field) {
			t.Errorf("MDMFleetEnrolment lacks required field %s", field)
		}
	}
	if !reflect.DeepEqual(properties["bootstrapEscrow"].(map[string]any)["enum"], []string{"present", "absent", "not-applicable"}) {
		t.Errorf("bootstrapEscrow schema = %v", properties["bootstrapEscrow"])
	}
	if !reflect.DeepEqual(properties["supervised"].(map[string]any)["type"], []string{"boolean", "null"}) {
		t.Errorf("supervised schema = %v", properties["supervised"])
	}
	if !reflect.DeepEqual(properties["serialNumber"].(map[string]any)["type"], []string{"string", "null"}) {
		t.Errorf("serialNumber schema = %v", properties["serialNumber"])
	}
	apns, ok := properties["apns"].(map[string]any)
	if !ok {
		t.Fatal("missing APNs observation schema")
	}
	variants, ok := apns["oneOf"].([]any)
	if !ok || len(variants) != 3 {
		t.Fatalf("APNs schema does not distinguish absent, accepted and non-accepted: %v", apns)
	}
	for _, variant := range variants {
		object := variant.(map[string]any)
		if object["additionalProperties"] != false || !reflect.DeepEqual(object["required"], []string{"lastOutcome", "lastOutcomeAt", "contactAfterAcceptance"}) {
			t.Errorf("APNs observation is not an exact public object: %v", object)
		}
	}
	schema := state["schema"].(map[string]any)
	if !reflect.DeepEqual(schema["enum"], []string{"active", "disabled", "checked-out", "retired", "all"}) || schema["default"] != "active" {
		t.Errorf("list state schema = %v", schema)
	}
	var viewParam map[string]any
	for _, parameter := range paths["/api/v1/mdm/enrolments/{enrolmentId}"].(map[string]any)["get"].(map[string]any)["parameters"].([]map[string]any) {
		if parameter["name"] == "view" {
			viewParam = parameter
		}
	}
	if viewParam == nil || viewParam["in"] != "query" || viewParam["required"] != false || !reflect.DeepEqual(viewParam["schema"].(map[string]any)["enum"], []string{"eligibility"}) {
		t.Fatalf("detail view parameter = %v", viewParam)
	}
	if document["components"].(map[string]any)["schemas"].(map[string]any)["MDMFleetEnrolmentEligibility"] == nil {
		t.Fatal("missing MDMFleetEnrolmentEligibility schema")
	}
}

func TestMDMEnrolmentEligibilityHTTPValidatesOpenAPI(t *testing.T) {
	t.Parallel()
	router := composeFullManifestRouter(t, oidcOnlyManifestConfig(t))
	document := fetchOpenAPIDocument(t, router)

	deviceRouter := chi.NewRouter()
	service := &mdmEnrolmentFixtureService{}
	if err := MountMDMDeviceRoutes(deviceRouter, MDMDeviceRoutesConfig{Sessions: mdmDeviceRouteSessions{}, Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	deviceRouter.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/11111111-1111-4111-8111-111111111111?view=eligibility"))
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("eligibility HTTP %d headers=%v body=%s", response.Code, response.Header(), response.Body)
	}
	if err := validateLayerResponse(t, document, "/api/v1/mdm/enrolments/{enrolmentId}", "get", "200", response.Body.Bytes()); err != nil {
		t.Fatalf("eligibility response rejected by OpenAPI schema: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	for _, omitted := range []string{"inventory", "certificates", "enrolmentHistory", "installedApplications", "deviceFacts", "declarativeChannel", "settingsCommands", "channelHold"} {
		if _, present := raw[omitted]; present {
			t.Errorf("eligibility response unexpectedly included %s", omitted)
		}
	}
}
