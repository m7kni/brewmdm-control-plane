package pkgcatalogue_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

// #4321 over HTTP with the real service: the device session decides the Mac, and
// the server decides the offer, the licence and the user. No request here
// reaches Apple: no Apps and Books client exists in this fixture.
func TestLicensedStoreRequestsOverHTTP(t *testing.T) {
	t.Parallel()
	f, left := newDeliveryFixture(t), 4
	if err := f.service.EnableSelfService(requestBudget{&left}); err != nil {
		t.Fatal(err)
	}
	enrolment := f.mac(t, 8191)
	nameQuery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, enrolment.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, enrolment, nameQuery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Example Mac", "ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	_, deviceID := f.agentMac(t, enrolment)
	other := f.mac(t, 8191)
	_, otherDevice := f.agentMac(t, other)
	f.exec(t, `UPDATE mdm_devices d SET serial_number='fixture-'||left(e.id::text,8) FROM mdm_enrolments e WHERE e.device_channel_id=d.device_channel_id AND e.id=ANY($1::uuid[])`, []uuid.UUID{enrolment, other})
	unit, snapshot, assignment := uuid.New(), uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{"id":"fixture-service","name":"BrewMDM","metadata":"fixture-instance"}')`, unit)
	f.exec(t, `INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,verified_at) VALUES('1234567890','com.example.store','Example Store App',clock_timestamp())`)
	f.exec(t, `INSERT INTO mdm_apps_books_catalogue_snapshots(id,unit_id,recorded_at,coverage,unlimited,page_index,total_pages,page_size,version_id) VALUES($1,$2,clock_timestamp(),'complete',false,0,1,1,'fixture')`, snapshot, unit)
	f.exec(t, `INSERT INTO mdm_apps_books_catalogue_rows(snapshot_id,unlimited,row_position,adam_id,pricing_param,product_type,device_assignable,supported_platforms) VALUES($1,false,0,'1234567890','STDQ','App',true,'{macOS}')`, snapshot)
	f.exec(t, `INSERT INTO mdm_apps_books_catalogue_asset_observations(unit_id,snapshot_id,latest_attempt_outcome,latest_attempt_at) VALUES($1,$2,'recorded',clock_timestamp())`, unit, snapshot)
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,'1234567890','STDQ',$3,$4,clock_timestamp(),'optional')`,
		assignment, unit, f.groupOf(t, enrolment), f.owner.UserID)

	router := chi.NewRouter()
	if err := httpapi.MountAgentManagedItemsRoutes(router, httpapi.AgentManagedItemsRoutesConfig{
		Authority: httpapi.NewAgentSessionAuthorizer(f.h.ApplicationPool()), Service: f.service, IngressBytes: 8192,
	}); err != nil {
		t.Fatal(err)
	}
	const user = `"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":100017}`
	send := func(device uuid.UUID, path, body, key string, status int) []byte {
		t.Helper()
		secret := selfServiceFixtureSecret(device)
		request := httptest.NewRequestWithContext(f.ctx, http.MethodPost, "/agent/v1/catalogue/managed-items/"+path, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(secret[:]))
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != status {
			t.Fatalf("%s %s = %d %s; want %d", path, body, response.Code, response.Body, status)
		}
		return response.Body.Bytes()
	}
	list := func(device uuid.UUID, extra string) catalogueprotocol.ManagedCatalogueQueryResponseV3 {
		t.Helper()
		var page catalogueprotocol.ManagedCatalogueQueryResponseV3
		if err := json.Unmarshal(send(device, "query", `{"schemaVersion":3,`+user+extra+`}`, "", http.StatusOK), &page); err != nil || page.SchemaVersion != 3 {
			t.Fatalf("page = %+v %v", page, err)
		}
		return page
	}

	// A valid first page is an answer for every Mac and filter, never a refusal.
	page := list(deviceID, "")
	if len(page.StoreItems) != 1 || page.StoreItems[0].OfferID != assignment.String() || page.StoreItems[0].DisplayName != "Example Store App" || page.StoreItems[0].Request != nil {
		t.Fatalf("store items = %+v", page.StoreItems)
	}
	for extra, want := range map[string]int{`,"search":"STORE"`: 1, `,"search":"absent"`: 0, `,"search":"\u0000"`: 0, `,"category":"Utilities"`: 0} {
		if got := list(deviceID, extra); len(got.StoreItems) != want {
			t.Errorf("%s lists %d store items, want %d", extra, len(got.StoreItems), want)
		}
	}
	if got := list(otherDevice, ""); len(got.StoreItems) != 0 || len(got.Items) != 0 {
		t.Fatalf("a Mac outside the group lists %+v", got)
	}
	f.exec(t, `UPDATE mdm_enrolments SET enabled=false,topic=NULL,push_magic=NULL,token_hex=NULL,token_update_tally=0 WHERE id=$1`, other)
	if got := list(otherDevice, ""); len(got.StoreItems) != 0 {
		t.Fatalf("an unenrolled Mac lists %+v", got.StoreItems)
	}
	for _, version := range []string{"1", "2"} {
		if body := send(deviceID, "query", `{"schemaVersion":`+version+`,`+user+`}`, "", http.StatusOK); string(body) != `{"schemaVersion":`+version+`,"items":[],"nextCursor":null}` {
			t.Errorf("version %s page = %s", version, body)
		}
	}

	item := page.StoreItems[0].ItemID
	selection := func(item, offer, user string) string {
		return fmt.Sprintf(`{"schemaVersion":3,"source":"licensed-store","itemId":%q,"offerId":%q,%s}`, item, offer, user)
	}
	send(deviceID, "requests", selection(item, assignment.String(), user), "fixture-unlicensed-key", http.StatusConflict) // No licence and no plan to get one.
	f.exec(t, `INSERT INTO mdm_apps_books_licence_plans(unit_id,adam_id,pricing_param,enabled) VALUES($1,'1234567890','STDQ',true)`, unit)
	if got := list(deviceID, ""); !got.StoreItems[0].RequestAvailable {
		t.Fatal("a licensable app cannot be requested")
	}

	// #406: version 4 says what the Mac has of the app. Version 3 is unchanged.
	placed := func(name, state, version string, available bool) {
		t.Helper()
		var page catalogueprotocol.ManagedCatalogueQueryResponseV4
		if err := json.Unmarshal(send(deviceID, "query", `{"schemaVersion":4,`+user+`}`, "", http.StatusOK), &page); err != nil || len(page.StoreItems) != 1 {
			t.Fatalf("%s: version 4 page = %+v %v", name, page, err)
		}
		got, reported := page.StoreItems[0], ""
		if got.InstalledVersion != nil {
			reported = *got.InstalledVersion
		}
		if string(got.InstallState) != state || reported != version || got.RequestAvailable != available {
			t.Errorf("%s = %s %q available %t; want %s %q %t", name, got.InstallState, reported, got.RequestAvailable, state, version, available)
		}
		if v3 := list(deviceID, "").StoreItems[0]; !v3.RequestAvailable {
			t.Errorf("%s changed the version 3 page", name)
		}
	}
	storeApp := func(update any) map[string]any {
		out := map[string]any{"Identifier": "com.example.store", "ShortVersion": "3.4", "Version": "340", "Installing": false}
		if update != nil {
			out["HasUpdateAvailable"] = update
		}
		return out
	}
	placed("absent", "not-installed", "", true)
	f.reported(t, enrolment, apps(storeApp(true)))
	placed("an update", "update-available", "3.4", true)
	f.reported(t, enrolment, apps(storeApp(nil)))
	placed("no update key", "installed", "3.4", false)
	f.reported(t, enrolment, apps(storeApp(false)))
	placed("no update", "up-to-date", "3.4", false)
	// The Mac was told to install the app after it gave that list.
	f.exec(t, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,declared_at) VALUES($1,$2,'1234567890','STDQ',$3,'fixture-serial',clock_timestamp())`, uuid.New(), unit, enrolment)
	placed("an install after the answer", "unknown", "", true)
	f.exec(t, `DELETE FROM mdm_apps_books_installs WHERE enrolment_id=$1`, enrolment)
	f.reported(t, enrolment, apps())

	send(deviceID, "requests", selection(uuid.NewString(), assignment.String(), user), "fixture-unknown-item", http.StatusNotFound)
	send(deviceID, "requests", selection(item, uuid.NewString(), user), "fixture-other-offer", http.StatusConflict)
	send(otherDevice, "requests", selection(item, assignment.String(), user), "fixture-other-device", http.StatusNotFound)
	send(uuid.New(), "requests", selection(item, assignment.String(), user), "fixture-no-session", http.StatusUnauthorized)
	if n := f.count(t, `SELECT count(*) FROM mdm_licensed_self_service_requests`); n != 0 {
		t.Fatalf("refusals made %d requests", n)
	}
	const key = "fixture-accepted-key"
	var accepted, repeated catalogueprotocol.ManagedCatalogueStoreSelectionResultV3
	if err := json.Unmarshal(send(deviceID, "requests", selection(item, assignment.String(), user), key, http.StatusCreated), &accepted); err != nil ||
		accepted.Request.ItemID != item || accepted.Request.OfferID != assignment.String() || accepted.Request.AppStoreID != "1234567890" {
		t.Fatalf("accepted = %+v %v", accepted, err)
	}
	if err := json.Unmarshal(send(deviceID, "requests", selection(item, assignment.String(), user), key, http.StatusOK), &repeated); err != nil || repeated.Request.ID != accepted.Request.ID {
		t.Fatalf("replay = %+v %v", repeated, err)
	}
	second := strings.Replace(user, `"uid":501`, `"uid":502`, 1)
	send(deviceID, "requests", selection(item, assignment.String(), second), key, http.StatusConflict)
	send(deviceID, "requests", selection(item, assignment.String(), second), "fixture-second-user", http.StatusConflict)
	session := strings.Replace(user, `"auditSessionId":100017`, `"auditSessionId":100018`, 1)
	send(deviceID, "requests", selection(item, assignment.String(), session), key, http.StatusConflict) // The key of another submission.
	left = 0
	send(deviceID, "requests", selection(item, assignment.String(), user), "fixture-over-quota", http.StatusTooManyRequests)
	if n := f.count(t, `SELECT count(*) FROM mdm_licensed_self_service_requests`); n != 1 {
		t.Fatalf("%d requests after replays and refusals", n)
	}
	if got := list(deviceID, "").StoreItems[0].Request; got == nil || got.ID != accepted.Request.ID {
		t.Fatalf("listed request = %+v", got)
	}

	// The console reads the same request, for every Mac or for one.
	for name, tc := range map[string]struct {
		scope pkgcatalogue.SelfServiceRequestScope
		want  int
	}{
		"every Mac":     {pkgcatalogue.SelfServiceRequestScope{}, 1},
		"its device":    {pkgcatalogue.SelfServiceRequestScope{DeviceID: deviceID}, 1},
		"its enrolment": {pkgcatalogue.SelfServiceRequestScope{EnrolmentID: enrolment}, 1},
		"another Mac":   {pkgcatalogue.SelfServiceRequestScope{DeviceID: otherDevice}, 0},
	} {
		read, err := f.service.ReadStoreRequests(f.ctx, f.auditor, tc.scope, "")
		if err != nil || len(read.Items) != tc.want || read.NextCursor != nil {
			t.Fatalf("%s = %+v %v", name, read, err)
		}
		if tc.want == 1 {
			if got := read.Items[0]; got.ID != accepted.Request.ID || got.LocalUID != 501 || got.DeviceID != deviceID.String() || got.EnrolmentID != enrolment.String() || got.State != string(accepted.Request.State) ||
				got.DeviceDisplayName == nil || *got.DeviceDisplayName != "Example Mac" {
				t.Fatalf("%s request = %+v", name, got)
			}
			assertConsoleFixtureShape(t, read, "self-service-store-requests.json")
		}
	}
	if _, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, "not-a-cursor"); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Errorf("a malformed cursor = %v", err)
	}
	if _, err := f.service.ReadStoreRequests(f.ctx, auth.Session{UserID: f.auditor.UserID}, pkgcatalogue.SelfServiceRequestScope{}, ""); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Errorf("a reader with no session = %v", err)
	}

	f.ageAnswers(t, enrolment)
	var stale catalogueprotocol.ManagedCatalogueQueryResponseV4
	if err := json.Unmarshal(send(deviceID, "query", `{"schemaVersion":4,`+user+`}`, "", http.StatusOK), &stale); err != nil || len(stale.StoreItems) != 1 || stale.StoreItems[0].InstallState != catalogueprotocol.ManagedCatalogueInstallStateV4Unknown {
		t.Errorf("a stale answer = %+v %v, want unknown", stale.StoreItems, err)
	}

	// Withdrawing the offer ends an undelivered request and lists nothing.
	f.exec(t, `UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE id=$1`, assignment)
	if got := list(deviceID, ""); len(got.StoreItems) != 0 {
		t.Fatalf("a withdrawn offer lists %+v", got.StoreItems)
	}
	read, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, "")
	if err != nil || len(read.Items) != 1 || read.Items[0].State != "failed" || read.Items[0].Reason == nil || *read.Items[0].Reason != "offer-withdrawn" {
		t.Fatalf("after the withdrawal = %+v %v", read, err)
	}

	// A required assignment installs the app itself, so nobody can ask for it.
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode)
 SELECT $1,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,clock_timestamp(),'required' FROM mdm_apps_books_group_assignments WHERE id=$2`, uuid.New(), assignment)
	if got := list(deviceID, ""); len(got.StoreItems) != 0 {
		t.Fatalf("a required app is offered: %+v", got.StoreItems)
	}
	f.exec(t, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.auditor.ID)
	if _, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, ""); !errors.Is(err, pkgcatalogue.ErrForbidden) {
		t.Errorf("a reader with a revoked session = %v", err)
	}
}

// Pages continue in order without a gap or a repeat.
func TestStoreRequestPagesContinueInOrder(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	enrolment := f.mac(t, 8191)
	nameQuery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, enrolment.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, enrolment, nameQuery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Example Mac", "ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	_, deviceID := f.agentMac(t, enrolment)
	unit, assignment := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{}')`, unit)
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,'1234567890','STDQ',$3,$4,clock_timestamp(),'optional')`,
		assignment, unit, f.groupOf(t, enrolment), f.owner.UserID)
	first, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{}, "")
	if err != nil || first.Items == nil || len(first.Items) != 0 {
		t.Fatalf("no requests = %+v %v", first, err)
	}
	// Pairs share a time, so the ID has to break the tie.
	f.exec(t, `INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,requester_local_uid,requester_audit_session_id,requested_at,closed_at)
 SELECT gen_random_uuid(),$1,'1234567890','STDQ',$2,$3,e.id,d.authentication_generation,501,1,now()-(n/2)*interval '1 minute',now()
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id), generate_series(1,250) n WHERE e.id=$4`, unit, assignment, deviceID, enrolment)
	var got []string
	cursor := ""
	for range 250 {
		page, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{DeviceID: deviceID}, cursor)
		if err != nil {
			t.Fatal(err)
		}
		for _, request := range page.Items {
			got = append(got, request.ID)
		}
		if page.NextCursor == nil {
			break
		}
		cursor = *page.NextCursor
	}
	var want []string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT array_agg(id::text ORDER BY requested_at DESC,id DESC) FROM mdm_licensed_self_service_requests`).Scan(&want); err != nil {
		t.Fatal(err)
	}
	if cursor == "" || strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("pages gave %d requests, want the %d in order over more than one page", len(got), len(want))
	}
}

// Paging App Store requests with search returns every matching request once,
// across multiple pages, matching by app name, reported DeviceName, or logical name.
func TestStoreRequestPagedSearchReturnsEveryMatchOnce(t *testing.T) {
	t.Parallel()
	f := newSelfServiceFixture(t)
	studio, logic, unnamed := f.mac(t, 8191), f.mac(t, 8191), f.mac(t, 8191)
	nameQuery, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, studio.String(), "DeviceInformation")
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, studio, nameQuery.CommandUUID, map[string]any{"QueryResponses": map[string]any{"DeviceName": "Studio %_ Mac", "ProductName": "MacBookPro18,1", "OSVersion": "26.0", "IsSupervised": true}})
	_, studioDevice := f.agentMac(t, studio)
	_, logicDevice := f.agentMac(t, logic)
	_, unnamedDevice := f.agentMac(t, unnamed)
	f.exec(t, `INSERT INTO device_logical_names(device_id,logical_name,updated_by_user_id) VALUES($1,'Logic Lab Mac',$2)`, logicDevice, f.owner.UserID)

	unit := uuid.New()
	assignMatch, assignOther := uuid.New(), uuid.New()
	f.exec(t, `INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-library','{}')`, unit)
	f.exec(t, `INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,verified_at) VALUES
('1111111111','com.example.alpha','Alpha Sketch',clock_timestamp()),
('2222222222','com.example.beta','Beta Terminal',clock_timestamp())`)
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES
($1,$2,'1111111111','STDQ',$3,$4,clock_timestamp(),'optional'),
($5,$2,'2222222222','STDQ',$3,$4,clock_timestamp(),'optional')`,
		assignMatch, unit, f.groupOf(t, studio, logic, unnamed), f.owner.UserID, assignOther)

	seed := func(adam string, assign, device, enrolment uuid.UUID, count int) {
		t.Helper()
		f.exec(t, `INSERT INTO mdm_licensed_self_service_requests(id,unit_id,adam_id,pricing_param,group_assignment_id,device_id,enrolment_id,authentication_generation,requester_local_uid,requester_audit_session_id,requested_at,closed_at)
 SELECT gen_random_uuid(),$1,$2,'STDQ',$3,$4,e.id,d.authentication_generation,501,1,now()-(n/2)*interval '1 minute',now()
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id), generate_series(1,$6::int) n WHERE e.id=$5`,
			unit, adam, assign, device, enrolment, count)
	}
	// Mix matching and non-matching rows across >1 page (100 per page).
	seed("1111111111", assignMatch, unnamedDevice, unnamed, 120)
	seed("2222222222", assignOther, studioDevice, studio, 110)
	seed("2222222222", assignOther, logicDevice, logic, 25)
	seed("2222222222", assignOther, unnamedDevice, unnamed, 90)

	collectAll := func(scope pkgcatalogue.SelfServiceRequestScope) []pkgcatalogue.StoreSelfServiceRequest {
		t.Helper()
		var all []pkgcatalogue.StoreSelfServiceRequest
		seen := map[string]int{}
		cursor := ""
		for range 20 {
			page, err := f.service.ReadStoreRequests(f.ctx, f.auditor, scope, cursor)
			if err != nil {
				t.Fatalf("scope %+v cursor %q: %v", scope, cursor, err)
			}
			for _, item := range page.Items {
				seen[item.ID]++
				if seen[item.ID] > 1 {
					t.Fatalf("duplicate store request %s across pages", item.ID)
				}
				all = append(all, item)
			}
			if page.NextCursor == nil {
				return all
			}
			cursor = *page.NextCursor
		}
		t.Fatal("store search pagination did not terminate")
		return nil
	}

	// App name search across multiple pages.
	alpha := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "  sketch "})
	if len(alpha) != 120 {
		t.Fatalf("app search returned %d requests, want 120", len(alpha))
	}
	for _, item := range alpha {
		if item.DeviceDisplayName != nil {
			t.Fatalf("unnamed Mac should have nil DeviceDisplayName, got %q", *item.DeviceDisplayName)
		}
	}

	// Literal %_ Mac DeviceName search across multiple pages.
	studioHits := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "%_ mac"})
	if len(studioHits) != 110 {
		t.Fatalf("DeviceName literal search returned %d requests, want 110", len(studioHits))
	}
	for _, item := range studioHits {
		if item.DeviceDisplayName == nil || *item.DeviceDisplayName != "Studio %_ Mac" {
			t.Fatalf("DeviceDisplayName = %v, want Studio %%_ Mac", item.DeviceDisplayName)
		}
	}

	// Logical name search.
	logicHits := collectAll(pkgcatalogue.SelfServiceRequestScope{Search: "logic lab"})
	if len(logicHits) != 25 || *logicHits[0].DeviceDisplayName != "Logic Lab Mac" {
		t.Fatalf("logical name search = %d items (%v), want 25 for Logic Lab Mac", len(logicHits), logicHits)
	}

	// Cursor from one search is refused for another search, and State is refused on store requests.
	firstAlpha, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{Search: "sketch"}, "")
	if err != nil || firstAlpha.NextCursor == nil {
		t.Fatalf("first page = %+v, %v", firstAlpha, err)
	}
	if _, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{Search: "terminal"}, *firstAlpha.NextCursor); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("cross-search cursor = %v, want ErrInvalid", err)
	}
	if _, err := f.service.ReadStoreRequests(f.ctx, f.auditor, pkgcatalogue.SelfServiceRequestScope{State: pkgcatalogue.RequestStateFilterAwaitingApproval}, ""); !errors.Is(err, pkgcatalogue.ErrInvalid) {
		t.Fatalf("state filter on store requests = %v, want ErrInvalid", err)
	}
}
