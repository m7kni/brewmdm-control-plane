package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The typed page mirrors the recorded single-page fixture the appsbooks parser
// tests decode (internal/mdm/appsbooks catalogueBody); the parser-to-writer path
// itself is proven there. No Apple call or producer participates here.
func appsCatalogueCapturedPage(unit appsbooks.Unit, unlimited bool, at time.Time) *appsbooks.AssetsPage {
	yes := true
	zero, ten, largest := int32(0), int32(10), int32(2147483647)
	next := int32(3)
	page := &appsbooks.AssetsPage{UnitID: unit.ID, LibraryUID: unit.UID, RecordedAt: at, Request: appsbooks.AssetsPageRequest{PageIndex: 2, Unlimited: unlimited}, CurrentPageIndex: 2, NextPageIndex: &next, TotalPages: 4, Size: 2, VersionID: "fixture-version"}
	first := appsbooks.AssetDetails{AdamID: "opaque-id", PricingParam: "STDQ", ProductType: "App", DeviceAssignable: &yes, SupportedPlatforms: []string{"iOS", "macOS"}, AssignedCount: &largest}
	second := appsbooks.AssetDetails{AdamID: "opaque-id", PricingParam: "PLUS", ProductType: "Book", SupportedPlatforms: []string{"iOS"}}
	if unlimited {
		page.UnlimitedAssets = []appsbooks.AssetDetails{first, second}
	} else {
		page.Assets = []appsbooks.FiniteAsset{{AssetDetails: first, AvailableCount: &zero, TotalCount: &ten, RetiredCount: &zero}, {AssetDetails: second}}
	}
	return page
}

func TestAppsCatalogueApplicationRouterAndCapturedResponses(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startLedgerSchemaHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sid, user, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.MigrationPool(), sid)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := appsbooks.NewCatalogueService(h.ApplicationPool(), limits)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(h.ApplicationPool())
	router, err := NewRouter(RouterConfig{ReleaseVersion: "apps-catalogue-compose-proof", Ready: adeComposeReadiness{}, BrowserSessions: sessions, BrowserOrigin: "https://console.example.test",
		AppsCatalogue: &AppsCatalogueRoutesConfig{Sessions: sessions, Service: service, Assignments: service, ExpectedOrigin: "https://console.example.test", Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	unit := appsbooks.Unit{ID: "abf603d3-3d1c-4902-aa11-e07852d95653", UID: "fixture-library", MdmInfo: appsbooks.MdmInfo{ID: "fixture-service", Name: "BrewMDM", Metadata: "fixture-instance"}}
	write := func(fn func(pgx.Tx) error) {
		t.Helper()
		if err := pgx.BeginFunc(ctx, h.ApplicationPool(), fn); err != nil {
			t.Fatal(err)
		}
	}
	// Every capture must satisfy the schema the application router publishes.
	specResponse := httptest.NewRecorder()
	router.ServeHTTP(specResponse, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/openapi.json"))
	var document map[string]any
	if specResponse.Code != http.StatusOK || json.Unmarshal(specResponse.Body.Bytes(), &document) != nil {
		t.Fatal("invalid application OpenAPI")
	}
	var observationIDs []string
	capture := func(name string, status int) map[string]any {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath))
		if response.Code != status || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET %s=%d %s", appsCataloguePath, response.Code, response.Body)
		}
		wire := append([]byte(nil), response.Body.Bytes()...)
		if dir := os.Getenv("APPS_CATALOGUE_CAPTURE_DIR"); dir != "" {
			if !filepath.IsAbs(dir) {
				t.Fatal("capture directory must be absolute")
			}
			// #nosec G703 -- opt-in absolute capture directory from the test environment; fixed capture names.
			if err := os.WriteFile(filepath.Join(dir, name), wire, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := validateLayerResponse(t, document, appsCataloguePath, "get", strconv.Itoa(status), wire); err != nil {
			t.Fatalf("capture %s violates the published OpenAPI schema: %v", name, err)
		}
		var actual map[string]any
		if json.Unmarshal(wire, &actual) != nil {
			t.Fatal("invalid response object")
		}
		assertAppsCatalogueCapture(t, name, actual, response.Header().Get(requestIDHeader), observationIDs)
		return actual
	}
	if capture("no-library.json", http.StatusOK)["status"] != "no-library" {
		t.Fatal("no library became an empty success")
	}
	iosEnrolment, macEnrolment := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family) VALUES
 ('fixture-catalogue-ipad','iOS','18.4','ios','iPad'), ('fixture-catalogue-mac','macOS','26.0','macos','Mac')`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex) VALUES
 ($1,'fixture-catalogue-ipad','fixture-catalogue-ipad','device',true,1,'fixture.topic','fixture-magic','aa'),
 ($2,'fixture-catalogue-mac','fixture-catalogue-mac','device',true,1,'fixture.topic','fixture-magic','aa')`, iosEnrolment, macEnrolment)
	for _, app := range []struct {
		id, identifier, payload string
		target                  uuid.UUID
	}{
		{"11111111-1111-4111-8111-111111111111", "com.example.catalogue.custom", `{"ManifestURL":"https://downloads.example.test/app.plist"}`, iosEnrolment},
		{"22222222-2222-4222-8222-222222222222", "com.example.catalogue.store", `{"AppStoreID":"123456"}`, iosEnrolment},
		{"33333333-3333-4333-8333-333333333333", "com.example.catalogue.mac", `{"AppStoreID":"987654"}`, macEnrolment},
		{"44444444-4444-4444-8444-444444444444", "com.example.catalogue.utility", `{"BundleID":"com.example.utility"}`, iosEnrolment},
	} {
		id, revision := uuid.MustParse(app.id), uuid.New()
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed',$2)`, id, app.identifier)
		exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3::jsonb)`, revision, id, app.payload)
		exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, id, revision)
		exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, app.target)
	}
	capture("ios-apps-no-token.json", http.StatusOK)
	exec(`DELETE FROM mdm_declaration_assignments WHERE enrolment_id=$1`, iosEnrolment)
	write(func(tx pgx.Tx) error { return appsbooks.RegisterUnitTx(ctx, tx, unit) })
	capture("missing.json", http.StatusOK)
	first := time.Date(2026, 10, 24, 9, 0, 0, 0, time.UTC)
	var id uuid.UUID
	write(func(tx pgx.Tx) error {
		var err error
		id, err = appsbooks.RecordAssetsPageTx(ctx, tx, appsCatalogueCapturedPage(unit, false, first))
		return err
	})
	observationIDs = []string{id.String()}
	capture("partial.json", http.StatusOK)
	write(func(tx pgx.Tx) error {
		return appsbooks.RecordAssetsUnavailableTx(ctx, tx, uuid.MustParse(unit.ID), first.Add(time.Hour))
	})
	capture("latest-unavailable.json", http.StatusOK)
	write(func(tx pgx.Tx) error {
		var err error
		id, err = appsbooks.RecordAssetsPageTx(ctx, tx, appsCatalogueCapturedPage(unit, true, first.Add(2*time.Hour)))
		return err
	})
	observationIDs = []string{id.String()}
	capture("unlimited.json", http.StatusOK)
	// A second library sorts after the first; each library panel must carry
	// its own landmark names in the console.
	second := appsbooks.Unit{ID: "fbf603d3-3d1c-4902-aa11-e07852d95654", UID: "fixture-library-two", MdmInfo: unit.MdmInfo}
	write(func(tx pgx.Tx) error { return appsbooks.RegisterUnitTx(ctx, tx, second) })
	write(func(tx pgx.Tx) error {
		page := appsCatalogueCapturedPage(second, false, first.Add(3*time.Hour))
		var err error
		id, err = appsbooks.RecordAssetsPageTx(ctx, tx, page)
		return err
	})
	observationIDs = append(observationIDs, id.String())
	capture("two-libraries.json", http.StatusOK)

	t.Run("device-licences", func(t *testing.T) {
		for _, group := range []string{"Fixture group one", "Fixture group two"} {
			id := uuid.New()
			digest := sha256.Sum256([]byte(group))
			write(func(tx pgx.Tx) error {
				if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,2,$3,transaction_timestamp(),transaction_timestamp())`, id, group, user); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,1,$2,$3,$4,clock_timestamp(),NULL),($1,2,$2,$3,$4,clock_timestamp(),1)`, id, group, digest[:], user)
				return err
			})
			exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,removed_revision,enrolment_id) VALUES($1,2,DEFAULT,$2),($1,1,2,$3)`, id, iosEnrolment, macEnrolment)
			exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,'opaque-id','STDQ',$3,$4,clock_timestamp())`, uuid.New(), unit.ID, id, user)
		}
		const serial = "fixture-catalogue-serial"
		exec(`UPDATE mdm_devices SET serial_number=$1,authentication_generation=$2 WHERE device_channel_id='fixture-catalogue-ipad'`, serial, uuid.New())
		job := uuid.New()
		unitID := uuid.MustParse(unit.ID)
		// Seed the existing storage contract, not an Apple envelope or writer.
		// The identical rows drive both arms of the mounted comparison.
		const event = "fixture-accepted"
		acceptedAt, confirmedAt := first.Add(4*time.Hour), first.Add(5*time.Hour)
		exec(`INSERT INTO mdm_apps_books_jobs(id,unit_id,event_id,operation,state,created_at,accepted_at)
 VALUES($1,$2,$3,'ASSOCIATE','pending',$4,$5)`, job, unitID, event, first, acceptedAt)
		exec(`INSERT INTO mdm_apps_books_job_assignments(job_id,unit_id,adam_id,pricing_param,serial_number)
 VALUES($1,$2,'opaque-id','STDQ',$3)`, job, unitID, serial)
		otherJob, otherUnit := uuid.New(), uuid.MustParse(second.ID)
		exec(`INSERT INTO mdm_apps_books_jobs(id,unit_id,event_id,operation,state,created_at,accepted_at,completed_at)
 VALUES($1,$2,'fixture-other-library-event','ASSOCIATE','complete',$3,$3,$3)`, otherJob, otherUnit, confirmedAt)
		exec(`INSERT INTO mdm_apps_books_job_assignments(job_id,unit_id,adam_id,pricing_param,serial_number,state)
 VALUES($1,$2,'opaque-id','STDQ',$3,'succeeded')`, otherJob, otherUnit, serial)
		exec(`INSERT INTO mdm_apps_books_assignments(unit_id,adam_id,pricing_param,serial_number,assigned,confirmed_by_job_id,confirmed_at)
 VALUES($1,'opaque-id','STDQ',$2,true,$3,$4)`, otherUnit, serial, otherJob, confirmedAt)
		const path = "/api/v1/mdm/apps-catalogue/assignments/devices"
		query := path + "?unitId=" + unit.ID + "&adamId=opaque-id&pricingParam=STDQ"
		readPage := func(query string) appsbooks.AssignmentDeviceRead {
			t.Helper()
			response := httptest.NewRecorder()
			router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, query))
			if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("current device licence projection returned %d, want 200 no-store: %s", response.Code, response.Body)
			}
			if strings.Contains(response.Body.String(), serial) || strings.Contains(response.Body.String(), event) || strings.Contains(response.Body.String(), "fixture-other-library-event") {
				t.Fatal("internal Apple identity leaked into the projection")
			}
			if err := validateLayerResponse(t, document, path, "get", "200", response.Body.Bytes()); err != nil {
				t.Fatal(err)
			}
			var page appsbooks.AssignmentDeviceRead
			if err := json.Unmarshal(response.Body.Bytes(), &page); err != nil || page.Devices == nil {
				t.Fatalf("invalid device evidence page: %s", response.Body)
			}
			return page
		}
		read := func() appsbooks.AssignmentDevice {
			t.Helper()
			page := readPage(query)
			if len(page.Devices) != 1 || page.Devices[0].EnrolmentID != iosEnrolment || page.NextAfter != nil {
				t.Fatalf("overlapping current groups or an obsolete revision changed the device set: %+v", page)
			}
			return page.Devices[0]
		}
		if device := read(); device.Licence != "unrecorded" || device.LicenceAt != nil || device.Request == nil || device.Request.Operation != appsbooks.Associate || device.Request.State != "pending" || !device.Request.At.Equal(acceptedAt) {
			t.Fatalf("expected recorded acceptance without an allocation: %+v", device)
		}
		exec(`UPDATE mdm_apps_books_job_assignments SET state='succeeded' WHERE job_id=$1`, job)
		exec(`UPDATE mdm_apps_books_jobs SET state='complete',completed_at=$2 WHERE id=$1`, job, confirmedAt)
		exec(`INSERT INTO mdm_apps_books_assignments(unit_id,adam_id,pricing_param,serial_number,assigned,confirmed_by_job_id,confirmed_at)
 VALUES($1,'opaque-id','STDQ',$2,true,$3,$4)`, unitID, serial, job, confirmedAt)
		priceJob := uuid.New()
		exec(`INSERT INTO mdm_apps_books_jobs(id,unit_id,operation,state,created_at) VALUES($1,$2,'ASSOCIATE','prepared',$3)`, priceJob, unitID, confirmedAt.Add(time.Hour))
		exec(`INSERT INTO mdm_apps_books_job_assignments(job_id,unit_id,adam_id,pricing_param,serial_number)
 VALUES($1,$2,'opaque-id','PLUS',$3)`, priceJob, unitID, serial)
		if device := read(); device.Licence != "assigned" || device.LicenceAt == nil || !device.LicenceAt.Equal(confirmedAt) || device.Request == nil || device.Request.State != "confirmed" || !device.Request.At.Equal(confirmedAt) {
			t.Fatalf("newer job for a different price displaced the exact confirmation: %+v", device)
		}
		for _, selector := range []string{path + "?unitId=" + second.ID + "&adamId=opaque-id&pricingParam=STDQ", query + "&after=" + iosEnrolment.String()} {
			if page := readPage(selector); len(page.Devices) != 0 || page.NextAfter != nil {
				t.Fatalf("another library or page inherited device evidence: %+v", page)
			}
		}
		exec(`UPDATE mdm_apps_books_assignments SET uncertain=true WHERE confirmed_by_job_id=$1`, job)
		if device := read(); device.Licence != "uncertain" || device.LicenceAt != nil || device.Request == nil || device.Request.State != "confirmed" {
			t.Fatalf("historic confirmation overrode the stored licence uncertainty: %+v", device)
		}
		exec(`UPDATE mdm_devices SET serial_number=$1 WHERE device_channel_id='fixture-catalogue-mac'`, serial)
		if device := read(); device.Licence != "identity-ambiguous" || device.Request != nil || device.LicenceAt != nil {
			t.Fatalf("a duplicated serial inherited a licence or request: %+v", device)
		}
		bad := httptest.NewRecorder()
		router.ServeHTTP(bad, mdmDeviceRouteRequest(http.MethodGet, query+"&pricingParam=PLUS"))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("duplicate asset selector = %d, want 400", bad.Code)
		}
		request := mdmDeviceRouteRequest(http.MethodGet, query)
		request.Header.Del("X-CSRF-Token")
		unauthorised := httptest.NewRecorder()
		router.ServeHTTP(unauthorised, request)
		if unauthorised.Code != http.StatusUnauthorized {
			t.Fatalf("missing CSRF authorised device evidence: %d", unauthorised.Code)
		}
	})

	t.Run("device-licence-assignment", func(t *testing.T) {
		page := appsCatalogueCapturedPage(unit, true, time.Now().UTC())
		asset := &page.UnlimitedAssets[0]
		asset.AdamID = "123456"
		yes := true
		asset.Revocable = &yes
		write(func(tx pgx.Tx) error {
			_, err := appsbooks.RecordAssetsPageTx(ctx, tx, page)
			return err
		})
		group := uuid.New()
		write(func(tx pgx.Tx) error {
			const name = "Fixture licence allocation group"
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,transaction_timestamp(),transaction_timestamp())`, group, name, user); err != nil {
				return err
			}
			digest := sha256.Sum256([]byte(name))
			_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, group, name, digest[:], user)
			return err
		})
		req := libraryGroupWrite(http.MethodPut, appsCataloguePath+"/assignments", `{"unitId":"`+unit.ID+`","adamId":"123456","pricingParam":"STDQ","groupIds":["`+group.String()+`"],"allocateDeviceLicences":true,"installMode":"optional"}`)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != http.StatusNoContent {
			t.Fatalf("explicit device licence assignment returned %d, want 204: %s", res.Code, res.Body)
		}
		res = httptest.NewRecorder()
		router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath+"/assignments"))
		if res.Code != http.StatusOK || validateLayerResponse(t, document, appsCataloguePath+"/assignments", "get", "200", res.Body.Bytes()) != nil {
			t.Fatalf("assignment readback did not meet the serving contract: status %d, %s", res.Code, res.Body)
		}
		var read appsbooks.AssignmentRead
		if err := json.Unmarshal(res.Body.Bytes(), &read); err != nil {
			t.Fatal(err)
		}
		for _, item := range read.Items {
			if item.UnitID == unit.ID && item.AdamID == asset.AdamID && item.PricingParam == asset.PricingParam {
				if !item.AllocateDeviceLicences || len(item.Groups) != 1 || item.Groups[0].GroupID != group.String() || item.Groups[0].InstallMode != "optional" {
					t.Fatalf("wrong licence plan readback: %+v", item)
				}
				return
			}
		}
		t.Fatal("the saved exact asset was missing from assignment readback")
	})

	t.Run("verified-bundle-identifier", func(t *testing.T) {
		exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,store_kind,verified_at) VALUES('123456','app.example.verified','Verified App','iosSoftware',clock_timestamp())`)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, appsCataloguePath))
		if response.Code != http.StatusOK {
			t.Fatalf("GET %s=%d %s", appsCataloguePath, response.Code, response.Body)
		}
		if err := validateLayerResponse(t, document, appsCataloguePath, "get", "200", response.Body.Bytes()); err != nil {
			t.Fatalf("catalogue response with verified bundleIdentifier violates OpenAPI: %v", err)
		}
		var read struct {
			Libraries []struct {
				Asset struct {
					Snapshot *struct {
						Rows []struct {
							AdamID           string  `json:"adamId"`
							BundleIdentifier *string `json:"bundleIdentifier"`
						} `json:"rows"`
					} `json:"snapshot"`
				} `json:"asset"`
			} `json:"libraries"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &read); err != nil {
			t.Fatal(err)
		}
		rows := read.Libraries[0].Asset.Snapshot.Rows
		if len(rows) != 2 || rows[0].AdamID != "123456" || rows[0].BundleIdentifier == nil || *rows[0].BundleIdentifier != "app.example.verified" || rows[1].BundleIdentifier != nil {
			t.Fatalf("catalogue row bundle identifiers = %+v", rows)
		}
	})

	t.Run("direct-device-assignment", func(t *testing.T) {
		const path = "/api/v1/mdm/apps-catalogue/assignments"
		exec(`UPDATE mdm_devices SET serial_number='fixture-direct-catalogue-device',authentication_generation=$1 WHERE device_channel_id='fixture-catalogue-ipad'`, uuid.New())
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, iosEnrolment)
		set := func(assigned bool, csrf bool, want int) {
			t.Helper()
			body := `{"unitId":"` + unit.ID + `","adamId":"123456","pricingParam":"STDQ","enrolmentId":"` + iosEnrolment.String() + `","assigned":` + strconv.FormatBool(assigned) + `}`
			request := libraryGroupWrite(http.MethodPut, path, body)
			if !csrf {
				request.Header.Del("X-CSRF-Token")
			}
			res := httptest.NewRecorder()
			router.ServeHTTP(res, request)
			if res.Code != want {
				t.Fatalf("direct assignment returned %d, want %d: %s", res.Code, want, res.Body)
			}
		}
		read := func(want bool) {
			t.Helper()
			res := httptest.NewRecorder()
			target := appsAssignmentDevicesPath + "?unitId=" + unit.ID + "&adamId=123456&pricingParam=STDQ"
			router.ServeHTTP(res, mdmDeviceRouteRequest(http.MethodGet, target))
			var page appsbooks.AssignmentDeviceRead
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &page) != nil {
				t.Fatalf("cannot read assignment devices: %d %s", res.Code, res.Body)
			}
			if want && (len(page.Devices) != 1 || page.Devices[0].EnrolmentID != iosEnrolment) || !want && len(page.Devices) != 0 {
				t.Fatalf("unexpected direct assignment coverage (want assigned=%v): %+v", want, page.Devices)
			}
		}
		set(true, false, http.StatusUnauthorized)
		mixed := `{"unitId":"` + unit.ID + `","adamId":"123456","pricingParam":"STDQ","enrolmentId":"` + iosEnrolment.String() + `","assigned":true,"groupIds":[]}`
		bad := httptest.NewRecorder()
		router.ServeHTTP(bad, libraryGroupWrite(http.MethodPut, path, mixed))
		if bad.Code != http.StatusBadRequest {
			t.Fatalf("mixed direct and group assignment returned %d, want 400", bad.Code)
		}
		read(false)
		set(true, true, http.StatusNoContent)
		set(true, true, http.StatusNoContent)
		read(true)
		set(false, true, http.StatusNoContent)
		read(false)
	})

	t.Run("exact-mac-assignment-status", func(t *testing.T) {
		exec(`UPDATE mdm_devices SET serial_number='fixture-catalogue-status-serial',authentication_generation=gen_random_uuid()
 WHERE device_channel_id='fixture-catalogue-mac'`)
		exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, macEnrolment)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, macEnrolment)
		exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at)
 VALUES($1,$2,'123456','STDQ',$3,$4,clock_timestamp())`, uuid.New(), uuid.MustParse(unit.ID), macEnrolment, user)
		path := appsDeviceInstallsPath + "?enrolmentId=" + macEnrolment.String()
		request := mdmDeviceRouteRequest(http.MethodGet, path)
		unauthorised := httptest.NewRecorder()
		request.Header.Del("X-CSRF-Token")
		router.ServeHTTP(unauthorised, request)
		if unauthorised.Code != http.StatusUnauthorized {
			t.Fatalf("missing CSRF authorised Mac assignment status: %d", unauthorised.Code)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, mdmDeviceRouteRequest(http.MethodGet, path))
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("exact status = %d, %s", response.Code, response.Body)
		}
		if err := validateLayerResponse(t, document, appsDeviceInstallsPath, "get", "200", response.Body.Bytes()); err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Assignments []struct {
				Coverage, Allocation string
				Observation          *json.RawMessage
			}
		}
		if err := json.Unmarshal(response.Body.Bytes(), &wire); err != nil || len(wire.Assignments) != 1 ||
			wire.Assignments[0].Coverage != "covered" || wire.Assignments[0].Allocation != "unknown" || wire.Assignments[0].Observation != nil {
			t.Fatalf("pre-reconciliation assignment was not visible as coverage only: %s (%v)", response.Body, err)
		}
	})

	if _, err = h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_apps_books_catalogue_rows RENAME TO fixture_apps_catalogue_unavailable`); err != nil {
		t.Fatal(err)
	}
	capture("unavailable.json", http.StatusServiceUnavailable)
}

// Compare every fresh field with the committed capture, normalizing only the
// independently checked request identity, read clock and observation identity.
func assertAppsCatalogueCapture(t *testing.T, name string, actual map[string]any, requestID string, observationIDs []string) {
	t.Helper()
	expectedWire, err := os.ReadFile(filepath.Join("testdata", "apps-catalogue", name)) // #nosec G304 -- names are closed capture cases in this test.
	if err != nil {
		t.Fatal(err)
	}
	var expected map[string]any
	if json.Unmarshal(expectedWire, &expected) != nil {
		t.Fatal("invalid committed capture")
	}
	if name == "unavailable.json" {
		if actual["requestId"] != requestID {
			t.Fatal("requestId is not the actual response identity")
		}
		actual["requestId"] = expected["requestId"]
	} else {
		asOf, ok := actual["asOf"].(string)
		if parsed, err := time.Parse(time.RFC3339Nano, asOf); !ok || err != nil || parsed.IsZero() {
			t.Fatal("asOf is not a valid clock")
		}
		actual["asOf"] = expected["asOf"]
		libraries, _ := actual["libraries"].([]any)
		wantLibraries, _ := expected["libraries"].([]any)
		if len(libraries) != len(wantLibraries) {
			t.Fatalf("capture %s library count changed", name)
		}
		for i, library := range libraries {
			asset := library.(map[string]any)["asset"].(map[string]any)
			if snapshot, ok := asset["snapshot"].(map[string]any); ok {
				if i >= len(observationIDs) || snapshot["observationId"] != observationIDs[i] {
					t.Fatal("observationId is not the recorded snapshot identity")
				}
				want, ok := wantLibraries[i].(map[string]any)["asset"].(map[string]any)["snapshot"].(map[string]any)
				if !ok {
					t.Fatalf("capture %s snapshot presence changed", name)
				}
				snapshot["observationId"] = want["observationId"]
			}
		}
	}
	if !reflect.DeepEqual(actual, expected) {
		got, _ := json.Marshal(actual)
		t.Fatalf("fresh application capture %s changed shape/value: %s", name, got)
	}
}
