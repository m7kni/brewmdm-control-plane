package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestMDMPPPCBackupRestoresToEmptyDestination(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	source, sourceToken, sourceCSRF, sourceDB := productionMDMProfileRemovalRouter(t, "owner")
	post := func(router http.Handler, token, csrf []byte, path, key string, body []byte) *httptest.ResponseRecorder {
		request := ownerLogRequestWithCredentials(http.MethodPost, path, bytes.NewBuffer(body), token, csrf)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	const sourceID = "33333333-3333-4333-8333-333333333333"
	const targetID = "44444444-4444-4444-8444-444444444444"
	const identifier = "com.example.backup-privacy"
	const policy = `{"Services":{"AddressBook":[{"Identifier":"com.example.backup-client","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.backup-client","Authorization":"Allow","Comment":"Fixture contact access"}]}}`
	const opaqueMarker = "fixture-raw-profile-password-not-exportable"
	saved := post(source, sourceToken, sourceCSRF, "/api/v1/mdm/profile-editors/pppc", "fixture-source-pppc-save", []byte(`{"enrolmentId":"`+sourceID+`","displayName":"Privacy backup","profileIdentifier":"`+identifier+`","payload":`+policy+`}`))
	if saved.Code != http.StatusAccepted {
		t.Fatalf("seed PPPC: status=%d body=%s", saved.Code, saved.Body.String())
	}
	// An unrelated raw profile can contain a credential. Seed an opaque raw
	// source row rather than placing a credential in the supported editor DTO.
	if _, err := sourceDB.MigrationPool().Exec(ctx, `WITH raw AS (
  INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
  VALUES(gen_random_uuid(),'com.example.backup-opaque',gen_random_uuid(),'Opaque fixture',$1,sha256($1),ARRAY['com.apple.wifi.managed'],'raw_upload')
  RETURNING id,profile_identifier
)
INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
SELECT gen_random_uuid(),$2,profile_identifier,id,true,'imperative','imperative_below_product_floor',sha256('fixture'),1,'imperative_install_pending' FROM raw`, []byte(`<key>Password</key><string>`+opaqueMarker+`</string>`), sourceID); err != nil {
		t.Fatal(err)
	}
	export := func(db *testdb.Harness) []byte {
		t.Helper()
		service, err := fleetconfig.NewService(db.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 1})
		if err != nil {
			t.Fatal(err)
		}
		backup, err := service.Export(ctx, fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "partial", Kinds: []string{"MDMEditorProfile"}}, SourceRevision: strings.Repeat("a", 40)})
		if err != nil || len(backup.Files) != 1 {
			t.Fatalf("export: files=%d err=%v", len(backup.Files), err)
		}
		var resource []byte
		for i, file := range append([]fleetconfig.TransportFile{backup.Root}, backup.Files...) {
			raw, err := base64.StdEncoding.DecodeString(file.ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			for _, excluded := range []string{opaqueMarker, `"Password"`, `"rawProfile"`, `"profileUuid"`, `"tokenHex"`} {
				if bytes.Contains(raw, []byte(excluded)) {
					t.Fatal("export contained excluded credential or runtime state")
				}
			}
			if i > 0 {
				resource = raw
			}
		}
		return resource
	}
	resource := export(sourceDB)
	_, token, csrf, targetDB := productionMDMProfileRemovalRouter(t, "owner")
	for _, seed := range []struct {
		query string
		args  []any
	}{
		{query: `INSERT INTO mdm_devices (device_channel_id,model_identifier,operating_system,os_version,platform,model_family,authentication_generation) VALUES('backup-restore-target','Mac1','macOS','14.0','macos','Mac',gen_random_uuid())`},
		{query: `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'backup-restore-target','backup-restore-target','device','com.apple.mgmt.test','fixture-magic','aa',true,1)`, args: []any{targetID}},
		{query: `INSERT INTO mdm_issued_access_rights (enrolment_id,rights_mask) VALUES($1,8191)`, args: []any{targetID}},
		{query: `INSERT INTO mdm_certificate_auth_associations (device_channel_id,certificate_sha256) VALUES('backup-restore-target',sha256('fixture'))`},
	} {
		if _, err := targetDB.ApplicationPool().Exec(ctx, seed.query, seed.args...); err != nil {
			t.Fatal(err)
		}
	}
	validator, err := profiles.NewValidator(4096)
	if err != nil {
		t.Fatal(err)
	}
	pool := targetDB.ApplicationPool()
	deliveryStore := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	service, err := profiles.NewService(deliveryStore, validator)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(layercompose.NewAuthoring(pool, validator, nil))
	target := chi.NewRouter()
	if err := MountMDMProfileRoutes(target, MDMProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/profile-editors/pppc/restore/" + targetID
	const key = "fixture-pppc-backup-restore"
	response := post(target, token, csrf, path, key, resource)
	if response.Code != http.StatusAccepted {
		t.Fatalf("restore PPPC backup: status=%d want=202 body=%s", response.Code, response.Body.String())
	}
	var restored profiles.PPPCEditorSaveResponse
	if err := json.Unmarshal(response.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Document.EnrolmentID != targetID || restored.Document.ProfileIdentifier != identifier || restored.Assignment.State != "evaluation_pending" || restored.Assignment.LayerAssignmentID == "" || restored.Assignment.LayerRevision != 1 || restored.Assignment.DocumentID != restored.Document.ID {
		t.Fatal("restore did not persist the destination document and report its queued layer evaluation")
	}
	assertPPPCResponseSchema(t, "/api/v1/mdm/profile-editors/pppc/restore/{enrolmentId}", "post", "202", response.Body.Bytes())
	replay := post(target, token, csrf, path, key, resource)
	if replay.Code != http.StatusAccepted || !bytes.Equal(replay.Body.Bytes(), response.Body.Bytes()) {
		t.Fatal("exact restore replay did not return the original receipt")
	}
	changed := bytes.Replace(resource, []byte(`"Authorization":"Allow"`), []byte(`"Authorization":"Deny"`), 1)
	conflict := post(target, token, csrf, path, "fixture-pppc-backup-conflict", changed)
	if conflict.Code != http.StatusConflict {
		t.Fatalf("non-empty target: status=%d want=409 body=%s", conflict.Code, conflict.Body.String())
	}
	unknown := bytes.Replace(resource, []byte(`"Comment":`), []byte(`"Password":"`+opaqueMarker+`","Comment":`), 1)
	refusal := post(target, token, csrf, path, "fixture-pppc-backup-unknown", unknown)
	if refusal.Code != http.StatusBadRequest || bytes.Contains(refusal.Body.Bytes(), []byte(opaqueMarker)) {
		t.Fatal("unknown backup field was not refused without echoing its value")
	}
	roundTrip := export(targetDB)
	var original, imported struct {
		Spec map[string]json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal(resource, &original); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(roundTrip, &imported); err != nil {
		t.Fatal(err)
	}
	if string(imported.Spec["enrolmentId"]) != `"`+targetID+`"` {
		t.Fatal("re-export did not retain the destination enrolment")
	}
	for _, field := range []string{"pppc", "profileIdentifier", "name"} {
		if !bytes.Equal(original.Spec[field], imported.Spec[field]) {
			t.Fatalf("restore did not preserve %s", field)
		}
	}
	var revisions, triggers int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$1), (SELECT count(*) FROM mdm_layer_triggers WHERE assignment_id=$1 AND kind='assignment')`, restored.Assignment.LayerAssignmentID).Scan(&revisions, &triggers); err != nil || revisions != 1 || triggers != 1 {
		t.Fatalf("restore did not leave exactly one revision and pending evaluation: %d, %d, %v", revisions, triggers, err)
	}
	worker := layercompose.NewWorker(pool, deliveryStore, nil)
	if worker == nil {
		t.Fatal("could not construct layer worker")
	}
	t.Cleanup(func() { _ = worker.Close() })
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	get := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/profiles/enrolments/"+targetID, nil, token, csrf)
	get.Header.Set("Sec-Fetch-Site", "same-origin")
	get.Header.Set("Sec-Fetch-Mode", "cors")
	read := httptest.NewRecorder()
	target.ServeHTTP(read, get)
	var outcome struct {
		Deliveries []profiles.Delivery `json:"deliveries"`
	}
	if err := json.Unmarshal(read.Body.Bytes(), &outcome); read.Code != http.StatusOK || err != nil {
		t.Fatalf("read profile evaluation: status=%d err=%v", read.Code, err)
	}
	for _, delivery := range outcome.Deliveries {
		if delivery.LayerAssignmentID == restored.Assignment.LayerAssignmentID && delivery.LayerRevision == restored.Assignment.LayerRevision && delivery.State == "evaluation_selected" && delivery.LayerConflict == nil {
			return
		}
	}
	t.Fatal("the restored revision did not reach evaluation_selected through the profile readback")
}
