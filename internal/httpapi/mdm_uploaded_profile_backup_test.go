package httpapi

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

type uploadedProfileBackup struct {
	Kind string `json:"kind"`
	Spec struct {
		Name         string   `json:"name"`
		Mobileconfig string   `json:"mobileconfig"`
		MaskedPaths  []string `json:"maskedPaths"`
		EnrolmentIDs []string `json:"enrolmentIds"`
	} `json:"spec"`
	raw     []byte
	profile []byte
}

func TestMDMUploadedProfileBackupMasksSecretsAndRestores(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const sourceID = "33333333-3333-4333-8333-333333333333"
	const targetID = "44444444-4444-4444-8444-444444444444"
	const wifiSecret = "fixture-backup-wifi-passphrase-not-exported"
	const identitySecret = "fixture-backup-identity-password-not-exported"
	const keyMaterial = "fixture-backup-private-key-not-exported"
	secrets := []string{wifiSecret, identitySecret, keyMaterial, base64.StdEncoding.EncodeToString([]byte(keyMaterial))}
	profile := func(identifier, uuid, name string, payloads ...map[string]any) []byte {
		t.Helper()
		content := make([]any, 0, len(payloads))
		for _, payload := range payloads {
			content = append(content, payload)
		}
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": uuid, "PayloadDisplayName": name, "PayloadContent": content,
		})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	loginMessage := func(text, uuid string) map[string]any {
		return map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.backup-login.settings", "PayloadUUID": uuid, "LoginwindowText": text}
	}
	plain := profile("com.example.backup-login", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "Backup login message", loginMessage("Fixture login message", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"))
	secret := profile("com.example.backup-network", "cccccccc-cccc-4ccc-8ccc-cccccccccccc", "Backup office network",
		map[string]any{"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": "com.example.backup-network.wifi", "PayloadUUID": "dddddddd-dddd-4ddd-8ddd-dddddddddddd", "SSID_STR": "Fixture Office", "EncryptionType": "WPA2", "Password": wifiSecret},
		map[string]any{"PayloadType": "com.apple.security.pkcs12", "PayloadVersion": 1, "PayloadIdentifier": "com.example.backup-network.identity", "PayloadUUID": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", "Password": identitySecret, "PayloadContent": []byte(keyMaterial)})
	olderLibrary := profile("com.example.backup-library", "ffffffff-ffff-4fff-8fff-ffffffffffff", "Library profile, older", loginMessage("Older library message", "12121212-1212-4212-8212-121212121212"))
	newerLibrary := profile("com.example.backup-library", "ffffffff-ffff-4fff-8fff-ffffffffffff", "Library profile", loginMessage("Newer library message", "12121212-1212-4212-8212-121212121212"))

	_, _, _, sourceDB := productionMDMProfileRemovalRouter(t, "owner")
	seed := func(raw []byte, identifier, name, created string, assigned bool) {
		t.Helper()
		if _, err := sourceDB.MigrationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,created_at)
VALUES(gen_random_uuid(),$1,gen_random_uuid(),$2,$3,sha256($3),ARRAY['fixture'],'raw_upload',$4::timestamptz)`, identifier, name, raw, created); err != nil {
			t.Fatal(err)
		}
		if !assigned {
			return
		}
		if _, err := sourceDB.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state)
SELECT gen_random_uuid(),$1,profile_identifier,id,true,'imperative','imperative_below_product_floor',sha256('fixture'),1,'imperative_install_pending' FROM mdm_profiles WHERE profile_identifier=$2`, sourceID, identifier); err != nil {
			t.Fatal(err)
		}
	}
	seed(plain, "com.example.backup-login", "Backup login message", "2026-12-01T00:00:00Z", true)
	seed(secret, "com.example.backup-network", "Backup office network", "2026-12-01T00:00:00Z", true)
	seed(olderLibrary, "com.example.backup-library", "Library profile, older", "2026-12-01T00:00:00Z", false)
	seed(newerLibrary, "com.example.backup-library", "Library profile", "2026-12-02T00:00:00Z", false)

	export := func(db *testdb.Harness, want int) map[string]uploadedProfileBackup {
		t.Helper()
		service, err := fleetconfig.NewService(db.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 1})
		if err != nil {
			t.Fatal(err)
		}
		bundle, err := service.Export(ctx, fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "partial", Kinds: []string{"MDMProfile"}}, SourceRevision: strings.Repeat("a", 40)})
		if err != nil || len(bundle.Files) != want {
			t.Fatalf("export: files=%d want=%d err=%v", len(bundle.Files), want, err)
		}
		byName := map[string]uploadedProfileBackup{}
		for i, file := range append([]fleetconfig.TransportFile{bundle.Root}, bundle.Files...) {
			raw, err := base64.StdEncoding.DecodeString(file.ContentBase64)
			if err != nil {
				t.Fatal(err)
			}
			scanned := [][]byte{raw}
			var resource uploadedProfileBackup
			if i > 0 {
				if err := json.Unmarshal(raw, &resource); err != nil || resource.Kind != "MDMProfile" {
					t.Fatalf("export resource: kind=%q err=%v", resource.Kind, err)
				}
				if resource.profile, err = base64.StdEncoding.DecodeString(resource.Spec.Mobileconfig); err != nil {
					t.Fatal(err)
				}
				resource.raw = raw
				scanned = append(scanned, resource.profile)
				byName[resource.Spec.Name] = resource
			}
			// The profile travels as base64, so scan the decoded bytes too.
			for _, content := range scanned {
				for _, value := range secrets {
					if bytes.Contains(content, []byte(value)) {
						t.Fatal("export contained a secret value or key material")
					}
				}
			}
		}
		return byName
	}
	exported := export(sourceDB, 3)
	login, network, library := exported["Backup login message"], exported["Backup office network"], exported["Library profile"]
	if !bytes.Equal(login.profile, plain) || len(login.Spec.MaskedPaths) != 0 || !slices.Equal(login.Spec.EnrolmentIDs, []string{sourceID}) {
		t.Fatal("a profile with nothing to mask did not export its exact bytes and assignment")
	}
	if !slices.Equal(network.Spec.MaskedPaths, []string{"/PayloadContent/0/Password", "/PayloadContent/1/Password", "/PayloadContent/1/PayloadContent"}) || !bytes.Contains(network.profile, []byte("Fixture Office")) || !bytes.Contains(network.profile, []byte(fleetconfig.MaskedProfileValue)) {
		t.Fatalf("secret-bearing profile was not masked by key name and payload path: %q", network.Spec.MaskedPaths)
	}
	if !bytes.Equal(library.profile, newerLibrary) || len(library.Spec.EnrolmentIDs) != 0 {
		t.Fatal("an unassigned library profile did not export only its newest upload")
	}

	_, token, csrf, targetDB := productionMDMProfileRemovalRouter(t, "owner")
	for _, fixture := range []struct {
		query string
		args  []any
	}{
		{query: `INSERT INTO mdm_devices (device_channel_id,model_identifier,operating_system,os_version,platform,model_family,authentication_generation) VALUES('profile-backup-target','Mac1','macOS','14.0','macos','Mac',gen_random_uuid())`},
		{query: `INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,'profile-backup-target','profile-backup-target','device','com.apple.mgmt.test','fixture-magic','aa',true,1)`, args: []any{targetID}},
		{query: `INSERT INTO mdm_issued_access_rights (enrolment_id,rights_mask) VALUES($1,8191)`, args: []any{targetID}},
		{query: `INSERT INTO mdm_certificate_auth_associations (device_channel_id,certificate_sha256) VALUES('profile-backup-target',sha256('fixture'))`},
	} {
		if _, err := targetDB.ApplicationPool().Exec(ctx, fixture.query, fixture.args...); err != nil {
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
	path := "/api/v1/mdm/profiles/restore/" + targetID
	post := func(key string, body []byte) *httptest.ResponseRecorder {
		request := ownerLogRequestWithCredentials(http.MethodPost, path, bytes.NewBuffer(body), token, csrf)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", ownerEnrollmentTestOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", key)
		response := httptest.NewRecorder()
		target.ServeHTTP(response, request)
		return response
	}
	assignments := func() int {
		t.Helper()
		var count int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignments WHERE enrolment_id=$1`, targetID).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	refused := post("fixture-profile-backup-masked", network.raw)
	var refusal struct {
		Code  string `json:"error"`
		Cause string `json:"cause"`
	}
	if err := json.Unmarshal(refused.Body.Bytes(), &refusal); err != nil || refused.Code != http.StatusConflict || refusal.Code != "invalid-state" || refusal.Cause != "profile-backup-masked" || assignments() != 0 {
		t.Fatalf("masked backup: status=%d body=%s, want a profile-backup-masked conflict with no write", refused.Code, refused.Body.String())
	}
	for _, value := range secrets {
		if bytes.Contains(refused.Body.Bytes(), []byte(value)) {
			t.Fatal("masked backup refusal echoed a secret")
		}
	}

	const key = "fixture-profile-backup-restore"
	response := post(key, login.raw)
	if response.Code != http.StatusAccepted {
		t.Fatalf("restore uploaded profile: status=%d want=202 body=%s", response.Code, response.Body.String())
	}
	var restored profiles.Delivery
	if err := json.Unmarshal(response.Body.Bytes(), &restored); err != nil {
		t.Fatal(err)
	}
	if restored.ProfileIdentifier != "com.example.backup-login" || restored.State != "evaluation_pending" || restored.LayerAssignmentID == "" || restored.LayerRevision != 1 {
		t.Fatalf("restore did not report its queued layer evaluation: %+v", restored)
	}
	assertProfileBackupResponseSchema(t, response.Body.Bytes())
	if replay := post(key, login.raw); replay.Code != http.StatusAccepted || !bytes.Equal(replay.Body.Bytes(), response.Body.Bytes()) {
		t.Fatal("exact restore replay did not return the original receipt")
	}
	if conflict := post("fixture-profile-backup-second", login.raw); conflict.Code != http.StatusConflict {
		t.Fatalf("restore over an existing assignment: status=%d want=409 body=%s", conflict.Code, conflict.Body.String())
	}
	if assignments() != 1 {
		t.Fatal("restore did not leave exactly one destination assignment")
	}

	roundTrip := export(targetDB, 1)["Backup login message"]
	if !bytes.Equal(roundTrip.profile, plain) || !slices.Equal(roundTrip.Spec.EnrolmentIDs, []string{targetID}) {
		t.Fatal("re-export did not keep the exact profile on the chosen destination enrolment")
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
		if delivery.LayerAssignmentID == restored.LayerAssignmentID && delivery.LayerRevision == restored.LayerRevision && delivery.State == "evaluation_selected" && delivery.LayerConflict == nil {
			return
		}
	}
	t.Fatal("the restored profile did not reach evaluation_selected through the profile readback")
}

// assertProfileBackupResponseSchema validates a real 202 against the
// published restore operation, and proves the schema is closed.
func assertProfileBackupResponseSchema(t *testing.T, body []byte) {
	t.Helper()
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"securitySchemes": map[string]any{}, "schemas": map[string]any{}}}
	addMDMProfileUploadOpenAPI(document)
	operation, ok := document["paths"].(map[string]any)[mdmProfileBackupRestorePath].(map[string]any)["post"].(map[string]any)
	if !ok {
		t.Fatal("profile backup restore is not published")
	}
	response := operation["responses"].(map[string]any)["202"].(map[string]any)
	root := response["content"].(map[string]any)["application/json"].(map[string]any)["schema"]
	encoded, err := json.Marshal(map[string]any{"components": document["components"], "allOf": []any{root}})
	if err != nil {
		t.Fatal(err)
	}
	var decoded any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err := compiler.AddResource("https://example.test/profile-backup-response", decoded); err != nil {
		t.Fatal(err)
	}
	compiled, err := compiler.Compile("https://example.test/profile-backup-response")
	if err != nil {
		t.Fatal(err)
	}
	var value map[string]any
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	if err := compiled.Validate(value); err != nil {
		t.Fatalf("restore response violates its schema: %v", err)
	}
	value["unexpected"] = true
	if err := compiled.Validate(value); err == nil {
		t.Fatal("restore response schema accepted an unknown field")
	}
}

// TestMDMUploadedProfileBackupKeepsStandingAudience pins that a profile
// assigned to all devices exports that standing audience, with its platform
// and excluded groups, as review-only metadata. A standing assignment has no
// enrolment or group target, so without it the backup would show the profile
// as assigned to nobody.
func TestMDMUploadedProfileBackupKeepsStandingAudience(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const profileID = "56565656-5656-4656-8656-565656565656"
	const groupID = "78787878-7878-4878-8878-787878787878"
	const assignmentID = "9a9a9a9a-9a9a-4a9a-8a9a-9a9a9a9a9a9a"
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.standing-login",
		"PayloadUUID": "bcbcbcbc-bcbc-4cbc-8cbc-bcbcbcbcbcbc", "PayloadDisplayName": "Standing login message",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.standing-login.settings",
			"PayloadUUID": "cdcdcdcd-cdcd-4dcd-8dcd-cdcdcdcdcdcd", "LoginwindowText": "Fixture standing message",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, db := productionMDMProfileRemovalRouter(t, "owner")
	tx, err := db.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		query string
		args  []any
	}{
		{query: `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source,created_at)
VALUES($1,'com.example.standing-login',gen_random_uuid(),'Standing login message',$2,sha256($2),ARRAY['fixture'],'raw_upload',clock_timestamp())`, args: []any{profileID, raw}},
		{query: `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) SELECT $1,'Standing exclusion',1,user_id,clock_timestamp(),clock_timestamp() FROM sessions LIMIT 1`, args: []any{groupID}},
		{query: `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT $1,1,'Standing exclusion',decode(repeat('22',32),'hex'),user_id,clock_timestamp() FROM sessions LIMIT 1`, args: []any{groupID}},
		{query: `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,display_name,current_revision,created_by_user_id,created_at,selector_platform)
SELECT $1,'profile','all-devices','Standing login message',1,user_id,clock_timestamp(),'ios' FROM sessions LIMIT 1`, args: []any{assignmentID}},
		{query: `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
SELECT $1,1,'claim',$2,user_id,id,decode(repeat('9a',32),'hex'),decode(repeat('9a',32),'hex'),clock_timestamp() FROM sessions LIMIT 1`, args: []any{assignmentID, profileID}},
		{query: `INSERT INTO mdm_standing_profile_exclusions(assignment_id,group_id) VALUES($1,$2)`, args: []any{assignmentID, groupID}},
	} {
		if _, err := tx.Exec(ctx, statement.query, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	service, err := fleetconfig.NewService(db.ApplicationPool(), fleetconfig.Limits{MaximumTargets: 1})
	if err != nil {
		t.Fatal(err)
	}
	// A partial export selects every group a resource references, as the
	// export round trip through the planner requires.
	bundle, err := service.Export(ctx, fleetconfig.ExportRequest{Scope: fleetconfig.Scope{Mode: "partial", Kinds: []string{"MDMProfile", "StaticGroup"}}, SourceRevision: strings.Repeat("a", 40)})
	if err != nil || len(bundle.Files) != 2 {
		t.Fatalf("export: files=%d err=%v", len(bundle.Files), err)
	}
	var content []byte
	for _, file := range bundle.Files {
		if strings.HasPrefix(file.Path, "resources/mdm-profiles/") {
			if content, err = base64.StdEncoding.DecodeString(file.ContentBase64); err != nil {
				t.Fatal(err)
			}
		}
	}
	var resource struct {
		Spec struct {
			EnrolmentIDs []string `json:"enrolmentIds"`
			Groups       []any    `json:"groups"`
			AllDevices   []struct {
				Platform      string `json:"platform"`
				ExcludeGroups []struct {
					Kind string `json:"kind"`
					Key  string `json:"key"`
				} `json:"excludeGroups"`
			} `json:"allDevices"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(content, &resource); err != nil {
		t.Fatal(err)
	}
	spec := resource.Spec
	if len(spec.EnrolmentIDs) != 0 || len(spec.Groups) != 0 || len(spec.AllDevices) != 1 || spec.AllDevices[0].Platform != "ios" ||
		len(spec.AllDevices[0].ExcludeGroups) != 1 || spec.AllDevices[0].ExcludeGroups[0].Kind != "StaticGroup" || spec.AllDevices[0].ExcludeGroups[0].Key != "imported-staticgroup-"+groupID {
		t.Fatalf("standing audience was not exported: %s", content)
	}
	if _, err := fleetconfig.DecodeUploadedProfileBackup(content); err != nil {
		t.Fatalf("a profile with a standing audience did not decode for restore: %v", err)
	}
}
