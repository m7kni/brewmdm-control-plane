package mdmreadsuite

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func overlapProfile(identifier, payloads string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>` + identifier + `</string>
<key>PayloadDisplayName</key><string>Test overlap profile</string>
<key>PayloadUUID</key><string>` + strings.ToUpper(uuid.NewString()) + `</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadContent</key><array>` + payloads + `</array>
</dict></plist>`)
}

// Assigning a declaration that sets a setting an assigned profile already
// sets succeeds (no refusal), and the device's configuration read then names
// both payloads and the key each writes, without any value.
func TestMDMDeclarationOverlappingAProfileIsAssignedAndWarned(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	ctx := context.Background()
	pool := g.harness.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	device := g.identity.enrolment
	// A direct passcode profile: minLength and a private custom regex.
	profile := uuid.New()
	raw := overlapProfile("com.example.overlap.passcode", `<dict>
<key>PayloadType</key><string>com.apple.mobiledevice.passwordpolicy</string>
<key>PayloadIdentifier</key><string>com.example.overlap.passcode.policy</string>
<key>PayloadUUID</key><string>`+strings.ToUpper(uuid.NewString())+`</string>
<key>PayloadVersion</key><integer>1</integer>
<key>minLength</key><integer>12</integer>
<key>maxGracePeriod</key><integer>1</integer>
<key>customRegex</key><dict><key>passwordContentRegex</key><string>private-profile-regex</string></dict>
</dict><dict><key>PayloadType</key><string>com.apple.wifi.managed</string><key>Password</key><string>synthetic-credential</string></dict>`)
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,display_name) VALUES($1,'com.example.overlap.passcode',$2,$3,sha256($3),ARRAY['com.apple.mobiledevice.passwordpolicy'],'raw_upload','Corporate passcode profile')`, profile, uuid.New(), raw)
	assignment := uuid.New()
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner) VALUES($1,$2,'com.example.overlap.passcode',$3,$3,true,'declarative','declarative','declarative_eligible',$4,1,'effective','direct')`, assignment, device, profile, bytes.Repeat([]byte{3}, 32))

	// AC3: neither saving onto the device nor assigning is refused.
	g.mustSave("", "com.apple.configuration.passcode.settings", "com.example.overlap.saved", `{"MaximumGracePeriodInMinutes":5}`, device)
	declaration := g.mustSave("", "com.apple.configuration.passcode.settings", "com.example.overlap.declaration", `{"MinimumLength":8}`, g.enrolment("elsewhere"))
	if code := g.assign(declaration, device); code != http.StatusOK {
		t.Fatalf("assigning an overlapping declaration status=%d, want 200", code)
	}

	service, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMConfigurationRoutes(g.router, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	request := mountedSyncRequest(g.identity)
	request.Method = http.MethodGet
	request.URL.Path = "/api/v1/mdm/enrolments/" + device.String() + "/configuration"
	request.Body = http.NoBody
	request.ContentLength = 0
	request.Header.Del("Content-Type")
	request.Header.Del("Idempotency-Key")
	response := httptest.NewRecorder()
	g.router.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("configuration=%d %s", response.Code, response.Body)
	}
	for _, values := range []bool{false, true} {
		req := request.Clone(ctx)
		req.URL.Path += "/settings"
		if values {
			req.URL.Path += "/values"
		}
		res := httptest.NewRecorder()
		g.router.ServeHTTP(res, req)
		var result layerread.Settings
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &result) != nil || strings.Contains(res.Body.String(), "synthetic-credential") || strings.Contains(res.Body.String(), "private-profile-regex") != values {
			t.Fatalf("settings %d %.400s", res.Code, res.Body.String())
		}
		found, masked := false, false
		for _, item := range result.Rows {
			if item.Key == "com.apple.wifi.managed/Password" && item.Required != nil && item.Required.Masked && string(item.Required.Value) == "null" {
				masked = true
			}
			if item.Key != "com.apple.configuration.passcode.settings/MinimumLength" {
				continue
			}
			found = true
			if item.Required == nil || item.Required.Name != "Corporate passcode profile" || len(item.Others) != 1 || !strings.Contains(item.Rule, "strictest") {
				t.Fatalf("provenance %+v", item)
			}
			if values {
				if string(item.Required.Value) != "12" || string(item.Others[0].Value) != "8" {
					t.Fatalf("wrong winner %+v", item)
				}
			} else if !item.Required.Masked || !item.Others[0].Masked || string(item.Required.Value) != "null" || string(item.Others[0].Value) != "null" {
				t.Fatal("read returned values")
			}
		}
		if !found || !masked {
			t.Fatalf("missing passcode setting or masked credential: %.400s", res.Body.String())
		}
	}
	var views int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.configuration.effective-values-read' AND subject_id=$1 AND data='{"schemaVersion":1}'::jsonb`, device).Scan(&views); err != nil || views != 1 {
		t.Fatalf("views %d %v", views, err)
	}
	body := response.Body.String()
	if strings.Contains(body, "private-") {
		t.Fatalf("overlap read leaked a payload value: %s", body)
	}
	var view struct {
		SettingOverlaps []struct {
			Setting string `json:"setting"`
			Sources []struct {
				Kind       string  `json:"kind"`
				ID         string  `json:"id"`
				Identifier string  `json:"identifier"`
				Name       *string `json:"name"`
				Type       string  `json:"type"`
				Key        string  `json:"key"`
			} `json:"sources"`
		} `json:"settingOverlaps"`
		Truncated bool `json:"settingOverlapsTruncated"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, overlap := range view.SettingOverlaps {
		labels := []string{}
		for _, source := range overlap.Sources {
			name := "<unnamed>"
			if source.Name != nil {
				name = *source.Name
			}
			labels = append(labels, source.Kind+" "+source.Identifier+" ("+name+") "+source.Type+" "+source.Key)
		}
		got[overlap.Setting] = strings.Join(labels, " | ")
	}
	want := map[string]string{
		"com.apple.configuration.passcode.settings/MinimumLength":               "declaration com.example.overlap.declaration (<unnamed>) com.apple.configuration.passcode.settings MinimumLength | profile com.example.overlap.passcode (Corporate passcode profile) com.apple.mobiledevice.passwordpolicy minLength",
		"com.apple.configuration.passcode.settings/MaximumGracePeriodInMinutes": "declaration com.example.overlap.saved (<unnamed>) com.apple.configuration.passcode.settings MaximumGracePeriodInMinutes | profile com.example.overlap.passcode (Corporate passcode profile) com.apple.mobiledevice.passwordpolicy maxGracePeriod",
	}
	if len(got) != len(want) || view.Truncated {
		t.Fatalf("overlaps = %v (truncated %v), want %v", got, view.Truncated, want)
	}
	for setting, label := range want {
		if got[setting] != label {
			t.Fatalf("overlap %s = %q, want %q (all %v)", setting, got[setting], label, got)
		}
	}
	// The profile source carries the assignment id the read lists its intent
	// under, so the console can mark that row.
	for _, overlap := range view.SettingOverlaps {
		for _, source := range overlap.Sources {
			if source.Kind == "profile" && source.ID != assignment.String() {
				t.Fatalf("profile source id %s, want assignment %s", source.ID, assignment)
			}
		}
	}
}

func TestMDMSiriSettingsWarnOnlyOnOverlappingAssignment(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	ctx := t.Context()
	pool := g.harness.ApplicationPool()
	shared := g.enrolment("shared-siri")
	unrelated := g.enrolment("no-siri-profile")
	unsupported := g.enrolment("older-siri")
	for _, id := range []uuid.UUID{shared, unrelated} {
		if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	validator, err := profiles.NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	profileStore := profiles.NewPostgresStore(pool, audit.NewPostgresAppender())
	profileService, err := profiles.NewService(profileStore, validator)
	if err != nil {
		t.Fatal(err)
	}
	profileService.SetLayerAdapter(layercompose.NewAuthoring(pool, validator, nil))
	if err := httpapi.MountMDMProfileRoutes(g.router, httpapi.MDMProfileRoutesConfig{Sessions: auth.NewStore(pool), Service: profileService, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 64 << 10}); err != nil {
		t.Fatal(err)
	}
	reader, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMConfigurationRoutes(g.router, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(pool), Service: reader, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}

	const profileIdentifier = "com.example.overlap.siri-profile"
	raw := overlapProfile(profileIdentifier, `<dict>
<key>PayloadType</key><string>com.apple.applicationaccess</string>
<key>PayloadIdentifier</key><string>`+profileIdentifier+`.restrictions</string>
<key>PayloadUUID</key><string>`+strings.ToUpper(uuid.NewString())+`</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadDescription</key><string>private-profile-text</string>
<key>allowAssistant</key><true/>
</dict>`)
	upload := func(id uuid.UUID) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
			t.Fatal(err)
		}
		created := g.post("/api/v1/mdm/profiles", map[string]any{"enrolmentId": id.String(), "profile": base64.StdEncoding.EncodeToString(raw)})
		if created.Code != http.StatusAccepted {
			t.Fatalf("upload restrictions: %d %s", created.Code, created.Body)
		}
	}
	upload(shared)
	upload(unsupported)
	worker := layercompose.NewWorker(pool, profileStore, nil)
	t.Cleanup(func() {
		if err := worker.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}

	const declarationType = "com.apple.configuration.siri.settings"
	const declarationIdentifier = "com.example.overlap.siri-declaration"
	id := g.mustSave("", declarationType, declarationIdentifier, `{"Enabled":false}`, unrelated)
	if code := g.assign(id, shared); code != http.StatusOK {
		t.Fatalf("assigning overlapping Siri settings: %d, want 200", code)
	}
	if code := g.assign(id, unsupported); code != http.StatusBadRequest {
		t.Fatalf("assigning Siri settings below the OS floor: %d, want 400", code)
	}

	read := func(device uuid.UUID) layerread.Configuration {
		t.Helper()
		request := mountedSyncRequest(g.identity)
		request.Method = http.MethodGet
		request.URL.Path = "/api/v1/mdm/enrolments/" + device.String() + "/configuration"
		request.Body = http.NoBody
		request.ContentLength = 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		g.router.ServeHTTP(response, request)
		var view layerread.Configuration
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &view) != nil {
			t.Fatalf("configuration: %d %s", response.Code, response.Body)
		}
		if strings.Contains(response.Body.String(), "private-profile-text") {
			t.Fatal("configuration leaked profile content")
		}
		return view
	}
	assertOverlap := func(device uuid.UUID) {
		t.Helper()
		got := read(device).SettingOverlaps
		if len(got) != 1 || got[0].Setting != declarationType+"/Enabled" || len(got[0].Sources) != 2 ||
			got[0].Sources[0].Identifier != declarationIdentifier || got[0].Sources[0].Key != "Enabled" ||
			got[0].Sources[1].Identifier != profileIdentifier || got[0].Sources[1].Key != "allowAssistant" {
			t.Fatalf("target overlap = %+v, want both Siri payloads and their keys", got)
		}
	}
	assertOverlap(shared)
	if view := read(unrelated); len(view.SettingOverlaps) != 0 || len(view.Intents) != 1 || view.Intents[0].Identifier != declarationIdentifier {
		t.Fatalf("unrelated target must have the declaration but no overlap: intents %+v, overlaps %+v", view.Intents, view.SettingOverlaps)
	}
	if view := read(unsupported); len(view.SettingOverlaps) != 0 || len(view.Intents) != 0 {
		t.Fatalf("refused target must have no declaration or overlap: intents %+v, overlaps %+v", view.Intents, view.SettingOverlaps)
	}

	// The inverse order also succeeds: the profile upload on an enrolment
	// that already has the declaration produces the same advisory overlap.
	upload(unrelated)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	assertOverlap(unrelated)
}

// An upload queues a layer trigger and the worker applies the profile later,
// so the read is pending from the moment the trigger exists until the worker
// has drained it: the console re-reads on that flag.
func TestMDMConfigurationIsPendingWhileALayerTriggerIsQueued(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	ctx := context.Background()
	pool := g.harness.ApplicationPool()
	device := g.identity.enrolment
	service, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMConfigurationRoutes(g.router, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	pending := func() bool {
		t.Helper()
		request := mountedSyncRequest(g.identity)
		request.Method = http.MethodGet
		request.URL.Path = "/api/v1/mdm/enrolments/" + device.String() + "/configuration"
		request.Body = http.NoBody
		request.ContentLength = 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		g.router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("configuration=%d %s", response.Code, response.Body)
		}
		var view struct {
			Pending bool `json:"pending"`
		}
		if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		return view.Pending
	}
	if pending() {
		t.Fatal("a device with no queued trigger reads as pending")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id,assignment_id) VALUES('assignment',$1,$2)`, device, uuid.New()); err != nil {
		t.Fatal(err)
	}
	if !pending() {
		t.Fatal("a queued layer trigger for the enrolment did not mark the read pending")
	}
}
