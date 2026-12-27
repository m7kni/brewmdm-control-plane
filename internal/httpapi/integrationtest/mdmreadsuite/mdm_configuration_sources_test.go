package mdmreadsuite

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The per-device read must cover every source: direct profile intents, direct
// and cohort declarations (with the library classifier's state word taken only
// from a report of the device's current authentication generation), and layer
// entries, for device and user channels alike, without a payload or token.
func TestMDMConfigurationHTTPCoversEverySource(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	h := startMDMDeclarationSyncHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	actor, sid := uuid.New(), uuid.New()
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x41}, 32))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x42}, 32))
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, actor)
	exec(`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sid, actor, token[:], csrf[:])
	testdb.SignIn(ctx, t, h.ApplicationPool(), sid)
	device, user := uuid.New(), uuid.New()
	channel := device.String()
	exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','private-topic','private-magic','aa',true,1)`, device, channel)
	exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES('synthetic-user',$1)`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type) VALUES($1,$2,$3,'synthetic-user','user')`, user, channel+":synthetic-user", channel)

	// Profiles: a wanted direct intent, a withdrawal in flight, a finished
	// withdrawal (history, not listed) and a layer-owned row (a layer entry).
	profile := uuid.New()
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,display_name) VALUES($1,'app.example.direct',$2,$3,$4,ARRAY['com.apple.loginwindow'],'raw_upload','Direct login window')`, profile, uuid.New(), []byte("private-raw-profile"), bytes.Repeat([]byte{1}, 32))
	insertAssignment := func(identifier string, present bool, state, owner string, desired, effective *uuid.UUID) {
		t.Helper()
		var generation any
		if owner == "layer" {
			generation = 1
		}
		exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation) VALUES($1,$2,$3,$4,$10,$5,'declarative','declarative','declarative_eligible',$6,1,$7,$8,$9)`, uuid.New(), device, identifier, desired, present, bytes.Repeat([]byte{3}, 32), state, owner, generation, effective)
	}
	insertAssignment("app.example.direct", true, "effective", "direct", &profile, &profile)
	insertAssignment("app.example.leaving", false, "declarative_withdrawal_pending", "direct", nil, &profile)
	insertAssignment("app.example.gone", false, "absent", "direct", nil, nil)
	insertAssignment("app.example.layered", true, "effective", "layer", &profile, &profile)

	// Declarations: matched direct, invalid cohort, unreported direct, a stale
	// token direct, plus a derived declaration that is not operator configuration.
	type declaration struct {
		id, revision uuid.UUID
		identifier   string
		class        string
		kind         string
	}
	declarations := []declaration{
		{uuid.New(), uuid.New(), "com.example.cfg.matched", "configuration", "com.apple.configuration.passcode.settings"},
		{uuid.New(), uuid.New(), "com.example.act.cohort", "activation", "com.apple.activation.simple"},
		{uuid.New(), uuid.New(), "com.example.cfg.unreported", "configuration", "com.apple.configuration.passcode.settings"},
		{uuid.New(), uuid.New(), "com.example.cfg.stale", "configuration", "com.apple.configuration.passcode.settings"},
	}
	tokens := map[string]string{}
	for _, d := range declarations {
		exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,$2,$3,$4)`, d.id, d.class, d.kind, d.identifier)
		exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"private-value":"never expose"}'::jsonb)`, d.revision, d.id)
		exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, d.revision, d.id)
		if d.identifier == "com.example.cfg.matched" {
			exec(`UPDATE mdm_declarations SET display_name='Passcode baseline' WHERE id=$1`, d.id)
		}
		var current string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT server_token FROM mdm_declaration_revisions WHERE id=$1`, d.revision).Scan(&current); err != nil {
			t.Fatal(err)
		}
		tokens[d.identifier] = current
		var cohort any
		if d.identifier == "com.example.act.cohort" {
			cohort = uuid.New()
		}
		for _, e := range []uuid.UUID{device, user} {
			exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id,cohort_workload_id) VALUES(gen_random_uuid(),$1,$2,$3)`, d.id, e, cohort)
		}
	}
	derived, derivedRevision := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier,origin) VALUES($1,'configuration','com.apple.configuration.legacy','com.brewmdm.profile.derived-sources','profile_route')`, derived)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"ProfileURL":"https://example.test/p"}'::jsonb)`, derivedRevision, derived)
	exec(`UPDATE mdm_declarations SET current_revision_id=$1 WHERE id=$2`, derivedRevision, derived)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES(gen_random_uuid(),$1,$2)`, derived, device)

	// The device reports under its current authentication generation.
	report := func(enrolment uuid.UUID) {
		t.Helper()
		body, err := json.Marshal(map[string]any{
			"configurations": []map[string]any{
				{"identifier": "com.example.cfg.matched", "server-token": tokens["com.example.cfg.matched"], "valid": "valid", "active": true},
				{"identifier": "com.example.cfg.stale", "server-token": strings.Repeat("0", 64), "valid": "valid", "active": true},
			},
			"activations": []map[string]any{
				{"identifier": "com.example.act.cohort", "server-token": tokens["com.example.act.cohort"], "valid": "invalid", "active": false},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		reportID := uuid.New()
		exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1::uuid,$2::uuid,'{"StatusItems":{},"Errors":[]}'::jsonb,sha256(convert_to($1::uuid::text,'UTF8')),d.authentication_generation FROM mdm_devices d WHERE d.device_channel_id=$3`, reportID, enrolment, channel)
		exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,observed_at,report_id) VALUES($1,'management.declarations','management.declarations',$2::jsonb,clock_timestamp(),$3)`, enrolment, string(body), reportID)
	}
	report(device)
	report(user)

	service, err := layerread.NewService(h.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMConfigurationRoutes(router, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	get := func(enrolment uuid.UUID) (*httptest.ResponseRecorder, map[string]string) {
		t.Helper()
		r := httptest.NewRecorder()
		router.ServeHTTP(r, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+enrolment.String()+"/configuration"))
		var view struct {
			Intents []struct {
				Kind         string   `json:"kind"`
				SourceKind   string   `json:"sourceKind"`
				Identifier   string   `json:"identifier"`
				Name         *string  `json:"name"`
				Desired      string   `json:"desired"`
				State        *string  `json:"state"`
				RevisionID   *string  `json:"revisionId"`
				Type         *string  `json:"type"`
				PayloadTypes []string `json:"payloadTypes"`
				Delivery     *struct {
					TransitionState string `json:"transitionState"`
				} `json:"delivery"`
			} `json:"intents"`
		}
		if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &view) != nil {
			t.Fatalf("configuration=%d %s", r.Code, r.Body)
		}
		got := map[string]string{}
		for _, in := range view.Intents {
			state := "<null>"
			if in.State != nil {
				state = *in.State
			}
			label := in.Kind + "/" + in.SourceKind + "/" + in.Desired + "/" + state
			if in.Delivery != nil {
				label += "/" + in.Delivery.TransitionState
			}
			got[in.Identifier] = label
			if in.Name != nil {
				got[in.Identifier+"#name"] = *in.Name
			}
			if in.RevisionID != nil {
				got[in.Identifier+"#revision"] = *in.RevisionID
			}
			if in.Type != nil {
				got[in.Identifier+"#type"] = *in.Type
			}
			if len(in.PayloadTypes) > 0 {
				got[in.Identifier+"#payloadTypes"] = strings.Join(in.PayloadTypes, ",")
			}
		}
		if strings.Contains(r.Body.String(), "private-") || strings.Contains(r.Body.String(), "never expose") || strings.Contains(r.Body.String(), strings.Repeat("0", 64)) || strings.Contains(r.Body.String(), tokens["com.example.cfg.matched"]) || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("unsafe read: %s", r.Body)
		}
		return r, got
	}
	want := map[string]string{
		"app.example.direct":         "profile/direct/present/<null>/effective",
		"app.example.leaving":        "profile/direct/absent/<null>/declarative_withdrawal_pending",
		"com.example.cfg.matched":    "declaration/direct/present/OK",
		"com.example.act.cohort":     "declaration/cohort/present/FAIL",
		"com.example.cfg.unreported": "declaration/direct/present/WARN",
		"com.example.cfg.stale":      "declaration/direct/present/WARN",
	}
	names := map[string]string{"app.example.direct#name": "Direct login window", "app.example.leaving#name": "Direct login window", "com.example.cfg.matched#name": "Passcode baseline"}
	// Per intent: the revision id (a declaration's current revision, a
	// profile's desired body or, while withdrawing, its applied body), the
	// declaration type or the profile's payload types. Never a digest or token.
	facts := func(identifiers ...string) map[string]string {
		out := map[string]string{}
		for _, d := range declarations {
			for _, identifier := range identifiers {
				if d.identifier == identifier {
					out[identifier+"#revision"] = d.revision.String()
					out[identifier+"#type"] = d.kind
				}
			}
		}
		for _, identifier := range identifiers {
			if strings.HasPrefix(identifier, "app.example.") {
				out[identifier+"#revision"] = profile.String()
				out[identifier+"#payloadTypes"] = "com.apple.loginwindow"
			}
		}
		return out
	}
	same := func(label string, got map[string]string, want map[string]string) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: got %v want %v", label, got, want)
		}
		for key, value := range want {
			if got[key] != value {
				t.Fatalf("%s: %s=%q want %q (all %v)", label, key, got[key], value, got)
			}
		}
	}
	response, got := get(device)
	for key, value := range names {
		want[key] = value
	}
	for key, value := range facts("app.example.direct", "app.example.leaving", "com.example.cfg.matched", "com.example.act.cohort", "com.example.cfg.unreported", "com.example.cfg.stale") {
		want[key] = value
	}
	same("device channel", got, want)
	if !strings.Contains(response.Body.String(), `"pending":true`) {
		t.Fatalf("withdrawal in flight did not keep the read pending: %s", response.Body)
	}

	// A user-channel enrolment is readable; it has no layer state and its own
	// declaration assignments, and no profile intents of the device channel.
	_, got = get(user)
	userWant := map[string]string{
		"com.example.cfg.matched":      "declaration/direct/present/OK",
		"com.example.cfg.matched#name": "Passcode baseline",
		"com.example.act.cohort":       "declaration/cohort/present/FAIL",
		"com.example.cfg.unreported":   "declaration/direct/present/WARN",
		"com.example.cfg.stale":        "declaration/direct/present/WARN",
	}
	for key, value := range facts("com.example.cfg.matched", "com.example.act.cohort", "com.example.cfg.unreported", "com.example.cfg.stale") {
		userWant[key] = value
	}
	same("user channel", got, userWant)

	// Reauthentication keeps the assignments but the old reports prove nothing
	// about the new generation: every state falls back to WARN, never OK or FAIL.
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, channel)
	_, got = get(device)
	for _, identifier := range []string{"com.example.cfg.matched", "com.example.act.cohort", "com.example.cfg.unreported", "com.example.cfg.stale"} {
		if !strings.HasSuffix(got[identifier], "/WARN") {
			t.Fatalf("stale-generation report supplied a state: %s=%q", identifier, got[identifier])
		}
	}
	if got["com.example.act.cohort"] != "declaration/cohort/present/WARN" {
		t.Fatalf("cohort source lost: %v", got)
	}

	// One fail-closed item budget covers profile and declaration intents
	// together: 2 profile + 4 declaration intents exceed 5 though neither family
	// alone does, and fit in 6.
	budget := func(maximum uint64) int {
		t.Helper()
		bounded, err := layerread.NewService(h.ApplicationPool(), maximum)
		if err != nil {
			t.Fatal(err)
		}
		narrow := chi.NewRouter()
		if err := httpapi.MountMDMConfigurationRoutes(narrow, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: bounded, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}); err != nil {
			t.Fatal(err)
		}
		recorder := httptest.NewRecorder()
		narrow.ServeHTTP(recorder, mdmDeviceRouteRequest(http.MethodGet, "/api/v1/mdm/enrolments/"+device.String()+"/configuration"))
		return recorder.Code
	}
	if code := budget(5); code != 503 {
		t.Fatalf("combined intent overflow did not fail closed: %d", code)
	}
	if code := budget(6); code != 200 {
		t.Fatalf("exact combined budget refused: %d", code)
	}

	// A profile update in flight: the desired body differs from the applied
	// body. The intent's name, revision id and payload types all describe the
	// desired body, taken together from that one body, never a mix of the two.
	applied, updated := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,display_name) VALUES($1,'app.example.updating',$2,$3,$4,ARRAY['com.apple.screensaver'],'raw_upload','Applied screensaver')`, applied, uuid.New(), []byte("private-raw-applied"), bytes.Repeat([]byte{4}, 32))
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,display_name) VALUES($1,'app.example.updating',$2,$3,$4,ARRAY['com.apple.dock','com.apple.screensaver'],'raw_upload','Updated screensaver')`, updated, uuid.New(), []byte("private-raw-updated"), bytes.Repeat([]byte{5}, 32))
	insertAssignment("app.example.updating", true, "declarative_apply_pending", "direct", &updated, &applied)
	_, got = get(device)
	for key, value := range map[string]string{
		"app.example.updating":              "profile/direct/present/<null>/declarative_apply_pending",
		"app.example.updating#name":         "Updated screensaver",
		"app.example.updating#revision":     updated.String(),
		"app.example.updating#payloadTypes": "com.apple.dock,com.apple.screensaver",
	} {
		if got[key] != value {
			t.Fatalf("update in flight: %s=%q want %q (all %v)", key, got[key], value, got)
		}
	}
}
