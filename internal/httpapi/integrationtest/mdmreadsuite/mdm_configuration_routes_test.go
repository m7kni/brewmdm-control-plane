package mdmreadsuite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layering"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

// Real browser authentication, persisted fleet.read, canonical PostgreSQL schema,
// and HTTP response together catch provenance substitution and ACK-as-effect.
func TestMDMConfigurationHTTPPersistedSources(t *testing.T) {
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
	enrolment, other, assignment, group, profile, unit := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	accepted, unaccepted, latest, foreign := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, id := range []uuid.UUID{enrolment, other} {
		exec(`INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,gen_random_uuid())`, id.String())
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) VALUES($1,$2,$2,'device','private-topic','private-magic','aa',true,1)`, id, id.String())
	}
	exec(`INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source) VALUES($1,'app.example.config',$2,$3,$4,ARRAY['com.apple.loginwindow'],'raw_upload')`, profile, uuid.New(), overlapProfile("app.example.config", `<dict><key>PayloadType</key><string>com.apple.loginwindow</string><key>LoginwindowText</key><string>private-raw-profile</string></dict>`), bytes.Repeat([]byte{1}, 32))
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	txexec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	txexec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'New group label',9,$2,clock_timestamp(),clock_timestamp())`, group, actor)
	txexec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,9,'New group label',$2,$3,clock_timestamp(),8)`, group, bytes.Repeat([]byte{2}, 32), actor)
	txexec(`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','group',$2,'Login window',2,$3,clock_timestamp())`, assignment, group, actor)
	for revision := 1; revision <= 2; revision++ {
		txexec(`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,$2,'claim',$3,$4,$5,$6,$6,clock_timestamp())`, assignment, revision, profile, actor, sid, bytes.Repeat([]byte{byte(10 + revision)}, 32))
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	source := layering.Source{AssignmentID: assignment.String(), Revision: 1, AuthoringKind: "profile", SelectorKind: "group", SelectorID: group.String()}
	oldRevision, priority, priorityRevision := int64(3), 7, int64(4)
	source.SelectorRevision = &oldRevision
	source.GroupPriority = &priority
	source.GroupPriorityRevision = &priorityRevision
	suppressed := layering.Source{AssignmentID: assignment.String(), Revision: 2, AuthoringKind: "profile", SelectorKind: "device", SelectorID: enrolment.String()}
	encode := func(value any) string {
		t.Helper()
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, ev := range []struct {
		id, enrolment        uuid.UUID
		sequence, generation int64
	}{{accepted, enrolment, 1, 1}, {unaccepted, enrolment, 2, 2}, {foreign, other, 1, 1}} {
		exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,generation,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,$3,'selected','live','c1',$4,0,'[]','[]','{}',clock_timestamp())`, ev.id, ev.enrolment, ev.sequence, ev.generation)
	}
	withheld := []layerread.Withheld{{Key: "opaque/profile/app.example.withheld", Kind: "revocation", AcceptedSource: &source, WithheldSince: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)}}
	exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,withheld_changes,trigger_kinds,evaluated_at) VALUES($1,$2,3,'conflict','carried-forward','c1',1,'[]','[]',$3::jsonb,'{}',clock_timestamp())`, latest, enrolment, encode(withheld))
	exec(`INSERT INTO mdm_layer_conflicts(evaluation_id,canonical_key,claimants) VALUES($1,'opaque/profile/app.example.conflict',$2::jsonb)`, latest, encode([]layering.Source{source, suppressed}))
	for _, entry := range []struct {
		e          uuid.UUID
		generation int
		key        string
	}{{enrolment, 1, "opaque/profile/app.example.config"}, {enrolment, 2, "private-unaccepted-key"}, {other, 1, "private-other-enrolment-key"}} {
		exec(`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,value,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,selector_revision,group_priority,group_priority_revision,targeting,suppressed,compile_unit) VALUES($1,$2,$3,'present','{"private-value":"never expose"}',$4,1,'profile','group',$5,3,7,4,'carried-forward',$6::jsonb,'opaque:app.example.config')`, entry.e, entry.generation, entry.key, assignment, group.String(), encode([]layering.Source{suppressed}))
	}
	exec(`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,latest_sequence,dirty_seq,evaluated_seq) VALUES($1,1,$2,$3,3,4,3)`, enrolment, accepted, latest)
	exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner,layer_generation) VALUES($1,$2,'app.example.config',$3,true,'declarative','declarative','declarative_eligible',$4,1,'effective','layer',1)`, unit, enrolment, profile, bytes.Repeat([]byte{3}, 32))
	exec(`INSERT INTO mdm_layer_units(enrolment_id,compile_unit,profile_assignment_id,last_changed_generation,authority_generation,contributors_digest,profile_id) VALUES($1,'opaque:app.example.config',$2,1,1,$3,$4)`, enrolment, unit, bytes.Repeat([]byte{4}, 32), profile)
	command, queue := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallProfile',$3,clock_timestamp()+interval '1 hour')`, command, uuid.NewString(), []byte("private-command"))
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, enrolment, command)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',$4)`, queue, enrolment, command, []byte("private-result"))
	service, err := layerread.NewService(h.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	config := httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://console.example.test", ResponseBytes: 1 << 20}
	router := chi.NewRouter()
	if err := httpapi.MountMDMConfigurationRoutes(router, config); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/mdm/enrolments/" + enrolment.String() + "/configuration"
	get := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRecorder()
		router.ServeHTTP(r, mdmDeviceRouteRequest(http.MethodGet, path))
		return r
	}
	if denied := get(path + "/settings/values"); denied.Code != http.StatusForbidden {
		t.Fatalf("operator read values: %d", denied.Code)
	}
	if limited := get(path + "/settings"); limited.Code != http.StatusOK || !strings.Contains(limited.Body.String(), "LoginwindowText") || strings.Contains(limited.Body.String(), "private-raw-profile") || !strings.Contains(limited.Body.String(), "Login window") || !strings.Contains(limited.Body.String(), "New group label") {
		t.Fatalf("operator metadata %d %.450s", limited.Code, limited.Body.String())
	}
	response := get(path)
	if response.Code != 200 {
		t.Fatalf("configuration=%d %s", response.Code, response.Body)
	}
	var view layerread.Configuration
	if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.AcceptedGeneration != 1 || !view.Pending || view.Evaluation == nil || view.Evaluation.ID != latest.String() || view.Evaluation.Status != "conflict" || len(view.Entries) != 1 || view.Entries[0].Key != "opaque/profile/app.example.config" || view.Entries[0].Name != "Login window" || view.Entries[0].SelectorName != "New group label" || view.Entries[0].SourceKind != layerread.SourceLayer || view.Entries[0].Source.Revision != 1 || *view.Entries[0].Source.SelectorRevision != 3 || *view.Entries[0].Source.GroupPriority != 7 || *view.Entries[0].Source.GroupPriorityRevision != 4 || len(view.Entries[0].SuppressedSources) != 1 || view.Entries[0].SuppressedSources[0].Revision != 2 || len(view.Withheld) != 1 || !view.Withheld[0].WithheldSince.Equal(withheld[0].WithheldSince) || len(view.Conflicts) != 1 || len(view.Conflicts[0].Claimants) != 2 {
		t.Fatalf("wrong historical provenance: %+v", view)
	}
	if view.Entries[0].Delivery == nil || view.Entries[0].Delivery.TransitionState != "effective" || view.Entries[0].Observation.Status != "unavailable" {
		t.Fatalf("workflow became device evidence: %+v", view.Entries[0])
	}
	if strings.Contains(response.Body.String(), "private-") || strings.Contains(response.Body.String(), "never expose") || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unsafe read: %s", response.Body)
	}
	// Both item and serialized-response budgets fail closed, never truncate the
	// accepted set or leak a partially written response.
	bounded, err := layerread.NewService(h.ApplicationPool(), 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, limits := range []httpapi.MDMConfigurationRoutesConfig{
		{Sessions: config.Sessions, Service: bounded, ExpectedOrigin: config.ExpectedOrigin, ResponseBytes: config.ResponseBytes},
		{Sessions: config.Sessions, Service: service, ExpectedOrigin: config.ExpectedOrigin, ResponseBytes: 1},
	} {
		router := chi.NewRouter()
		if err := httpapi.MountMDMConfigurationRoutes(router, limits); err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRecorder()
		router.ServeHTTP(r, mdmDeviceRouteRequest(http.MethodGet, path))
		if r.Code != 503 || strings.Contains(r.Body.String(), "assignmentId") {
			t.Fatalf("overflow did not fail closed: %d %s", r.Code, r.Body)
		}
	}
	// Reauthentication preserves UUID and old workflow/ACK, not current evidence.
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, enrolment.String())
	rotated := get(path)
	if rotated.Code != 200 || !bytes.Equal(response.Body.Bytes(), rotated.Body.Bytes()) {
		t.Fatalf("reauthentication fabricated a new observation: %d %s", rotated.Code, rotated.Body)
	}
	exec(`UPDATE mdm_profile_assignments SET transition_state='declarative_withdrawal_observation_pending' WHERE id=$1`, unit)
	pending := get(path)
	if pending.Code != 200 || !strings.Contains(pending.Body.String(), `"transitionState":"declarative_withdrawal_observation_pending"`) {
		t.Fatalf("lost withdrawal pending: %d %s", pending.Code, pending.Body)
	}
	// A newer current group revision and current authoring revision were already
	// different at read time; no current memberships exist to reconstruct sources.
	empty := get("/api/v1/mdm/enrolments/" + other.String() + "/configuration")
	if empty.Code != 200 || !strings.Contains(empty.Body.String(), `"entries":[]`) || !strings.Contains(empty.Body.String(), `"status":"unavailable"`) {
		t.Fatalf("other enrolment borrowed accepted state: %d %s", empty.Code, empty.Body)
	}
	exec(`UPDATE mdm_layer_device_state SET accepted_evaluation_id=$2 WHERE enrolment_id=$1`, enrolment, foreign)
	if broken := get(path); broken.Code != 503 {
		t.Fatalf("foreign evaluation accepted: %d %s", broken.Code, broken.Body)
	}
	exec(`UPDATE mdm_layer_device_state SET accepted_evaluation_id=$2 WHERE enrolment_id=$1`, enrolment, accepted)
	for _, bad := range []string{path + "?x=1", path + "?", "/api/v1/mdm/enrolments/not-a-uuid/configuration"} {
		if r := get(bad); r.Code != 400 {
			t.Fatalf("malformed read %q=%d", bad, r.Code)
		}
	}
	if missing := get("/api/v1/mdm/enrolments/" + uuid.NewString() + "/configuration"); missing.Code != 404 {
		t.Fatalf("missing enrolment=%d", missing.Code)
	}
	for _, header := range []string{"Content-Type", "Idempotency-Key", "Origin", "Sec-Fetch-Site"} {
		req := mdmDeviceRouteRequest(http.MethodGet, path)
		req.Header.Set(header, "invalid")
		r := httptest.NewRecorder()
		router.ServeHTTP(r, req)
		if r.Code != 400 {
			t.Fatalf("%s=%d", header, r.Code)
		}
	}
	req := mdmDeviceRouteRequest(http.MethodGet, path)
	req.Header.Del("X-CSRF-Token")
	refused := httptest.NewRecorder()
	router.ServeHTTP(refused, req)
	if refused.Code != 401 {
		t.Fatalf("CSRF refusal=%d", refused.Code)
	}
	t.Run("effective settings group name follows delegated scope", func(t *testing.T) {
		// The enrolment belongs to both groups. Only one group's metadata is
		// visible to this reader at a time, even when both grant the device.
		scopeGroup, owner := uuid.New(), uuid.New()
		migration := h.MigrationPool()
		setup, err := migration.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = setup.Rollback(ctx) }()
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
				INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
				VALUES($1,'Settings scope group',1,$2,now(),now())`, []any{scopeGroup, owner}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
				VALUES($1,1,'Settings scope group',$2,$3,now())`, []any{scopeGroup, make([]byte, 32), owner}},
			{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id)
				VALUES($1,1,$3),($2,9,$3)`, []any{scopeGroup, group, enrolment}},
		} {
			if _, err := setup.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				t.Fatal(err)
			}
		}
		if err := setup.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := rolefixture.SetScope(ctx, migration, rolefixture.ScopeSpec{UserID: actor}); err != nil {
				t.Error(err)
			}
		}()
		read := auth.WithOperation(ctx, auth.OperationFor("GET /api/v1/mdm/enrolments/{enrolmentId}/configuration/settings", authz.FleetRead),
			devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
		for _, tc := range []struct {
			access uuid.UUID
			want   string
		}{{scopeGroup, "Group name restricted"}, {group, "New group label"}} {
			if err := rolefixture.SetScope(ctx, migration, rolefixture.ScopeSpec{
				UserID: actor, Limited: true, SetByUserID: uuid.NullUUID{UUID: owner, Valid: true}, GroupIDs: []uuid.UUID{tc.access},
			}); err != nil {
				t.Fatal(err)
			}
			out := httptest.NewRecorder()
			router.ServeHTTP(out, mdmDeviceRouteRequest(http.MethodGet, path+"/settings").WithContext(read))
			var settings layerread.Settings
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &settings) != nil || len(settings.Rows) != 1 ||
				settings.Rows[0].Required == nil || settings.Rows[0].Required.Name != "Login window" {
				t.Fatalf("lost authorised setting metadata: status %d", out.Code)
			}
			if visible := strings.Contains(out.Body.String(), "New group label"); visible != (tc.want == "New group label") ||
				settings.Rows[0].Required.Group != tc.want {
				t.Errorf("effective settings group visibility = %t, want %t", visible, tc.want == "New group label")
			}
		}
	})
	// With no dirty work or blocked evaluation, retained unit transitions alone
	// must keep the view pending. Tombstones remain desired-absent entries even
	// though no compile-unit join can establish their per-key delivery evidence.
	exec(`UPDATE mdm_layer_device_state SET latest_evaluation_id=$2,dirty_seq=evaluated_seq WHERE enrolment_id=$1`, enrolment, accepted)
	exec(`INSERT INTO mdm_layer_generation_entries(enrolment_id,generation,canonical_key,desired,source_assignment_id,source_revision,authoring_kind,selector_kind,selector_id,targeting) VALUES($1,1,'opaque/profile/app.example.tombstone','absent',$2,1,'profile','device',$3,'live')`, enrolment, assignment, enrolment.String())
	var tombstones layerread.Configuration
	r := get(path)
	if err := json.Unmarshal(r.Body.Bytes(), &tombstones); err != nil {
		t.Fatal(err)
	}
	if r.Code != 200 || !tombstones.Pending || len(tombstones.Entries) != 2 || tombstones.Entries[1].Desired != "absent" || tombstones.Entries[1].Delivery != nil || tombstones.Entries[1].Observation.Status != "unavailable" {
		t.Fatalf("lost pending workflow or desired-absent provenance: %d %s", r.Code, r.Body)
	}
	exec(`UPDATE mdm_profile_assignments SET transition_state='absent' WHERE id=$1`, unit)
	r = get(path)
	if err := json.Unmarshal(r.Body.Bytes(), &tombstones); err != nil {
		t.Fatal(err)
	}
	if r.Code != 200 || tombstones.Pending {
		t.Fatalf("completed workflow remains pending: %d %s", r.Code, r.Body)
	}
	// A layer claim owned by a cohort is attributed to the cohort.
	exec(`UPDATE mdm_layer_assignments SET cohort_workload_id=gen_random_uuid() WHERE id=$1`, assignment)
	r = get(path)
	var cohortView layerread.Configuration
	if err := json.Unmarshal(r.Body.Bytes(), &cohortView); err != nil {
		t.Fatal(err)
	}
	if r.Code != 200 || len(cohortView.Entries) != 2 || cohortView.Entries[0].SourceKind != layerread.SourceCohort || cohortView.Entries[1].SourceKind != layerread.SourceCohort {
		t.Fatalf("cohort-owned layer claim not attributed to the cohort: %d %s", r.Code, r.Body)
	}
	// The accepted selector and a second group both include this enrolment.
	// Access through one group must not reveal the name of the other.
	t.Run("selector name follows group scope", func(t *testing.T) {
		scopeGroup, owner := uuid.New(), uuid.New()
		setup, err := h.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = setup.Rollback(ctx) }()
		for _, stmt := range []struct {
			sql  string
			args []any
		}{
			{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
			INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
			{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Visible group',1,$2,now(),now())`, []any{scopeGroup, owner}},
			{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Visible group',$2,$3,now())`, []any{scopeGroup, make([]byte, 32), owner}},
			{`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$3),($2,9,$3)`, []any{scopeGroup, group, enrolment}},
		} {
			if _, err := setup.Exec(ctx, stmt.sql, stmt.args...); err != nil {
				t.Fatal(err)
			}
		}
		if err := setup.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			access uuid.UUID
			want   string
		}{{scopeGroup, ""}, {group, "New group label"}} {
			if err := rolefixture.SetScope(ctx, h.MigrationPool(), rolefixture.ScopeSpec{UserID: actor, Limited: true, SetByUserID: uuid.NullUUID{UUID: owner, Valid: true}, GroupIDs: []uuid.UUID{tc.access}}); err != nil {
				t.Fatal(err)
			}
			read := auth.WithOperation(ctx, auth.OperationFor("GET /api/v1/mdm/enrolments/{enrolmentId}/configuration", authz.FleetRead), devicescope.Target{Kind: devicescope.TargetEnrolment, ID: enrolment})
			out := httptest.NewRecorder()
			router.ServeHTTP(out, mdmDeviceRouteRequest(http.MethodGet, path).WithContext(read))
			var scoped layerread.Configuration
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &scoped) != nil || len(scoped.Entries) != 2 || scoped.Entries[0].Source.SelectorID != group.String() {
				t.Fatalf("lost authorised configuration: %d %s", out.Code, out.Body)
			}
			if scoped.Entries[0].SelectorName != tc.want || (tc.want == "" && strings.Contains(out.Body.String(), "New group label")) {
				t.Errorf("group selector name = %q, want %q", scoped.Entries[0].SelectorName, tc.want)
			}
		}
	})
	// The service rechecks persisted session authority even when the caller
	// presents an otherwise well-formed, previously authorized session object.
	session := auth.Session{ID: sid.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sid)
	if _, err := service.Configuration(ctx, session, enrolment.String()); !errors.Is(err, layerread.ErrForbidden) {
		t.Fatalf("revoked stored session accepted: %v", err)
	}
	exec(`UPDATE sessions SET revoked_at=NULL WHERE id=$1`, sid)
	// Capability changes in storage beat a valid browser token.
	exec(`UPDATE users SET state='disabled' WHERE id=$1`, actor)
	if forbidden := get(path); forbidden.Code != 401 && forbidden.Code != 403 {
		t.Fatalf("disabled user=%d", forbidden.Code)
	}
}
