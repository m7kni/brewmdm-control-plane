package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	controlsecret "github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

const assignedGroupA = "a1111111-1111-4111-8111-111111111111"
const assignedGroupB = "b2222222-2222-4222-8222-222222222222"
const assignmentOwner = "11111111-1111-4111-8111-111111111111"
const assignmentSession = "22222222-2222-4222-8222-222222222222"

func TestDeviceGroupAssignedItemsHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	service := groups.NewService(pool, groups.Limits{
		PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes,
		MaximumTargets: limits.PageItems,
	})
	sessions := auth.NewStore(pool)
	cohorts, err := cohort.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	layerDeps := layerOpenAPIDependencies{}
	config := RouterConfig{ReleaseVersion: "fixture", Ready: manifestReady{}, BrowserSessions: sessions, BrowserOrigin: endpointTestOrigin,
		MDMLayer:              &MDMLayerRoutesConfig{Sessions: sessions, Authoring: layerDeps, Correlation: layerDeps, Control: layerDeps, ExpectedOrigin: endpointTestOrigin, UploadBytes: limits.ResponseBytes},
		MDMCohorts:            &MDMCohortRoutesConfig{Sessions: sessions, Service: cohorts, ExpectedOrigin: endpointTestOrigin},
		MDMInactiveRetirement: &MDMInactiveRetirementRoutesConfig{Sessions: sessions, Service: assignmentRetirementMount{}, ExpectedOrigin: endpointTestOrigin, Limits: limits},
		DeviceGroups: &DeviceGroupRoutesConfig{
			Sessions: sessions, Service: service, Assignments: groups.NewAssignmentReader(service, f.secrets), ExpectedOrigin: endpointTestOrigin,
			IngressBytes: limits.ResponseBytes, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
			NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes,
			MaximumTargets: limits.PageItems,
		},
	}
	mount := func(t *testing.T, config RouterConfig) http.Handler {
		t.Helper()
		router, err := NewRouter(config)
		if err != nil {
			t.Fatal(err)
		}
		return router
	}
	router := mount(t, config)
	f.router = router

	f.exec(t, `WITH seeded AS (
		INSERT INTO device_groups (id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES ($1,'Fixture A',1,$3,now(),now()),($2,'Fixture B',1,$3,now(),now()) RETURNING id,name
	)
	INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,name,decode(repeat('ab',32),'hex'),$3,now() FROM seeded`, assignedGroupA, assignedGroupB, assignmentOwner)
	seedNonSecretGroupAssignments(t, f)
	actor := auth.Session{UserID: assignmentOwner, ID: assignmentSession, Scope: auth.GeneralSession}
	secret, err := f.secrets.Set(f.ctx, actor, controlsecret.SetInput{
		DisplayName: endpointAuditName, EnvironmentVariableName: endpointAuditEnv, Value: endpointAuditValue,
		Targets: controlsecret.Target{GroupIDs: []string{assignedGroupA}},
	})
	if err != nil {
		t.Fatal("seed group secret:", err)
	}
	other, err := f.secrets.Set(f.ctx, actor, controlsecret.SetInput{
		DisplayName: "Retired fixture label", EnvironmentVariableName: "RETIRED_FIXTURE", Value: endpointAuditValue,
		Targets: controlsecret.Target{GroupIDs: []string{assignedGroupA}},
	})
	if err != nil {
		t.Fatal("seed retired secret:", err)
	}
	// Check the service independently, with a deliberately lower bound than
	// the mounted route. A bound lands before the audit is committed.
	matched, truncated, err := f.secrets.ListGroupMetadata(f.ctx, actor, assignedGroupA, 1, limits.ResponseBytes, 0)
	if err != nil || !truncated || len(matched) != 1 || matched[0].ID != secret.ID && matched[0].ID != other.ID {
		t.Fatalf("bounded group secret metadata: rows=%d truncated=%v err=%v", len(matched), truncated, err)
	}
	if err := f.secrets.Delete(f.ctx, actor, other.ID); err != nil {
		t.Fatal("retire group secret:", err)
	}
	path := func(group string) string { return "/api/v1/device-groups/" + group + "/assigned-items" }
	read := func(t *testing.T, group string, restricted bool, want ...string) {
		t.Helper()
		response := f.request(http.MethodGet, path(group), "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("group assignment read: status %d, want 200 and no-store", response.Code)
		}
		var result groups.AssignedItems
		decoder := json.NewDecoder(response.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&result); err != nil || result.GroupID != group || result.Restricted != restricted || result.Truncated || result.Items == nil {
			t.Fatalf("unexpected group assignment envelope: restricted=%v want=%v, truncated=%v, decode error=%v", result.Restricted, restricted, result.Truncated, err)
		}
		keys := make([]string, 0, len(result.Items))
		for _, item := range result.Items {
			keys = append(keys, item.Kind+":"+item.Name+":"+item.Relation)
			if item.Kind == "endpoint-secret" && item.ID != secret.ID {
				t.Fatal("wrong secret matched")
			}
		}
		slices.Sort(keys)
		slices.Sort(want)
		if !slices.Equal(keys, want) {
			t.Fatalf("wrong source projection: got %d items, want %d", len(keys), len(want))
		}
	}

	read(t, assignedGroupA, true,
		"profile:Fixture network profile:included", "brewfile:Fixture tools:targeted", "profile-layer:Fixture layer:targeted",
		"remediation-exclusion:Automatic remediation:excluded", "diagnostics-level:Diagnostics levels:targeted", "operation-schedule:fixture-formula:targeted",
		"maintenance-window:Fixture window:targeted", "endpoint-secret:"+endpointAuditName+":targeted")
	read(t, assignedGroupB, true, "profile:Fixture network profile:excluded")
	document := f.request(http.MethodGet, "/api/v1/openapi.json", "")
	if document.Code != http.StatusOK || !strings.Contains(document.Body.String(), `"operationId":"readDeviceGroupAssignedItems"`) {
		t.Fatal("the mounted assignment route is absent from OpenAPI")
	}
	if count := f.auditCount(t); count != 3 {
		t.Fatalf("expected sensitive read for bounded, mounted and empty matches; count=%d", count)
	}
	f.assertFact(t, "list", "", 0)
	var trimmedFacts, outbox int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.value.read' AND data->>'itemCount'='1' AND (data-ARRAY['schemaVersion','valueClass','access','stepUp','itemCount'])='{}'::jsonb`).Scan(&trimmedFacts); err != nil || trimmedFacts != 2 {
		t.Fatalf("bounded/matched closed audit facts=%d error=%v", trimmedFacts, err)
	}
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type='sensitive.value.read')`).Scan(&outbox); err != nil || outbox != 3 {
		t.Fatalf("atomic audit outbox=%d error=%v", outbox, err)
	}

	f.exec(t, `UPDATE access_assignments SET role='admin'`)
	read(t, assignedGroupA, true,
		"profile:Fixture network profile:included", "brewfile:Fixture tools:targeted", "profile-layer:Fixture layer:targeted",
		"remediation-exclusion:Automatic remediation:excluded", "diagnostics-level:Diagnostics levels:targeted", "operation-schedule:fixture-formula:targeted",
		"maintenance-window:Fixture window:targeted", "endpoint-secret:"+endpointAuditName+":targeted")
	if count := f.auditCount(t); count != 4 {
		t.Fatalf("Admin sensitive read audit count=%d", count)
	}
	// A forbidden source returning zero rows could hide a faulty read. Remove
	// app SELECT altogether to prove these requests do not touch those sources.
	f.exec(t, `REVOKE SELECT ON endpoint_secret_group_targets, brewfiles, remediation_group_exclusions FROM brewmdm_app`)
	visible := []string{"profile:Fixture network profile:included", "profile-layer:Fixture layer:targeted", "operation-schedule:fixture-formula:targeted", "maintenance-window:Fixture window:targeted"}
	for _, role := range []string{"operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			f.exec(t, `UPDATE access_assignments SET role=$1`, role)
			want := slices.Clone(visible)
			if role != "operator" {
				want = append(want, "diagnostics-level:Diagnostics levels:targeted")
			} else {
				f.exec(t, `REVOKE SELECT ON device_group_diagnostics_levels FROM brewmdm_app`)
				t.Cleanup(func() { f.exec(t, `GRANT SELECT ON device_group_diagnostics_levels TO brewmdm_app`) })
			}
			read(t, assignedGroupA, true, want...)
			read(t, assignedGroupB, true, "profile:Fixture network profile:excluded")
			if items, truncated, err := f.secrets.ListGroupMetadata(f.ctx, actor, assignedGroupA, 1, limits.ResponseBytes, 0); !errors.Is(err, controlsecret.ErrForbidden) || items != nil || truncated {
				t.Fatal("the secret service did not independently refuse the persisted role")
			}
		})
	}
	f.exec(t, `GRANT SELECT ON endpoint_secret_group_targets, brewfiles, remediation_group_exclusions TO brewmdm_app`)
	f.exec(t, `UPDATE access_assignments SET role='owner'`)
	for _, csrf := range []string{"", "mismatched"} {
		req := endpointSecretOwnerRequest(http.MethodGet, path(assignedGroupA), "").WithContext(f.ctx)
		req.Body = nil
		req.Header.Del("Content-Type")
		if csrf == "" {
			req.Header.Del("X-CSRF-Token")
		} else {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), endpointAuditName) {
			t.Fatalf("invalid CSRF read=%d", response.Code)
		}
	}
	if response := f.request(http.MethodGet, path("99999999-9999-4999-8999-999999999999"), ""); response.Code != http.StatusNotFound {
		t.Fatalf("missing group: status=%d", response.Code)
	}
	if count := f.auditCount(t); count != 4 {
		t.Fatalf("denied/missing reads changed audit count to %d", count)
	}

	f.exec(t, `CREATE FUNCTION fail_group_secret_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='sensitive.value.read' THEN RAISE EXCEPTION 'synthetic audit unavailable'; END IF; RETURN NEW; END $$`)
	for _, phase := range []string{"append", "commit"} {
		if phase == "append" {
			f.exec(t, `CREATE TRIGGER fail_group_secret BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION fail_group_secret_audit()`)
		} else {
			f.exec(t, `CREATE CONSTRAINT TRIGGER fail_group_secret AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_group_secret_audit()`)
		}
		response := f.request(http.MethodGet, path(assignedGroupA), "")
		if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" ||
			strings.Contains(response.Body.String(), `"items"`) || strings.Contains(response.Body.String(), endpointAuditName) || f.auditCount(t) != 4 {
			t.Fatalf("audit %s failure did not fail closed: status=%d", phase, response.Code)
		}
		f.exec(t, `DROP TRIGGER fail_group_secret ON audit_events`)
	}

	withoutUnsupported := config
	withoutUnsupported.MDMCohorts = nil
	withoutUnsupported.MDMInactiveRetirement = nil
	t.Run("unsupported sources report incomplete without probing", func(t *testing.T) {
		defer func() { f.router = router }()
		f.router = mount(t, withoutUnsupported)
		read(t, assignedGroupB, false)

		t.Run("retirement exclusions", func(t *testing.T) {
			withRetirement := withoutUnsupported
			withRetirement.MDMInactiveRetirement = config.MDMInactiveRetirement
			f.router = mount(t, withRetirement)
			// A is excluded and B is not. Neither the binding nor its absence
			// may affect this inventory, even with a fresh native session.
			want := []string{"brewfile:Fixture tools:targeted", "profile-layer:Fixture layer:targeted", "remediation-exclusion:Automatic remediation:excluded",
				"diagnostics-level:Diagnostics levels:targeted", "operation-schedule:fixture-formula:targeted", "maintenance-window:Fixture window:targeted", "endpoint-secret:" + endpointAuditName + ":targeted"}
			read(t, assignedGroupA, true, want...)
			f.exec(t, `REVOKE SELECT ON mdm_inactive_retirement_excluded_groups FROM brewmdm_app`)
			t.Cleanup(func() { f.exec(t, `GRANT SELECT ON mdm_inactive_retirement_excluded_groups TO brewmdm_app`) })
			read(t, assignedGroupA, true, want...)
			read(t, assignedGroupB, true)
		})
		t.Run("declarations and update policies", func(t *testing.T) {
			withCohorts := withoutUnsupported
			withCohorts.MDMCohorts = config.MDMCohorts
			f.router = mount(t, withCohorts)
			read(t, assignedGroupB, true, "profile:Fixture network profile:excluded")
			f.exec(t, `REVOKE SELECT ON mdm_declarations FROM brewmdm_app`)
			t.Cleanup(func() { f.exec(t, `GRANT SELECT ON mdm_declarations TO brewmdm_app`) })
			read(t, assignedGroupB, true, "profile:Fixture network profile:excluded")
		})
	})

	t.Run("layering off with retained claim", func(t *testing.T) {
		if err := layercompose.RequireLayeringSafeToDisable(f.ctx, pool); err != nil {
			t.Fatal("retained claim should not stop feature-off startup:", err)
		}
		off := withoutUnsupported
		off.MDMLayer = nil
		f.router = mount(t, off)
		defer func() { f.router = router }()
		var id string
		if err := pool.QueryRow(f.ctx, `SELECT id FROM mdm_layer_assignments WHERE display_name='Fixture layer'`).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if response := f.request(http.MethodGet, "/api/v1/mdm/layer-assignments/"+id, ""); response.Code != http.StatusNotFound {
			t.Fatalf("feature-off layer detail present: status=%d", response.Code)
		}
		f.exec(t, `REVOKE SELECT ON mdm_layer_assignments, mdm_layer_assignment_revisions FROM brewmdm_app`)
		t.Cleanup(func() {
			f.exec(t, `GRANT SELECT ON mdm_layer_assignments, mdm_layer_assignment_revisions TO brewmdm_app`)
		})
		read(t, assignedGroupA, false,
			"brewfile:Fixture tools:targeted", "remediation-exclusion:Automatic remediation:excluded", "diagnostics-level:Diagnostics levels:targeted",
			"operation-schedule:fixture-formula:targeted", "maintenance-window:Fixture window:targeted", "endpoint-secret:"+endpointAuditName+":targeted")
	})

	t.Run("no persisted group admission", func(t *testing.T) {
		// All current presets grant group read. Simulate an authenticated request
		// whose admission was withdrawn after the transport loaded the session.
		stale := config
		groupRoutes := *stale.DeviceGroups
		groupRoutes.Sessions = ownerWaveTwoSessionsStub{session: actor}
		stale.DeviceGroups = &groupRoutes
		f.router = mount(t, stale)
		defer func() { f.router = router }()
		f.exec(t, `UPDATE users SET state='disabled' WHERE id=$1`, assignmentOwner)
		f.exec(t, `REVOKE SELECT ON device_groups, endpoint_secret_group_targets FROM brewmdm_app`)
		t.Cleanup(func() {
			f.exec(t, `GRANT SELECT ON device_groups, endpoint_secret_group_targets TO brewmdm_app`)
			f.exec(t, `UPDATE users SET state='active' WHERE id=$1`, assignmentOwner)
		})
		before := f.auditCount(t)
		resp := f.request(http.MethodGet, path(assignedGroupA), "")
		if resp.Code != http.StatusForbidden || strings.Contains(resp.Body.String(), `"items"`) || f.auditCount(t) != before {
			t.Fatalf("withdrawn group admission did not fail closed: status=%d", resp.Code)
		}
	})

	t.Run("tap distribution lacks a source read", func(t *testing.T) {
		withTaps := withoutUnsupported
		withTaps.Taps = &TapRoutesConfig{Sessions: sessions, Reads: tapReadsStub{}, Operations: tapOperationCreatorFunc(nil),
			ExpectedOrigin: endpointTestOrigin, IngressBytes: limits.ResponseBytes, MaximumTargets: limits.PageItems, ResponseBytes: limits.ResponseBytes}
		f.router = mount(t, withTaps)
		defer func() { f.router = router }()
		f.exec(t, `REVOKE SELECT ON tap_operations, tap_operation_targets, tap_operation_group_provenance FROM brewmdm_app`)
		t.Cleanup(func() {
			f.exec(t, `GRANT SELECT ON tap_operations, tap_operation_targets, tap_operation_group_provenance TO brewmdm_app`)
		})
		read(t, assignedGroupB, true)
	})

	t.Run("direct active one-off", func(t *testing.T) {
		seedOneOffGroupOperations(t, f)
		resp := f.request(http.MethodGet, path(assignedGroupA), "")
		var result groups.AssignedItems
		if resp.Code != http.StatusOK || json.NewDecoder(resp.Body).Decode(&result) != nil || result.Truncated {
			t.Fatalf("one-off assignment read: status=%d truncated=%v", resp.Code, result.Truncated)
		}
		var operations []groups.AssignedItem
		for _, item := range result.Items {
			if item.Kind == "operation" {
				operations = append(operations, item)
			}
		}
		if !slices.Equal(operations, []groups.AssignedItem{{Kind: "operation", ID: "44444444-4444-4444-8444-444444444444", Name: "pending-fixture", Relation: "targeted"}}) {
			t.Fatal("did not return just the active directly authored operation pinned to revision 1")
		}
		// The endpoint now belongs to B, which did not author the operation.
		read(t, assignedGroupB, true, "profile:Fixture network profile:excluded")
	})

	t.Run("aggregate bytes", func(t *testing.T) {
		// Each label fits alone, even after JSON escapes '<' to six bytes.
		// Together they exceed the wire budget well below the row limit.
		labelBytes := limits.ResponseBytes / 8
		f.exec(t, `UPDATE brewfiles SET name=repeat('<',$1) WHERE target_group_id=$2`, labelBytes, assignedGroupA)
		f.exec(t, `INSERT INTO brewfiles(id,name,source,source_digest,target_group_id,target_group_revision,target_group_priority,created_by_user_id,created_at,updated_at)
			VALUES (gen_random_uuid(),repeat('>',$1),'fixture',sha256('fixture'::bytea),$2,1,20,$3,now(),now())`, labelBytes, assignedGroupA, assignmentOwner)
		resp := f.request(http.MethodGet, path(assignedGroupA), "")
		var result groups.AssignedItems
		if resp.Code != http.StatusOK || uint64(len(resp.Body.Bytes())) > limits.ResponseBytes || json.NewDecoder(resp.Body).Decode(&result) != nil || !result.Truncated {
			t.Fatalf("aggregate overflow: status=%d bytes=%d truncated=%v", resp.Code, resp.Body.Len(), result.Truncated)
		}
		var files int
		for _, item := range result.Items {
			if item.Kind == "brewfile" {
				files++
				if uint64(len(item.Name)) != labelBytes {
					t.Fatal("response silently clipped an item label")
				}
			}
		}
		if files != 1 {
			t.Fatalf("aggregate response kept %d fitting brewfiles, want 1", files)
		}
		// Another individually fitting label, now from the audited source. It
		// does not fit the remainder so there must be no row and no returned
		// secret counted in the committed fact.
		f.exec(t, `UPDATE endpoint_secrets SET display_name=repeat('&',$1) WHERE id=$2`, labelBytes, secret.ID)
		before := f.auditCount(t)
		countEmptyFacts := func() int {
			var count int
			if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events
				WHERE event_type='sensitive.value.read' AND actor_user_id=$1 AND subject_id IS NULL
				AND data='{"schemaVersion":1,"valueClass":"endpoint-secret","access":"list","stepUp":"session","itemCount":0}'::jsonb`, assignmentOwner).Scan(&count); err != nil {
				t.Fatal(err)
			}
			return count
		}
		emptyBefore := countEmptyFacts()
		resp = f.request(http.MethodGet, path(assignedGroupA), "")
		result = groups.AssignedItems{}
		if resp.Code != http.StatusOK || uint64(len(resp.Body.Bytes())) > limits.ResponseBytes || json.NewDecoder(resp.Body).Decode(&result) != nil || !result.Truncated ||
			slices.ContainsFunc(result.Items, func(item groups.AssignedItem) bool { return item.Kind == "endpoint-secret" }) || f.auditCount(t) != before+1 {
			t.Fatalf("secret did not honour shared aggregate budget: status=%d bytes=%d", resp.Code, resp.Body.Len())
		}
		if countEmptyFacts() != emptyBefore+1 {
			t.Fatal("the omitted secret contributed to the audit count")
		}
	})
}

func seedOneOffGroupOperations(t *testing.T, f *endpointAuditFixture) {
	t.Helper()
	const endpoint = "77777777-7777-4777-8777-777777777777"
	const deviceKey = "55555555-5555-4555-8555-555555555555"
	f.exec(t, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,sha256('fixture-key'::bytea),'active',now())`, deviceKey, endpoint)
	f.exec(t, `WITH authored AS (
		INSERT INTO operations(id,creator_kind,creator_user_id,command_kind,package_kind,package_identity,target_snapshot_digest,target_snapshot_json,request_digest,request_json,protocol_version,created_at,expires_at)
		SELECT id,'console-user',$2,'homebrew-install','formula',name,sha256(id::text::bytea),'{}',sha256(name::bytea),'{}',1,now()-interval '2 hours',
			CASE WHEN name='expired-fixture' THEN now()-interval '1 hour' ELSE now()+interval '1 hour' END
		FROM (VALUES ('44444444-4444-4444-8444-444444444444'::uuid,'pending-fixture'),(gen_random_uuid(),'terminal-fixture'),
			(gen_random_uuid(),'expired-fixture'),(gen_random_uuid(),'derived-fixture'),(gen_random_uuid(),'member-only-fixture')) fixture(id,name)
		RETURNING id,package_identity
	), provenance AS (
		INSERT INTO operation_device_group_provenance(operation_id,group_id,revision,name_snapshot,membership_digest,membership_count)
		SELECT id,$1,1,'Fixture A',decode(repeat('ab',32),'hex'),1 FROM authored WHERE package_identity <> 'member-only-fixture'
	)
	INSERT INTO operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at,terminal_at,terminal_disposition)
	SELECT id,$3,$4,sha256('fixture-key'::bytea),1,0,sha256('fixture-policy'::bytea),
		CASE WHEN package_identity='terminal-fixture' THEN 'succeeded' ELSE 'queued' END,now(),now(),
		CASE WHEN package_identity='terminal-fixture' THEN now() END,CASE WHEN package_identity='terminal-fixture' THEN 'succeeded' END
	FROM authored`, assignedGroupA, assignmentOwner, endpoint, deviceKey)
	f.exec(t, `WITH sched AS (
		INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,operation_id,created_at,terminal_at)
		SELECT gen_random_uuid(),$1,command_kind,package_kind,package_identity,now()-interval '1 hour',expires_at,'materialized',id,created_at,now()
		FROM operations WHERE package_identity='derived-fixture' RETURNING id,operation_id
	)
	INSERT INTO operation_schedule_materialization_receipts(schedule_id,outcome,operation_id,recorded_at) SELECT id,'materialized',operation_id,now() FROM sched`, assignmentOwner)
	f.exec(t, `WITH rev AS (
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
		VALUES ($1,2,'Fixture A',sha256('changed'::bytea),$3,now(),1) RETURNING group_id,revision
	), head AS (
		UPDATE device_groups g SET current_revision=rev.revision FROM rev WHERE g.id=rev.group_id
	)
	INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES ($2,1,$4)`, assignedGroupA, assignedGroupB, assignmentOwner, endpoint)
	f.exec(t, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, assignedGroupA)
}

// Only the settings route mount is needed to signal the unsupported source.
// The inventory must not call the settings handler or query exclusions.
type assignmentRetirementMount struct{ MDMInactiveRetirementService }

func seedNonSecretGroupAssignments(t *testing.T, f *endpointAuditFixture) {
	t.Helper()
	f.exec(t, `INSERT INTO brewfiles(id,name,source,source_digest,target_group_id,target_group_revision,target_group_priority,created_by_user_id,created_at,updated_at)
		VALUES (gen_random_uuid(),'Fixture tools','fixture',sha256('fixture'::bytea),$1,1,10,$2,now(),now()),
		(gen_random_uuid(),'Fleet-wide fixture','fixture',sha256('fixture'::bytea),NULL,NULL,NULL,$2,now(),now())`, assignedGroupA, assignmentOwner)
	f.exec(t, `WITH layer AS (
		INSERT INTO mdm_layer_assignments (id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at)
		VALUES (gen_random_uuid(),'profile','group',$1,'Fixture layer',1,$2,now()),
		(gen_random_uuid(),'profile','group',$1,'Retracted fixture layer',1,$2,now()) RETURNING id, display_name
	)
	INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
	SELECT id,1,CASE WHEN display_name='Fixture layer' THEN 'claim' ELSE 'retracted' END,
		CASE WHEN display_name='Fixture layer' THEN ARRAY['FixtureKey'] ELSE ARRAY[]::text[] END,
		$2,$3,sha256(id::text::bytea),sha256('fixture'::bytea),now() FROM layer`, assignedGroupA, assignmentOwner, assignmentSession)
	f.exec(t, `INSERT INTO remediation_group_exclusions(group_id,excluded_by_user_id) VALUES ($1,$2)`, assignedGroupA, assignmentOwner)
	f.exec(t, `INSERT INTO mdm_inactive_retirement_excluded_groups(group_id) VALUES ($1)`, assignedGroupA)
	f.exec(t, `INSERT INTO device_group_diagnostics_levels(group_id,daemon_level,containment_level,root_helper_level,issued_at,expires_at,set_by_user_id)
		VALUES ($1,'info','info','info',now(),now()+interval '1 hour',$3),
		($2,'info','info','info',now()-interval '2 hours',now()-interval '1 hour',$3)`, assignedGroupA, assignedGroupB, assignmentOwner)
	f.exec(t, `WITH scheduled AS (
		INSERT INTO operation_schedules (id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at)
		VALUES (gen_random_uuid(),$2,'homebrew-install','formula','fixture-formula',now()+interval '1 minute',now()+interval '1 hour','pending',now())
		RETURNING id
	)
	INSERT INTO operation_schedule_group_provenance(schedule_id,group_id,revision,name_snapshot,membership_digest)
	SELECT id,$1,1,'Fixture A',decode(repeat('ab',32),'hex') FROM scheduled`, assignedGroupA, assignmentOwner)
	f.exec(t, `WITH window_row AS (
		INSERT INTO maintenance_windows (id,name,kind,time_basis,fixed_start,fixed_end,created_by_user_id,created_at,updated_at)
		VALUES (gen_random_uuid(),'Fixture window','one-off','fixed',now(),now()+interval '1 hour',$2,now(),now()) RETURNING id
	)
	INSERT INTO maintenance_window_scopes(id,window_id,scope_kind,group_id)
	SELECT gen_random_uuid(),id,'group',$1 FROM window_row`, assignedGroupA, assignmentOwner)
	f.exec(t, `WITH preview AS (
		INSERT INTO mdm_cohort_previews (id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot)
		VALUES (gen_random_uuid(),$3,$4,'{}',sha256('fixture'::bytea),'{}',now(),now()+interval '1 hour',pg_current_snapshot()) RETURNING id
	), publication AS (
		INSERT INTO mdm_cohort_publications (id,preview_id,actor_user_id,session_id,published_at,credential_id)
		SELECT gen_random_uuid(),id,$3,$4,now(),'33333333-3333-4333-8333-333333333333' FROM preview RETURNING id
	), declarations AS (
		INSERT INTO mdm_declarations (id,declaration_class,declaration_type,identifier)
		VALUES (gen_random_uuid(),'configuration','com.apple.configuration.services.configuration-files','Fixture network settings'),
			(gen_random_uuid(),'configuration','com.apple.configuration.softwareupdate.enforcement.specific','Fixture OS update')
		RETURNING id, identifier
	), profile AS (
		INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)
		VALUES (gen_random_uuid(),'test.example.network',gen_random_uuid(),'Fixture network profile','fixture',sha256('fixture'::bytea),ARRAY['test.example.network'],'raw_upload') RETURNING id
	), workload AS (
		SELECT gen_random_uuid() id, declarations.id source, CASE identifier WHEN 'Fixture OS update' THEN 'update-policy' ELSE 'declaration' END kind FROM declarations
		UNION ALL SELECT gen_random_uuid(), profile.id, 'profile' FROM profile
	), desired AS (
		INSERT INTO mdm_cohort_desired_revisions (id,publication_id,workload_id,kind,revision,body)
		SELECT gen_random_uuid(),publication.id,workload.id,workload.kind,'fixture',jsonb_build_object('proposal',jsonb_build_object('id',workload.id,'kind',workload.kind,'revision','fixture','sourceId',workload.source,'includeGroups',ARRAY[$1::text],'excludeGroups',ARRAY[$2::text]))
		FROM publication, workload RETURNING id, workload_id, publication_id
	)
	INSERT INTO mdm_cohort_desired_heads(workload_id,revision_id,publication_id)
	SELECT workload_id,id,publication_id FROM desired`, assignedGroupA, assignedGroupB, assignmentOwner, assignmentSession)
}
