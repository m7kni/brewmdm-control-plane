package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
)

func mountedGroupFixture(t *testing.T) *endpointAuditFixture {
	t.Helper()
	f := newEndpointAuditFixture(t)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	service := groups.NewService(pool, groups.Limits{PageItems: limits.PageItems, CursorUTF8Bytes: limits.CursorUTF8Bytes,
		ResponseBytes: limits.ResponseBytes, NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes,
		DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems})
	router := chi.NewRouter()
	if err := MountDeviceGroupRoutes(router, DeviceGroupRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: endpointTestOrigin,
		Assignments: groups.NewAssignmentReader(service, f.secrets), assignmentRuntimes: groups.AssignmentRuntimes{Cohorts: true, Layers: true},
		IngressBytes: limits.ResponseBytes, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		NameUTF8Bytes: limits.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: limits.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: limits.PageItems}); err != nil {
		t.Fatal(err)
	}
	f.router = router
	f.exec(t, `WITH seeded AS (
		INSERT INTO device_groups (id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES ($1,'Fixture in use',1,$3,now(),now()),($2,'Fixture unused',1,$3,now(),now()) RETURNING id,name
	)
	INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,1,name,decode(repeat('ab',32),'hex'),$3,now() FROM seeded`, assignedGroupA, assignedGroupB, assignmentOwner)
	return f
}

func TestMDMOnlyGroupDisplayRequiresFleetReadHTTP(t *testing.T) {
	t.Parallel()
	f := mountedGroupFixture(t)
	const enrolment = "44444444-4444-4444-8444-444444444444"
	f.exec(t, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('group-phone','ios','iPhone','iOS','26.1')`)
	f.exec(t, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,'group-phone','group-phone','device',true,false,'topic','magic','aa',1)`, enrolment)
	f.exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, assignedGroupA, enrolment)
	f.exec(t, `INSERT INTO device_logical_names(enrolment_id,logical_name,updated_by_user_id) VALUES($1,'Reception phone',$2)`, enrolment, assignmentOwner)
	read := func(wantDisplay bool) groups.MutationResult {
		t.Helper()
		res := f.request(http.MethodGet, "/api/v1/device-groups/"+assignedGroupA, "")
		var detail groups.CurrentDetail
		if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &detail) != nil || len(detail.Result.Revision.EndpointIDs) != 0 || len(detail.Result.Revision.MDMMembers) != 1 || detail.Result.Revision.MDMMembers[0].EnrolmentID != enrolment {
			t.Fatalf("expected one native group member, status %d", res.Code)
		}
		var wire struct {
			Result struct {
				MDMDisplay map[string]map[string]*string `json:"mdmDisplay"`
			} `json:"result"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &wire); err != nil {
			t.Fatal(err)
		}
		if wantDisplay {
			display := wire.Result.MDMDisplay[enrolment]
			for key, want := range map[string]string{"platform": "ios", "modelFamily": "iPhone"} {
				if got := display[key]; got == nil || *got != want {
					t.Errorf("fleet reader did not receive the native member %s", key)
				}
			}
		} else if strings.Contains(res.Body.String(), `"mdmDisplay":`) {
			t.Fatal("group reader without fleet.read received the native display field")
		}
		return detail.Result
	}
	if name := read(true).MDMDisplay[enrolment].LogicalName; name == nil || *name != "Reception phone" {
		t.Fatal("fleet reader did not receive the native member name")
	}
	const role = "55555555-5555-4555-8555-555555555555"
	f.exec(t, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,'Group reader',1,$2,now(),$2,now())`, role, assignmentOwner)
	f.exec(t, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, role, authz.DeviceGroupsRead)
	f.exec(t, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, assignmentOwner, role)
	if read(false).MDMDisplay != nil {
		t.Fatal("group reader without fleet.read received native display data")
	}
}

func TestDeviceGroupDeleteRetainsAgentEnrolmentHistoryHTTP(t *testing.T) {
	t.Parallel()
	f := mountedGroupFixture(t)
	const source = "/api/v1/device-groups/" + assignedGroupA
	const target = "/api/v1/device-groups/" + assignedGroupB
	const endpoint = "77777777-7777-4777-8777-777777777777"
	rollout := func(body string) {
		t.Helper()
		if res := f.request(http.MethodPut, source+"/agent-rollout", body); res.Code != http.StatusOK {
			t.Fatalf("save rollout: %d %s", res.Code, res.Body)
		}
	}
	revise := func(key, members string) {
		t.Helper()
		req := endpointSecretOwnerRequest(http.MethodPost, target+"/revisions", `{"name":"Rollout target","endpointIds":`+members+`}`)
		req.Header.Set("Idempotency-Key", key)
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, req.WithContext(f.ctx))
		if res.Code != http.StatusOK {
			t.Fatalf("revise target: %d %s", res.Code, res.Body)
		}
	}
	conflict := func(revision, code, reason string) {
		t.Helper()
		req := endpointSecretOwnerRequest(http.MethodDelete, target, "")
		req.Body = nil
		req.Header.Del("Content-Type")
		req.Header.Set("If-Match", `"`+revision+`"`)
		res := httptest.NewRecorder()
		f.router.ServeHTTP(res, req.WithContext(f.ctx))
		var body struct{ Error, Reason, Cause string }
		if res.Code != http.StatusConflict || json.Unmarshal(res.Body.Bytes(), &body) != nil || body.Error != code || body.Reason != reason || strings.Contains(res.Body.String(), assignedGroupB) || strings.Contains(res.Body.String(), endpoint) {
			t.Errorf("delete at revision %s: %d %s; want 409 %s %s", revision, res.Code, res.Body, code, reason)
		}
		if reason == "agent-enrolment-history" && (!strings.Contains(body.Cause, "agent enrolment") || strings.Contains(body.Cause, "assignments")) {
			t.Errorf("wrong advice for retained enrolment: %q", body.Cause)
		}
	}
	rollout(`{"enabled":true,"targetGroupId":"` + assignedGroupB + `","expectedRevision":0}`)
	revise("rollout-add-member", `["`+endpoint+`"]`)
	// Seed the placement recorded when an automatic delivery was consumed.
	f.exec(t, `WITH minted AS (
		INSERT INTO preauthorized_enrollment_authorizations (id,mint_batch_id,instance_id,lookup_key_version,lookup_mac,
			minted_by_user_id,managed_delivery_id,endpoint_update_variant,target_group_id,expires_at,created_at,state,use_count,reserved_at,consumed_at)
		SELECT gen_random_uuid(),gen_random_uuid(),instance_id,1,decode(repeat('ab',32),'hex'),$1,gen_random_uuid(),
			'test',$2,now()+interval '1 hour',now(),'consumed',1,now(),now() FROM brewmdm_instance_identity WHERE singleton RETURNING id)
		INSERT INTO preauthorized_enrollment_authorization_uses (id,authorization_id,target_group_id,target_group_revision,endpoint_id,state,reserved_at,key_possession_verified_at,consumed_at)
		SELECT gen_random_uuid(),id,$2,2,$3,'consumed',now(),now(),now() FROM minted`, assignmentOwner, assignedGroupB, endpoint)
	conflict("2", "group-in-use", "agent-rollout-enabled")
	rollout(`{"enabled":false,"targetGroupId":null,"expectedRevision":1}`)
	revise("rollout-remove-member", `[]`)
	var detail groups.CurrentDetail
	if res := f.request(http.MethodGet, target, ""); res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &detail) != nil || detail.Result.Revision.Revision != 3 || len(detail.Result.Revision.EndpointIDs) != 0 || len(detail.Result.Revision.MDMMembers) != 0 {
		t.Fatalf("expected empty target at revision 3: %d %s", res.Code, res.Body)
	}
	pool := f.h.ApplicationPool()
	// The use pins revision 2 before deletion reaches the group itself.
	_, err := pool.Exec(f.ctx, `SELECT fleet_config_delete_resource('group',$1)`, assignedGroupB)
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23503" || pg.TableName != "preauthorized_enrollment_authorization_uses" {
		t.Fatalf("expected the enrolment use to retain the revision: %v", err)
	}
	conflict("2", "stale-group-revision", "")
	conflict("3", "group-in-use", "agent-enrolment-history")
	var retained bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS (SELECT 1 FROM preauthorized_enrollment_authorizations a
		JOIN preauthorized_enrollment_authorization_uses u ON u.authorization_id=a.id
		WHERE a.target_group_id=$1 AND u.target_group_id=$1 AND u.target_group_revision=2 AND u.endpoint_id=$2
		AND a.state='consumed' AND u.state='consumed')`, assignedGroupB, endpoint).Scan(&retained); err != nil || !retained {
		t.Fatalf("lost the enrolment placement: %v", err)
	}
	if res := f.request(http.MethodDelete, source, ""); res.Code != http.StatusNoContent {
		t.Fatalf("delete unused source: %d %s", res.Code, res.Body)
	}
	f.exec(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, assignmentOwner)
	if res := f.request(http.MethodDelete, target, ""); res.Code != http.StatusForbidden || strings.Contains(res.Body.String(), "enrolment") {
		t.Fatalf("auditor deletion: %d %s", res.Code, res.Body)
	}
}

func TestDeviceGroupDeleteRefusesUseAndKeepsAuditHTTP(t *testing.T) {
	t.Parallel()
	f := mountedGroupFixture(t)
	pool := f.h.ApplicationPool()
	seedNonSecretGroupAssignments(t, f)
	f.exec(t, `DELETE FROM device_group_diagnostics_levels WHERE group_id=$1`, assignedGroupB)
	base := "/api/v1/device-groups/"
	if detail := f.request(http.MethodGet, base+assignedGroupA+"/assigned-items", ""); detail.Code != http.StatusOK || !strings.Contains(detail.Body.String(), "Fixture network profile") || !strings.Contains(detail.Body.String(), "Fixture layer") {
		t.Fatalf("assigned item details = %d %s", detail.Code, detail.Body.String())
	}
	if res := f.request(http.MethodDelete, base+assignedGroupA, ""); res.Code != http.StatusConflict {
		t.Fatalf("delete group with assignments = %d, want 409 (no removal)", res.Code)
	}
	// Group B only appears in a cohort exclusion in the fixture. Never silently
	// drop an exclusion: that could send the profile to more devices.
	if res := f.request(http.MethodDelete, base+assignedGroupB, ""); res.Code != http.StatusConflict {
		t.Fatalf("delete group used as a cohort exclusion = %d, want 409", res.Code)
	}
	f.exec(t, `DELETE FROM mdm_cohort_desired_heads`)
	f.exec(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, assignmentOwner)
	if res := f.request(http.MethodDelete, base+assignedGroupB, ""); res.Code != http.StatusForbidden {
		t.Fatalf("delete by auditor = %d, want 403", res.Code)
	}
	f.exec(t, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, assignmentOwner)
	if res := f.request(http.MethodDelete, base+assignedGroupB, ""); res.Code != http.StatusNoContent {
		t.Fatalf("delete unused group = %d, want 204: %s", res.Code, res.Body)
	}
	if res := f.request(http.MethodGet, strings.TrimSuffix(base, "/"), ""); res.Code != http.StatusOK || !strings.Contains(res.Body.String(), assignedGroupA) || strings.Contains(res.Body.String(), assignedGroupB) {
		t.Fatal("group list must keep the in-use group and drop the deleted group")
	}
	var recorded int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='device-group.deleted' AND actor_user_id=$1 AND subject_id=$2`, assignmentOwner, assignedGroupB).Scan(&recorded); err != nil || recorded != 1 {
		t.Fatalf("group deletion audit facts=%d error=%v, want one", recorded, err)
	}
}
