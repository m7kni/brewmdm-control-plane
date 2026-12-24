package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

func TestFleetApplyExplicitMixedStaticDeletionBindsActualRoster(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	endpoint := f.endpoint()
	group := f.consoleGroup("Mixed pilot", endpoint)
	key := "imported-staticgroup-" + group
	scope := fleetconfig.Scope{Mode: "partial", Keys: []string{key}}
	pool := f.h.ApplicationPool()
	addMember := func() string {
		t.Helper()
		id := uuid.New()
		channel := "fixture-mixed-" + id.String()
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,authentication_generation) VALUES($1,gen_random_uuid())`, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,'topic','magic','aa',1)`, id, channel); err != nil {
			t.Fatal(err)
		}
		// Keep the revision and its stored digest fixed to exercise binding to
		// the actual MDM roster, not just the existing revision number.
		if _, err := pool.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, id); err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	first := addMember()
	gone := f.bundle(scope, applyResource{"StaticGroup", key, nil})
	plan := f.planOf(gone)
	if len(plan.Entries) != 1 || plan.Entries[0].Action != "delete" || plan.Entries[0].Before != nil || plan.Entries[0].ObservedRevision == nil || *plan.Entries[0].ObservedRevision != 1 {
		t.Fatalf("delete plan did not bind the existing revision without a portable before document: %+v", plan.Entries)
	}
	for _, replacement := range []fleetconfig.PlanRequest{
		f.bundle(scope),
		f.bundle(scope, applyResource{"StaticGroup", key, map[string]any{"name": "Mixed pilot", "members": []string{endpoint}}}),
	} {
		raw, _ := json.Marshal(replacement)
		w := f.post("plan", f.plan.Secret, "", raw, nil)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), `"error":"unrepresentable-resource"`) {
			t.Fatalf("non-delete plan = %d %s", w.Code, w.Body)
		}
	}
	second := addMember()
	fresh := f.planOf(gone)
	if fresh.ObservedStateDigest == plan.ObservedStateDigest {
		t.Fatal("a member changed without invalidating the deletion snapshot")
	}
	w := f.post("apply", f.apply.Secret, "mixed-delete-stale-0001", applyBody(gone, plan), nil)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"error":"stale-plan"`) {
		t.Fatalf("stale roster apply = %d %s", w.Code, w.Body)
	}
	var members int
	if err := pool.QueryRow(f.ctx, `SELECT count(*) FROM device_group_enrolment_memberships WHERE group_id=$1`, group).Scan(&members); err != nil || members != 2 {
		t.Fatalf("stale apply changed membership: %d %v", members, err)
	}
	w = f.post("apply", f.apply.Secret, "mixed-delete-fresh-0001", applyBody(gone, fresh), nil)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), first) || strings.Contains(w.Body.String(), second) {
		t.Fatalf("fresh mixed deletion failed or disclosed enrolment references: status %d", w.Code)
	}
	var before []byte
	if err := pool.QueryRow(f.ctx, `SELECT before_sha256 FROM fleet_config_apply_mutations WHERE resource_key=$1 AND action='delete'`, key).Scan(&before); err != nil || len(before) != 32 {
		t.Fatalf("missing bound receipt for deletion: %v", err)
	}
	var exists bool
	if err := pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM device_groups WHERE id=$1)`, group).Scan(&exists); err != nil || exists {
		t.Fatalf("fresh apply did not remove the group: %v", err)
	}
}
