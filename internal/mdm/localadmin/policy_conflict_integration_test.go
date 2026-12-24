package localadmin_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/localadmin"
)

// A Mac counts as a short-name conflict only while its profile is still
// assigned to it (assigned or pushed, as ADE eligibility counts it). A Mac
// whose profile assignment is gone, or whose ADE record is deleted, will not
// be given the managed administrator and is not listed.
func TestPolicyConflictsOnlyListMacsStillAssignedTheProfile(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	owner := x.session(t, "owner")
	ctx := context.Background()
	profile := x.profile(t, "macos", true)
	policy := localadmin.Policy{Account: localadmin.Account{ShortName: "fleetadmin", PrimaryAccount: localadmin.PrimaryStandard}, RotationIntervalDays: 30}
	x.put(t, owner, profile, policy)

	holding := func(status *string, deleted bool) uuid.UUID {
		t.Helper()
		enrolment, channel := x.enrol(t, "", "macos")
		var serial string
		if err := x.h.MigrationPool().QueryRow(ctx, `SELECT serial_number FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&serial); err != nil {
			t.Fatal(err)
		}
		x.exec(t, `INSERT INTO mdm_ade_devices(server_id,serial_number,document,effective_second,effective_nanosecond,deleted)
VALUES($1,$2,jsonb_strip_nulls(jsonb_build_object('profile_uuid',$3::text,'profile_status',$4::text)),1,0,$5)`, server, serial, profile, status, deleted)
		command := uuid.New()
		x.exec(t, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'UserList','x',clock_timestamp()+interval '1 day')`, command, uuid.NewString())
		x.exec(t, `INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'UserList','UserList/Users/0/UserName',to_jsonb('fleetadmin'::text),clock_timestamp())`, enrolment, command)
		return enrolment
	}
	assigned, pushed := "assigned", "pushed"
	empty, removed := "empty", "removed"
	want := map[uuid.UUID]bool{holding(&assigned, false): true, holding(&pushed, false): true}
	for _, unassigned := range []uuid.UUID{holding(&empty, false), holding(&removed, false), holding(nil, false), holding(&assigned, true)} {
		want[unassigned] = false
	}

	check := func(label string, conflicts []localadmin.Conflict) {
		t.Helper()
		got := map[uuid.UUID]bool{}
		for _, c := range conflicts {
			got[c.EnrolmentID] = true
		}
		for enrolment, listed := range want {
			if got[enrolment] != listed {
				t.Errorf("%s: enrolment %s listed=%v, want %v", label, enrolment, got[enrolment], listed)
			}
		}
		if len(got) != 2 {
			t.Errorf("%s: %d conflicting Macs listed, want 2", label, len(got))
		}
	}
	read, err := x.service.ListPolicies(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range read.Profiles {
		if p.ProfileUUID == profile {
			check("policy read", p.Conflicts)
		}
	}
	check("policy save", x.put(t, owner, profile, policy).Conflicts)
}
